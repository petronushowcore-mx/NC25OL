"""Run all mandatory local release example checks with one Python command."""
import ast
import hashlib
import inspect
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import types
import unittest

from run_acceptance import UNITTEST_COUNT_PATTERN, unittest_verdict

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples" / "local_release"
TASK_HANDOFF_MUTATIONS = ("receive before commit", "return leaves the task open")
HANDOFF_MUTATION_DRIVER = "examples/task_handoff/mutate_task_handoff.py"
HANDOFF_RECEIPT = "TASK_HANDOFF_MUTATION_RECEIPT="
# Paths under examples/. Each script takes --scratch and exits with an error when one of its mutations is missed.
MUTATION_SCRIPTS = (
    "local_release/mutate_scenario.py",
    "local_release/mutate_document_session.py",
    "local_release/mutate_document_release.py",
    "local_release/mutate_exchange.py",
    "local_release/mutate_quickstart.py",
    "wire_transfer/mutate_wire.py",
)
# The suites main() runs, by the name of the check, each a directory under examples/.
SUITES = {"unittest": "local_release", "task_handoff_tests": "task_handoff", "wire_transfer_tests": "wire_transfer"}
# The checks main() runs, in order. EXAMPLE_CHECKS counts the ones that completed against this list.
EXAMPLE_CHECKS = ("unittest", "quickstart", *MUTATION_SCRIPTS,
                  "task_handoff_tests", "task_handoff_quickstart", "task_handoff_mutations", "wire_transfer_tests")
COMPLETED = []


def example_environment():
    """The environment the example commands run with: no Ledger root or SDK override, and colour off
    (PYTHON_COLORS=0), so that unittest's verdict is the bare OK the checks read; from Python 3.14 unittest
    can colour it."""
    environment = os.environ.copy()
    environment.pop("NC25_LEDGER_ROOT", None)
    environment.pop("NC25_LEDGER_SDK", None)
    environment["PYTHON_COLORS"] = "0"
    return environment


def run(name, *arguments):
    outcome = subprocess.run(
        [sys.executable, "-B", *map(str, arguments)],
        cwd=ROOT, env=example_environment(), capture_output=True, text=True, encoding="utf-8",
        errors="replace", check=False,
    )
    if any(line.startswith(HANDOFF_RECEIPT) for stream in (outcome.stdout, outcome.stderr) for line in stream.split("\n")):
        raise SystemExit(f"EXAMPLE_RESERVED_RECEIPT {name}")
    if outcome.stdout and name != "quickstart":
        print(outcome.stdout.rstrip(), flush=True)
    if outcome.stderr:
        print(outcome.stderr.rstrip(), file=sys.stderr, flush=True)
    if outcome.returncode != 0:
        raise SystemExit(f"EXAMPLE_COMMAND_FAIL {name} exit={outcome.returncode}")
    COMPLETED.append(name)
    return outcome


def is_declared_test(node):
    return isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test")


def has_yield(node):
    if isinstance(node, (ast.Yield, ast.YieldFrom)):
        return True
    nested_body = ()
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
        nested_body = node.body if isinstance(node.body, list) else (node.body,)
    return any(has_yield(child) for child in ast.iter_child_nodes(node) if child not in nested_body)


def declared_test_methods(directory):
    """Census ordinary methods of undecorated, top-level unittest.TestCase classes in a flat suite."""
    expected = {}
    for path in sorted(directory.rglob("*")):
        relative = path.relative_to(directory)
        if "__pycache__" in relative.parts[:-1] or not path.is_file():
            continue
        test_module = path.match("test_*.py")
        if len(relative.parts) > 1:
            if test_module or path.name == "__init__.py":
                raise SystemExit(f"EXAMPLE_UNITTEST_LAYOUT {relative.as_posix()}")
            continue
        if not test_module:
            continue
        try:
            data = path.read_bytes()
            tree = ast.parse(data, filename=str(path))
            module = compile(data, str(path.resolve()), "exec", dont_inherit=True)
        except SyntaxError as error:
            raise SystemExit(f"EXAMPLE_UNITTEST_SOURCE {path.name}: {error.msg}") from error

        methods_seen = set()
        class_names = set()
        for case in (node for node in tree.body if isinstance(node, ast.ClassDef)):
            methods = [method for method in case.body if is_declared_test(method)]
            if not methods:
                continue
            if len(case.bases) != 1 or ast.unparse(case.bases[0]) != "unittest.TestCase" or case.decorator_list:
                raise SystemExit(f"EXAMPLE_UNITTEST_CLASS {path.name}:{case.name}")
            if case.name in class_names:
                raise SystemExit(f"EXAMPLE_UNITTEST_DUPLICATE {path.name}:{case.name}")
            class_names.add(case.name)
            for method in methods:
                identity = f"{path.stem}.{case.name}.{method.name}"
                if isinstance(method, ast.AsyncFunctionDef):
                    raise SystemExit(f"EXAMPLE_UNITTEST_ASYNC {identity}")
                if any(has_yield(statement) for statement in method.body):
                    raise SystemExit(f"EXAMPLE_UNITTEST_GENERATOR {identity}")
                if method.decorator_list:
                    raise SystemExit(f"EXAMPLE_UNITTEST_DECLARATION {identity}")
                methods_seen.add(method)
                if identity in expected:
                    raise SystemExit(f"EXAMPLE_UNITTEST_DUPLICATE {identity}")
                classes = [item for item in module.co_consts if isinstance(item, types.CodeType)
                           and item.co_name == case.name and item.co_firstlineno == case.lineno]
                codes = [item for cls in classes for item in cls.co_consts if isinstance(item, types.CodeType)
                         and item.co_name == method.name and item.co_firstlineno == method.lineno]
                if len(codes) != 1:
                    raise SystemExit(f"EXAMPLE_UNITTEST_DECLARATION {identity}")
                expected[identity] = codes[0]
        unsupported = [node for node in ast.walk(tree) if is_declared_test(node) and node not in methods_seen]
        if unsupported:
            raise SystemExit(f"EXAMPLE_UNITTEST_DECLARATION {path.name}:{unsupported[0].name}")
    return expected


def defined_test_ids(directory):
    return tuple(sorted(declared_test_methods(directory)))


def defined_tests(directory):
    """Count the source identities for a bound run whose saved tails carry only its summary."""
    return len(defined_test_ids(directory))


VERBOSE_TEST = re.compile(
    r"(?m)^(?P<method>[^.\s()]+) \((?P<case>[^.\s()]+\.[^.\s()]+)\.(?P=method)\)(?: \.\.\. ok)?$"
)


def complete(outcome, expected):
    """Require the declared identities and one bare OK verdict from the same full verbose run.

    unittest writes a test's description on a separate line when it has a docstring, so that
    test's identity line ends at the closing parenthesis. The total and verdict still come from
    the existing unittest summary readers.
    """
    ran = [int(match.group("passed")) for match in re.finditer(UNITTEST_COUNT_PATTERN, outcome.stderr)]
    actual = sorted(f"{match['case']}.{match['method']}" for match in VERBOSE_TEST.finditer(outcome.stderr))
    return (bool(expected) and len(ran) == 1 and ran[0] == len(expected)
            and tuple(actual) == expected
            and unittest_verdict(outcome.stdout, outcome.stderr) == "OK")


def mutation_summary_error(stdout):
    """Read the whole task-handoff mutation family and its named outcomes in the same step."""
    lines = stdout.split("\n")
    summaries = [line for line in lines if line.startswith("TASK_HANDOFF_MUTATIONS=")]
    summary = re.fullmatch(r"TASK_HANDOFF_MUTATIONS=([1-9]\d*)/\1 PASS", summaries[0]) if len(summaries) == 1 else None
    if summary is None:
        return "MUTATION_LINE"
    if summary[1] != str(len(TASK_HANDOFF_MUTATIONS)):
        return "MUTATION_VS_DECLARED"
    outcomes = sorted(line for line in lines if line.startswith(("PASS ", "FAIL ")))
    if outcomes != sorted(f"PASS {name}" for name in TASK_HANDOFF_MUTATIONS):
        return "MUTATION_CASES"
    return None


def mutations_complete(stdout):
    """The task-handoff mutation driver must pass each declared case exactly once."""
    return mutation_summary_error(stdout) is None


def called_on(frame, instance):
    """Read the actual receiver of an ordinary method as its frame begins."""
    code = frame.f_code
    if code.co_argcount:
        return frame.f_locals[code.co_varnames[0]] is instance
    if code.co_flags & inspect.CO_VARARGS:
        args = frame.f_locals[code.co_varnames[code.co_kwonlyargcount]]
        return bool(args) and args[0] is instance
    return False


def run_suite(directory, receipt):
    """Pair a call to the declared method from unittest's dispatcher with success for the same instance."""
    declared = declared_test_methods(directory)
    successes = []
    if sys.getprofile() is not None:
        raise SystemExit("EXAMPLE_UNITTEST_PROFILER_BUSY")

    class MethodResults(unittest.TextTestResult):
        def startTest(self, test):
            super().startTest(test)
            self.entered = None
            expected = declared.get(unittest.TestCase.id(test))
            if expected is None:
                return

            def observe(frame, event, arg):
                if event == "call" and frame.f_code == expected and frame.f_code.co_filename == expected.co_filename:
                    caller = frame.f_back
                    if (caller is not None and caller.f_code is unittest.TestCase._callTestMethod.__code__
                            and caller.f_locals.get('self') is test and called_on(frame, test)):
                        self.entered = test
                        sys.setprofile(None)

            sys.setprofile(observe)

        def stopTest(self, test):
            sys.setprofile(None)
            super().stopTest(test)

        def addSuccess(self, test):
            if self.entered is test:
                successes.append(unittest.TestCase.id(test))
            super().addSuccess(test)

    suite = unittest.defaultTestLoader.discover(str(directory), pattern="test_*.py")
    try:
        result = unittest.TextTestRunner(verbosity=2, resultclass=MethodResults).run(suite)
    finally:
        sys.setprofile(None)
    receipt.write_text(json.dumps(sorted(successes)), encoding="utf-8")
    return 0 if result.wasSuccessful() else 1


def check_suite(name, failure_marker):
    directory = ROOT / "examples" / SUITES[name]
    expected = defined_test_ids(directory)
    with tempfile.TemporaryDirectory(prefix="nc25-suite-") as scratch:
        receipt = Path(scratch, "successes.json")
        outcome = run(name, Path(__file__).resolve(), "--suite-evidence", directory, receipt)
        if not complete(outcome, expected) or not receipt.is_file() or json.loads(receipt.read_bytes()) != list(expected):
            raise SystemExit(failure_marker)


def main():
    check_suite("unittest", "EXAMPLE_UNITTEST_INCOMPLETE")

    transcript = run("quickstart", EXAMPLES / "quickstart.py").stdout
    if transcript != (EXAMPLES / "quickstart-expected.txt").read_text(encoding="utf-8"):
        raise SystemExit("QUICKSTART_TRANSCRIPT_MISMATCH")

    temporary_root = Path(tempfile.gettempdir()).resolve()
    if temporary_root.is_relative_to(ROOT):
        raise SystemExit("EXAMPLE_SCRATCH_INSIDE_PACKAGE")
    with tempfile.TemporaryDirectory(prefix="nc25-local-release-", dir=temporary_root) as scratch:
        for name in MUTATION_SCRIPTS:
            run(name, ROOT / "examples" / name, "--scratch", scratch)

    handoff = ROOT / "examples" / "task_handoff"
    check_suite("task_handoff_tests", "TASK_HANDOFF_UNITTEST_INCOMPLETE")
    run("task_handoff_quickstart", handoff / "quickstart.py")
    mutations = run("task_handoff_mutations", ROOT / HANDOFF_MUTATION_DRIVER, "--scratch", temporary_root)
    if not mutations_complete(mutations.stdout):
        raise SystemExit("TASK_HANDOFF_MUTATIONS_INCOMPLETE")
    # The receipt binds the decoded command stdout independently of sibling output in the enclosing journal.
    receipt = {"driver": HANDOFF_MUTATION_DRIVER, "returncode": mutations.returncode, "stdout": mutations.stdout,
               "stdout_text_sha256": hashlib.sha256(mutations.stdout.encode("utf-8")).hexdigest()}
    print(HANDOFF_RECEIPT + json.dumps(receipt, ensure_ascii=True, separators=(",", ":")), flush=True)

    check_suite("wire_transfer_tests", "WIRE_TRANSFER_UNITTEST_INCOMPLETE")

    # A check that main() no longer runs, or runs out of order, is a failure, not a smaller total.
    if tuple(COMPLETED) != EXAMPLE_CHECKS:
        raise SystemExit(f"EXAMPLE_CHECKS_INCOMPLETE {len(COMPLETED)}/{len(EXAMPLE_CHECKS)}")
    print(f"EXAMPLE_CHECKS={len(COMPLETED)}/{len(EXAMPLE_CHECKS)} PASS", flush=True)


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--suite-evidence":
        raise SystemExit(run_suite(Path(sys.argv[2]).resolve(), Path(sys.argv[3])))
    main()
