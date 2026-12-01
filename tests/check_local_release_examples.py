"""Run all mandatory local release example checks with one Python command."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples" / "local_release"
MUTATION_SCRIPTS = (
    "mutate_scenario.py",
    "mutate_document_session.py",
    "mutate_document_release.py",
    "mutate_exchange.py",
    "mutate_quickstart.py",
)


def run(name, *arguments):
    environment = os.environ.copy()
    environment.pop("NC25_LEDGER_ROOT", None)
    environment.pop("NC25_LEDGER_SDK", None)
    outcome = subprocess.run(
        [sys.executable, "-B", *map(str, arguments)],
        cwd=ROOT, env=environment, capture_output=True, text=True, encoding="utf-8",
        errors="replace", check=False,
    )
    if outcome.stdout and name != "quickstart":
        print(outcome.stdout.rstrip(), flush=True)
    if outcome.stderr:
        print(outcome.stderr.rstrip(), file=sys.stderr, flush=True)
    if outcome.returncode != 0:
        raise SystemExit(f"EXAMPLE_COMMAND_FAIL {name} exit={outcome.returncode}")
    return outcome


def main():
    tests = run("unittest", "-m", "unittest", "discover", "-s", EXAMPLES, "-p", "test_*.py", "-v")
    if not (re.search(r"(?m)^Ran [1-9][0-9]* tests? in ", tests.stderr)
            and re.search(r"(?m)^OK$", tests.stderr)):
        raise SystemExit("EXAMPLE_UNITTEST_INCOMPLETE")

    transcript = run("quickstart", EXAMPLES / "quickstart.py").stdout
    if transcript != (EXAMPLES / "quickstart-expected.txt").read_text(encoding="utf-8"):
        raise SystemExit("QUICKSTART_TRANSCRIPT_MISMATCH")

    temporary_root = Path(tempfile.gettempdir()).resolve()
    if temporary_root.is_relative_to(ROOT):
        raise SystemExit("EXAMPLE_SCRATCH_INSIDE_PACKAGE")
    with tempfile.TemporaryDirectory(prefix="nc25-local-release-", dir=temporary_root) as scratch:
        for name in MUTATION_SCRIPTS:
            run(name, EXAMPLES / name, "--scratch", scratch)

    total = 2 + len(MUTATION_SCRIPTS)
    print(f"EXAMPLE_CHECKS={total}/{total} PASS", flush=True)


if __name__ == "__main__":
    main()
