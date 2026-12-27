from __future__ import annotations

import argparse
import json
import math
import runpy
import tempfile
import time
import os
import platform
import re
import subprocess
import sys
import sysconfig
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIRED_ACCEPTANCE_STEP_COUNT = 11
EXPECTED_STEP_PATHS = {
    'functional_behaviour': 'tests/test_universal_connection.py',
    'semantic_contracts': 'tests/test_semantic_contracts.py',
    'safety_mutations': 'tests/test_safety_mutations.py',
    'contract_conformance': 'tests/test_contract_conformance.py',
    'declaration_field_census': 'tests/test_declaration_field_census.py',
    'contract_regressions': 'tests/test_contract_regressions.py',
    'otcs_bridge': 'tests/test_otcs_bridge.py',
    'state_witness': 'tests/test_state_witness.py',
    'state_witness_mutations': 'tests/test_state_witness_mutations.py',
    'failure_surface_ratchet': 'tests/check_failure_surface.py',
    'package_verifier': 'tests/verify_package.py',
}

# The examples are a release prerequisite outside the eleven core steps.
EXAMPLE_STEP = (
    "example_checks", "tests/check_local_release_examples.py",
    (r"(?m)^EXAMPLE_CHECKS=[1-9]\d*/[1-9]\d* PASS$",),
    r"(?m)^EXAMPLE_CHECKS=(?P<passed>\d+)/(?P<total>\d+) PASS$",
)

# A report whose two digests the generator's bootstrap rebound carries this sentence until
# a passing run regenerates it. The generator writes it and the package verifier reads it,
# both from here; the verifier admits it only inside a run that writes its results with
# --json-output, the receipt a report is regenerated from. That run marks its steps'
# environment with ACCEPTANCE_RUN_FLAG; every other run, the final run and CI among them,
# refuses the sentence.
ACCEPTANCE_RUN_FLAG = "NC25_ACCEPTANCE_RUN"
REBIND_MARKER = (
    "The digests above were rebound without an acceptance run, so the figures in this\n"
    "report are certified only once acceptance passes and the report is regenerated."
)

# The unittest steps require the count and a verdict that reads a bare `OK`. The
# count is taken from unittest's summary line, `Ran N tests in S.SSSs` as a whole
# line, and that line does not change when a test is
# skipped - unittest reports the skip on the verdict line instead, as
# `OK (skipped=N)`, and still exits zero. Requiring a bare `OK` verdict is what
# makes a silently skipped test visible to this runner. The verdict is the first
# verdict line after the one `Ran` line, in that line's stream; an `OK` line a
# test prints before the summary, after it or in the other stream does not
# count. The script steps print no such line and carry their own explicit PASS
# markers.
# Every count and marker pattern matches a whole line from its start, so a
# diagnostic that mentions a summary line in passing is neither counted nor
# taken for the marker.
UNITTEST_COUNT_PATTERN = r"(?m)^Ran (?P<passed>\d+) tests? in \d+\.\d{3}s$"
UNITTEST_OK = r"(?m)^OK$"
UNITTEST_VERDICT = re.compile(r"(?m)^(?:OK|FAILED)(?: \(.*\))?$")
# The Ran line as the count pattern reads it: the same pattern, matched at the start of a line.
UNITTEST_RAN = re.compile(UNITTEST_COUNT_PATTERN)
UNITTEST_MARKERS = (UNITTEST_COUNT_PATTERN, UNITTEST_OK)
# The runner prints each step's output with this indent between the step's START and PASS lines, so that no line
# of the output, a nested run's included, reads as one of the runner's own lines: those are never indented.
STEP_OUTPUT_INDENT = "    "
STEPS = (
    ("functional_behaviour", "tests/test_universal_connection.py", UNITTEST_MARKERS, UNITTEST_COUNT_PATTERN),
    ("semantic_contracts", "tests/test_semantic_contracts.py", UNITTEST_MARKERS, UNITTEST_COUNT_PATTERN),
    ("safety_mutations", "tests/test_safety_mutations.py", (r"(?m)^SAFETY_MUTATIONS=\d+/\d+ PASS$",), r"(?m)^SAFETY_MUTATIONS=(?P<passed>\d+)/(?P<total>\d+) PASS$"),
    ("contract_conformance", "tests/test_contract_conformance.py", (r"(?m)^CONTRACT_CONFORMANCE=\d+/\d+ PASS$",), r"(?m)^CONTRACT_CONFORMANCE=(?P<passed>\d+)/(?P<total>\d+) PASS$"),
    ("declaration_field_census", "tests/test_declaration_field_census.py", UNITTEST_MARKERS, UNITTEST_COUNT_PATTERN),
    ("contract_regressions", "tests/test_contract_regressions.py", UNITTEST_MARKERS, UNITTEST_COUNT_PATTERN),
    # Run the bridge separately so its failures keep their own step name
    # and its tests are counted once.
    ("otcs_bridge", "tests/test_otcs_bridge.py", UNITTEST_MARKERS, UNITTEST_COUNT_PATTERN),
    ("state_witness", "tests/test_state_witness.py", UNITTEST_MARKERS, UNITTEST_COUNT_PATTERN),
    ("state_witness_mutations", "tests/test_state_witness_mutations.py", (r"(?m)^STATE_WITNESS_MUTATIONS=\d+/\d+ PASS$",), r"(?m)^STATE_WITNESS_MUTATIONS=(?P<passed>\d+)/(?P<total>\d+) PASS$"),
    ("failure_surface_ratchet", "tests/check_failure_surface.py", (r"(?m)^FAILURE_SURFACE_RATCHET=1/1 PASS$",), r"(?m)^FAILURE_SURFACE_RATCHET=(?P<passed>\d+)/(?P<total>\d+) PASS$"),
    ("package_verifier", "tests/verify_package.py", (r"(?m)^PACKAGE_CHECKS=\d+/\d+ PASS$",), r"(?m)^PACKAGE_CHECKS=(?P<passed>\d+)/(?P<total>\d+) PASS$"),
)


def step_counts_pass(passed: int, total: int) -> bool:
    return passed == total and total >= 1


def unittest_verdict(*streams: str) -> str | None:
    """The verdict unittest printed after its one Ran line, or None.

    unittest prints its verdict right after the Ran line, in the stream that
    carries that line. None unless exactly one Ran line appears across the
    streams; the verdict is the first verdict line after it in the same stream.
    A verdict-shaped line that another thread of the same process writes
    between the Ran line and unittest's own verdict is read as the verdict:
    the text alone cannot tell the two apart.
    """
    found = []
    for text in streams:
        lines = text.split("\n")
        for index, line in enumerate(lines):
            if UNITTEST_RAN.match(line):
                found.append(next((item for item in lines[index + 1:] if UNITTEST_VERDICT.fullmatch(item)), None))
    return found[0] if len(found) == 1 else None


def marker_present(marker: str, combined: str, streams: tuple[str, ...] | None = None) -> bool:
    """Whether a step's output carries a required marker; a unittest verdict must be a bare OK.

    The verdict is read from the separate streams when they are given, and
    from the combined output otherwise.
    """
    if marker == UNITTEST_OK:
        return unittest_verdict(*(streams if streams is not None else (combined,))) == "OK"
    return re.search(marker, combined) is not None


def count_family(pattern: str) -> str:
    """The lines of a step's count family, whatever their outcome: for a count pattern of a marker and an
    equals sign, every line that begins with them; for any other pattern, unittest's summary among them, the
    lines the pattern itself matches."""
    marker = re.match(r"\(\?m\)\^([A-Z][A-Z_]*)=", pattern)
    return r"(?m)^%s=" % marker.group(1) if marker else pattern


def external_core(combined: str) -> dict[str, str]:
    """The package verifier's source mode and external source checks: every line that begins SOURCE_MODE= or
    EXTERNAL_SOURCE_CHECKS= is read, whatever its value, and each must be given on exactly one line."""
    found = {}
    for name in ("SOURCE_MODE", "EXTERNAL_SOURCE_CHECKS"):
        lines = re.findall(r"(?m)^%s=(.*)$" % name, combined)
        if not lines:
            raise SystemExit("ACCEPTANCE_EXTERNAL_CORE_MARKER_MISSING")
        if len(lines) != 1 or re.fullmatch(r"\S+", lines[0]) is None:
            raise SystemExit(f"ACCEPTANCE_EXTERNAL_CORE_MARKER_INVALID {name} lines={len(lines)}")
        found[name] = lines[0]
    return {"source_mode": found["SOURCE_MODE"], "external_source_checks": found["EXTERNAL_SOURCE_CHECKS"]}


def extract_step_count(
    step_id: str, combined: str, pattern: str, declared_total: int | None = None
) -> tuple[int, int]:
    """The step's passed/total pair; a unittest step's total is what its loader collects.

    `Ran N tests` carries no total, and taking N for both halves made the pair
    one number twice. A unittest step's total is the number of tests the
    module's loader collects (its load_tests hook included), counted apart
    from the run, so a suite that ran fewer than that is refused. Every line
    of the count's family is read first, whatever its outcome, and there must
    be one: a passing count beside a contradicting one is refused.
    """
    family = list(re.finditer(count_family(pattern), combined))
    matches = list(re.finditer(pattern, combined))
    if len(family) != 1 or len(matches) != 1:
        raise SystemExit(f"ACCEPTANCE_COUNT_INVALID {step_id} lines={len(family)} matches={len(matches)}")
    match = matches[0]
    passed = int(match.group("passed"))
    total_text = match.groupdict().get("total")
    if total_text is not None:
        total = int(total_text)
    elif declared_total is not None:
        total = declared_total
    else:
        raise SystemExit(f"ACCEPTANCE_TOTAL_UNDECLARED {step_id}")
    if not step_counts_pass(passed, total):
        raise SystemExit(
            f"ACCEPTANCE_COUNT_NOT_PASS {step_id} passed={passed} total={total}"
        )
    return passed, total


def require_external_output(path: Path) -> Path:
    resolved = path.resolve()
    try:
        resolved.relative_to(ROOT.resolve())
    except ValueError:
        return resolved
    raise SystemExit("ACCEPTANCE_JSON_MUST_BE_OUTSIDE_PACKAGE")


def validate_step_manifest(steps) -> None:
    """Bind each reported step to its intended executable before any suite runs.

    Checking names alone allows one suite to run twice under two different
    names. The independent manifest binds both names and paths; changing the
    executed topology therefore requires an explicit manifest change too.
    """
    if len(EXPECTED_STEP_PATHS) != REQUIRED_ACCEPTANCE_STEP_COUNT:
        raise AssertionError("ACCEPTANCE_STEP_COUNT_MANIFEST")
    actual = tuple((step_id, path) for step_id, path, _, _ in steps)
    expected = tuple(EXPECTED_STEP_PATHS.items())
    if actual != expected:
        raise AssertionError(f"ACCEPTANCE_STEP_MANIFEST expected={expected} actual={actual}")


def acceptance_environment(
    source: dict[str, str], *, writes_receipt: bool = False
) -> dict[str, str]:
    """The environment every step runs with: bytecode writes off, no mutant override.

    The reader and adapter suites take their subject from NC25_READER_MUTANT and
    NC25_ADAPTER_MUTANT so the mutation tools can swap it; inherited by a step,
    that swap would let acceptance count a reader or adapter it never shipped.
    Colour is off (PYTHON_COLORS=0) whatever the caller's setting.
    ACCEPTANCE_RUN_FLAG admits a report that still carries REBIND_MARKER, so only
    a run that writes its results with --json-output, the receipt a report is
    regenerated from, sets it. An inherited flag is dropped like an override: a
    run without that receipt, the final run and CI among them, must refuse a
    report no passing run has rewritten.
    """
    environment = {
        key: value for key, value in source.items()
        if re.fullmatch(r"NC25_\w+_MUTANT", key) is None and key != ACCEPTANCE_RUN_FLAG
    }
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    # From Python 3.14 unittest can colour its verdict; a coloured OK is not the bare OK the verdict reader
    # requires, so the steps run with colour off.
    environment["PYTHON_COLORS"] = "0"
    if writes_receipt:
        environment[ACCEPTANCE_RUN_FLAG] = "1"
    return environment


def declared_test_count(
    relative_path: str, environment: dict[str, str], *, timeout: float | None = None
) -> int:
    """How many tests the loader collects from a unittest step's module, its load_tests hook
    included, counted apart from its run."""
    probe = (
        "import sys, unittest\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "print(unittest.defaultTestLoader.loadTestsFromName(sys.argv[2]).countTestCases())\n"
    )
    result = subprocess.run(
        [sys.executable, "-B", "-c", probe, str(ROOT / "tests"), Path(relative_path).stem],
        cwd=ROOT,
        env=environment,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        check=False,
        timeout=timeout,
    )
    count = result.stdout.strip().splitlines()[-1:] if result.returncode == 0 else []
    if not count or not count[0].isdigit():
        raise SystemExit(f"ACCEPTANCE_DECLARED_COUNT_UNAVAILABLE {relative_path}")
    return int(count[0])


def write_json(path: Path, payload: dict) -> None:
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(json.dumps(payload, indent=2, sort_keys=True) + '\n', encoding='utf-8', newline='\n')
    temporary.replace(path)


def run_step(relative_path: str, runtime_output: Path) -> None:
    """Record this direct step's actual interpreter, then execute its unchanged script.

    This record describes this process, not every descendant it may start.
    """
    if relative_path != EXAMPLE_STEP[1] and relative_path not in EXPECTED_STEP_PATHS.values():
        raise SystemExit('ACCEPTANCE_UNKNOWN_STEP')
    target = ROOT / relative_path
    runtime = require_external_output(runtime_output)
    write_json(runtime, {'executable': sys.executable, 'version': sys.version,
                         'optimize': sys.flags.optimize, 'dont_write_bytecode': sys.dont_write_bytecode,
                         'target': str(target.resolve())})
    sys.argv = [str(target)]
    sys.path.insert(0, str(target.parent))
    runpy.run_path(str(target), run_name='__main__')


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument('--json-output', type=Path)
    parser.add_argument('--run-step')
    parser.add_argument('--runtime-output', type=Path)
    parser.add_argument('--step-timeout', type=float)
    args = parser.parse_args()
    if args.run_step:
        if args.runtime_output is None:
            parser.error('--run-step requires --runtime-output')
        run_step(args.run_step, args.runtime_output)
        return
    if args.runtime_output is not None:
        parser.error('--runtime-output requires --run-step')
    if args.step_timeout is not None and (not math.isfinite(args.step_timeout) or args.step_timeout <= 0):
        parser.error('--step-timeout must be finite and positive')
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8', errors='replace')
    validate_step_manifest(STEPS)
    provisional = args.json_output is not None
    environment = acceptance_environment(dict(os.environ), writes_receipt=provisional)
    # -O belongs to this invocation; explicitly preserve it in direct children.
    environment['PYTHONOPTIMIZE'] = str(sys.flags.optimize)
    environment['PYTHONUNBUFFERED'] = '1'
    output = require_external_output(args.json_output) if args.json_output is not None else None
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix='nc25-acceptance-', dir=output.parent if output else None))
    journal = directory / 'progress.json'
    payload = {'format': 'nc25-acceptance-results/v1', 'status': 'RUNNING',
               'report_state': 'PROVISIONAL' if provisional else 'FINAL',
               'started_utc': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
               'journal': str(journal), 'runtime_scope': 'direct acceptance steps only',
               'acceptance_steps': {'passed': 0, 'total': REQUIRED_ACCEPTANCE_STEP_COUNT},
               'external_core': {'source_mode': '', 'external_source_checks': ''},
               'example_checks': {'id': EXAMPLE_STEP[0], 'status': 'NOT_RUN'},
               'steps': [{'id': step[0], 'status': 'NOT_RUN'} for step in STEPS]}

    def save():
        write_json(journal, payload)
        if output is not None:
            write_json(output, payload)

    save()
    print(f'ACCEPTANCE_PROGRESS={journal}', flush=True)
    # The interpreter of this acceptance itself, so a record of the run can name what ran it.
    print('ACCEPTANCE_RUNTIME python=%s platform=%s optimize=%d'
          % (platform.python_version(), sysconfig.get_platform(), sys.flags.optimize), flush=True)
    current = None
    started = None
    try:
        manifest_path = ROOT / 'PACKAGE-MANIFEST.json'
        initial_manifest = manifest_path.read_bytes()
        binding = bound_bytes(json.loads(initial_manifest))
        steps = [(payload['example_checks'], EXAMPLE_STEP), *zip(payload['steps'], STEPS)]
        for current, (step_id, relative_path, required_markers, count_pattern) in steps:
            stdout_path = directory / (step_id + '.stdout.txt')
            stderr_path = directory / (step_id + '.stderr.txt')
            runtime_path = directory / (step_id + '.runtime.json')
            command = [sys.executable, '-B', str(Path(__file__).resolve()), '--run-step', relative_path, '--runtime-output', str(runtime_path)]
            started = time.monotonic()
            current.update(status='RUNNING', started_utc=datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
                           command=command, stdout=str(stdout_path), stderr=str(stderr_path), runtime_file=str(runtime_path))
            save()
            print(f'START ACCEPTANCE_STEP {step_id}', flush=True)
            with stdout_path.open('wb') as stdout, stderr_path.open('wb') as stderr:
                result = subprocess.run(
                    command,
                    cwd=ROOT,
                    env=environment,
                    stdout=stdout,
                    stderr=stderr,
                    check=False,
                    timeout=args.step_timeout,
                )
            current['exit'] = result.returncode
            streams = tuple(path.read_text(encoding='utf-8', errors='replace') for path in (stdout_path, stderr_path))
            combined = '\n'.join(streams)
            if combined.strip():
                print("\n".join(STEP_OUTPUT_INDENT + line for line in combined.rstrip().split("\n")), flush=True)
            if result.returncode != 0:
                raise SystemExit(f'ACCEPTANCE_STEP_FAIL {step_id} exit={result.returncode}')
            runtime = json.loads(runtime_path.read_text(encoding='utf-8'))
            current['runtime'] = runtime
            if (runtime.get('target') != str((ROOT / relative_path).resolve())
                    or runtime.get('optimize') != sys.flags.optimize or runtime.get('dont_write_bytecode') is not True):
                raise SystemExit(f'ACCEPTANCE_RUNTIME_MISMATCH {step_id}')
            missing = [marker for marker in required_markers if not marker_present(marker, combined, streams)]
            if missing:
                raise SystemExit(f'ACCEPTANCE_MARKER_MISSING {step_id} patterns={missing}')
            declared = None
            if '(?P<total>' not in count_pattern:
                remaining = args.step_timeout
                if remaining is not None:
                    remaining -= time.monotonic() - started
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(f'{relative_path} test count', args.step_timeout)
                declared = declared_test_count(relative_path, environment, timeout=remaining)
            passed, total = extract_step_count(step_id, combined, count_pattern, declared)
            if step_id == 'package_verifier':
                payload['external_core'] = external_core(combined)
            duration = round(time.monotonic() - started, 3)
            current.update(status='PASS', passed=passed, total=total, duration_seconds=duration,
                           completed_utc=datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'))
            if step_id != EXAMPLE_STEP[0]:
                payload['acceptance_steps']['passed'] += 1
            current = None
            save()
            print(f'PASS ACCEPTANCE_STEP {step_id} seconds={duration}', flush=True)
        if manifest_path.read_bytes() != initial_manifest:
            raise SystemExit('ACCEPTANCE_MANIFEST_CHANGED')
        payload['bound_manifest_digest'], payload['bound_document_sha256'] = binding
        payload['status'] = 'PASS'
    except BaseException as exc:
        status = ('TIMEOUT' if isinstance(exc, subprocess.TimeoutExpired) else
                  'INTERRUPTED' if isinstance(exc, KeyboardInterrupt) else 'FAIL' if isinstance(exc, SystemExit) else 'ERROR')
        payload['status'] = status
        payload['error'] = type(exc).__name__ + ': ' + str(exc)
        if current is not None:
            current['status'] = status
            current['duration_seconds'] = round(time.monotonic() - started, 3)
            current['completed_utc'] = datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
        raise
    finally:
        payload['completed_utc'] = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')
        save()
    marker = 'ACCEPTANCE_PROVISIONAL_STEPS' if provisional else 'ACCEPTANCE_STEPS'
    print(f'{marker}={payload["acceptance_steps"]["passed"]}/{REQUIRED_ACCEPTANCE_STEP_COUNT} PASS', flush=True)
    if output is not None:
        print(f'ACCEPTANCE_JSON={output}', flush=True)


def bound_bytes(manifest: dict) -> tuple[str, str]:
    """The manifest-entries digest and the document digest a report binds.

    One home for the rule, imported by the verifier: the digest covers every
    entry except ACCEPTANCE-REPORT.md, as (path, sha256, byte_length) triples
    in path order, hashed as canonical JSON.
    """
    import hashlib

    entries = sorted(
        (entry["path"], entry["sha256"].upper(), int(entry["byte_length"]))
        for entry in manifest["files"]
        if entry["path"] != "ACCEPTANCE-REPORT.md"
    )
    digest = hashlib.sha256(
        json.dumps(entries, separators=(",", ":")).encode("utf-8")
    ).hexdigest().upper()
    documents = [
        entry["sha256"].upper()
        for entry in manifest["files"]
        if entry["path"].endswith(".docx")
    ]
    if len(documents) != 1:
        raise ValueError(f"BOUND_DOCUMENT_COUNT:{len(documents)}")
    return digest, documents[0]


if __name__ == "__main__":
    main()
