"""Verify that the quickstart catches local handoff regressions."""

import argparse
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
EXPECTED = "TASK_HANDOFF=COMMITTED RESULT_RETURN=COMMITTED LEDGER_CHAIN=verified"
MUTATIONS = (
    ("receive before commit", 'next(self.executions(permit), None)\n                held.append(message)',
     'next(self.executions(permit), None)\n                accepted.append(digest)',
     "DELEGATION_WAS_NOT_HELD"),
    ("return leaves the task open", 'closed = record["action"] == "RESULT_RETURN" and not stack and record["dst"] == "root"',
     'closed = False', "TASK_NOT_CLOSED"),
)


def outcome(example):
    return subprocess.run(
        [sys.executable, "-B", str(example / "quickstart.py")], capture_output=True,
        text=True, encoding="utf-8", timeout=60, check=False,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scratch", type=Path)
    args = parser.parse_args()
    if not MUTATIONS:
        raise SystemExit("TASK_HANDOFF_MUTATIONS_EMPTY")
    if args.scratch is not None and args.scratch.resolve().is_relative_to(ROOT):
        parser.error("--scratch must be outside the source tree")
    with TemporaryDirectory(prefix="nc25-task-handoff-", dir=args.scratch) as scratch:
        copy = Path(scratch)
        shutil.copytree(ROOT / "sdk" / "python", copy / "sdk" / "python", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(ROOT / "profiles" / "task-handoff", copy / "profiles" / "task-handoff")
        example = copy / "examples" / "task_handoff"
        shutil.copytree(HERE, example, ignore=shutil.ignore_patterns("__pycache__"))
        subject = example / "handoff.py"
        original = subject.read_text(encoding="utf-8")
        base = outcome(example)
        if base.returncode != 0 or base.stdout.strip() != EXPECTED:
            raise SystemExit(f"TASK_HANDOFF_BASELINE_FAILED\n{base.stdout}{base.stderr}")
        for name, old, new, marker in MUTATIONS:
            if original.count(old) != 1:
                raise SystemExit(f"TASK_HANDOFF_MUTATION_ANCHOR {name}")
            subject.write_text(original.replace(old, new), encoding="utf-8", newline="\n")
            run = outcome(example)
            if run.returncode == 0 or run.stderr.splitlines()[-1:] != [f"RuntimeError: {marker}"]:
                raise SystemExit(f"TASK_HANDOFF_MUTATION_MISSED {name}\n{run.stdout}{run.stderr}")
            print(f"PASS {name}")
    print(f"TASK_HANDOFF_MUTATIONS={len(MUTATIONS)}/{len(MUTATIONS)} PASS")


if __name__ == "__main__":
    main()
