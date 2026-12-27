"""Plant the banned sqlite3.connect() context-manager form and require the
static hygiene guard to redden first. Baseline and planted copies run in a
temporary directory; no tracked file is modified and the planted copy is only
scanned, never executed."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEST = ROOT / "tests" / "test_sqlite_connection_hygiene.py"
CARRIER = "tests/test_reader.py"
ANCHOR = "class ReaderTests(unittest.TestCase):\n"
# The banned form is assembled at runtime: this file must not contain it
# literally, or the hygiene guard flags the planter itself.
PLANTED = ("    with sqlite" + "3.connect(path) as connection:\n"
           "        connection.execute('SELECT 1')\n")


def run_guard(tree: Path, label: str, observations: list) -> dict:
    env = os.environ.copy()
    env["NC25_HYGIENE_ROOT"] = str(tree)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [sys.executable, "-B", str(TEST), "SQLiteConnectionHygiene"],
        cwd=ROOT, env=env, stdin=subprocess.DEVNULL, capture_output=True,
        text=True, encoding="utf-8", errors="replace", timeout=120, check=False,
    )
    listed = re.findall(r"(tests/test_reader\.py:\d+)", result.stderr)
    observations.append({"case": label, "returncode": result.returncode,
                         "named_file_line": listed[:1],
                         "stderr_tail": result.stderr[-300:]})
    return {"returncode": result.returncode, "listed": listed}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    original = (ROOT / CARRIER).read_text(encoding="utf-8")
    if original.count(ANCHOR) != 1:
        raise SystemExit("MUTATION_ANCHOR_INVALID")
    observations = []
    with tempfile.TemporaryDirectory(prefix="sqlite-hygiene-mutations-") as tmp:
        scratch = Path(tmp)
        for label, text in (("baseline", original),
                            ("planted_with_connect_context_manager",
                             original.replace(ANCHOR, PLANTED + ANCHOR, 1))):
            target = scratch / label / CARRIER
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8", newline="\n")
            if label == "baseline":
                baseline = run_guard(scratch / label, label, observations)
            else:
                planted_line = text.splitlines().index(PLANTED.splitlines()[0]) + 1
                planted = run_guard(scratch / label, label, observations)
    expected_name = f"{CARRIER}:{planted_line}"
    ok = (baseline["returncode"] == 0
          and planted["returncode"] != 0
          and expected_name in planted["listed"])
    report = {"ok": ok, "carrier": CARRIER, "expected_first_red": expected_name,
              "carrier_sha256": hashlib.sha256((ROOT / CARRIER).read_bytes()).hexdigest(),
              "scope": "Static guard only; the planted copy is never executed, so only "
                       "the hygiene test can redden, and it must name file and line.",
              "observations": observations}
    print(json.dumps({"ok": ok, "cases": len(observations),
                      "expected_first_red": expected_name}))
    if args.evidence is not None:
        args.evidence.write_text(json.dumps(report, indent=2), encoding="utf-8")
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
