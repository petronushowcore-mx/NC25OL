"""Run the standalone task and switch scenarios and record a new result."""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
SCENARIOS = {"task_isolation": "lineage_task_demo.py", "switching": "lineage_switch_demo.py"}


def read_input(path):
    config = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(config, dict) or set(config) != {"scenario"} or not isinstance(config["scenario"], str):
        raise ValueError("expected a string scenario field")
    scenario = config["scenario"]
    if scenario != "local" and scenario not in SCENARIOS:
        raise ValueError("unknown scenario")
    return scenario, SCENARIOS if scenario == "local" else {scenario: SCENARIOS[scenario]}


def run_scenario(name, script, scratch):
    evidence = scratch / f"{name}.json"
    result = subprocess.run([sys.executable, "-B", str(HERE / script), "--work-dir", str(scratch),
                             "--report", str(evidence)], capture_output=True, text=True, timeout=180)
    if result.returncode:
        raise RuntimeError(f"{name}: {result.stderr.strip() or result.stdout.strip()}")
    report = json.loads(evidence.read_text(encoding="utf-8"))
    if report.get("status") != "PASS":
        raise RuntimeError(f"{name}: missing PASS in scenario result")
    report.pop("run_directory", None)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--out", type=Path, help="a new file, by default one in a new temporary directory")
    args = parser.parse_args()
    try:
        scenario, scripts = read_input(args.input)
    except (OSError, ValueError) as error:
        parser.exit(2, f"REPRO_INPUT_ERROR: {error}\n")
    # Never in the package directory, where the commands run and whose inventory is fixed.
    out = args.out or Path(tempfile.mkdtemp(prefix="lineage-result-")) / "reproduce-result.json"
    if out.exists():
        parser.exit(1, "REPRO_OUTPUT_EXISTS\n")
    try:
        with tempfile.TemporaryDirectory(prefix="lineage-reproduce-") as temporary:
            scratch = Path(temporary)
            checks = {name: run_scenario(name, script, scratch) for name, script in scripts.items()}
        report = {"status": "PASS", "scenario": scenario, "checks": checks}
        with out.open("x", encoding="utf-8", newline="\n") as output:
            json.dump(report, output, ensure_ascii=False, indent=2, sort_keys=True)
            output.write("\n")
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"REPRO_EXECUTION_ERROR: {error}\n")
    print("PASS | " + " and ".join(name.replace("_", " ") for name in checks))
    print(f"REPORT {out}")


if __name__ == "__main__":
    main()
