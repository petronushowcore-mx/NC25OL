"""Remove one protection at a time in a copy of the example and require the named assertion to fail first.

Each mutation runs one named test. The first failure of that test must carry the named marker, so a mutation that
breaks something else is not counted. No shipped file is edited.

    python -B examples/wire_transfer/mutate_wire.py --scratch <existing directory outside the package>
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("NC25_LEDGER_ROOT", HERE.parents[1])).resolve()
FILES = ("check_acceptance.py", "executor.py", "rail.py", "scenario.py", "test_wire_reference.py")
JUDGED = "test_the_checker_judges_every_run_as_the_table_says"
WITHDRAWN = "test_pairs_at_each_point"
FAILED = "test_a_refused_call_is_recorded_as_failed_and_ends_the_reservation"
UNREPORTED = 'if reason in HELD_ELSEWHERE:'
# The protection that is removed, the file, the text and its replacement, the test and the marker that fails first.
MUTATIONS = (
    ("the executor's check", "executor.py",
     'return None if proof["verified"] is True else proof["reason"]', "return None",
     "test_the_executor_stops_a_withdrawn_wire_before_its_call", "THE_EXECUTOR_CHECK"),
    ("the rail's authority read", "rail.py",
     "reason, read = self._authority(instruction, instruction_hash, permit_hash)", "pass",
     WITHDRAWN, "RAIL_DECISION_ON_A_WITHDRAWAL"),
    ("the rail's authority read, as the independent checker sees it", "rail.py",
     "reason, read = self._authority(instruction, instruction_hash, permit_hash)", "pass",
     JUDGED, "THE_VERDICT_OF_THE_CHECKER"),
    ("the time of a release after its reads", "rail.py",
     "self._append(db, utc_text(self.clock.now()), kind, staged,", "self._append(db, utc_text(now), kind, staged,",
     "test_a_release_is_not_dated_before_the_execution_it_cites", "THE_TIME_OF_THE_RELEASE"),
    ("the empty outcome of a refused report", "executor.py",
     '{"outcome": None if refusal else outcome, "code": refusal}', '{"outcome": outcome, "code": None}',
     JUDGED, "THE_STATE_OF_EVERY_CRITERION"),
    ("the withdrawal in the permit view", "rail.py",
     '        if permit["invalidated_reason"]:\n', "        if False:\n", WITHDRAWN, "THE_RAIL_NAMES_THE_WITHDRAWAL"),
    ("the rail's fence", "rail.py",
     '(None if steady else "LEDGER_HEAD_MOVED")', "None",
     "test_withdrawal_inside_the_bracketed_read", "THE_SECOND_HEAD_READ"),
    ("the instruction comparison", "rail.py",
     'body["payload_hash"] != instruction_hash\n', "False\n",
     "test_another_beneficiary_is_refused_and_is_open_in_mode_a_without_the_fence", "RAIL_DECISION"),
    ("the expiry check", "rail.py",
     'if self.clock.now() >= parse_utc(body["expires_at"]):', "if False:",
     "test_a_grant_that_expired_before_the_call_is_held_by_the_rail", "RAIL_DECISION"),
    ("the declaration check", "rail.py",
     'if registry["status"] != "ACTIVE" or', "if False and",
     "test_a_declaration_superseded_after_approval_is_refused", "RAIL_DECISION"),
    ("the check for a used permit and for an ended reservation", "rail.py",
     'if permit["consumed"] or not permit["reservation_active"]:', "if False:",
     "test_a_permit_already_used_is_refused", "A_USED_PERMIT"),
    ("the account version comparison", "rail.py",
     'elif version != instruction["account_version"]:', "elif False:",
     "test_an_account_that_changed_after_approval_is_refused", "RAIL_DECISION"),
    ("the wait for a recorded execution", "rail.py",
     "            if execution is not None:\n",
     "            if execution is None:\n                reason, read = None, None\n"
     "            elif execution is not None:\n",
     "test_settle_decides_only_on_a_recorded_execution", "NO_RELEASE_WITHOUT_AN_EXECUTION"),
    ("the receipt comparison before a release", "rail.py",
     'elif seed["downstream_receipt_hash"] != staged["receipt_hash"]:', "elif False:",
     "test_settle_decides_only_on_a_recorded_execution", "THE_RECEIPT_OF_THE_EXECUTION"),
    ("the rail's own copy of the instruction", "rail.py",
     "dict(instruction) if type(instruction) is dict else None", "instruction if type(instruction) is dict else None",
     "test_the_rail_decides_on_one_copy_of_the_instruction", "ONE_COPY_OF_THE_INSTRUCTION"),
    ("the executor's own copy of the wire", "executor.py",
     "instruction, intent = copy.deepcopy((instruction, intent))", "pass",
     "test_the_executor_keeps_one_copy_of_the_wire", "ONE_COPY_OF_THE_WIRE"),
    ("the fields of the report before the call", "executor.py",
     'for key in ("connector_id", "binding"))', "for key in ())",
     "test_an_intent_the_report_could_not_be_written_from_moves_nothing", "THE_FIELDS_OF_THE_REPORT"),
    ("the form of the permit hash before the wire is stored", "executor.py",
     "if not r.is_permit_hash(permit_hash):", "if False:",
     "test_a_permit_is_named_in_the_form_the_rail_takes", "THE_FORM_OF_THE_PERMIT_HASH"),
    ("the named error for a permit the Ledger lost", "rail.py",
     'raise RailError("PERMIT_UNKNOWN")', "pass",
     "test_a_ledger_that_lost_the_permit_settles_nothing", "A_LOST_PERMIT_IS_NAMED"),
    ("the exact instruction fields", "rail.py",
     "set(value) == set(INSTRUCTION_TYPES)", "set(value) >= set(INSTRUCTION_TYPES)",
     "test_a_further_field_is_refused_and_leaves_no_entry", "THE_EXACT_FIELDS"),
    ("the named account version", "rail.py",
     '"named_account_version": instruction["account_version"]', '"named_account_version": version',
     "test_an_account_that_changed_after_approval_is_refused", "THE_NAMED_INSTRUCTION"),
    ("the binding of a call_id to its instruction and permit", "rail.py",
     'elif (entry["instruction_hash"], entry["permit_hash"]) != (instruction_hash, permit_hash):', "elif False:",
     "test_a_call_id_names_one_call", "A_USED_CALL_ID"),
    ("the stored answer of a refused call", "rail.py",
     '                db.execute("INSERT INTO calls',
     '                if entry["kind"] != "REFUSED":\n                    db.execute("INSERT INTO calls',
     "test_a_lost_refusal_of_a_withdrawn_wire_is_reported_once", "THE_LOST_REFUSAL"),
    ("the report kept when its refusal was not recorded", "executor.py",
     "if exc.__cause__ is not None:", "if False:",
     "test_a_report_whose_refusal_was_not_recorded_is_sent_again", "AN_UNRECORDED_REFUSAL_IS_RAISED"),
    ("the FAILED report", "executor.py", UNREPORTED, "if True:", FAILED, "THE_FAILED_REPORT"),
    ("the FAILED report of a withdrawn permit", "executor.py", UNREPORTED, "if True:",
     "test_the_ledger_refuses_the_failed_report_of_a_withdrawn_permit", "THE_CHAINED_REFUSAL"),
    ("the end of a refused wire in the outbox", "executor.py",
     'self._save(row, "NOT_EXECUTED", row["reason"])', 'self._save(row, "COMMITTED", row["reason"])',
     FAILED, "A_REFUSED_WIRE_ENDS_NOT_EXECUTED"),
    ("the silence about a wire stopped before its call", "executor.py",
     'return self._save(row, "NOT_EXECUTED", refusal)',
     'row["execution"] = self._execution(row, "FAILED", None, "2026-12-21T10:00:00Z")\n'
     '                self._save(row, "ANSWERED", refusal)\n'
     '                self._report(row)\n'
     '                return row',
     "test_the_executor_stops_a_withdrawn_wire_before_its_call", "A_WIRE_STOPPED_BEFORE_ITS_CALL_IS_NOT_REPORTED"),
    ("the report of a refusal after a moved head", "executor.py",
     '        row["answer"], reason = answer, answer["reason"]\n',
     '        repeated = row["answer"] is not None and row["answer"]["reason"] == "LEDGER_HEAD_MOVED"\n'
     '        row["answer"], reason = answer, answer["reason"]\n'
     '        if repeated and answer["kind"] == "REFUSED":\n'
     '            return self._save(row, "NOT_EXECUTED", reason)\n',
     "test_a_refusal_after_a_moved_head_is_reported_like_any_other", "A_REPEATED_CALL_IS_REPORTED"),
    ("the silence about a head that moved", "executor.py",
     'if reason == "LEDGER_HEAD_MOVED":', "if False:",
     "test_a_wire_whose_head_keeps_moving_stays_open_and_is_not_reported", "AN_OPEN_WIRE_IS_NOT_REPORTED"),
    ("the silence about a release under the same permit", "executor.py", UNREPORTED, "if False:",
     "test_a_refusal_for_another_entry_of_the_rail_is_not_reported", "A_RELEASE_IS_NOT_DENIED"),
    ("the silence about a cancelled staged wire", "executor.py",
     '            self._save(row, *(("RECONCILIATION_REQUIRED" if recorded else "NOT_EXECUTED"), answer["reason"]))\n',
     '            row["execution"] = self._execution(row, "FAILED", None, answer["at"])\n'
     '            self._save(row, "ANSWERED", answer["reason"])\n'
     '            self._report(row)\n',
     "test_a_cancelled_staged_wire_is_reported_once", "A_CANCELLED_WIRE_IS_NOT_REPORTED_AGAIN"),
)

CHILD = """
import json, sys, unittest
class Result(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.ordered = []
    def addFailure(self, test, error):
        self.ordered.append(str(error[1]))
        super().addFailure(test, error)
    def addError(self, test, error):
        self.ordered.append(repr(error[1]))
        super().addError(test, error)
    def addSubTest(self, test, subtest, error):
        if error:
            self.ordered.append(str(error[1]))
        super().addSubTest(test, subtest, error)
names = ["test_wire_reference.WireTests." + name for name in sys.argv[1:]]
result = Result()
unittest.defaultTestLoader.loadTestsFromNames(names).run(result)
print("RESULT_JSON=" + json.dumps({"run": result.testsRun, "failures": result.ordered}))
"""


def run(directory, *tests):
    """The number of tests that ran and their failures in order, from the example files in `directory`."""
    environment = {**os.environ, "NC25_LEDGER_ROOT": str(ROOT), "PYTHONPATH": str(directory)}
    environment.pop("NC25_WIRE_RUNS", None)
    done = subprocess.run([sys.executable, "-B", "-X", "utf8", "-c", CHILD, *tests], cwd=directory, env=environment,
                          capture_output=True, text=True, encoding="utf-8", timeout=600, check=False)
    lines = [line for line in done.stdout.splitlines() if line.startswith("RESULT_JSON=")]
    if done.returncode != 0 or len(lines) != 1:
        raise SystemExit(f"WIRE_MUTATION_RUNNER\n{done.stdout}{done.stderr}")
    result = json.loads(lines[0].removeprefix("RESULT_JSON="))
    return result["run"], result["failures"]


def marked(failures, marker):
    """Whether the first failure ends with the marker. A unittest message follows the difference after a colon."""
    return bool(failures) and failures[0].endswith(" : " + marker)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--scratch", type=Path, help="an existing directory outside the package")
    scratch = parser.parse_args().scratch
    if scratch is not None and (not scratch.is_dir() or scratch.resolve().is_relative_to(ROOT)):
        parser.error("--scratch must exist outside the package")
    sources = {name: (HERE / name).read_text(encoding="utf-8") for name in FILES}
    missed = 0
    with TemporaryDirectory(prefix="nc25-wire-mutations-", dir=scratch) as folder:
        copy = Path(folder) / "wire_transfer"
        copy.mkdir()
        for name in FILES:
            shutil.copyfile(HERE / name, copy / name)
        tests = sorted({test for *_, test, _ in MUTATIONS})
        if run(copy, *tests) != (len(tests), []):
            raise SystemExit("WIRE_MUTATION_BASELINE_FAILED")
        for title, name, old, new, test, marker in MUTATIONS:
            if sources[name].count(old) != 1:
                raise SystemExit(f"WIRE_MUTATION_ANCHOR {title}")
            (copy / name).write_text(sources[name].replace(old, new), encoding="utf-8", newline="\n")
            ran, failures = run(copy, test)
            shutil.copyfile(HERE / name, copy / name)
            passed = ran == 1 and marked(failures, marker)
            missed += not passed
            print(f"{'PASS' if passed else 'FAIL'} without {title}, {marker}", flush=True)
            if not passed:
                print(failures[:1] or "the test stayed green", flush=True)
    print(f"WIRE_MUTATIONS={len(MUTATIONS) - missed}/{len(MUTATIONS)} {'FAIL' if missed else 'PASS'}", flush=True)
    return 1 if missed else 0


if __name__ == "__main__":
    raise SystemExit(main())
