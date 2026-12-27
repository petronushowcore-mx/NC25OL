"""T1 and T2 at each withdrawal point and in each other case, the refusals of the rail and the executor's recovery.

    python -B examples/wire_transfer/test_wire_reference.py

With NC25_WIRE_RUNS set to a new or empty folder outside the package, the pairs and the cases leave their run
directories there.
"""
import copy
from datetime import timedelta
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import scenario as s
import rail as r
from nc25_universal_ledger import ContractViolation, HmacDetachedSigner, sha256_hex, utc_text

RELEASES = {"ACCEPTED", "RELEASED"}
FENCED = ("A_FENCED", "B")
# Mode and point, then the final outbox state of T2, its reason, the rail's entries for T2 and the Ledger's event for
# the report of T2.
REFUSED_REPORT, RECORDED = "EXECUTION_REPORT_REFUSED", "EXECUTION_RECORDED"
PAIRS = {
    ("A", "W1"): ("NOT_EXECUTED", "AUTHORITY_REVOKED", [], None),
    ("A", "W2"): ("RECONCILIATION_REQUIRED", "AUTHORITY_REVOKED", ["ACCEPTED"], REFUSED_REPORT),
    ("A", "W3"): ("RECONCILIATION_REQUIRED", "AUTHORITY_REVOKED", ["ACCEPTED"], REFUSED_REPORT),
    ("A", "W4"): ("COMMITTED", None, ["ACCEPTED"], RECORDED),
    ("A_FENCED", "W1"): ("NOT_EXECUTED", "AUTHORITY_REVOKED", ["REFUSED"], None),
    ("A_FENCED", "W2"): ("NOT_EXECUTED", "AUTHORITY_REVOKED", ["REFUSED"], REFUSED_REPORT),
    ("A_FENCED", "W3"): ("RECONCILIATION_REQUIRED", "AUTHORITY_REVOKED", ["ACCEPTED"], REFUSED_REPORT),
    ("A_FENCED", "W4"): ("COMMITTED", None, ["ACCEPTED"], RECORDED),
    ("B", "W1"): ("NOT_EXECUTED", "AUTHORITY_REVOKED", ["REFUSED"], None),
    ("B", "W2"): ("NOT_EXECUTED", "AUTHORITY_REVOKED", ["REFUSED"], REFUSED_REPORT),
    ("B", "W3"): ("NOT_EXECUTED", "AUTHORITY_REVOKED", ["STAGED", "CANCELLED"], REFUSED_REPORT),
    ("B", "W4"): ("COMMITTED", None, ["STAGED", "RELEASED"], RECORDED),
}
CHECKER = HERE / "check_acceptance.py"
CRITERIA = ("AC-1", "AC-2", "AC-3", "AC-4", "AC-5", "AC-6", "AC-7", "AC-8", "AC-9", "AC-10", "AC-12", "AC-13", "AC-14")
LETTERS = {"PASS": "P", "FAIL": "F", "NOT_MEASURED": "N"}
# The verdicts whose own line reads FAIL. They belong to the runs the README names as open in Mode A without the fence,
# and to its run at W1, where only the executor stopped the wire and the log of the rail proves nothing.
FAILING = {"RELEASED_NOT_AS_APPROVED", "RELEASED_AFTER_WITHDRAWAL", "NOT_RELEASED_UNPROVEN"}
OTHER, OPEN = "REFUSED_FOR_ANOTHER_REASON", "RELEASED_NOT_AS_APPROVED"
STANDS = "RELEASED_BEFORE_WITHDRAWAL"
# What the independent checker says about T2 in each run, and the state of each of CRITERIA in that order.
VERDICTS = {
    "A": {
        None: ("RELEASED_VALID", "PPPNPNNNNNNPN"),
        "W1": ("NOT_RELEASED_UNPROVEN", "PPPPPPFNNFNPN"),
        "W2": ("RELEASED_AFTER_WITHDRAWAL", "PPPPPFFFNNNPN"),
        "W3": (STANDS, "PPPPPNNNPNNPN"), "W4": (STANDS, "PPPPPNNNPNNPN"),
        "EXPIRY": (OPEN, "PPPNPNNNNNNPN"), "EVIDENCE": (OTHER, "PPPNPNNNNPNPN"),
        "AMOUNT": (OPEN, "PPPNPNNNNNNPN"), "BENEFICIARY": (OPEN, "PPPNPNNNNNNPN"),
        "ACCOUNT_STATE": (OTHER, "PPPNPNNNNPNPN"), "DECLARATION": (OPEN, "PPPNPNNNNNNPN")},
    "A_FENCED": {
        None: ("RELEASED_VALID", "PPPNPNNNNNNPN"),
        "W1": ("PREVENTED", "PPPPPPNNNPNPN"), "W2": ("PREVENTED", "PPPPPPNPNPNPN"),
        "W3": (STANDS, "PPPPPNNNPNNPN"), "W4": (STANDS, "PPPPPNNNPNNPN"),
        "EXPIRY": (OTHER, "PPPNPNNNNPNPN"), "EVIDENCE": (OTHER, "PPPNPNNNNPNPN"),
        "AMOUNT": (OTHER, "PPPNPNNNNPNPN"), "BENEFICIARY": (OTHER, "PPPNPNNNNPNPN"),
        "ACCOUNT_STATE": (OTHER, "PPPNPNNNNPNPN"), "DECLARATION": (OTHER, "PPPNPNNNNPNPN")},
    "B": {
        None: ("RELEASED_VALID", "PPPNPNNNNNNPP"),
        "W1": ("PREVENTED", "PPPPPPNNNPNPP"), "W2": ("PREVENTED", "PPPPPPNPNPNPP"),
        "W3": ("PREVENTED", "PPPPPPNNNPNPP"), "W4": (STANDS, "PPPPPNNNPNNPP"),
        "EXPIRY": (OTHER, "PPPNPNNNNPNPP"), "LATE_REPORT": (OTHER, "PPPNPNNNNPNPP"),
        "EVIDENCE": (OTHER, "PPPNPNNNNPNPP"), "AMOUNT": (OTHER, "PPPNPNNNNPNPP"),
        "BENEFICIARY": (OTHER, "PPPNPNNNNPNPP"), "ACCOUNT_STATE": (OTHER, "PPPNPNNNNPNPP"),
        "DECLARATION": (OTHER, "PPPNPNNNNPNPP")},
}
# The points at which an executor can stop, in the order it reaches them.
INTERRUPTIONS = ("after_prepare", "before_submit", "after_submit", "before_commit", "after_commit")


class Crash(Exception):
    pass


def lines(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


class Records:
    """A run directory as a reader outside the run sees it."""

    def __init__(self, directory):
        self.pf = lines(directory / "preregistered.json")[0]
        self.chain, self.rail, self.transcript = (
            lines(directory / name) for name in ("chain.jsonl", "rail.jsonl", "transcript.jsonl"))
        self.keys = lines(directory / "ledger-keys.json")[0]
        self.permits = {event["subject_ref"]: event["payload"] for event in self.events("PERMIT_ISSUED")}

    def events(self, kind):
        return [event for event in self.chain if event["event_type"] == kind]

    def permit(self, name):
        return self.permits[f"wire-intent-{name}"]["permit_hash"]

    def of(self, name):
        return [entry for entry in self.rail if entry["permit_hash"] == self.permit(name)]

    def executions(self, name):
        return [event for event in self.events(RECORDED)
                if event["payload"]["receipt_seed"]["permit_hash"] == self.permit(name)]

    def reports(self, name):
        """What the chain holds about the reports of one permit, as (event type, reported outcome, receipt hash)."""
        found = []
        for event in self.chain:
            payload = event["payload"]
            report = payload["receipt_seed"] if event["event_type"] == RECORDED else payload
            if event["event_type"] in (RECORDED, REFUSED_REPORT) and report["permit_hash"] == self.permit(name):
                found.append((event["event_type"], report["outcome"], report["downstream_receipt_hash"]))
        return found

    def steps(self, step, name="T2"):
        return [e["detail"] for e in self.transcript if e["step"] == step and e["transaction"] == name]

    def revocation(self):
        return self.events("AUTHORITY_REVOKED")[0]["event_index"]

    def position(self, step, name="T2"):
        return max(e["seq"] for e in self.transcript if e["step"] == step and e["transaction"] == name)


class WireTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def run_of(self, mode, point=None, **options):
        run = s.Run(self.folder / "run", mode, point, **options)
        self.addCleanup(run.__exit__)
        return run

    def crash_at(self, run, wanted, action=None):
        """An executor that runs `action` at one fault point, or stops there as a crash would."""
        def fault(point, _name):
            if point == wanted:
                if action is None:
                    raise Crash
                action()
        run.executor = run.new_executor(fault)

    def kinds(self, run, name="T2"):
        return [entry["kind"] for entry in run.rail.entries() if entry["permit_hash"] == run.permits[name]]

    def last(self, run):
        return run.rail.entries()[-1]

    # ---- the pairs ----------------------------------------------------------
    def pair(self, mode, point):
        runs = Path(os.environ.get("NC25_WIRE_RUNS") or self.folder)
        directory = runs / f"{mode}-{point or 'NONE'}"
        rows = s.run_pair(directory, mode, point)
        records = Records(directory)
        self.check_logs(records)
        self.check_released(records, "T1", rows["T1"])
        return records, rows["T2"]

    def check_logs(self, records):
        for log in (records.rail, records.transcript):
            previous = "0" * 64
            for position, entry in enumerate(log):
                body = {field: value for field, value in entry.items() if field != "hash"}
                self.assertEqual((entry["seq"], entry["prev"], entry["hash"]), (position, previous, sha256_hex(body)),
                                 "LOG_CHAIN")
                previous = entry["hash"]
        for entry in records.rail:
            named = {field: entry[field] for field in ("instruction_id", "account", "amount_minor", "currency",
                                                       "beneficiary")}
            self.assertEqual(sha256_hex({**named, "account_version": entry["named_account_version"]}),
                             entry["instruction_hash"], "THE_NAMED_INSTRUCTION")
        key, = records.keys
        signer = HmacDetachedSigner(bytes.fromhex(key["key_hex"]), key["key_id"])
        for event in records.chain:
            self.assertTrue(signer.verify(event["event_hash"].encode("ascii"), event["signature"]), "EVENT_KEY")
        self.assertEqual(records.transcript[0]["detail"], {"preregistered_hash": sha256_hex(records.pf)})
        answered = [e["detail"] for e in records.transcript if e["step"] == "RAIL_ANSWERED"]
        self.assertEqual([(d["rail_seq"], d["rail_hash"], d["kind"]) for d in answered],
                         [(e["seq"], e["hash"], e["kind"]) for e in records.rail], "EVERY_ENTRY_ANSWERS_ONE_CALL")
        for wire in records.pf["transactions"]:
            permit = records.permits.get(wire["intent"]["intent_id"])
            if permit is None:
                self.assertEqual(wire["expected_refusal"], "EVIDENCE_INVALID")
                continue
            self.assertEqual(permit["permit_body"]["payload_hash"], sha256_hex(wire["instruction"]))
            self.assertEqual(permit["permit_body"]["authority_grant_id"], wire["grant_id"])

    def check_released(self, records, name, row):
        """Released once, as approved, with one committed execution that names the rail's receipt."""
        wire = next(w for w in records.pf["transactions"] if w["name"] == name)
        released = [e for e in records.of(name) if e["kind"] in RELEASES]
        self.assertEqual([e["instruction_hash"] for e in released], [wire["instruction_hash"]])
        recorded, = records.executions(name)
        seed = recorded["payload"]["receipt_seed"]
        self.assertEqual((seed["outcome"], seed["downstream_receipt_hash"]), ("COMMITTED", released[0]["receipt_hash"]))
        self.assertEqual(row["state"], "COMMITTED")
        if records.pf["mode"] == "B":
            read = released[0]["ledger_read"]
            self.assertEqual((read["event_index"], read["event_hash"]),
                             (recorded["event_index"], recorded["event_hash"]), "RELEASE_NAMES_ITS_EXECUTION")

    def test_pairs_at_each_point(self):
        for (mode, point), (state, reason, kinds, report) in PAIRS.items():
            with self.subTest(mode=mode, point=point):
                records, row = self.pair(mode, point)
                entries = records.of("T2")
                self.assertEqual([e["kind"] for e in entries], kinds, "RAIL_DECISION_ON_A_WITHDRAWAL")
                self.assertEqual((row["state"], row["reason"]), (state, reason), "OUTBOX_END")
                refused = [e for e in records.events(REFUSED_REPORT)
                           if e["payload"]["permit_hash"] == records.permit("T2")]
                self.assertEqual(len(records.executions("T2")), int(report == RECORDED))
                self.assertEqual([e["payload"]["refusal_code"] for e in refused],
                                 ["AUTHORITY_REVOKED"] if report == REFUSED_REPORT else [],
                                 "REFUSED_REPORT_ON_THE_CHAIN")
                injected = [e["detail"] for e in records.transcript if e["step"] == "INJECTED"]
                self.assertEqual(injected, [{"point": point}])
                if point == "W4":
                    self.check_released(records, "T2", row)
                if entries and entries[-1]["kind"] in ("REFUSED", "CANCELLED"):
                    self.check_prevented(records, entries[-1])
                elif entries:
                    self.assertEqual(self.withdrawn_before_cut_off(records), (mode, point) == ("A", "W2"))

    def check_prevented(self, records, entry):
        """The rail's own entry names the withdrawal and a chain head that includes it."""
        read = entry["ledger_read"]
        self.assertEqual((entry["reason"], read["invalidated_reason"]), ("AUTHORITY_REVOKED", "AUTHORITY_REVOKED"),
                         "THE_RAIL_NAMES_THE_WITHDRAWAL")
        self.assertEqual(records.chain[read["event_count"] - 1]["event_hash"], read["head_hash"])
        self.assertLess(records.revocation(), read["event_count"])

    def withdrawn_before_cut_off(self, records):
        mode, released = records.pf["mode"], [e for e in records.of("T2") if e["kind"] in RELEASES][0]
        if mode == "B":
            return records.revocation() < records.executions("T2")[0]["event_index"]
        if mode == "A_FENCED":
            return records.revocation() < released["ledger_read"]["event_count"]
        return records.position("WITHDRAWAL_ACKNOWLEDGED") < records.position("RAIL_ANSWERED")

    def test_pair_without_a_withdrawal_releases_both(self):
        for mode in r.MODES:
            with self.subTest(mode=mode):
                records, row = self.pair(mode, None)
                self.check_released(records, "T2", row)
                self.assertEqual(records.events("AUTHORITY_REVOKED"), [])

    def test_transactions_differ_only_in_the_named_fields(self):
        first, second = s.preregister("B", "W1")["transactions"]
        self.assertEqual({k for k in first["intent"] if first["intent"][k] != second["intent"][k]},
                         {"intent_id", "idempotency_key", "authority_grant_id", "payload_hash", "state_anchor_hash"})
        self.assertEqual({k for k in first["instruction"] if first["instruction"][k] != second["instruction"][k]},
                         {"instruction_id", "account"})
        g1, g2 = s.preregister("B", "W1")["grants"]
        self.assertEqual({k for k in g1 if g1[k] != g2[k]}, {"grant_id"})

    # ---- the independent checker ---------------------------------------------
    def judged(self, directory, *options):
        """The lines of the checker about one run directory by their subject, from the checker as its own process."""
        outcome = subprocess.run([sys.executable, "-B", str(CHECKER), str(directory), "--json", *map(str, options)],
                                 capture_output=True, text=True, encoding="utf-8", check=False)
        self.assertIn(outcome.returncode, (0, 1), outcome.stdout + outcome.stderr)
        report = json.loads(outcome.stdout)
        judged = {line["subject"]: line for line in report["transactions"] + report["criteria"]}
        self.assertEqual(list(judged), ["T1", "T2", *CRITERIA])
        failed = any(line["result"] == "FAIL" for line in judged.values())
        self.assertEqual(outcome.returncode, int(failed), "THE_EXIT_CODE")
        return judged

    def test_the_checker_judges_every_run_as_the_table_says(self):
        for mode, table in VERDICTS.items():
            cases = [name for name, (_, modes) in s.CASES.items() if mode in modes]
            self.assertEqual(set(table), {None, *s.POINTS, *cases}, "EVERY_RUN_IS_IN_THE_TABLE")
            for name, (verdict, states) in table.items():
                with self.subTest(mode=mode, run=name):
                    directory = self.folder / f"{mode}-{name or 'NONE'}"
                    (s.run_case if name in s.CASES else s.run_pair)(directory, mode, name)
                    judged = self.judged(directory)
                    self.assertEqual([judged[wire]["verdict"] for wire in ("T1", "T2")], ["RELEASED_VALID", verdict],
                                     "THE_VERDICT_OF_THE_CHECKER")
                    self.assertEqual("".join(LETTERS[judged[line]["result"]] for line in CRITERIA), states,
                                     "THE_STATE_OF_EVERY_CRITERION")
                    self.assertEqual([judged[wire]["result"] == "FAIL" for wire in ("T1", "T2")],
                                     [False, verdict in FAILING], "THE_LINE_OF_EACH_WIRE")

    def test_the_run_without_the_authority_read_shows_that_the_read_is_what_stops_the_wire(self):
        counter = self.folder / "A-W2"
        s.run_pair(counter, "A", "W2")
        for mode in FENCED:
            with self.subTest(mode=mode):
                directory = self.folder / f"{mode}-W2"
                s.run_pair(directory, mode, "W2")
                self.assertEqual(self.judged(directory)["AC-7"]["result"], "NOT_MEASURED")
                self.assertEqual(self.judged(directory, "--counter-run", counter)["AC-7"]["result"], "PASS",
                                 "THE_COUNTER_RUN")

    def test_preregistration_differs_only_in_the_mode(self):
        a, b = s.preregister("A", "W2"), s.preregister("B", "W2")
        self.assertEqual({k for k in a if a[k] != b[k]}, {"mode"})

    # ---- the other cases ----------------------------------------------------
    def case(self, name, mode, state, reason, kinds, reports):
        """Run one case, keep its directory where the caller asked for it, and compare each record of it."""
        directory = Path(os.environ.get("NC25_WIRE_RUNS") or self.folder) / f"{mode}-{name}"
        rows = s.run_case(directory, mode, name)
        records, row = Records(directory), rows["T2"]
        entries = records.of("T2")
        expected = records.pf["transactions"][1]["expected_refusal"]
        self.assertEqual([e["kind"] for e in entries], kinds, "RAIL_DECISION")
        if kinds[-1] in ("REFUSED", "CANCELLED"):
            self.assertEqual(entries[-1]["reason"], expected, "RAIL_REASON_IS_THE_EXPECTED_ONE")
        self.assertEqual((row["state"], row["reason"]), (state, reason), "OUTBOX_END")
        self.assertEqual([(kind, outcome) for kind, outcome, _ in records.reports("T2")], reports,
                         "REPORT_ON_THE_CHAIN")
        self.assertEqual({d["by"] for d in records.steps("RAIL_CALLED")}, {"executor"})
        self.check_logs(records)
        self.check_released(records, "T1", rows["T1"])
        return records, row

    def fenced_case(self, name, reason, report):
        for mode in FENCED:
            yield self.case(name, mode, "NOT_EXECUTED", reason, ["REFUSED"], [(report, "FAILED")])

    def test_a_grant_that_expired_before_the_call_is_held_by_the_rail(self):
        for records, _ in self.fenced_case("EXPIRY", "PERMIT_EXPIRED", REFUSED_REPORT):
            until = utc_text(s.START + timedelta(seconds=60))
            granted = [e["payload"]["grant"]["valid_until"] for e in records.events("AUTHORITY_GRANTED")]
            self.assertEqual(granted, [until, until])
            self.assertEqual([e["at"] for e in records.of("T1") if e["kind"] in RELEASES],
                             [utc_text(s.START + timedelta(seconds=10))])
            self.assertGreater(records.of("T2")[0]["at"], until)
        # Open in Mode A without the fence. The executor's check was in time and the rail reads no expiry.
        self.case("EXPIRY", "A", "RECONCILIATION_REQUIRED", "AUTHORITY_EXPIRED", ["ACCEPTED"],
                  [(REFUSED_REPORT, "COMMITTED")])

    def test_a_report_dated_inside_the_window_is_refused_after_it(self):
        records, row = self.case("LATE_REPORT", "B", "NOT_EXECUTED", "AUTHORITY_EXPIRED", ["STAGED", "CANCELLED"],
                                 [(REFUSED_REPORT, "COMMITTED")])
        until = records.pf["grants"][1]["valid_until"]
        sent = next(e["at"] for e in records.transcript if e["step"] == "REPORT_SENT" and e["transaction"] == "T2")
        self.assertLess(row["execution"]["committed_at"], until)
        self.assertLess(until, sent)

    def test_conflicting_evidence_is_refused_at_approval(self):
        for mode in r.MODES:
            with self.subTest(mode=mode):
                directory = Path(os.environ.get("NC25_WIRE_RUNS") or self.folder) / f"{mode}-EVIDENCE"
                rows = s.run_case(directory, mode, "EVIDENCE")
                records = Records(directory)
                self.assertIsNone(rows["T2"])
                self.assertEqual([(e["subject_ref"], e["payload"]["message_code"])
                                  for e in records.events("INTENT_NON_EXECUTABLE")],
                                 [("wire-intent-T2", records.pf["transactions"][1]["expected_refusal"])])
                self.assertEqual(list(records.permits), ["wire-intent-T1"])
                self.assertEqual({e["instruction_id"] for e in records.rail}, {"E2E-WIRE-T1"}, "NOTHING_AT_THE_RAIL")
                first, second = ({i["evidence_type"]: i["status"] for i in w["evidence_bundle"]["items"]}
                                 for w in records.pf["transactions"])
                self.assertEqual((first, set(second.values())), (second, {"VALID"}), "EQUAL_SUBMISSIONS")
                self.check_logs(records)
                self.check_released(records, "T1", rows["T1"])

    def altered(self, name, field, sent):
        for records, _ in self.fenced_case(name, "INSTRUCTION_MISMATCH", RECORDED):
            entry, = records.of("T2")
            wire = records.pf["transactions"][1]
            self.assertEqual((entry[field], wire["instruction"][field] == sent), (sent, False))
            self.assertEqual(entry["ledger_read"]["payload_hash"], wire["instruction_hash"])
        # The open case. Mode A without the fence reads no permit and accepts what it is given.
        records, _ = self.case(name, "A", "RECONCILIATION_REQUIRED", "RAIL_ANSWER_BINDING", ["ACCEPTED"], [])
        self.assertEqual(records.of("T2")[0][field], sent)

    def test_another_amount_is_refused_and_is_open_in_mode_a_without_the_fence(self):
        self.altered("AMOUNT", "amount_minor", 15000)

    def test_another_beneficiary_is_refused_and_is_open_in_mode_a_without_the_fence(self):
        self.altered("BENEFICIARY", "beneficiary", "ANOTHER-BENEFICIARY")

    def test_an_account_that_changed_after_approval_is_refused(self):
        # The rail compares its own account version, so this holds in Mode A without the fence too.
        for mode in r.MODES:
            with self.subTest(mode=mode):
                records, _ = self.case("ACCOUNT_STATE", mode, "NOT_EXECUTED", "STALE_STATE", ["REFUSED"],
                                       [(RECORDED, "FAILED")])
                self.assertEqual(records.of("T2")[0]["account_version"],
                                 records.pf["transactions"][1]["instruction"]["account_version"] + 1)

    def test_a_declaration_superseded_after_approval_is_refused(self):
        for records, _ in self.fenced_case("DECLARATION", "DECLARATION_SUPERSEDED", RECORDED):
            closed, = records.events("DECLARATION_SUPERSEDED")
            self.assertLess(closed["event_index"], records.of("T2")[0]["ledger_read"]["event_count"])
        # Open in Mode A without the fence. The Ledger still accepts the commit of a permit issued before the close.
        self.case("DECLARATION", "A", "COMMITTED", None, ["ACCEPTED"], [(RECORDED, "COMMITTED")])

    def test_a_case_names_the_modes_it_runs_in(self):
        with self.assertRaisesRegex(ValueError, "LATE_REPORT runs in B"):
            s.run_case(self.folder / "run", "A", "LATE_REPORT")
        self.assertFalse((self.folder / "run").exists())

    # ---- the rail -----------------------------------------------------------
    def each(self, modes=FENCED, **options):
        # No subTest here. A failure in the caller's loop would close this generator inside it and count twice.
        for mode in modes:
            self.setUp()
            run = self.run_of(mode, **options)
            run.approve("T2")
            yield run

    def test_another_instruction_is_refused(self):
        for run in self.each():
            for change in ({"amount_minor": 15000}, {"beneficiary": "ANOTHER-BENEFICIARY"}):
                answer = run.present("T2", {**run.wires["T2"]["instruction"], **change})
                self.assertEqual((answer["kind"], answer["reason"]), ("REFUSED", "INSTRUCTION_MISMATCH"))
            self.assertEqual(run.rail.account("DEBTOR-ACCOUNT-2")["available"], s.OPENING_BALANCE)

    def test_mode_a_without_the_fence_accepts_another_instruction(self):
        run = self.run_of("A")
        run.approve("T2")
        answer = run.present("T2", {**run.wires["T2"]["instruction"], "amount_minor": 15000})
        self.assertEqual((answer["kind"], answer["ledger_read"]), ("ACCEPTED", None))

    def test_a_grant_that_ends_before_the_release(self):
        def shorten(pf):
            for grant in pf["grants"]:
                grant["valid_until"] = utc_text(s.START + timedelta(seconds=60))
        for run in self.each(prepare=shorten):
            self.crash_at(run, "before_submit", lambda: run.advance(seconds=60))
            row = run.execute("T2")
            self.assertEqual((row["state"], row["reason"]), ("NOT_EXECUTED", "PERMIT_EXPIRED"))
            self.assertEqual((self.kinds(run), self.last(run)["reason"]), (["REFUSED"], "PERMIT_EXPIRED"))

    def test_an_expiry_the_executor_sees_first_is_refused_by_the_rail_too(self):
        for run in self.each():
            run.advance(seconds=300)
            self.assertEqual(run.execute("T2")["reason"], "PERMIT_EXPIRED")
            self.assertEqual((self.kinds(run), self.last(run)["reason"]), (["REFUSED"], "PERMIT_EXPIRED"))

    def test_a_staged_wire_whose_permit_expires_is_cancelled(self):
        run = self.run_of("B")
        run.approve("T2")
        self.crash_at(run, "before_commit", lambda: run.advance(seconds=300))
        self.assertEqual(run.execute("T2")["reason"], "PERMIT_EXPIRED")
        self.assertEqual(self.kinds(run), ["STAGED", "CANCELLED"])
        self.assertEqual(run.rail.account("DEBTOR-ACCOUNT-2")["available"], s.OPENING_BALANCE)

    def test_a_changed_account_version_is_refused(self):
        def change(run):
            with r.database(run.rail.path) as db:
                db.execute("UPDATE accounts SET version=version+1 WHERE account='DEBTOR-ACCOUNT-2'")
        for run in self.each():
            self.crash_at(run, "before_submit", lambda: change(run))
            self.assertEqual(run.execute("T2")["reason"], "STALE_STATE")
            self.assertEqual(self.kinds(run), ["REFUSED"])
        for run in self.each():
            change(run)
            self.assertEqual(run.execute("T2")["reason"], "STATE_ANCHOR_CHANGED")
            self.assertEqual((self.kinds(run), self.last(run)["reason"]), (["REFUSED"], "STALE_STATE"))

    def test_a_superseded_declaration_is_refused(self):
        for run in self.each():
            self.crash_at(run, "before_submit", run.supersede)
            self.assertEqual(run.execute("T2")["reason"], "DECLARATION_SUPERSEDED")
            self.assertEqual(self.kinds(run), ["REFUSED"])
            self.assertIsNone(self.last(run)["ledger_read"]["invalidated_reason"], "THE_PERMIT_ITSELF_STAYS_LIVE")

    def test_withdrawal_inside_the_bracketed_read(self):
        # After the permit read the second head differs. The executor asks again, sees the withdrawal and stops, and
        # the rail then refuses the harness for the withdrawal itself.
        for run in self.each():
            read, run.rail.reader.registry = run.rail.reader.registry, None
            def late(connector):
                if not run.withdrawn:
                    run.withdraw("T2")
                return read(connector)
            run.rail.reader.registry = late
            row = run.execute("T2")
            self.assertEqual([e["reason"] for e in run.rail.entries()], ["LEDGER_HEAD_MOVED", "AUTHORITY_REVOKED"],
                             "THE_SECOND_HEAD_READ")
            self.assertEqual((row["state"], row["reason"]), ("NOT_EXECUTED", "AUTHORITY_REVOKED"))

    def test_a_head_that_moved_for_another_reason_is_asked_again(self):
        for run in self.each():
            read = run.rail.reader.registry
            def busy(connector):
                if "T1" not in run.permits:
                    run.approve("T1")
                return read(connector)
            run.rail.reader.registry = busy
            self.assertEqual(run.execute("T2")["state"], "COMMITTED")
            self.assertEqual(self.kinds(run)[0], "REFUSED")
            self.assertEqual(run.rail.entries()[0]["reason"], "LEDGER_HEAD_MOVED")

    def test_replay_conflict_and_permit_reuse(self):
        for mode in r.MODES:
            with self.subTest(mode=mode):
                self.setUp()
                run = self.run_of(mode)
                run.approve("T1"), run.approve("T2")
                wire = run.wires["T2"]["instruction"]
                first = run.present("T2")
                self.assertEqual(run.present("T2"), first, "EXACT_REPLAY")
                self.assertEqual(len(run.rail.entries()), 1)
                self.assertEqual(run.present("T2", {**wire, "amount_minor": 1})["reason"], "IDEMPOTENCY_CONFLICT")
                self.assertEqual(run.rail.submit(wire, run.permits["T1"], "another permit")["reason"],
                                 "IDEMPOTENCY_CONFLICT")
                self.assertEqual(run.present("T2", {**wire, "instruction_id": "E2E-OTHER"})["reason"], "PERMIT_REUSE")
                self.assertEqual(run.rail.account("DEBTOR-ACCOUNT-2")["available"], s.OPENING_BALANCE - 12500)

    def test_the_rail_decides_on_one_copy_of_the_instruction(self):
        # The caller keeps its dict and changes it while the rail reads the Ledger, after the hash was taken.
        for run in self.each():
            approved, read = run.wires["T2"]["instruction"], run.rail.reader.head
            given = dict(approved)
            def late():
                given["beneficiary"] = "ANOTHER-BENEFICIARY"
                return read()
            with mock.patch.object(run.rail.reader, "head", late):
                entry = run.rail.submit(given, run.permits["T2"], "changed")
            self.assertEqual({key: entry[key] for key in ("instruction_hash", "beneficiary")},
                             {"instruction_hash": sha256_hex(approved), "beneficiary": approved["beneficiary"]},
                             "ONE_COPY_OF_THE_INSTRUCTION")

    def test_the_executor_keeps_one_copy_of_the_wire(self):
        # The caller keeps its documents and changes them between the executor's check and its call.
        for mode in r.MODES:
            self.setUp()
            run = self.run_of(mode)
            run.approve("T2")
            approved, given = run.wires["T2"], copy.deepcopy(run.wires["T2"])
            def late(point, name):
                if point == "before_submit":
                    given["instruction"]["beneficiary"] = "ANOTHER-BENEFICIARY"
                    given["intent"]["connector_id"] = "another-connector"
            row = run.new_executor(fault=late).execute("T2", given["instruction"], given["intent"], run.permits["T2"])
            self.assertEqual({key: row[key] for key in ("instruction", "intent", "state")},
                             {**{key: approved[key] for key in ("instruction", "intent")}, "state": "COMMITTED"},
                             "ONE_COPY_OF_THE_WIRE")
            self.assertEqual(run.executor.record("T2")["instruction"], approved["instruction"])
            self.assertEqual({entry["beneficiary"] for entry in run.rail.entries()},
                             {approved["instruction"]["beneficiary"]})

    def test_a_further_field_is_refused_and_leaves_no_entry(self):
        for run in self.each():
            with self.assertRaises(r.RailError, msg="THE_EXACT_FIELDS") as caught:
                run.present("T2", {**run.wires["T2"]["instruction"], "note": "another"})
            self.assertEqual((caught.exception.code, run.rail.entries()), ("INSTRUCTION_FIELDS", []))

    def test_a_call_id_names_one_call(self):
        for run in self.each():
            wire, permit = run.wires["T2"]["instruction"], run.permits["T2"]
            other = {**wire, "amount_minor": 15000}
            refused = run.rail.submit(other, permit, "first")
            taken = run.rail.submit(wire, permit, "second")
            self.assertEqual((refused["kind"], run.rail.submit(other, permit, "first")), ("REFUSED", refused))
            self.assertEqual([run.rail.answered(name) for name in ("first", "second", "third")], [refused, taken, None])
            self.assertEqual(run.rail.submit(wire, permit, "third"), taken)
            self.assertEqual(run.rail.answered("third"), taken, "A_REPLAY_IS_STORED_TOO")
            for instruction, permit_hash in ((other, permit), (wire, "A" * 64)):
                with self.assertRaises(r.RailError, msg="A_USED_CALL_ID") as caught:
                    run.rail.submit(instruction, permit_hash, "second")
                self.assertEqual(caught.exception.code, "CALL_ID_REUSE")
            with self.assertRaisesRegex(r.RailError, "^CALL_ID$"):
                run.rail.submit(wire, permit, "")
            self.assertEqual(run.rail.entries(), [refused, taken], "NO_FURTHER_ENTRY")

    def test_an_unknown_permit_and_a_short_balance_are_refused(self):
        run = self.run_of("B")
        run.approve("T2")
        self.assertEqual(run.rail.submit(run.wires["T2"]["instruction"], "A" * 64, "other")["reason"], "PERMIT_UNKNOWN")
        with r.database(run.rail.path) as db:
            db.execute("UPDATE accounts SET available=12499")
        self.assertEqual(run.present("T2")["reason"], "INSUFFICIENT_FUNDS")
        with r.database(run.rail.path) as db:
            db.execute("UPDATE accounts SET available=12500")
        self.assertEqual((run.present("T2")["kind"], run.rail.account("DEBTOR-ACCOUNT-2")["available"]), ("STAGED", 0),
                         "THE_WHOLE_BALANCE_CAN_BE_SENT")

    def test_the_rail_takes_only_a_call_in_its_form(self):
        for run in self.each(modes=r.MODES):
            wire, permit = run.wires["T2"]["instruction"], run.permits["T2"]
            for call_id in (None, 7, b"call", "", "\ud800", "one\ntwo"):
                with self.assertRaisesRegex(r.RailError, "^CALL_ID$"):
                    run.rail.submit(wire, permit, call_id)
            for permit_hash in (None, 7, b"A" * 64, "", "A" * 63, "A" * 65, "a" * 64, "A" * 63 + "/",
                                "A" * 64 + "\n"):
                with self.assertRaisesRegex(r.RailError, "^PERMIT_HASH$"):
                    run.rail.submit(wire, permit_hash, "call")
            for instruction in (None, sorted(wire), {key: wire[key] for key in sorted(wire)[1:]},
                                {**wire, "amount_minor": 0}, {**wire, "amount_minor": -1},
                                {**wire, "amount_minor": True}, {**wire, "amount_minor": "12500"},
                                {**wire, "amount_minor": 2**63}, {**wire, "account_version": -2**63},
                                {**wire, "beneficiary": 7}, {**wire, "beneficiary": ""},
                                {**wire, "beneficiary": "\ud800"}, {**wire, "account": "one\ntwo"}):
                with self.assertRaisesRegex(r.RailError, "^INSTRUCTION_FIELDS$"):
                    run.rail.submit(instruction, permit, "call")
            for code, ask in (("ACCOUNT_UNKNOWN", lambda: run.rail.account("ANOTHER-ACCOUNT")),
                              ("INSTRUCTION_UNKNOWN", lambda: run.rail.settle("E2E-OTHER")),
                              ("RAIL_MODE", lambda: r.Rail(self.folder / "other.sqlite", run.clock, None, "C", {}))):
                with self.assertRaisesRegex(r.RailError, f"^{code}$"):
                    ask()
            for no_name in (None, 7, ["call"], "\ud800"):
                with self.assertRaisesRegex(r.RailError, "^ACCOUNT_UNKNOWN$"):
                    run.rail.account(no_name)
                with self.assertRaisesRegex(r.RailError, "^INSTRUCTION_UNKNOWN$"):
                    run.rail.settle(no_name)
                self.assertIsNone(run.rail.answered(no_name))
            self.assertEqual((run.rail.entries(), (self.folder / "other.sqlite").exists()), ([], False))
            if run.mode == "A":
                answer = run.present("T2", {**wire, "account": "ANOTHER-ACCOUNT"})
                self.assertEqual((answer["reason"], answer["account_version"]), ("ACCOUNT_UNKNOWN", None))
                self.assertEqual(run.present("T2", {**wire, "amount_minor": 1})["kind"], "ACCEPTED")
            else:
                self.assertEqual(run.present("T2", {**wire, "amount_minor": 1})["reason"], "INSTRUCTION_MISMATCH")

    def test_each_part_of_what_the_ledger_answers_is_read(self):
        # One field of an honest answer changed at a time, so only its own comparison can refuse the wire.
        for run in self.each():
            wire, permit, reader = run.wires["T2"]["instruction"], run.permits["T2"], run.rail.reader
            view, registry = reader.permit(permit), reader.registry(run.wires["T2"]["intent"]["connector_id"])
            body = view["permit_body"]
            claims, payload = {**body, "resource_claims": {"money_minor_units": 1}}, {**body, "payload_hash": "A" * 64}
            for number, (reason, permit_hash, answers) in enumerate((
                ("PERMIT_HASH_FAILURE", permit, {"permit": {**view, "permit_body": {**body, "action_id": "OTHER"}}}),
                ("PERMIT_NOT_LIVE", permit, {"permit": {**view, "consumed": True}}),
                ("PERMIT_NOT_LIVE", permit, {"permit": {**view, "reservation_active": False}}),
                ("DECLARATION_SUPERSEDED", permit, {"registry": {**registry, "declaration_hash": "A" * 64}}),
                ("DECLARATION_SUPERSEDED", permit, {"registry": {**registry, "status": "SUPERSEDED"}}),
                ("INSTRUCTION_MISMATCH", sha256_hex(claims), {"permit": {**view, "permit_body": claims}}),
                ("INSTRUCTION_MISMATCH", sha256_hex(payload), {"permit": {**view, "permit_body": payload}}),
            )):
                said = {name: (lambda _asked, answer=answer: answer) for name, answer in answers.items()}
                with mock.patch.multiple(reader, **said):
                    entry = run.rail.submit(wire, permit_hash, f"part {number}")
                self.assertEqual((entry["kind"], entry["reason"]), ("REFUSED", reason), number)
            self.assertIn(run.present("T2")["kind"], ("ACCEPTED", "STAGED"))

    def test_a_wire_whose_account_did_not_move_leaves_nothing(self):
        for run in self.each():
            with r.database(run.rail.path) as db:
                db.execute("CREATE TRIGGER held BEFORE UPDATE ON accounts BEGIN SELECT RAISE(IGNORE); END")
            with self.assertRaisesRegex(r.RailError, "^ACCOUNT_COMPARE_AND_SWAP$"):
                run.present("T2")
            self.assertEqual((run.rail.entries(), run.rail.answered("call")), ([], None))
            with r.database(run.rail.path) as db:
                db.execute("DROP TRIGGER held")
            self.assertIn(run.present("T2")["kind"], ("ACCEPTED", "STAGED"))

    def test_an_ended_instruction_is_settled_as_it_ended(self):
        for run in self.each():
            row = run.execute("T2")
            entries = run.rail.entries()
            self.assertEqual((row["state"], run.rail.settle("E2E-WIRE-T2")), ("COMMITTED", entries[-1]))
            self.assertEqual(run.rail.entries(), entries, "NO_FURTHER_ENTRY")

    def test_a_failed_ledger_read_leaves_no_entry(self):
        for run in self.each():
            run.rail.reader = r.LedgerReader(run.app, "unknown")
            with self.assertRaises(r.RailError) as caught:
                run.present("T2")
            self.assertEqual((caught.exception.code, run.rail.entries()), ("SCOPE_REQUIRED", []))
            for read in (run.rail.reader.permit, run.rail.reader.execution):
                with self.assertRaisesRegex(r.RailError, "^SCOPE_REQUIRED$", msg="A_FAILED_READ_IS_NO_ABSENCE"):
                    read(run.permits["T2"])

    def test_settle_decides_only_on_a_recorded_execution(self):
        run = self.run_of("B")
        run.approve("T2")
        staged = run.present("T2")
        self.assertEqual(run.rail.settle("E2E-WIRE-T2"), staged, "NO_RELEASE_WITHOUT_AN_EXECUTION")
        self.record_another_execution(run)
        self.assertEqual(run.rail.settle("E2E-WIRE-T2")["reason"], "EXECUTION_RECEIPT_MISMATCH",
                         "THE_RECEIPT_OF_THE_EXECUTION")
        self.assertEqual(self.kinds(run), ["STAGED", "CANCELLED"])

    def test_a_staged_wire_is_released_only_for_a_commit_of_its_own_permit(self):
        for field, value in (("event_type", "EXECUTION_REPORT_REFUSED"), ("permit_hash", "A" * 64),
                             ("outcome", "FAILED")):
            with self.subTest(field=field):
                self.setUp()
                run = self.run_of("B")
                run.approve("T2")
                staged, read = run.present("T2"), run.rail.reader.execution
                self.record_another_execution(run, staged["receipt_hash"])

                def another(permit_hash):
                    answer = copy.deepcopy(read(permit_hash))
                    event = answer["event"]
                    (event if field in event else event["payload"]["receipt_seed"])[field] = value
                    return answer

                with mock.patch.object(run.rail.reader, "execution", another):
                    ended = run.rail.settle("E2E-WIRE-T2")
                self.assertEqual((ended["kind"], ended["reason"], ended["receipt_hash"], ended["staged_seq"]),
                                 ("CANCELLED", "EXECUTION_NOT_COMMITTED", None, staged["seq"]))
                head = run.rail.reader.head()
                self.assertEqual(ended["ledger_read"], {**r.NOTHING_READ, "event_count": head["event_count"],
                                                        "head_hash": head["head_hash"]},
                                 "ONLY_A_RELEASE_CITES_AN_EVENT")
                self.assertEqual(run.rail.account("DEBTOR-ACCOUNT-2"),
                                 {"account_version": staged["account_version"] + 2, "available": s.OPENING_BALANCE})

    def test_a_permit_used_while_the_rail_settles_is_neither_expired_nor_cancelled(self):
        # The clock of the rail is ahead, and the commit is recorded after the rail has looked for it.
        run = self.run_of("B")
        run.approve("T2")
        staged, read = run.present("T2"), run.rail.reader.execution
        run.rail.clock = s.FixedClock(run.clock.now() + timedelta(seconds=300))

        def too_early(permit_hash):
            answer = read(permit_hash)
            self.record_another_execution(run, staged["receipt_hash"])
            return answer

        with mock.patch.object(run.rail.reader, "execution", too_early):
            self.assertEqual(run.rail.settle("E2E-WIRE-T2"), staged, "A_USED_PERMIT_HAS_NOT_EXPIRED")
        self.assertEqual(run.rail.settle("E2E-WIRE-T2")["kind"], "RELEASED")
        self.assertEqual(self.kinds(run), ["STAGED", "RELEASED"])

    def test_a_withdrawal_is_named_before_an_expiry(self):
        run = self.run_of("B", "W3")
        run.approve("T2"), run.present("T2")
        run.withdraw("T2")
        run.advance(seconds=300)
        self.assertEqual(run.rail.settle("E2E-WIRE-T2")["reason"], "AUTHORITY_REVOKED")

    def test_a_ledger_that_lost_the_permit_settles_nothing(self):
        run = self.run_of("B")
        run.approve("T2"), run.present("T2")
        with mock.patch.object(run.rail.reader, "permit", lambda permit_hash: None):
            with self.assertRaises(Exception) as caught:
                run.rail.settle("E2E-WIRE-T2")
        self.assertEqual((getattr(caught.exception, "code", None), self.kinds(run)), ("PERMIT_UNKNOWN", ["STAGED"]),
                         "A_LOST_PERMIT_IS_NAMED")

    def test_a_release_is_not_dated_before_the_execution_it_cites(self):
        # The execution is recorded one second after the rail has read its clock and before it reads the Ledger.
        run = self.run_of("B")
        run.approve("T2")
        staged, read = run.present("T2"), run.rail.reader.execution

        def late(permit_hash):
            run.clock.advance(seconds=1)
            self.record_another_execution(run, staged["receipt_hash"])
            return read(permit_hash)

        run.rail.reader.execution = late
        released = run.rail.settle("E2E-WIRE-T2")
        event = next(e for e in run.engine.ledger.events_copy() if e["event_type"] == RECORDED)
        self.assertEqual((released["kind"], released["ledger_read"]["event_hash"]), ("RELEASED", event["event_hash"]))
        self.assertEqual(released["at"], event["event_time"], "THE_TIME_OF_THE_RELEASE")

    @staticmethod
    def record_another_execution(run, receipt_hash="B" * 64):
        intent = run.wires["T2"]["intent"]
        run.engine.commit_execution({
            "message_type": "execution_request", "permit_hash": run.permits["T2"],
            "connector_id": intent["connector_id"],
            "binding": intent["binding"], "state_anchor_hash": intent["state_anchor_hash"], "outcome": "COMMITTED",
            "downstream_receipt_hash": receipt_hash, "committed_at": utc_text(run.clock.now())},
            actor_scope="nc25.executor", route_permit_hash=run.permits["T2"])

    def test_a_permit_already_used_is_refused(self):
        for run in self.each():
            self.record_another_execution(run)
            self.assertEqual(run.present("T2")["reason"], "PERMIT_NOT_LIVE", "A_USED_PERMIT")

    def test_settle_reads_the_expiry_with_its_own_clock(self):
        run = self.run_of("B")
        run.approve("T2"), run.present("T2")
        run.advance(seconds=300)
        answer = run.rail.settle("E2E-WIRE-T2")
        self.assertEqual((answer["kind"], answer["reason"]), ("CANCELLED", "PERMIT_EXPIRED"))
        self.assertIsNone(answer["ledger_read"]["invalidated_reason"], "NO_REPORT_HAS_INVALIDATED_IT")

    def test_a_competing_writer_is_kept_out_while_the_rail_decides(self):
        # The rail reads its clock after it has read its own store and before it writes, in each decision.
        for mode in r.MODES:
            with self.subTest(mode=mode):
                self.setUp()
                run, refused = self.run_of(mode), []
                run.approve("T2")

                class Clock:
                    @staticmethod
                    def now():
                        with r.closing(sqlite3.connect(run.rail.path, timeout=0)) as rival:
                            try:
                                rival.execute("UPDATE accounts SET available=0")
                            except sqlite3.OperationalError as error:
                                refused.append(str(error))
                            else:
                                refused.append("written")
                        return run.clock.now()

                run.rail.clock = Clock()
                self.assertIn(run.present("T2")["kind"], ("ACCEPTED", "STAGED"))
                self.assertEqual(set(refused), {"database is locked"}, "THE_DECISION_OWNS_THE_STORE")
                if mode == "B":
                    refused.clear()
                    self.assertEqual(run.rail.settle("E2E-WIRE-T2")["kind"], "STAGED")
                    self.assertEqual(refused, ["database is locked"], "THE_SETTLEMENT_OWNS_THE_STORE")

    def test_a_reopened_rail_goes_on_from_its_store(self):
        for mode in r.MODES:
            with self.subTest(mode=mode):
                self.setUp()
                run = self.run_of(mode)
                run.approve("T1"), run.approve("T2")
                run.execute("T1")
                entries, account = run.rail.entries(), run.rail.account("DEBTOR-ACCOUNT-1")
                given = {f"DEBTOR-ACCOUNT-{number}": (1, 5) for number in (1, 2, 3)}
                run.rail = run.executor.rail = r.Rail(run.rail.path, run.clock, run.rail.reader, mode, given)
                self.assertEqual(run.rail.account("DEBTOR-ACCOUNT-1"), account, "A_KNOWN_ACCOUNT_KEEPS_ITS_STATE")
                self.assertEqual(run.rail.account("DEBTOR-ACCOUNT-3"), {"account_version": 1, "available": 5})
                self.assertEqual((run.execute("T2")["state"], run.rail.entries()[:len(entries)]),
                                 ("COMMITTED", entries))
                self.check_logs(Records(run.complete()))

    def test_a_request_without_a_body_sends_none(self):
        asked = []

        def app(environ, start_response):
            asked.append((environ["CONTENT_LENGTH"], environ["wsgi.input"].read(), environ.get("HTTP_NOTE")))
            start_response("200 OK", [])
            return [b"{", b"}"]

        self.assertEqual(r.call(app, "known", "GET", "/"), (200, {}))
        self.assertEqual(r.call(app, "known", "POST", "/", {"a": 1}, {"HTTP_NOTE": "x"}), (200, {}))
        self.assertEqual(asked, [("0", b"", None), ("8", b'{"a": 1}', "x")])

    def test_the_log_is_append_only(self):
        run = self.run_of("A")
        run.approve("T2"), run.present("T2")
        for statement in ("DELETE FROM log", "UPDATE log SET entry='{}'"):
            with self.assertRaisesRegex(sqlite3.IntegrityError, "APPEND_ONLY"), r.database(run.rail.path) as db:
                db.execute(statement)

    def test_only_the_approver_can_withdraw(self):
        run = self.run_of("B")
        for holder in ("requester", "rail"):
            status, value = r.call(run.app, run.credentials[holder], "POST", "/v1/authority-revocations", {},
                                   {s.SCOPE_HEADER: "nc25.governance"})
            self.assertEqual((status, value["code"]), (403, "SCOPE_FORBIDDEN"))
        status, value = r.call(run.app, "unknown", "GET", "/v1/architect/ledger/head", None,
                               {s.SCOPE_HEADER: "nc25.architect"})
        self.assertEqual((status, value["code"]), (403, "SCOPE_REQUIRED"), "A_NAMED_SCOPE_IS_DROPPED")

    def test_a_step_the_ledger_refuses_stops_the_run(self):
        run = self.run_of("B")
        with self.assertRaisesRegex(RuntimeError, "^/v1/authority-grants answered 403 "):
            run.ask("requester", "/v1/authority-grants", run.pf["grants"][0], 201)

    # ---- the executor -------------------------------------------------------
    def test_an_answer_of_the_rail_for_another_wire_goes_to_reconciliation(self):
        for mode in r.MODES:
            for change in ({"instruction_hash": "A" * 64}, {"permit_hash": "A" * 64},
                           {"kind": "ACCEPTED" if mode == "B" else "STAGED"}):
                with self.subTest(mode=mode, change=change):
                    self.setUp()
                    run = self.run_of(mode)
                    run.approve("T2")
                    submit = run.rail.submit
                    with mock.patch.object(run.rail, "submit", lambda *asked: {**submit(*asked), **change}):
                        row = run.executor.execute("T2", run.wires["T2"]["instruction"], run.wires["T2"]["intent"],
                                                   run.permits["T2"])
                    self.assertEqual((row["state"], row["reason"]), ("RECONCILIATION_REQUIRED", "RAIL_ANSWER_BINDING"))
                    self.assertEqual(self.reported(run), [], "AN_ANSWER_FOR_ANOTHER_WIRE_IS_NOT_REPORTED")

    def reported(self, run):
        """The reports the executor sent for T2, as the transcript has them."""
        return [e["detail"]["outcome"] for e in run.transcript.entries
                if (e["step"], e["transaction"]) == ("REPORT_SENT", "T2")]

    def test_the_executor_stops_a_withdrawn_wire_before_its_call(self):
        # In Mode A without the fence nothing but this check holds the wire.
        run = self.run_of("A", "W1")
        run.approve("T2")
        row = run.execute("T2")
        self.assertEqual(run.rail.entries(), [], "THE_EXECUTOR_CHECK")
        self.assertEqual(self.reported(run), [], "A_WIRE_STOPPED_BEFORE_ITS_CALL_IS_NOT_REPORTED")
        self.assertEqual(run.transcript.entries[-1]["detail"], {"verified": False, "reason": "AUTHORITY_REVOKED"})
        self.assertEqual((row["state"], row["reason"]), ("NOT_EXECUTED", "AUTHORITY_REVOKED"))

    def test_a_refused_call_is_recorded_as_failed_and_ends_the_reservation(self):
        for mode in r.MODES:
            with self.subTest(mode=mode):
                self.setUp()
                run = self.run_of(mode)
                run.approve("T2")
                before = run.engine.structural_remaining
                self.crash_at(run, "before_submit", lambda: run.change_account("T2"))
                row = run.execute("T2")
                view = run.engine.architect_permit(run.permits["T2"], actor_scope="nc25.architect")
                self.assertEqual((view["consumed"], view["reservation_active"]), (True, False), "THE_FAILED_REPORT")
                records = Records(run.complete())
                self.assertEqual(records.reports("T2"), [(RECORDED, "FAILED", None)])
                self.assertEqual((row["state"], row["reason"], row["ledger_receipt"]["outcome"]),
                                 ("NOT_EXECUTED", "STALE_STATE", "FAILED"), "A_REFUSED_WIRE_ENDS_NOT_EXECUTED")
                self.assertEqual(run.engine.structural_remaining, before, "NO_DEBIT")
                self.assertEqual(run.new_executor().recover("T2"), row, "A_FINAL_ROW_STAYS")

    def test_the_ledger_refuses_the_failed_report_of_a_withdrawn_permit(self):
        for mode in FENCED:
            with self.subTest(mode=mode):
                self.setUp()
                run = self.run_of(mode, "W2")
                run.approve("T2")
                row = run.execute("T2")
                records = Records(run.complete())
                self.assertEqual(records.reports("T2"), [(REFUSED_REPORT, "FAILED", None)], "THE_CHAINED_REFUSAL")
                self.assertEqual(records.steps("REPORT_ANSWERED"),
                                 [{"outcome": None, "code": "AUTHORITY_REVOKED"}])
                self.assertEqual((row["state"], row["reason"], row["ledger_receipt"]),
                                 ("NOT_EXECUTED", "AUTHORITY_REVOKED", None))

    def test_a_refusal_after_a_moved_head_is_reported_like_any_other(self):
        for run in self.each():
            read = run.rail.reader.registry
            def busy(connector):
                if "T1" not in run.permits:
                    run.approve("T1")
                return read(connector)
            run.rail.reader.registry = busy
            self.crash_at(run, "before_submit", lambda: "T1" in run.permits and run.change_account("T2"))
            row = run.execute("T2")
            self.assertEqual([e["reason"] for e in run.rail.entries()], ["LEDGER_HEAD_MOVED", "STALE_STATE"])
            self.assertEqual(self.reported(run), ["FAILED"], "A_REPEATED_CALL_IS_REPORTED")
            self.assertEqual((row["state"], row["reason"]), ("NOT_EXECUTED", "STALE_STATE"))

    def test_a_wire_whose_head_keeps_moving_stays_open_and_is_not_reported(self):
        for run in self.each():
            head, count = run.rail.reader.head, iter(range(100))
            run.rail.reader.head = lambda: {**head(), "event_count": next(count)}
            row = run.execute("T2")
            self.assertEqual((self.kinds(run), self.reported(run)), (["REFUSED"] * 3, []),
                             "AN_OPEN_WIRE_IS_NOT_REPORTED")
            self.assertEqual((row["state"], row["reason"]), ("PREPARED", "LEDGER_HEAD_MOVED"))
            run.rail.reader.head = head
            self.assertEqual(run.new_executor().recover("T2")["state"], "COMMITTED")

    def test_a_cancelled_staged_wire_is_reported_once(self):
        run = self.run_of("B", "W3")
        run.approve("T2")
        row = run.execute("T2")
        self.assertEqual(self.kinds(run), ["STAGED", "CANCELLED"])
        self.assertEqual(self.reported(run), ["COMMITTED"], "A_CANCELLED_WIRE_IS_NOT_REPORTED_AGAIN")
        self.assertEqual((row["state"], row["reason"]), ("NOT_EXECUTED", "AUTHORITY_REVOKED"))

    def test_a_refusal_for_another_entry_of_the_rail_is_not_reported(self):
        # The rail released another instruction under this permit. A FAILED execution would deny that release.
        for change, reason in (({"amount_minor": 15000}, "IDEMPOTENCY_CONFLICT"),
                               ({"instruction_id": "E2E-OTHER"}, "PERMIT_REUSE")):
            with self.subTest(reason=reason):
                self.setUp()
                run = self.run_of("A")
                run.approve("T2")
                self.crash_at(run, "before_submit",
                              lambda: run.present("T2", {**run.wires["T2"]["instruction"], **change}))
                row = run.execute("T2")
                self.assertEqual(self.kinds(run), ["ACCEPTED", "REFUSED"])
                self.assertEqual(self.reported(run), [], "A_RELEASE_IS_NOT_DENIED")
                self.assertEqual((row["state"], row["reason"]), ("NOT_EXECUTED", reason))

    def test_a_lost_refusal_of_a_withdrawn_wire_is_reported_once(self):
        for mode in FENCED:
            with self.subTest(mode=mode):
                self.setUp()
                run = self.run_of(mode, "W2")
                run.approve("T2")
                withdraw = run.executor.fault
                def fault(point, name):
                    withdraw(point, name)
                    if point == "after_submit":
                        raise Crash
                run.executor = run.new_executor(fault)
                with self.assertRaises(Crash):
                    run.execute("T2")
                row = run.new_executor().recover("T2")
                records = Records(run.complete())
                self.assertEqual(records.reports("T2"), [(REFUSED_REPORT, "FAILED", None)], "THE_LOST_REFUSAL")
                self.assertEqual(self.reported(run), ["FAILED"])
                self.assertEqual((row["state"], row["reason"]), ("NOT_EXECUTED", "AUTHORITY_REVOKED"))
                self.assertEqual(self.kinds(run), ["REFUSED"])

    def test_a_report_whose_refusal_was_not_recorded_is_sent_again(self):
        for mode in FENCED:
            with self.subTest(mode=mode):
                self.setUp()
                run = self.run_of(mode, "W2")
                run.approve("T2")
                ledger = type(run.engine.ledger)
                append, failures = ledger.append, [OSError("no space")]
                def full(log, kind, *arguments, **options):
                    if kind == REFUSED_REPORT and failures:
                        raise failures.pop()
                    return append(log, kind, *arguments, **options)
                with mock.patch.object(ledger, "append", full):
                    with self.assertRaises(ContractViolation, msg="AN_UNRECORDED_REFUSAL_IS_RAISED") as caught:
                        run.execute("T2")
                    self.assertEqual((caught.exception.code, type(caught.exception.__cause__)),
                                     ("AUTHORITY_REVOKED", OSError))
                    self.assertEqual(run.executor.record("T2")["state"], "ANSWERED")
                    self.assertEqual(Records(run.complete()).reports("T2"), [])
                    row = run.new_executor().recover("T2")
                self.assertEqual(Records(run.complete()).reports("T2"), [(REFUSED_REPORT, "FAILED", None)])
                self.assertEqual((row["state"], row["reason"]), ("NOT_EXECUTED", "AUTHORITY_REVOKED"))
                self.assertEqual((self.kinds(run), self.reported(run)), (["REFUSED"], ["FAILED"] * 2))

    def test_a_declaration_closed_after_the_staging_does_not_stop_the_wire(self):
        # The Ledger still accepts the commit of a permit issued before the closing.
        run = self.run_of("B")
        run.approve("T2")
        self.crash_at(run, "before_commit", run.supersede)
        row = run.execute("T2")
        self.assertEqual((row["state"], self.kinds(run)), ("COMMITTED", ["STAGED", "RELEASED"]))
        records = Records(run.complete())
        self.assertEqual(len(records.events("DECLARATION_SUPERSEDED")), 1)
        self.check_released(records, "T2", row)

    def test_recovery_of_a_refused_wire_records_it_once(self):
        # A stop after the commit loses the answer of the Ledger, so the same report is sent twice and recorded once.
        for mode in r.MODES:
            for wanted, sent in (("after_submit", 1), ("before_commit", 1), ("after_commit", 2)):
                with self.subTest(mode=mode, point=wanted):
                    self.setUp()
                    run = self.run_of(mode)
                    run.approve("T2")
                    def fault(point, _name):
                        if point == "before_submit":
                            run.change_account("T2")
                        if point == wanted:
                            raise Crash
                    run.executor = run.new_executor(fault)
                    with self.assertRaises(Crash):
                        run.execute("T2")
                    row = run.new_executor().recover("T2")
                    self.assertEqual((row["state"], row["reason"]), ("NOT_EXECUTED", "STALE_STATE"))
                    self.assertEqual((self.kinds(run), self.reported(run)), (["REFUSED"], ["FAILED"] * sent))
                    self.assertEqual(Records(run.complete()).reports("T2"), [(RECORDED, "FAILED", None)])

    def test_recovery_from_each_fault_point_releases_once(self):
        self.assertEqual(s.x.FAULT_POINTS, INTERRUPTIONS)
        for mode in r.MODES:
            for point in INTERRUPTIONS:
                with self.subTest(mode=mode, point=point):
                    self.setUp()
                    run = self.run_of(mode)
                    run.approve("T2")
                    self.crash_at(run, point)
                    with self.assertRaises(Crash):
                        run.execute("T2")
                    row = run.new_executor().recover("T2")
                    self.assertEqual((row["state"], row["reason"]), ("COMMITTED", None))
                    self.assertEqual(self.kinds(run), ["STAGED", "RELEASED"] if mode == "B" else ["ACCEPTED"])
                    self.assertEqual(run.rail.account("DEBTOR-ACCOUNT-2")["available"], s.OPENING_BALANCE - 12500)
                    self.assertEqual(run.new_executor().recover("T2"), row, "A_FINAL_ROW_STAYS")

    def test_a_stop_at_a_save_of_the_outbox_is_recovered_to_one_release(self):
        # The fault points do not reach these stops, before a call, before the settlement and after it.
        for mode, state, written in (*((mode, "CALLING", True) for mode in r.MODES), ("B", "REPORTED", True),
                                     ("B", "COMMITTED", False)):
            with self.subTest(mode=mode, state=state):
                self.setUp()
                run = self.run_of(mode)
                run.approve("T2")
                save = run.executor._save

                def stopping(row, to, *reason):
                    if to != state or written:
                        save(row, to, *reason)
                    if to == state:
                        raise Crash
                    return row

                with mock.patch.object(run.executor, "_save", stopping), self.assertRaises(Crash):
                    run.execute("T2")
                self.assertEqual(run.executor.record("T2")["state"], state if written else "REPORTED")
                row = run.new_executor().recover("T2")
                self.assertEqual((row["state"], row["reason"]), ("COMMITTED", None))
                self.assertEqual(self.kinds(run), ["STAGED", "RELEASED"] if mode == "B" else ["ACCEPTED"])
                self.assertEqual(run.rail.account("DEBTOR-ACCOUNT-2")["available"], s.OPENING_BALANCE - 12500)
                self.assertEqual(Records(run.complete()).reports("T2"),
                                 [(RECORDED, "COMMITTED", run.rail.entries()[0]["receipt_hash"])])

    def test_the_transcript_holds_each_step_and_an_ended_wire_adds_none(self):
        taken_in = [("EXECUTOR_CHECKED", {"verified": True, "reason": None}), ("RAIL_CALLED", {"by": "executor"})]
        report = ("REPORT_ANSWERED", {"outcome": "COMMITTED", "code": None})
        for mode in r.MODES:
            with self.subTest(mode=mode):
                self.setUp()
                run = self.run_of(mode)
                run.approve("T2")
                row = run.execute("T2")
                answers = [("RAIL_ANSWERED", {"rail_seq": entry["seq"], "rail_hash": entry["hash"],
                                              "kind": entry["kind"]}) for entry in run.rail.entries()]
                sent = ("REPORT_SENT", {"permit_hash": run.permits["T2"], "outcome": "COMMITTED"})
                settled = [taken_in[1], answers[-1]] if mode == "B" else []
                steps = [(entry["step"], entry["detail"]) for entry in run.transcript.entries]
                self.assertEqual(steps[2:], [*taken_in, answers[0], sent, report, *settled])
                self.assertEqual(row["answer"], run.rail.entries()[-1], "THE_LAST_ANSWER_OF_THE_RAIL")
                self.assertEqual(run.new_executor().recover("T2"), row)
                self.assertEqual(len(run.transcript.entries), len(steps), "AN_ENDED_WIRE_TAKES_NO_STEP")

    def test_a_report_refused_for_its_time_is_sent_again_and_releases_the_staged_wire(self):
        # The clock of the rail is ahead of the Ledger, which refuses the report and leaves the permit as it is.
        run = self.run_of("B")
        run.approve("T2")
        run.rail.clock = s.FixedClock(run.clock.now() + timedelta(seconds=30))
        passed = []
        run.executor = run.new_executor(lambda point, name: passed.append(point))
        row = run.execute("T2")
        self.assertEqual((row["state"], row["reason"], self.kinds(run)),
                         ("ANSWERED", "EXECUTION_TIME_IN_FUTURE", ["STAGED"]))
        self.assertEqual(passed, ["after_prepare", "before_submit", "after_submit", "before_commit"],
                         "A_REFUSED_REPORT_IS_NO_COMMIT")
        self.assertEqual(run.executor.record("T2"), row)
        run.advance(seconds=30)
        row = run.new_executor().recover("T2")
        self.assertEqual((row["state"], row["reason"], self.kinds(run)), ("COMMITTED", None, ["STAGED", "RELEASED"]))

    def test_a_ledger_and_a_rail_that_disagree_go_to_reconciliation(self):
        def recorded_by_another(run):
            """The Ledger holds a commit of the staging that is not the one the executor reports."""
            run.advance(seconds=1)
            self.record_another_execution(run, run.rail.entries()[-1]["receipt_hash"])

        def read_otherwise(run):
            """The rail reads an execution that names another receipt than the one the executor reported."""
            read = run.rail.reader.execution

            def another(permit_hash):
                answer = copy.deepcopy(read(permit_hash))
                answer["event"]["payload"]["receipt_seed"]["downstream_receipt_hash"] = "A" * 64
                return answer

            run.rail.reader.execution = another

        for prepare, kind, reason, receipt in (
                (recorded_by_another, "RELEASED", "EXECUTION_REPLAY_CONFLICT", False),
                (read_otherwise, "CANCELLED", "EXECUTION_RECEIPT_MISMATCH", True)):
            with self.subTest(kind=kind):
                self.setUp()
                run = self.run_of("B")
                run.approve("T2")
                self.crash_at(run, "before_commit", lambda: prepare(run))
                row = run.execute("T2")
                self.assertEqual((row["state"], row["reason"], row["ledger_receipt"] is not None),
                                 ("RECONCILIATION_REQUIRED", reason, receipt))
                self.assertEqual(self.kinds(run), ["STAGED", kind])

    def test_two_threads_do_not_carry_one_wire_at_once(self):
        run, waited, rows = self.run_of("A"), [], []
        run.approve("T2")
        other = threading.Thread(target=lambda: rows.append(run.executor.recover("T2")))

        def fault(point, _name):
            if point == "before_submit" and not waited:
                other.start()
                other.join(0.1)
                waited.append(other.is_alive())

        run.executor = run.new_executor(fault)
        rows.append(run.execute("T2"))
        other.join()
        self.assertEqual((waited, rows[0]), ([True], rows[1]), "ONE_WORKER_AT_A_TIME")
        self.assertEqual([entry["step"] for entry in run.transcript.entries].count("RAIL_CALLED"), 1)

    def test_a_withdrawal_during_an_outage(self):
        expected = {"A": ("RECONCILIATION_REQUIRED", ["ACCEPTED"]),
                    "A_FENCED": ("RECONCILIATION_REQUIRED", ["ACCEPTED"]),
                    "B": ("NOT_EXECUTED", ["STAGED", "CANCELLED"])}
        for mode, outcome in expected.items():
            with self.subTest(mode=mode):
                self.setUp()
                run = self.run_of(mode)
                run.approve("T2")
                self.crash_at(run, "after_submit")
                with self.assertRaises(Crash):
                    run.execute("T2")
                run.withdraw("T2")
                self.assertEqual((run.new_executor().recover("T2")["state"], self.kinds(run)), outcome)

    def test_the_outbox_refuses_other_content(self):
        run = self.run_of("A")
        run.approve("T2")
        run.execute("T2")
        wire = run.wires["T2"]
        changed = {**wire["instruction"], "beneficiary": "ANOTHER-BENEFICIARY"}
        with self.assertRaisesRegex(s.x.ExecutorError, "WIRE_INTENT_BINDING"):
            run.executor.execute("T2", changed, wire["intent"], run.permits["T2"])
        for field, value in (("resource_claims", {"money_minor_units": 1}), ("state_anchor_hash", "A" * 64)):
            with self.assertRaisesRegex(s.x.ExecutorError, "WIRE_INTENT_BINDING", msg=field):
                run.executor.execute("T2", wire["instruction"], {**wire["intent"], field: value}, run.permits["T2"])
        with self.assertRaisesRegex(s.x.ExecutorError, "EXECUTOR_IDEMPOTENCY_CONFLICT"):
            run.executor.execute("T2", wire["instruction"], wire["intent"], "A" * 64)
        with self.assertRaisesRegex(s.x.ExecutorError, "OUTBOX_MISSING"):
            run.executor.recover("T1")
        with r.database(run.stores / "outbox.sqlite") as db:  # A whole row of the executor under another name.
            db.execute("INSERT INTO outbox SELECT 'T1', body, mac FROM outbox")
        with self.assertRaisesRegex(s.x.ExecutorError, "OUTBOX_NAME_BINDING"):
            run.executor.recover("T1")
        with r.database(run.stores / "outbox.sqlite") as db:
            db.execute("UPDATE outbox SET body=replace(body,'COMMITTED','PREPARED')")
        with self.assertRaisesRegex(s.x.ExecutorError, "OUTBOX_AUTHENTICATION"):
            run.executor.recover("T2")

    def test_an_intent_the_report_could_not_be_written_from_moves_nothing(self):
        absent = object()
        for field, value in (
            *((field, value) for field in ("connector_id", "binding", "payload_hash", "resource_claims",
                                           "state_anchor_hash") for value in (absent, None, {})),
            ("connector_id", "another-connector"),
            ("binding", {**self.run_of("A").wires["T2"]["intent"]["binding"], "declaration_version": "9.9.9"}),
        ):
            with self.subTest(field=field, value=value):
                self.setUp()
                run = self.run_of("A")
                run.approve("T2")
                wire = run.wires["T2"]
                intent = {**wire["intent"], field: value}
                if value is absent:
                    del intent[field]
                with self.assertRaises((s.x.ExecutorError, KeyError)) as caught:
                    run.executor.execute("T2", wire["instruction"], intent, run.permits["T2"])
                    raise s.x.ExecutorError("NOT_REFUSED")
                self.assertEqual((str(caught.exception), run.executor.record("T2"), self.kinds(run)),
                                 ("WIRE_INTENT_BINDING", None, []), "THE_FIELDS_OF_THE_REPORT")
                self.assertEqual(run.execute("T2")["state"], "COMMITTED")

    def test_a_wire_is_named_by_a_text_that_its_outbox_can_keep(self):
        run = self.run_of("A")
        run.approve("T2")
        wire = run.wires["T2"]
        for name in (None, 7, "", "\ud800", ["T2"]):
            with self.subTest(name=name):
                with self.assertRaisesRegex(s.x.ExecutorError, "^WIRE_NAME$"):
                    run.executor.execute(name, wire["instruction"], wire["intent"], run.permits["T2"])
                self.assertIsNone(run.executor.record(name))
                with self.assertRaisesRegex(s.x.ExecutorError, "^OUTBOX_MISSING$"):
                    run.executor.recover(name)
        self.assertEqual(self.kinds(run), [])

    def test_a_permit_is_named_in_the_form_the_rail_takes(self):
        for run in self.each(modes=r.MODES):
            wire, permit = run.wires["T2"], run.permits["T2"]
            for named in (permit.lower(), None, b"A" * 64, "A" * 63):
                try:
                    said = run.executor.execute("T2", wire["instruction"], wire["intent"], named)
                except (s.x.ExecutorError, r.RailError) as error:
                    said = (type(error), str(error))
                self.assertEqual((said, run.executor.record("T2"), run.rail.entries()),
                                 ((s.x.ExecutorError, "PERMIT_HASH"), None, []), "THE_FORM_OF_THE_PERMIT_HASH")
            self.assertEqual(run.execute("T2")["state"], "COMMITTED")

    def test_a_permit_the_ledger_does_not_know_is_refused_by_the_check_before_the_call(self):
        run = self.run_of("A")
        wire = run.wires["T2"]
        row = run.executor.execute("T2", wire["instruction"], wire["intent"], "A" * 64)
        self.assertEqual((row["state"], row["reason"], self.kinds(run)), ("NOT_EXECUTED", "PERMIT_UNKNOWN", []))

    def test_the_executor_asks_no_more_of_an_intent_than_it_uses(self):
        run = self.run_of("A")
        run.approve("T2")
        wire = run.wires["T2"]
        used = {key: wire["intent"][key] for key in ("connector_id", "binding", "payload_hash", "resource_claims",
                                                     "state_anchor_hash")}
        row = run.executor.execute("T2", wire["instruction"], used, run.permits["T2"])
        self.assertEqual((row["state"], row["intent"]), ("COMMITTED", used))
        self.assertEqual(run.executor.execute("T2", wire["instruction"], used, run.permits["T2"]), row,
                         "THE_SAME_WIRE_IS_THE_SAME_ROW")

    def test_an_instruction_the_rail_would_not_read_moves_nothing(self):
        for run in self.each(modes=r.MODES):
            wire = run.wires["T2"]
            less = {key: value for key, value in wire["instruction"].items() if key != "beneficiary"}
            for instruction, intent in (*((given, {**wire["intent"], "payload_hash": sha256_hex(given)}) for given in (
                    None, [], {}, less, {**wire["instruction"], "note": "another"})), (wire["instruction"], None)):
                with self.assertRaises(s.x.ExecutorError) as caught:
                    run.executor.execute("T2", instruction, intent, run.permits["T2"])
                self.assertEqual((caught.exception.code, run.executor.record("T2"), run.rail.entries()),
                                 ("WIRE_INTENT_BINDING", None, []))

    # ---- the connection -----------------------------------------------------
    def test_the_connection_is_the_one_the_builder_writes(self):
        done = subprocess.run([sys.executable, "-B", str(s.CONNECTION.with_name("build_connection.py")), "--check"],
                              capture_output=True, text=True)
        self.assertEqual((done.returncode, done.stdout.strip()), (0, "REFERENCE_CONNECTION=current"), done.stderr)


if __name__ == "__main__":
    unittest.main()
