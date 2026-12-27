"""An outbox executor for one approved wire, a serialized single-worker lab adapter.

It checks the permit against the current account state before each submission to the rail and reports the outcome to the
Ledger. A staged wire it then asks the rail to settle, which the rail decides by its own read. The outbox row is written
before each step that can be lost, so recover() continues a wire from its last row.
A wire the rail refused on the executor's own call is reported as a FAILED execution without a receipt, so its
reservation ends and the chain keeps the attempt. When the permit was withdrawn before that report, the Ledger refuses
it and records EXECUTION_REPORT_REFUSED. A refusal after a moved head is reported like any other. Three answers of the
rail are not reported, LEDGER_HEAD_MOVED because the wire stays open for another call, and PERMIT_REUSE and
IDEMPOTENCY_CONFLICT because the rail holds another entry that may be a release. A wire the executor stopped before its
call is not reported, and neither is a staged wire the rail cancelled after the report of its staging.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import secrets
import threading

from nc25_universal_ledger import ContractViolation, IntegrityViolation, canonical_json, sha256_hex
import rail as r

FAULT_POINTS = ("after_prepare", "before_submit", "after_submit", "before_commit", "after_commit")
HEAD_ATTEMPTS = 3
# The rail holds another entry under this permit or this instruction id, which may be a release. A FAILED execution
# would deny it, so these two refusals are not reported.
HELD_ELSEWHERE = {"PERMIT_REUSE", "IDEMPOTENCY_CONFLICT"}


class ExecutorError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class Executor:
    """`observe(step, name, detail)` hears each step. `fault(point, name)` may raise to stand for a crash there."""

    def __init__(self, engine, rail, path, outbox_key, observe=lambda step, name, detail: None,
                 fault=lambda point, name: None):
        self.engine, self.rail, self.path, self.key = engine, rail, path, outbox_key
        self.observe, self.fault, self.lock = observe, fault, threading.RLock()
        with r.database(path) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS outbox (name TEXT PRIMARY KEY, body TEXT NOT NULL, mac TEXT NOT NULL)")

    # ---- outbox -------------------------------------------------------------
    def _mac(self, text):
        return hmac.new(self.key, text.encode("utf-8"), hashlib.sha256).hexdigest()

    def _save(self, row, state, reason=None):
        row["state"], row["reason"] = state, reason
        text = canonical_json(row).decode("utf-8")
        with r.database(self.path) as db:
            db.execute("INSERT INTO outbox VALUES (?,?,?) ON CONFLICT(name) DO UPDATE SET body=excluded.body, "
                       "mac=excluded.mac", (row["name"], text, self._mac(text)))
        return row

    def record(self, name):
        with r.database(self.path) as db:
            stored = db.execute("SELECT body,mac FROM outbox WHERE name=?",
                                (name if r.is_text(name) else None,)).fetchone()
        if stored is None:
            return None
        if not hmac.compare_digest(self._mac(stored[0]), stored[1]):
            raise ExecutorError("OUTBOX_AUTHENTICATION")
        row = json.loads(stored[0])
        if row["name"] != name:
            raise ExecutorError("OUTBOX_NAME_BINDING")
        return row

    # ---- entry points -------------------------------------------------------
    def execute(self, name, instruction, intent, permit_hash):
        """Carry one approved wire as far as it goes now and return its outbox row.

        A wire whose calls all met a moved ledger head stays PREPARED, and recover() takes it up again.
        """
        if not r.is_text(name):
            raise ExecutorError("WIRE_NAME")
        if not r.is_permit_hash(permit_hash):
            raise ExecutorError("PERMIT_HASH")  # The rail would refuse every call of a stored wire that names it so.
        with self.lock:
            # The caller keeps its own documents, so the outbox checks, stores and sends one copy of them. What stops
            # here is an instruction that the rail would not read and an intent that is not the one of the permit.
            instruction, intent = copy.deepcopy((instruction, intent))
            if (type(intent) is not dict or not r.is_instruction(instruction)
                    or intent.get("payload_hash") != sha256_hex(instruction)
                    or intent.get("resource_claims") != {"money_minor_units": instruction["amount_minor"]}
                    or intent.get("state_anchor_hash") != r.state_anchor(instruction["account"],
                                                                         instruction["account_version"])
                    or self._permit_of_another(intent, permit_hash)):
                raise ExecutorError("WIRE_INTENT_BINDING")
            wire = {"name": name, "instruction": instruction, "intent": intent, "permit_hash": permit_hash}
            row = self.record(name)
            if row is None:
                row = self._save({**wire, "call_id": None, "answer": None, "execution": None, "ledger_receipt": None},
                                 "PREPARED")
                self.fault("after_prepare", name)
            elif any(row[key] != value for key, value in wire.items()):
                raise ExecutorError("EXECUTOR_IDEMPOTENCY_CONFLICT")
            return self._advance(row)

    def recover(self, name):
        with self.lock:
            row = self.record(name)
            if row is None:
                raise ExecutorError("OUTBOX_MISSING")
            return self._advance(row)

    # ---- steps --------------------------------------------------------------
    def _permit_of_another(self, intent, permit_hash):
        """Whether the permit was issued for another connector or binding than the intent names.

        The report names both after the rail has answered, and the Ledger refuses a report that names others. A permit
        that the Ledger does not know is refused by the check before the call.
        """
        try:
            body = self.engine.architect_permit(permit_hash, actor_scope="nc25.architect")["permit_body"]
        except IntegrityViolation:
            raise
        except ContractViolation:
            return False
        return any(intent.get(key) != body[key] for key in ("connector_id", "binding"))

    def _refusal(self, row):
        """Why the Ledger would not carry this wire for the account state the rail holds now, or None."""
        account = row["instruction"]["account"]
        anchor = r.state_anchor(account, self.rail.account(account)["account_version"])
        try:
            proof = self.engine.architect_permit_verification(
                row["permit_hash"], actor_scope="nc25.architect", state_anchor_hash=anchor)
        except IntegrityViolation:
            raise
        except ContractViolation as exc:
            return exc.code
        return None if proof["verified"] is True else proof["reason"]

    def _heard(self, row, answer):
        """Note an answer of the rail when it arrives here, which can be long after the call."""
        self.observe("RAIL_ANSWERED", row["name"], {
            "rail_seq": answer["seq"], "rail_hash": answer["hash"], "kind": answer["kind"]})
        return answer

    def _advance(self, row):
        """Take the row from its state as far as it goes. A row whose wire has ended has no step left."""
        name = row["name"]
        if row["state"] == "CALLING":
            # The answer of an earlier call was lost. The rail holds it, a refusal included, or the call left nothing.
            answer = self.rail.answered(row["call_id"])
            if answer is None:
                self._save(row, "PREPARED")
            else:
                self._answered(row, self._heard(row, answer))
        attempts = 0
        while row["state"] == "PREPARED":
            if attempts == HEAD_ATTEMPTS:
                return row  # The head kept moving. Nothing was released, and recover() asks again.
            attempts += 1
            refusal = self._refusal(row)
            self.observe("EXECUTOR_CHECKED", name, {"verified": refusal is None, "reason": refusal})
            if refusal:
                row["answer"] = None  # The executor stopped before a call, whatever an earlier call answered.
                return self._save(row, "NOT_EXECUTED", refusal)
            self.fault("before_submit", name)
            row["call_id"] = secrets.token_hex(16)  # Random, so no other row and no other caller holds the same id.
            self._save(row, "CALLING")
            self.observe("RAIL_CALLED", name, {"by": "executor"})
            answer = self.rail.submit(row["instruction"], row["permit_hash"], row["call_id"])
            self.fault("after_submit", name)
            self._answered(row, self._heard(row, answer))
        if row["state"] == "ANSWERED":
            self._report(row)
        if row["state"] == "REPORTED":
            self._settle(row)
        return row

    @staticmethod
    def _execution(row, outcome, receipt_hash, at):
        return {
            "message_type": "execution_request", "permit_hash": row["permit_hash"],
            "connector_id": row["intent"]["connector_id"], "binding": row["intent"]["binding"],
            "state_anchor_hash": row["intent"]["state_anchor_hash"], "outcome": outcome,
            "downstream_receipt_hash": receipt_hash, "committed_at": at}

    def _answered(self, row, answer):
        row["answer"], reason = answer, answer["reason"]
        if answer["kind"] == "REFUSED":
            if reason == "LEDGER_HEAD_MOVED":
                return self._save(row, "PREPARED", reason)
            if reason in HELD_ELSEWHERE:
                return self._save(row, "NOT_EXECUTED", reason)
            row["execution"] = self._execution(row, "FAILED", None, answer["at"])
            return self._save(row, "ANSWERED", reason)
        if (answer["instruction_hash"] != row["intent"]["payload_hash"] or answer["permit_hash"] != row["permit_hash"]
                or answer["kind"] != ("STAGED" if self.rail.mode == "B" else "ACCEPTED")):
            return self._save(row, "RECONCILIATION_REQUIRED", "RAIL_ANSWER_BINDING")
        # The report is stored before it is sent, so that a retry is the exact replay the Ledger answers.
        row["execution"] = self._execution(row, "COMMITTED", answer["receipt_hash"], answer["at"])
        return self._save(row, "ANSWERED")

    def _report(self, row):
        name, outcome = row["name"], row["execution"]["outcome"]
        self.fault("before_commit", name)
        self.observe("REPORT_SENT", name, {"permit_hash": row["permit_hash"], "outcome": outcome})
        refusal = None
        try:
            row["ledger_receipt"] = self.engine.commit_execution(
                row["execution"], actor_scope="nc25.executor", route_permit_hash=row["permit_hash"])
        except IntegrityViolation:
            raise
        except ContractViolation as exc:
            if exc.__cause__ is not None:
                raise  # The chain holds no record of this refusal, so the row keeps its report for recover().
            refusal = exc.code
        # A refused report left no recorded outcome, and the code says why.
        self.observe("REPORT_ANSWERED", name, {"outcome": None if refusal else outcome, "code": refusal})
        if refusal is None:
            self.fault("after_commit", name)
        if outcome == "FAILED":
            # Nothing was executed, whatever the Ledger answered. The transcript and the chain keep its answer.
            self._save(row, "NOT_EXECUTED", row["reason"])
        elif self.rail.mode == "B":
            self._save(row, "REPORTED", refusal)
        elif refusal:
            # The rail released the wire and the Ledger holds no execution of it.
            self._save(row, "RECONCILIATION_REQUIRED", refusal)
        else:
            self._save(row, "COMMITTED")

    def _settle(self, row):
        """Ask the rail to settle the staged wire. The rail reads the Ledger and decides."""
        self.observe("RAIL_CALLED", row["name"], {"by": "executor"})
        answer = self._heard(row, self.rail.settle(row["instruction"]["instruction_id"]))
        if answer["kind"] == "STAGED":
            # The permit could still be committed, so a later recover() sends the stored report again.
            self._save(row, "ANSWERED", row["reason"])
            return
        row["answer"] = answer
        recorded = row["ledger_receipt"] is not None
        if answer["kind"] == "RELEASED":
            self._save(row, *(("COMMITTED", None) if recorded else ("RECONCILIATION_REQUIRED", row["reason"])))
        else:
            self._save(row, *(("RECONCILIATION_REQUIRED" if recorded else "NOT_EXECUTED"), answer["reason"]))
