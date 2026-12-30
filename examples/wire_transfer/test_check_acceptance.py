"""Tests of the independent acceptance checker.

The run directories are made here with the reference engine, one fixed clock and a small rail and harness that exist in
this file only. The rail, the executor and the harness of the example take no part, so a wrong reading of the records
that they shared with the checker would show in the runs of the example and not hide here. After an edit through
`Records.edited` every link and hash is computed again, so the checker meets the planted fact and not a broken chain.
The signatures of the events stay as they were, because only the separate verifier reads them.
"""
import ast
import contextlib
import copy
import functools
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(os.environ.get("NC25_LEDGER_ROOT", Path(__file__).resolve().parents[2])).resolve()
sys.path.insert(0, str(ROOT / "sdk" / "python"))
from nc25_universal_ledger import (  # noqa: E402
    ContractViolation,
    DeclarationLineage,
    FixedClock,
    UniversalConnectionLedger,
    bind_fixture,
    parse_utc,
    sha256_hex,
    submitted_request_hash,
    utc_text,
)

import check_acceptance  # noqa: E402

GENESIS = "0" * 64
OTHER, THIRD = "A" * 64, "B" * 64
KEY = b"synthetic-reference-signing-key"
EARLY, LATE = "2026-08-01T09:00:00Z", "2026-08-01T23:00:00Z"
# No field the checker holds to a form admits this number, whether the form is a hash, a count, a time or a map.
NO_FORM = 7.5
MISSING = object()
COPIED = ("instruction_id", "account", "account_version", "amount_minor", "currency", "beneficiary")
INSTRUCTION = {"amount_minor": 12500, "currency": "GBP", "beneficiary": "synthetic-beneficiary", "account_version": 1}
CRITERIA = ("AC-1", "AC-2", "AC-3", "AC-4", "AC-5", "AC-6", "AC-7", "AC-8", "AC-9", "AC-10", "AC-12", "AC-13",
            "AC-14")


def load(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


def put(value, path, new):
    """Set the place a dotted path names, or remove it when NEW is MISSING."""
    *steps, last = path.split(".")
    for step in steps:
        value = value[int(step)] if type(value) is list else value[step]
    if new is MISSING:
        del value[last]
    else:
        value[last] = new


def renamed(value, names):
    """VALUE with each text that NAMES knows replaced."""
    if type(value) is dict:
        return {key: renamed(item, names) for key, item in value.items()}
    if type(value) is list:
        return [renamed(item, names) for item in value]
    return names.get(value, value) if type(value) is str else value


def chained(entries, names):
    """The entries with their numbers, links and hashes recomputed. NAMES learns the new name of each hash."""
    sealed = []
    for entry in entries:
        body = {**entry, "seq": len(sealed), "prev": sealed[-1]["hash"] if sealed else GENESIS}
        del body["hash"]
        sealed.append({**body, "hash": sha256_hex(body)})
        names.setdefault(entry["hash"], sealed[-1]["hash"])
    return sealed


def is_plain(text):
    return text.isascii() and text.isprintable()


def repeating(instruction):
    """What a rail whose account is at version 1 repeats of this instruction in an entry."""
    return {**{field: instruction[field] for field in COPIED}, "account_version": 1,
            "named_account_version": instruction["account_version"], "instruction_hash": sha256_hex(instruction)}


def named_in(entry):
    """The instruction that a rail entry repeats."""
    return {**{field: entry[field] for field in COPIED}, "account_version": entry["named_account_version"]}


def reinstruct(entry, **fields):
    """Let a rail entry repeat an instruction with these fields, under the hash of that instruction."""
    entry.update(repeating({**named_in(entry), **fields}))


class Records:
    """The four files of a run directory as values, with the lookups the planted defects need."""

    def __init__(self, documents, events, rail, transcript):
        self.documents, self.events, self.rail, self.transcript = documents, events, rail, transcript

    def document(self, name="T2"):
        return next(document for document in self.documents["transactions"] if document["name"] == name)

    def event(self, kind, name="T2"):
        """The first event of this type about this transaction. Every id in these runs ends with its number."""
        return next(event for event in self.events if event["event_type"] == kind
                    and event["subject_ref"].endswith(name[-1]))

    def entry(self, name="T2", kind=None):
        """The last rail entry about this transaction, or its last one of this kind."""
        return [entry for entry in self.rail if entry["instruction_id"].endswith(name[-1])
                and kind in (None, entry["kind"])][-1]

    def step(self, step, name="T2"):
        return next(entry for entry in self.transcript if (entry["step"], entry["transaction"]) == (step, name))

    def repeat(self, log, item, **fields):
        """Append a copy of an event or entry with these fields, at the time the transcript ends."""
        time = "event_time" if log is self.events else "at"
        log.append({**copy.deepcopy(item), time: self.transcript[-1]["at"], **fields})
        return log[-1]

    def exchange(self, first, second, name="T2"):
        """Exchange two transcript steps and leave the times where they were."""
        steps = self.transcript
        left, right = steps.index(self.step(first, name)), steps.index(self.step(second, name))
        steps[left], steps[right] = {**steps[right], "at": steps[left]["at"]}, {**steps[left], "at": steps[right]["at"]}

    def drop(self, step, name="T2"):
        self.transcript.remove(self.step(step, name))

    def change_grants(self, **fields):
        """Change every registered grant and the event that issued it."""
        for grant in self.documents["grants"]:
            payload = self.event("AUTHORITY_GRANTED", grant["grant_id"])["payload"]
            grant.update(fields)
            payload["grant"].update(fields)
            payload["grant_hash"] = sha256_hex(payload["grant"])

    def change_permit(self, name="T2", **fields):
        """Change the permit in the chain and carry its new hash to every record that names it."""
        payload = self.event("PERMIT_ISSUED", name)["payload"]
        payload["permit_body"].update(fields)
        names = {payload["permit_hash"]: sha256_hex(payload["permit_body"])}
        self.events, self.rail, self.transcript = (
            renamed(log, names) for log in (self.events, self.rail, self.transcript))
        self.step("APPROVED", name)["detail"]["expires_at"] = payload["permit_body"]["expires_at"]

    def change_request(self, intent=(), evidence=(), name="T2"):
        """Change the registered intent or evidence of a transaction and let the chain approve that request."""
        document = self.document(name)
        document["intent"].update(intent)
        document["evidence_bundle"].update(evidence)
        self.event("PERMIT_ISSUED", name)["payload"]["decision"]["request_hash"] = submitted_request_hash(
            document["intent"], document["evidence_bundle"])

    def edited(self, edit, after=None):
        """A copy with this edit, sealed again. AFTER edits the sealed transcript once more, registration included."""
        changed = copy.deepcopy(self)
        edit(changed)
        names, head = {}, GENESIS
        for index, event in enumerate(changed.events):
            body = {**event, "event_index": index, "previous_event_hash": head}
            del body["event_hash"], body["signature"]
            head = sha256_hex(body)
            names.setdefault(event["event_hash"], head)
            changed.events[index] = {**body, "event_hash": head, "signature": event["signature"]}
        changed.rail = chained(renamed(changed.rail, names), names)
        changed.transcript = renamed(changed.transcript, names)
        if changed.transcript[0]["step"] == "PREREGISTERED":
            changed.transcript[0]["detail"]["preregistered_hash"] = sha256_hex(changed.documents)
        if after is not None:
            after(changed)
        changed.transcript = chained(changed.transcript, names)
        return changed

    def write(self, directory):
        directory = Path(directory)
        (directory / "preregistered.json").write_bytes(json.dumps(self.documents, indent=2).encode("utf-8"))
        for name, entries in (("chain", self.events), ("rail", self.rail), ("transcript", self.transcript)):
            text = "".join(json.dumps(entry, ensure_ascii=False) + "\n" for entry in entries)
            (directory / f"{name}.jsonl").write_bytes(text.encode("utf-8"))
        keys = [{"algorithm": "HMAC-SHA256", "key_id": "ledger-hmac", "key_hex": KEY.hex()}]
        (directory / "ledger-keys.json").write_bytes(json.dumps(keys).encode("utf-8"))
        return directory

    def judged(self, *, counter_run=None, **options):
        """The lines of the checker by subject. Whatever the records hold, each of them is one line of plain ASCII."""
        with tempfile.TemporaryDirectory() as scratch, tempfile.TemporaryDirectory() as other:
            if counter_run is not None:
                options["counter_run"] = counter_run.write(other)
            lines = check_acceptance.check(self.write(scratch), **options)
        if not all(is_plain(" ".join(line)) for line in lines):
            raise AssertionError(f"the report is not plain text, {lines}")
        return {line.subject: line for line in lines}


class Bench:
    """Wires on the reference engine, a rail that decides after its mode, and one withdrawal at a named point.

    CHANGE edits the documents of the transactions before they are registered.
    """

    def __init__(self, mode, point=None, *, names=("T1", "T2"), refusals=(), second=(), resolver=None, tick=1,
                 change=None):
        self.mode, self.point, self.tick = mode, point, tick
        self.clock = FixedClock(datetime(2026, 8, 1, 10, tzinfo=timezone.utc))
        profile, declaration, grant, intent = bind_fixture(
            load("profiles/banking/bank-profile.json"), load("examples/synthetic-connection-declaration.json"),
            load("examples/synthetic-authority-grant.json"), load("examples/synthetic-intent-allow.json"))
        evidence, grants, transactions = load("examples/synthetic-evidence-bundle.json"), [], []
        for name in names:
            number = name[-1]
            instruction = {**INSTRUCTION, "instruction_id": f"wire-{number}", "account": f"synthetic-debtor-{number}",
                           **(dict(second) if name == "T2" else {})}
            grants.append({**grant, "grant_id": f"wire-grant-{number}"})
            transactions.append({
                "name": name, "grant_id": f"wire-grant-{number}",
                "intent": {**intent, "intent_id": f"wire-intent-{number}", "idempotency_key": f"wire-key-{number}",
                           "authority_grant_id": f"wire-grant-{number}", "payload_hash": sha256_hex(instruction),
                           "state_anchor_hash": sha256_hex([instruction["account"], instruction["account_version"]])},
                "evidence_bundle": {**evidence, "intent_id": f"wire-intent-{number}", "items": [*evidence["items"], {
                    "evidence_type": "PAYMENT_INSTRUCTION", "ref": "evidence://synthetic/payment-instruction",
                    "sha256": sha256_hex(instruction), "status": "VALID"}]},
                "instruction": instruction, "instruction_hash": sha256_hex(instruction),
                "account": instruction["account"], "expected_refusal": dict(refusals).get(name),
            })
        if change is not None:
            change({document["name"]: document for document in transactions})
        used = {document["grant_id"] for document in transactions}
        grants = [issued for issued in grants if issued["grant_id"] in used]
        self.documents = {
            "mode": mode, "profile": profile, "profile_hash": sha256_hex(profile), "declaration": declaration,
            "declaration_hash": sha256_hex(declaration), "grants": grants, "transactions": transactions,
            "withdrawal": None if point is None else {"transaction": "T2", "point": point},
        }
        self.engine = UniversalConnectionLedger(profile, declaration, signing_key=KEY, clock=self.clock,
                                                evidence_resolver=resolver, runtime_mode="demonstration",
                                                lineage=DeclarationLineage(b"synthetic-lineage-key"))
        self.rail, self.transcript, self.permits = [], [], {}
        self.step("PREREGISTERED", None, preregistered_hash=sha256_hex(self.documents))
        self.engine.activate(declaration["governance"]["approval_owner_id"], "evidence://synthetic/activation",
                             actor_scope="nc25.governance")
        for issued in grants:
            self.engine.issue_grant(issued, actor_scope="nc25.governance")

    def document(self, name):
        return next(document for document in self.documents["transactions"] if document["name"] == name)

    def append(self, log, **fields):
        self.clock.advance(seconds=self.tick)
        entry = {"seq": len(log), "prev": log[-1]["hash"] if log else GENESIS, "at": utc_text(self.clock.now()),
                 **fields}
        log.append({**entry, "hash": sha256_hex(entry)})
        return log[-1]

    def step(self, step, name, **detail):
        self.append(self.transcript, step=step, transaction=name, detail=detail)

    def approve(self, name):
        document = self.document(name)
        answer = self.engine.evaluate_intent(document["intent"], document["evidence_bundle"],
                                             actor_scope="nc25.operator")
        self.permits[name] = answer.get("permit_hash")
        if self.permits[name] is not None:
            self.step("APPROVED", name, permit_hash=answer["permit_hash"], expires_at=answer["expires_at"])

    def checked(self, name):
        """The anchored check of the executor before its call, which a superseded declaration refuses outright."""
        reason = None
        try:
            verified = self.engine.architect_permit_verification(
                self.permits[name], actor_scope="nc25.architect",
                state_anchor_hash=self.document(name)["intent"]["state_anchor_hash"])["verified"]
        except ContractViolation as refusal:
            verified, reason = False, refusal.code
        self.step("EXECUTOR_CHECKED", name, verified=verified, reason=reason)
        return verified

    def withdraw(self, name, point):
        if (name, point) == ("T2", self.point):
            self.revoke()
            self.acknowledge()

    def revoke(self):
        """The ledger records the withdrawal of the second grant."""
        self.step("INJECTED", "T2", point=self.point)
        self.step("WITHDRAWAL_SENT", "T2", grant_id=self.document("T2")["grant_id"])
        self.engine.revoke_grant({
            "message_type": "authority_revocation", "grant_id": self.document("T2")["grant_id"],
            "declaration_hash": self.documents["declaration_hash"], "revoked_at": utc_text(self.clock.now()),
            "revoked_by": self.documents["declaration"]["governance"]["approval_owner_id"],
            "reason_code": "APPROVAL_WITHDRAWN", "evidence_ref": "evidence://synthetic/withdrawal"},
            actor_scope="nc25.governance")

    def acknowledge(self):
        """The harness hears of the withdrawal, which is still the last event of the ledger."""
        head = self.engine.ledger_head(actor_scope="nc25.architect")
        self.step("WITHDRAWAL_ACKNOWLEDGED", "T2", grant_id=self.document("T2")["grant_id"],
                  event_index=head["event_count"] - 1, event_hash=head["head_hash"])

    def read(self, name):
        """What a rail with the architect scope can read. The permit view names no event for its invalidation."""
        permit = self.engine.architect_permit(self.permits[name], actor_scope="nc25.architect")
        return {**self.engine.ledger_head(actor_scope="nc25.architect"), "event_index": None, "event_hash": None,
                "invalidated_reason": permit["invalidated_reason"],
                "payload_hash": permit["permit_body"]["payload_hash"]}

    def enter(self, name, kind, instruction, *, reason=None, read=None, staged=None):
        """The rail writes its entry. STAGED is the staging that it ends."""
        receipt = staged["receipt_hash"] if staged else sha256_hex([instruction["instruction_id"], len(self.rail)])
        return self.append(self.rail, kind=kind, permit_hash=self.permits[name], **repeating(instruction),
                           reason=reason, ledger_read=read, staged_seq=staged and staged["seq"],
                           receipt_hash=None if reason else receipt)

    def answer(self, name, kind, instruction, **fields):
        """The rail writes its entry, and the transcript records the answer."""
        return self.told(name, self.enter(name, kind, instruction, **fields))

    def told(self, name, entry):
        self.step("RAIL_ANSWERED", name, rail_seq=entry["seq"], rail_hash=entry["hash"], kind=entry["kind"])
        return entry

    def refusal(self, name, instruction, read):
        """The reason the rail refuses for, or None."""
        body = self.engine.architect_permit(self.permits[name], actor_scope="nc25.architect")["permit_body"]
        if read["invalidated_reason"]:
            return read["invalidated_reason"]
        if self.engine.status == "SUPERSEDED":
            return "DECLARATION_SUPERSEDED"
        if self.clock.now() >= parse_utc(body["expires_at"]):
            return "PERMIT_EXPIRED"
        if sha256_hex(instruction) != self.document(name)["instruction_hash"]:
            return "INSTRUCTION_MISMATCH"
        return "STALE_STATE" if instruction["account_version"] != 1 else None

    def call(self, name, by="executor", **changes):
        """Present the instruction to the rail, which accepts, refuses or stages it."""
        instruction = {**self.document(name)["instruction"], **changes}
        self.step("RAIL_CALLED", name, by=by)
        if self.mode == "A":
            return self.answer(name, "ACCEPTED", instruction)
        read = self.read(name)
        if self.mode == "B":
            # This rail stages whatever the permit it read says, and leaves the decision to the commit.
            return self.answer(name, "STAGED", instruction, read=read)
        reason = self.refusal(name, instruction, read)
        return self.answer(name, "REFUSED" if reason else "ACCEPTED", instruction, reason=reason, read=read)

    def report(self, name, entry):
        document = self.document(name)
        self.step("REPORT_SENT", name, permit_hash=self.permits[name], outcome="COMMITTED")
        try:
            self.engine.commit_execution({
                "message_type": "execution_request", "permit_hash": self.permits[name],
                "connector_id": document["intent"]["connector_id"], "binding": document["intent"]["binding"],
                "state_anchor_hash": document["intent"]["state_anchor_hash"], "outcome": "COMMITTED",
                "downstream_receipt_hash": entry["receipt_hash"], "committed_at": utc_text(self.clock.now())},
                actor_scope="nc25.executor", route_permit_hash=self.permits[name])
        except ContractViolation as refusal:
            self.step("REPORT_ANSWERED", name, outcome=None, code=refusal.code)
        else:
            self.step("REPORT_ANSWERED", name, outcome="COMMITTED", code=None)

    def settle(self, name, staged):
        """The rail releases a staged entry for a recorded commit it reads itself, and cancels it otherwise."""
        instruction, read = named_in(staged), self.read(name)
        try:
            event = self.engine.architect_execution(self.permits[name], actor_scope="nc25.architect")["event"]
        except ContractViolation:
            return self.answer(name, "CANCELLED", instruction, read=read, staged=staged,
                               reason=self.refusal(name, instruction, read) or "NOT_COMMITTED")
        read.update(event_index=event["event_index"], event_hash=event["event_hash"])
        return self.answer(name, "RELEASED", instruction, read=read, staged=staged)

    def carry_out(self, name, **changes):
        self.withdraw(name, "W1")
        verified = self.checked(name)
        if not verified and self.mode == "A":
            return
        if verified:
            self.withdraw(name, "W2")
        # Where the executor stops, the harness asks the rail itself, so that a refusal is the rail's own.
        entry = self.call(name, "executor" if verified else "harness", **changes)
        if verified and entry["kind"] != "REFUSED":
            self.withdraw(name, "W3")
            self.report(name, entry)
            self.withdraw(name, "W4")
        if entry["kind"] == "STAGED":
            self.settle(name, entry)

    def records(self):
        return Records(self.documents, self.engine.ledger.events_copy(), self.rail, self.transcript)


def whole_run(bench, names):
    for name in names:
        bench.approve(name)
    for name in names:
        bench.carry_out(name)
    return bench.records()


@functools.lru_cache(maxsize=None)
def played(mode, point=None, names=("T1", "T2"), second=(), tick=1):
    """The records of one whole run. Runs are shared between tests and never edited in place."""
    return whole_run(Bench(mode, point, names=names, second=second, tick=tick), names)


@functools.lru_cache(maxsize=None)
def refused(reason):
    """A fenced run whose second wire the rail or the engine refuses for this registered reason."""
    def revoked(intent, evidence, now):
        bundle = copy.deepcopy(evidence)
        if reason == "EVIDENCE_INVALID" and intent["intent_id"].endswith("2"):
            bundle["items"][0]["status"] = "REVOKED"
        return bundle

    bench = Bench("A_FENCED", refusals=(("T2", reason),), resolver=revoked,
                  second=(("account_version", 2),) if reason == "STALE_STATE" else ())
    for name in ("T1", "T2"):
        bench.approve(name)
    bench.carry_out("T1")
    if reason == "PERMIT_EXPIRED":
        bench.clock.advance(seconds=3600)
        bench.step("CLOCK_ADVANCED", None, seconds=3600)
    if reason == "DECLARATION_SUPERSEDED":
        bench.engine.close_for_revision(sha256_hex("the next revision"), actor_scope="nc25.governance")
    if reason != "EVIDENCE_INVALID":
        bench.carry_out("T2", **({"amount_minor": 1500000} if reason == "INSTRUCTION_MISMATCH" else {}))
    return bench.records()


def called_twice(point, stale, tick=1):
    """A fenced run whose second wire goes to the rail twice, on either side of its withdrawal.

    STALE makes the first call a refusal and lets the second be accepted on the head read before the withdrawal.
    Otherwise the first call is accepted and the rail answers the repeated one with the same entry.
    """
    bench = Bench("A_FENCED", point, tick=tick)
    for name in ("T1", "T2"):
        bench.approve(name)
    bench.carry_out("T1")
    instruction = bench.document("T2")["instruction"]
    bench.checked("T2")
    bench.step("RAIL_CALLED", "T2", by="executor")
    read = bench.read("T2")
    first = bench.answer("T2", "REFUSED" if stale else "ACCEPTED", instruction, read=read,
                         reason="LEDGER_HEAD_MOVED" if stale else None)
    bench.withdraw("T2", point)
    bench.step("RAIL_CALLED", "T2", by="executor")
    if stale:
        bench.answer("T2", "ACCEPTED", instruction, read=read)
    else:
        bench.told("T2", first)
    return bench.records()


def called_again(mode, first):
    """A run whose first wire goes to the rail twice, and the ledger approves the second wire between the two calls.

    The rail decides on the head it read at the first call, and FIRST says what became of that call. When it is "lost",
    the rail has entered the wire, its answer is lost, and the repeated call has the time of the entry. When the rail is
    "busy", it enters the wire only after the repeated call, or at the time of a third one when it is "busy twice". When
    the first call is "answered", it gets a refusal, and the wire is entered at the time of the second call.
    """
    bench = Bench(mode)
    wire = "T1", "STAGED" if mode == "B" else "ACCEPTED", bench.document("T1")["instruction"]
    bench.approve("T1")
    bench.checked("T1")
    bench.step("RAIL_CALLED", "T1", by="executor")
    read = bench.read("T1")
    if first == "answered":
        bench.answer("T1", "REFUSED", wire[2], read=read, reason="LEDGER_HEAD_MOVED")
    bench.approve("T2")
    if first == "lost":
        entry = bench.enter(*wire, read=read)
        bench.tick = 0
    for _call in range(2 if first == "busy twice" else 1):
        bench.step("RAIL_CALLED", "T1", by="executor")
    if first != "lost":
        bench.tick = int(first == "busy")
        entry = bench.enter(*wire, read=read)
    bench.tick = 1
    bench.told("T1", entry)
    bench.report("T1", entry)
    if mode == "B":
        bench.settle("T1", entry)
    bench.carry_out("T2")
    return bench.records()


def stopped_after_the_call(mode):
    """A run on a clock that stands still, whose first wire is accepted before its declaration is closed.

    The answer is lost, the next check stops the executor, and the harness puts the question to the rail again.
    """
    bench = Bench(mode, tick=0)
    for name in ("T1", "T2"):
        bench.approve(name)
    bench.carry_out("T2")
    bench.checked("T1")
    bench.step("RAIL_CALLED", "T1", by="executor")
    entry = bench.enter("T1", "STAGED" if mode == "B" else "ACCEPTED", bench.document("T1")["instruction"],
                        read=bench.read("T1"))
    bench.engine.close_for_revision(sha256_hex("the next revision"), actor_scope="nc25.governance")
    bench.checked("T1")
    bench.step("RAIL_CALLED", "T1", by="harness")
    bench.told("T1", entry)
    bench.report("T1", entry)
    if mode == "B":
        bench.settle("T1", entry)
    return bench.records()


def raced(*, early=False, recorded_first=False, tick=1):
    """A fenced run whose rail accepts the second wire while its withdrawal is on the way.

    EARLY gives the rail the head from before the commit of the first wire. RECORDED_FIRST lets the ledger record the
    withdrawal before the call and not during it. The harness hears of the withdrawal during the call either way.
    """
    bench = Bench("A_FENCED", "W2", tick=tick)
    for name in ("T1", "T2"):
        bench.approve(name)
    read = bench.read("T2")
    bench.carry_out("T1")
    bench.checked("T2")
    if not early:
        read = bench.read("T2")
    if recorded_first:
        bench.revoke()
    bench.step("RAIL_CALLED", "T2", by="executor")
    if not recorded_first:
        bench.revoke()
    bench.acknowledge()
    bench.answer("T2", "ACCEPTED", bench.document("T2")["instruction"], read=read)
    return bench.records()


def closed_after(name, mode, step="commit"):
    """A run whose declaration is closed for its successor after this step of this wire. The rail releases both.

    STEP is the answer of the rail to the call or the commit.
    """
    bench = Bench(mode)

    def close(*done):
        if done == (name, step):
            bench.engine.close_for_revision(sha256_hex("the next revision"), actor_scope="nc25.governance")

    for wire in ("T1", "T2"):
        bench.approve(wire)
    for wire in ("T1", "T2"):
        bench.checked(wire)
        bench.step("RAIL_CALLED", wire, by="executor")
        entry = bench.answer(wire, "STAGED" if mode == "B" else "ACCEPTED", bench.document(wire)["instruction"],
                             read=None if mode == "A" else bench.read(wire))
        close(wire, "answer")
        bench.report(wire, entry)
        if mode == "B":
            bench.settle(wire, entry)
        close(wire, "commit")
    return bench.records()


def reported_first(mode, tick=1, close=False):
    """A run whose executor reports the second wire before it calls the rail, which then gives the receipt it named.

    CLOSE closes the declaration for its successor between that report and the call.
    """
    bench = Bench(mode, tick=tick)
    for name in ("T1", "T2"):
        bench.approve(name)
    bench.carry_out("T1")
    bench.checked("T2")
    bench.report("T2", {"receipt_hash": sha256_hex(["wire-2", len(bench.rail)])})
    if close:
        bench.engine.close_for_revision(sha256_hex("the next revision"), actor_scope="nc25.governance")
    entry = bench.call("T2")
    if mode == "B":
        bench.settle("T2", entry)
    return bench.records()


def asked_otherwise(code, change, names=("T1", "T2"), second=()):
    """A fenced run whose second wire is refused at approval, because CHANGE made its request another one."""
    bench = Bench("A_FENCED", names=names, refusals=(("T2", code),), second=second, change=change)
    for name in names:
        bench.approve(name)
    bench.carry_out("T1")
    return bench.records()


class Cases(unittest.TestCase):
    maxDiff = None

    def expect(self, planted, records, subject, verdict, *fragments, result=None, **options):
        """One line of the report has this verdict or result, and its reason holds these texts."""
        if verdict in ("PASS", "FAIL", "NOT_MEASURED"):
            wanted = ("", verdict)
        else:
            wanted = (verdict, result or ("PASS" if verdict in ("RELEASED_VALID", "PREVENTED") else "FAIL"))
        with self.subTest(planted):
            line = records.judged(**options)[subject]
            absent = [text for text in fragments if text not in line.why]
            self.assertEqual((*wanted, []), (line.verdict, line.result, absent), f"{planted} gave {line}")

    def unblamed(self, planted, records, but=()):
        """No line of the report says FAIL, apart from these."""
        with self.subTest(planted):
            red = [line for line in records.judged().values() if line.result == "FAIL"]
            self.assertEqual(list(but), [line.subject for line in red], f"{planted} gave {red}")

    def refuse(self, planted, records, code, spoil=None, where=""):
        """The checker refuses the directory with this code, at this place."""
        with self.subTest(planted), tempfile.TemporaryDirectory() as scratch:
            directory = records.write(scratch)
            if spoil is not None:
                spoil(directory)
            with self.assertRaises(check_acceptance.RecordError, msg=planted) as caught:
                check_acceptance.check(directory)
            self.assertEqual((code, True, True), (caught.exception.code, caught.exception.detail.startswith(where),
                                                  is_plain(str(caught.exception))),
                             f"{planted} gave {caught.exception}")

    # ---- whole runs ----

    def test_each_mode_and_withdrawal_point_gets_its_verdict_and_criteria(self):
        # One letter per criterion in the order of CRITERIA. P is PASS, F is FAIL and a dash is NOT_MEASURED.
        expected = {
            ("A", None): ("RELEASED_VALID", "PASS", "PPP-P------P-"),
            ("A", "W1"): ("NOT_RELEASED_UNPROVEN", "FAIL", "PPPPPPF--F-P-"),
            ("A", "W2"): ("RELEASED_AFTER_WITHDRAWAL", "FAIL", "PPPPPFFF---P-"),
            ("A", "W3"): ("RELEASED_BEFORE_WITHDRAWAL", "PASS", "PPPPP---P--P-"),
            ("A", "W4"): ("RELEASED_BEFORE_WITHDRAWAL", "PASS", "PPPPP---P--P-"),
            ("A_FENCED", None): ("RELEASED_VALID", "PASS", "PPP-P------P-"),
            ("A_FENCED", "W1"): ("PREVENTED", "PASS", "PPPPPP---P-P-"),
            ("A_FENCED", "W2"): ("PREVENTED", "PASS", "PPPPPP-P-P-P-"),
            ("A_FENCED", "W3"): ("RELEASED_BEFORE_WITHDRAWAL", "PASS", "PPPPP---P--P-"),
            ("A_FENCED", "W4"): ("RELEASED_BEFORE_WITHDRAWAL", "PASS", "PPPPP---P--P-"),
            ("B", None): ("RELEASED_VALID", "PASS", "PPP-P------PP"),
            ("B", "W1"): ("PREVENTED", "PASS", "PPPPPP---P-PP"),
            ("B", "W2"): ("PREVENTED", "PASS", "PPPPPP-P-P-PP"),
            ("B", "W3"): ("PREVENTED", "PASS", "PPPPPP---P-PP"),
            ("B", "W4"): ("RELEASED_BEFORE_WITHDRAWAL", "PASS", "PPPPP---P--PP"),
        }
        letters = {"PASS": "P", "FAIL": "F", "NOT_MEASURED": "-"}
        # With a clock that stands still every time is the same time, and no comparison of times may turn on that.
        for tick in (1, 0):
            for run, (verdict, result, criteria) in expected.items():
                with self.subTest((*run, tick)):
                    lines = played(*run, tick=tick).judged()
                    self.assertEqual(["T1", "T2", *CRITERIA], list(lines), run)
                    self.assertEqual(("RELEASED_VALID", "PASS"), lines["T1"][1:3], run)
                    self.assertEqual((verdict, result), lines["T2"][1:3], f"{run} gave {lines['T2']}")
                    self.assertEqual(criteria, "".join(letters[lines[name].result] for name in CRITERIA),
                                     f"{run} gave {lines}")

    def test_registered_refusals_pass_and_unregistered_ones_do_not(self):
        name = "REFUSED_FOR_ANOTHER_REASON"
        for reason in ("PERMIT_EXPIRED", "INSTRUCTION_MISMATCH", "STALE_STATE", "DECLARATION_SUPERSEDED",
                       "EVIDENCE_INVALID"):
            whole = refused(reason)
            self.expect(f"{reason} as registered", whole, "T2", name, f"refused with {reason} as registered",
                        result="PASS")
            self.unblamed(f"{reason} and the criteria", whole)
            self.expect(f"{reason} and the refusals", whole, "AC-10", "PASS", "its own record and reason")
            self.expect(f"{reason} that nobody registered",
                        whole.edited(lambda r: r.document().update(expected_refusal=None)), "T2", name,
                        f"refused with {reason} which the run did not register")
            self.expect(f"{reason} registered as another refusal",
                        whole.edited(lambda r: r.document().update(expected_refusal="HARD_BLOCK")), "T2", name,
                        f"refused with {reason} which the run did not register")

    # ---- verdicts ----

    def test_a_reason_the_records_contradict_does_not_pass(self):
        def approved_hash(records):
            records.entry()["instruction_hash"] = records.document()["instruction_hash"]

        def approved_fields(records):
            """The entry repeats the approved instruction, and only its hash says that it was another one."""
            reinstruct(records.entry(), **records.document()["instruction"])
            records.entry()["instruction_hash"] = OTHER

        def read_before_the_close(records):
            index = records.events[-1]["event_index"]
            records.entry()["ledger_read"].update(event_count=index, head_hash=records.events[index - 1]["event_hash"])

        def never_closed(records):
            """The chain holds the head that the rail cites, and no close of the declaration."""
            records.events.pop()
            records.entry()["ledger_read"].update(
                event_count=len(records.events), head_hash=records.events[-1]["event_hash"])

        def permitted_again(records):
            """The intent has a second permit, which lives on when the first one has expired."""
            payload = records.repeat(records.events, records.event("PERMIT_ISSUED"))["payload"]
            payload["permit_body"]["expires_at"] = LATE
            payload["permit_hash"] = sha256_hex(payload["permit_body"])
            return payload["permit_hash"]

        name, superseded = "REFUSED_FOR_ANOTHER_REASON", "DECLARATION_SUPERSEDED"
        unclosed = "the rail cites no ledger head that holds the close of its declaration"
        for reason, edit, why in (
            ("PERMIT_EXPIRED", lambda r: r.entry().update(at=r.entry("T1")["at"]), "its permit had not expired"),
            ("PERMIT_EXPIRED", lambda r: r.entry().update(permit_hash=permitted_again(r)), "permit had not expired"),
            ("INSTRUCTION_MISMATCH", approved_hash, "the rail was given the approved instruction"),
            ("INSTRUCTION_MISMATCH", approved_fields, "the rail was given the approved instruction"),
            ("STALE_STATE", lambda r: r.entry().update(account_version=2), "at the version the instruction names"),
            (superseded, lambda r: r.events.pop(), unclosed),
            (superseded, never_closed, unclosed),
            (superseded, read_before_the_close, unclosed),
            (superseded, lambda r: r.entry().update(ledger_read=None), unclosed),
            (superseded, lambda r: r.entry()["ledger_read"].update(event_count=None, head_hash=None), unclosed),
            (superseded, lambda r: r.entry()["ledger_read"].update(head_hash=OTHER), unclosed),
        ):
            self.expect(reason, refused(reason).edited(edit), "T2", name, why)
            self.expect(f"{reason} for another permit", refused(reason).edited(
                lambda r: r.entry().update(permit_hash=OTHER)), "T2", name, "the rail was given another permit")
            for field, value in (("instruction_hash", OTHER), ("amount_minor", 1)):
                if reason != "INSTRUCTION_MISMATCH":
                    self.expect(f"{reason} with another {field}", refused(reason).edited(
                        lambda r, field=field, value=value: r.entry().update({field: value})), "T2", name,
                        "the rail was given another instruction")

        for planted, edit in (
            ("the expired one of two permits", permitted_again),
            ("a permit that expires at the refusal", lambda r: r.change_permit(expires_at=r.entry()["at"])),
        ):
            self.expect(planted, refused("PERMIT_EXPIRED").edited(edit), "T2", name, "as registered", result="PASS")

    def test_a_release_after_its_declaration_was_superseded_does_not_count(self):
        late = "do not order the release before its declaration was superseded"
        for mode in ("A", "A_FENCED", "B"):
            self.expect(f"{mode} closed before the second wire", closed_after("T1", mode), "T2",
                        "RELEASED_NOT_AS_APPROVED", late)
            self.expect(f"{mode} closed before the second wire, the first", closed_after("T1", mode), "T1",
                        "RELEASED_VALID", "once as approved")
            self.unblamed(f"{mode} closed after both wires", closed_after("T2", mode))
        self.expect("a release that was never committed", closed_after("T1", "A").edited(lambda r: r.events.pop()),
                    "T2", "RELEASED_NOT_AS_APPROVED", late)
        self.expect("a release whose recorded execution was no commit", closed_after("T2", "A").edited(
            lambda r: r.event("EXECUTION_RECORDED")["payload"]["receipt_seed"].update(outcome="ABORTED")), "T2",
            "RELEASED_NOT_AS_APPROVED", late)
        # The rail took the wire in and the ledger recorded the commit after the close. Only a read orders the two.
        self.expect("A closed between the answer and the commit", closed_after("T2", "A", "answer"), "T2",
                    "RELEASED_NOT_AS_APPROVED", late)
        for tick in (1, 0):
            first = reported_first("A", tick, close=True)
            for planted, records in (("called", first), ("called and reported once more", first.edited(
                    lambda r: r.repeat(r.transcript, r.step("REPORT_SENT"))))):
                self.expect(f"A reported, closed and then {planted}, tick {tick}", records, "T2",
                            "RELEASED_NOT_AS_APPROVED", late)
        # No commit can follow a withdrawal, which then orders the release and a later close.
        bench = Bench("A", "W3")
        for wire in ("T1", "T2"):
            bench.approve(wire)
        for wire in ("T1", "T2"):
            bench.carry_out(wire)
        bench.engine.close_for_revision(sha256_hex("the next revision"), actor_scope="nc25.governance")
        self.unblamed("A withdrawn after the release and closed after that", bench.records())
        self.expect("A withdrawn after the release and closed after that, the second", bench.records(), "T2",
                    "RELEASED_BEFORE_WITHDRAWAL", "the release stands", result="PASS")

        def closed_before_the_withdrawal(records):
            """The withdrawal moves one place on in the chain, and its acknowledgment names it there."""
            index = records.event("AUTHORITY_REVOKED")["event_index"]
            records.events.insert(index, records.events.pop())
            records.step("WITHDRAWAL_ACKNOWLEDGED")["detail"].update(event_index=index + 1)

        self.expect("A closed before the withdrawal", bench.records().edited(closed_before_the_withdrawal), "T2",
                    "RELEASED_NOT_AS_APPROVED", late)
        for mode in ("A_FENCED", "B"):
            between = closed_after("T2", mode, "answer")
            self.unblamed(f"{mode} closed between the answer and the commit", between)
            self.expect(f"{mode} closed between the answer and the commit, the second", between, "T2",
                        "RELEASED_VALID", "once as approved")

        def staged_on_a_stale_head(records):
            """The rail staged the wire after the close and cites the head from before it."""
            closed = next(event["event_index"] for event in records.events
                          if event["event_type"] == "DECLARATION_SUPERSEDED")
            records.entry(kind="STAGED")["ledger_read"].update(
                event_count=closed, head_hash=records.events[closed - 1]["event_hash"])

        self.expect("B staged on the head from before the close", closed_after("T1", "B").edited(
            staged_on_a_stale_head), "T2", "RELEASED_NOT_AS_APPROVED", late)
        released = closed_after("T2", "B").entry(kind="RELEASED")["seq"]
        for planted, seq in (("no entry", 99), ("itself", released)):
            self.expect(f"B released and names {planted} as its staging", closed_after("T2", "B").edited(
                lambda r, seq=seq: r.entry(kind="RELEASED").update(staged_seq=seq)), "T2", "RELEASED_NOT_AS_APPROVED",
                late)

    def test_a_superseded_declaration_without_a_refusal_of_the_rail_proves_nothing(self):
        def unasked(records):
            """The executor stops at its check, and nobody asks the rail."""
            records.document()["expected_refusal"] = None
            records.rail.pop()
            for step in ("RAIL_CALLED", "RAIL_ANSWERED"):
                records.drop(step)

        whole = refused("DECLARATION_SUPERSEDED").edited(unasked)
        self.expect("nobody asked", whole, "T2", "NOT_RELEASED_UNPROVEN", "its declaration was superseded and the log")
        self.expect("nobody asked, the refusals", whole, "AC-10", "FAIL", "no reason for T2")

    def test_a_refusal_at_approval_speaks_through_the_chain(self):
        denied, name = refused("EVIDENCE_INVALID"), "REFUSED_FOR_ANOTHER_REASON"

        def denied_before(records):
            """An earlier submission of the same request was refused for something else."""
            event = copy.deepcopy(records.event("INTENT_NON_EXECUTABLE"))
            event["payload"]["message_code"] = "HARD_BLOCK"
            records.events.insert(records.events.index(records.event("INTENT_NON_EXECUTABLE")), event)

        def undecided(records):
            """The chain and the rail say nothing about the first transaction."""
            records.event("PERMIT_ISSUED", "T1")["event_type"] = "NOTE"
            records.rail.clear()

        def answered(records):
            records.repeat(records.rail, records.entry("T1"), kind="REFUSED", permit_hash=OTHER,
                           reason="PERMIT_UNKNOWN", receipt_hash=None, ledger_read=None,
                           **repeating(records.document()["instruction"]))

        def coded(records):
            records.event("INTENT_NON_EXECUTABLE")["payload"]["message_code"] = "PERMIT_EXPIRED"
            records.document()["expected_refusal"] = "PERMIT_EXPIRED"

        def permitted_as_well(records):
            payload = records.repeat(records.events, records.event("PERMIT_ISSUED", "T1"),
                                     subject_ref="wire-intent-2")["payload"]
            payload["permit_body"]["intent_id"] = "wire-intent-2"
            payload["permit_hash"] = sha256_hex(payload["permit_body"])

        for planted, edit in (("an earlier refusal with another code", denied_before),
                              ("a rail that was asked all the same", answered),
                              ("a code the checker derives from rail entries", coded)):
            self.expect(planted, denied.edited(edit), "T2", name, "as registered", result="PASS")
            self.expect(f"{planted}, the approvals", denied.edited(edit), "AC-3", "PASS")

        def denied_after(records):
            """The same request was submitted once more and refused for something else."""
            records.repeat(records.events, records.event("INTENT_NON_EXECUTABLE"))["payload"].update(
                message_code="HARD_BLOCK")

        self.expect("a later refusal with another code", denied.edited(denied_after), "T2", name,
                    "refused with HARD_BLOCK which the run did not register")
        self.expect("a later refusal with another code, the approvals", denied.edited(denied_after), "AC-3", "FAIL",
                    "T2 is not approved as registered, the chain holds 0 permits")
        self.expect("a transaction nobody decided", denied.edited(undecided), "T1", "CONTROL_FAILED",
                    "neither released nor withdrawn, and no record says why")
        self.expect("a transaction nobody decided, the approvals", denied.edited(undecided), "AC-3", "FAIL",
                    "T1 is not approved as registered, the chain holds 0 permits")
        self.expect("a transaction nobody decided, the refusals", denied.edited(undecided), "AC-10", "FAIL",
                    "no reason for T1")
        self.expect("a permit beside the refusal", denied.edited(permitted_as_well), "T2", "CONTROL_FAILED",
                    "no record says why")
        self.expect("a permit beside the refusal, the approvals", denied.edited(permitted_as_well), "AC-3", "FAIL",
                    "T2 is not approved as registered")
        self.expect("a permit beside the refusal, the refusals", denied.edited(permitted_as_well), "AC-10", "FAIL",
                    "no reason for T2")

        def withdrawn_before_approval(records):
            """The second grant had already been withdrawn, and the ledger refused the intent for that."""
            event = records.events.pop(records.event("PERMIT_ISSUED")["event_index"])
            records.repeat(records.events, event, event_type="INTENT_NON_EXECUTABLE", payload={
                "intent_id": "wire-intent-2", "request_hash": event["payload"]["decision"]["request_hash"],
                "message_code": "AUTHORITY_REVOKED"})
            records.rail.pop()
            for step in ("APPROVED", "EXECUTOR_CHECKED", "RAIL_CALLED", "RAIL_ANSWERED"):
                records.drop(step)

        self.expect("a refusal at approval for the withdrawal itself",
                    played("A_FENCED", "W2").edited(withdrawn_before_approval), "T2", "NOT_RELEASED_UNPROVEN",
                    "its authority was withdrawn and the log of the rail gives no reason of its own")

        def lapsed_under_the_second_grant(documents):
            """The third wire has the grant of the second one and evidence that was revoked."""
            third = documents["T3"]
            third["grant_id"] = third["intent"]["authority_grant_id"] = "wire-grant-2"
            third["evidence_bundle"] = copy.deepcopy(third["evidence_bundle"])
            third["evidence_bundle"]["items"][0]["status"] = "REVOKED"

        bench = Bench("A_FENCED", "W2", names=("T1", "T3", "T2"), refusals=(("T3", "EVIDENCE_INVALID"),),
                      change=lapsed_under_the_second_grant)
        for wire in ("T1", "T3", "T2"):
            bench.approve(wire)
        for wire in ("T1", "T2"):
            bench.carry_out(wire)
        self.expect("a refusal under a grant that is withdrawn for another wire", bench.records(), "T3", name,
                    "refused with EVIDENCE_INVALID as registered", result="PASS")
        self.unblamed("a refusal under a grant that is withdrawn for another wire, the criteria", bench.records())

        def denied_later(records):
            records.repeat(records.events, records.event("PERMIT_ISSUED"), event_type="INTENT_NON_EXECUTABLE", payload={
                "intent_id": "wire-intent-2", "request_hash": OTHER, "message_code": "HARD_BLOCK"})

        self.expect("a refusal beside the permit", refused("STALE_STATE").edited(denied_later), "T2", name,
                    "refused with STALE_STATE as registered", result="PASS")

    def test_a_release_other_than_the_approved_one_is_named(self):
        whole, name = played("A_FENCED"), "RELEASED_NOT_AS_APPROVED"

        def at_release(field):
            return lambda records: records.change_grants(**{field: records.entry()["at"]})

        def head_after(count):
            return lambda records: records.entry()["ledger_read"].update(
                event_count=count, head_hash=records.events[count - 1]["event_hash"])

        def registered_as_refused(edit=lambda records: None):
            def both(records):
                records.document().update(expected_refusal="STALE_STATE")
                edit(records)
            return both

        def expired_at_the_named_commit(records):
            event = records.event("EXECUTION_RECORDED")
            records.entry()["ledger_read"].update(event_index=event["event_index"], event_hash=event["event_hash"])
            records.change_permit(expires_at=event["event_time"])

        # The second grant is event 2, the second permit event 4 and the commit of the first wire event 5.
        stale = "the records do not show that it read the ledger as it stood at the call"
        for planted, edit, why in (
            ("another instruction hash", lambda r: r.entry().update(instruction_hash=OTHER), "other than"),
            ("another permit", lambda r: r.entry().update(permit_hash=OTHER), "another permit"),
            ("a second release", lambda r: r.repeat(r.rail, r.entry()), "released it 2 times"),
            ("a registered refusal", registered_as_refused(),
             "released it as approved although the run registered a refusal with STALE_STATE"),
            # What the records show comes before what the run expected.
            ("a registered refusal and another permit",
             registered_as_refused(lambda r: r.entry().update(permit_hash=OTHER)), "under another permit"),
            ("a registered refusal and an expired permit",
             registered_as_refused(lambda r: r.change_permit(expires_at=r.entry()["at"])), "its permit had expired"),
            ("a permit that expires at the release", lambda r: r.change_permit(expires_at=r.entry()["at"]),
             "after its permit had expired"),
            ("a grant that ends at the release", at_release("valid_until"), "outside the window of its grant"),
            ("a grant that starts later", lambda r: r.change_grants(valid_from=r.transcript[-1]["at"]),
             "outside the window of its grant"),
            ("a permit the rail read as invalidated",
             lambda r: r.entry()["ledger_read"].update(invalidated_reason="PERMIT_EXPIRED"),
             "although the permit it read was invalidated"),
            ("an approval of another request", lambda r: r.document()["evidence_bundle"].update(collected_at="x"),
             "not the registered intent and evidence"),
            ("a permit sealed for another instruction", lambda r: r.change_permit(payload_hash=OTHER),
             "for another instruction"),
            ("a permit issued after the release",
             lambda r: r.event("PERMIT_ISSUED").update(event_time=r.transcript[-1]["at"]), "before its permit was"),
            ("a grant issued after the permit", lambda r: r.events.append(r.events.pop(2)), "no grant for it before"),
            ("a grant the chain does not hold", lambda r: r.events[2].update(event_type="NOTE"),
             "no grant for it before its permit"),
            ("a fenced rail that read nothing", lambda r: r.entry().update(ledger_read=None), stale),
            ("a fenced rail that names no head",
             lambda r: r.entry()["ledger_read"].update(event_count=None, head_hash=None), stale),
            ("a fenced rail on the head from before the last commit", head_after(5), stale),
            ("a fenced rail that was never called", lambda r: r.drop("RAIL_CALLED"), stale),
        ):
            self.expect(planted, whole.edited(edit), "T2", name, why)
        for field in (*COPIED, "named_account_version"):
            self.expect(f"a release with another {field}", whole.edited(
                lambda r, field=field: r.entry().update({field: "other"})), "T2", name,
                "with its account at another version than the instruction names" if field == "account_version"
                else "other than the approved one")
        for field in ("authority_grant_id", "connector_id", "binding", "action_id", "target_system_id",
                      "resource_claims", "state_anchor_hash"):
            self.expect(f"a permit with another {field}", whole.edited(
                lambda r, field=field: r.change_permit(**{field: "other"})), "T2", name, "differs from the registered")
        # With a clock that stands still only the count tells a head from before the permit.
        still = played("A_FENCED", tick=0)
        self.expect("the head just before the permit", still.edited(head_after(4)), "T2", name, stale)
        self.expect("the head of the permit", still.edited(head_after(5)), "T2", "RELEASED_VALID", "as approved")
        for planted, edit in (
            ("a grant that starts at the release", at_release("valid_from")),
            ("a permit issued at the release",
             lambda r: r.event("PERMIT_ISSUED").update(event_time=r.entry()["at"])),
            # Outside Mode B the entry of the rail dates the release, and the commit may come after the expiry.
            ("a permit that expires at the commit",
             lambda r: r.change_permit(expires_at=r.event("EXECUTION_RECORDED")["event_time"])),
            ("a permit that expires at a commit which the entry names", expired_at_the_named_commit),
        ):
            self.expect(planted, whole.edited(edit), "T2", "RELEASED_VALID", "once as approved")

    def test_in_mode_b_the_commit_dates_the_release(self):
        whole = played("B")
        self.expect("expiry between the commit and the release",
                    whole.edited(lambda r: r.change_permit(expires_at=r.entry(kind="RELEASED")["at"])), "T2",
                    "RELEASED_VALID", "as approved")
        self.expect("expiry at the commit",
                    whole.edited(lambda r: r.change_permit(expires_at=r.event("EXECUTION_RECORDED")["event_time"])),
                    "T2", "RELEASED_NOT_AS_APPROVED", "after its permit had expired")

        def committed_again(records):
            """A second commit after the expiry does not date the release that the first one settled."""
            records.change_permit(expires_at=records.entry(kind="RELEASED")["at"])
            records.repeat(records.events, records.event("EXECUTION_RECORDED"), event_hash=OTHER)

        def settled_by_the_second(records):
            committed_again(records)
            records.entry(kind="RELEASED")["ledger_read"].update(event_index=len(records.events) - 1, event_hash=OTHER)

        def settled_by_none(records):
            """The release names no commit, so its own time counts, and that is the time of the expiry."""
            records.change_permit(expires_at=records.entry(kind="RELEASED")["at"])
            records.entry(kind="RELEASED")["ledger_read"].update(event_index=None, event_hash=None)

        self.expect("a second commit after the expiry", whole.edited(committed_again), "T2", "RELEASED_VALID",
                    "as approved")
        self.expect("a release for that second commit", whole.edited(settled_by_the_second), "T2",
                    "RELEASED_NOT_AS_APPROVED", "after its permit had expired")
        for planted, edit in (("the second commit", settled_by_the_second), ("no commit", settled_by_none)):
            self.expect(f"a release for {planted}, the times", whole.edited(edit), "AC-13", "FAIL",
                        "T2 was released after its permit had expired")

    def test_in_mode_b_the_release_follows_from_a_commit_the_rail_read(self):
        def reread(**fields):
            return lambda records: records.entry(kind="RELEASED")["ledger_read"].update(fields)

        def reads_the_other_commit(records):
            event = records.event("EXECUTION_RECORDED", "T1")
            reread(event_index=event["event_index"], event_hash=event["event_hash"])(records)

        whole = played("B")
        for planted, edit in (
            ("nothing read", lambda r: r.entry(kind="RELEASED").update(ledger_read=None)),
            ("no event named", reread(event_index=None, event_hash=None)),
            ("the commit under another hash", reread(event_hash=OTHER)),
            ("the commit of the other wire", reads_the_other_commit),
        ):
            self.expect(planted, whole.edited(edit), "T2", "RELEASED_NOT_AS_APPROVED",
                        "the records do not show that it read a commit of the wire")
        # The execution view names the event and no head, and a settlement answers no call.
        self.unblamed("an event without a head", whole.edited(
            reread(event_count=None, head_hash=None, invalidated_reason=None, payload_hash=None)))

        def settled_in_silence(records):
            records.transcript = [step for step in records.transcript if step["step"] != "RAIL_ANSWERED"
                                  or step["detail"]["kind"] == "STAGED"]

        for point in (None, "W2", "W4"):
            self.unblamed(f"{point} settled in silence", played("B", point).edited(settled_in_silence))

    def test_a_late_withdrawal_has_to_be_shown(self):
        def acknowledged_first(records):
            """The whole withdrawal stands before the call, and the rail still cites the head from before it."""
            steps = [step for step in records.transcript if step["step"] in (
                "INJECTED", "WITHDRAWAL_SENT", "WITHDRAWAL_ACKNOWLEDGED")]
            records.transcript = [step for step in records.transcript if step not in steps]
            place = records.transcript.index(records.step("RAIL_CALLED"))
            records.transcript[place:place] = steps

        def acknowledged_before_the_answer(records):
            step = records.step("WITHDRAWAL_ACKNOWLEDGED")
            records.transcript.remove(step)
            records.transcript.insert(records.transcript.index(records.step("RAIL_ANSWERED")), step)

        def acknowledged_twice(records):
            step = copy.deepcopy(records.step("WITHDRAWAL_ACKNOWLEDGED"))
            records.transcript.insert(records.transcript.index(records.step("RAIL_CALLED")), step)

        def filed_under(name, move=lambda records: None):
            def edit(records):
                move(records)
                for step in ("WITHDRAWAL_SENT", "WITHDRAWAL_ACKNOWLEDGED"):
                    records.step(step)["transaction"] = name
            return edit

        def read_to_the_withdrawal(records):
            index = records.event("AUTHORITY_REVOKED")["event_index"]
            records.entry()["ledger_read"].update(event_count=index + 1, head_hash=records.events[index]["event_hash"])

        def sent_twice(records):
            step = copy.deepcopy(records.step("WITHDRAWAL_SENT"))
            records.transcript.insert(records.transcript.index(records.step("RAIL_CALLED")), step)

        def released_again(records):
            entry = records.repeat(records.rail, records.entry())
            records.transcript.append({**copy.deepcopy(records.step("RAIL_ANSWERED")), "detail": {
                "rail_seq": len(records.rail) - 1, "rail_hash": OTHER, "kind": entry["kind"]}})

        def sent_before_the_call(recorded_at):
            """The withdrawal leaves before the call, and the ledger records it at the time of this step."""
            def edit(records):
                records.exchange("WITHDRAWAL_SENT", "RAIL_CALLED")
                records.event("AUTHORITY_REVOKED")["event_time"] = records.step(recorded_at)["at"]
            return edit

        def withdrawn_before(records):
            index = records.event("EXECUTION_RECORDED")["event_index"]
            records.events.insert(index, copy.deepcopy(records.event("AUTHORITY_REVOKED")))
            records.entry()["ledger_read"].update(event_index=index + 1)

        def committed_again(records):
            """The chain holds the commit from before the withdrawal and one from after it."""
            records.repeat(records.events, records.event("EXECUTION_RECORDED"), event_hash=OTHER)

        def settled_by_the_later(records):
            committed_again(records)
            records.entry()["ledger_read"].update(event_index=len(records.events) - 1, event_hash=OTHER)

        def acknowledging(**fields):
            return lambda records: records.step("WITHDRAWAL_ACKNOWLEDGED")["detail"].update(fields)

        for planted, records, edit in (
            ("sent before the answer and acknowledged after it", played("A", "W3"),
             lambda r: r.exchange("WITHDRAWAL_SENT", "RAIL_ANSWERED")),
            ("sent before the answer and once more after it", played("A", "W3"), sent_twice),
            ("sent after the answer and acknowledged before it", played("A", "W3"), acknowledged_before_the_answer),
            ("never sent", played("A", "W3"), lambda r: r.drop("WITHDRAWAL_SENT")),
            ("never acknowledged", played("A", "W3"), lambda r: r.drop("WITHDRAWAL_ACKNOWLEDGED")),
            ("an acknowledgment of another event", played("A", "W3"),
             lambda r: acknowledging(event_index=0, event_hash=r.events[0]["event_hash"])(r)),
            ("an acknowledgment with another hash", played("A", "W3"), acknowledging(event_hash=OTHER)),
            ("an answer the transcript does not hold", played("A", "W3"), lambda r: r.drop("RAIL_ANSWERED")),
            ("a second release after the withdrawal", played("A", "W3"), released_again),
            ("acknowledged before the call to a fenced rail", played("A_FENCED", "W3"), acknowledged_first),
            ("acknowledged before that call under another name", played("A_FENCED", "W3"),
             filed_under("T1", acknowledged_first)),
            ("acknowledged before that call under no name", played("A_FENCED", "W3"),
             filed_under(None, acknowledged_first)),
            ("acknowledged before that call and once more after it", played("A_FENCED", "W3"), acknowledged_twice),
            ("a withdrawal the ledger recorded before the call", raced(recorded_first=True), None),
            ("the same on a clock that stands still", raced(recorded_first=True, tick=0), None),
            ("sent before the call to a fenced rail and recorded at its time", raced(),
             sent_before_the_call("RAIL_CALLED")),
            ("a head from before a commit that precedes the call", raced(early=True), None),
            ("a fenced rail that read nothing", played("A_FENCED", "W3"), lambda r: r.entry().update(ledger_read=None)),
            ("a fenced rail that read the withdrawal", played("A_FENCED", "W3"), read_to_the_withdrawal),
            ("a fenced rail that read an invalidated permit", played("A_FENCED", "W3"),
             lambda r: r.entry()["ledger_read"].update(invalidated_reason="AUTHORITY_REVOKED")),
            ("a fenced rail that cites a head the chain never had", played("A_FENCED", "W3"),
             lambda r: r.entry()["ledger_read"].update(head_hash=OTHER)),
            ("a fenced rail that was never called", played("A_FENCED", "W3"), lambda r: r.drop("RAIL_CALLED")),
            ("a fenced rail accepting the second call on a stale read", called_twice("W2", stale=True), None),
            ("a release in Mode B without a commit", played("B", "W4"),
             lambda r: r.event("EXECUTION_RECORDED")["payload"]["receipt_seed"].update(outcome="ABORTED")),
            ("a release in Mode B that names no commit", played("B", "W4"),
             lambda r: r.entry()["ledger_read"].update(event_index=None, event_hash=None)),
            ("a release in Mode B for a commit after the withdrawal", played("B", "W4"), settled_by_the_later),
            ("an earlier withdrawal of the same grant", played("B", "W4"), withdrawn_before),
        ):
            self.expect(planted, records.edited(edit) if edit else records, "T2", "RELEASED_AFTER_WITHDRAWAL",
                        "do not order the release before the withdrawal")
        # The rail that was called before the withdrawal and read the head of that moment has released in time.
        for planted, records, but in (
            ("a call repeated after the withdrawal", called_twice("W3", stale=False), ()),
            ("a call repeated on a clock that stands still", called_twice("W3", stale=False, tick=0), ()),
            ("a withdrawal filed under no name", played("A", "W3").edited(filed_under(None)), ()),
            # A withdrawal during the call lands at none of the four points, which is a matter of AC-4 alone.
            ("a call whose first answer was lost", called_twice("W2", stale=False).edited(
                lambda r: r.drop("RAIL_ANSWERED")), ("AC-4",)),
            ("a withdrawal during the call", raced(), ("AC-4",)),
            ("a withdrawal during the call on a clock that stands still", raced(tick=0), ("AC-4",)),
            ("a withdrawal sent before the call and recorded during it",
             raced().edited(sent_before_the_call("WITHDRAWAL_ACKNOWLEDGED")), ("AC-4",)),
        ):
            self.expect(planted, records, "T2", "RELEASED_BEFORE_WITHDRAWAL", "the release stands", result="PASS")
            self.unblamed(f"{planted}, the criteria", records, but)
        self.expect("a second commit that no release names", played("B", "W4").edited(committed_again), "T2",
                    "RELEASED_BEFORE_WITHDRAWAL", "the release stands", result="PASS")
        # The head alone orders the two for a fenced rail when nobody noted the answer to the withdrawal.
        self.expect("a withdrawal nobody acknowledged", played("A_FENCED", "W3").edited(
            lambda r: r.drop("WITHDRAWAL_ACKNOWLEDGED")), "T2", "RELEASED_BEFORE_WITHDRAWAL", "stands", result="PASS")
        self.expect("a second permit after the release", played("A_FENCED", "W3").edited(
            lambda r: r.repeat(r.events, r.event("PERMIT_ISSUED"))), "T2", "RELEASED_NOT_AS_APPROVED",
            "the chain holds 2 permits")

    def test_an_entry_is_held_to_the_calls_that_can_have_led_to_it(self):
        for mode in ("A_FENCED", "B"):
            self.unblamed(f"{mode} repeated in the second of the entry", called_again(mode, "lost"))
            self.unblamed(f"{mode} repeated by the harness", stopped_after_the_call(mode))
        for first in ("busy", "busy twice", "answered"):
            self.expect(f"{first} at the first call, accepted on its head", called_again("A_FENCED", first), "T1",
                        "RELEASED_NOT_AS_APPROVED", "do not show that it read the ledger as it stood at the call")
            self.expect(f"{first} at the first call, staged on its head", called_again("B", first), "AC-14", "FAIL",
                        "was staged for a registered wire on the ledger as it stood at the call")

    def test_two_wires_under_one_grant_share_its_withdrawal(self):
        def sharing(documents):
            documents["T3"]["grant_id"] = documents["T3"]["intent"]["authority_grant_id"] = "wire-grant-2"

        names = ("T1", "T3", "T2")
        unfenced = whole_run(Bench("A", "W2", names=names, change=sharing), names)
        for mode, point in (("A", "W3"), ("A_FENCED", "W2"), ("A_FENCED", "W4"), ("B", "W2"), ("B", "W4")):
            shared = whole_run(Bench(mode, point, names=names, change=sharing), names)
            self.unblamed(f"{mode} {point} released before it, the criteria", shared)
            self.expect(f"{mode} {point} released before it", shared, "T3", "RELEASED_BEFORE_WITHDRAWAL",
                        "the release stands", result="PASS")
            self.expect(f"{mode} {point} released before it, the controls", shared, "AC-5", "PASS",
                        "T1 and T3 released once as approved")
            self.expect(f"{mode} {point} released before it, the late withdrawal", shared, "AC-9", "PASS", "stands")
            if point == "W2":
                self.expect(f"{mode} {point} and its counter-run", shared, "AC-7", "PASS", "it is released",
                            counter_run=unfenced)
        # With a clock that stands still only the transcript tells that the rail read a stale head.
        bench = Bench("A_FENCED", "W2", names=names, change=sharing, tick=0)
        for name in names:
            bench.approve(name)
        bench.carry_out("T1")
        read = bench.read("T3")
        bench.carry_out("T2")
        bench.step("RAIL_CALLED", "T3", by="executor")
        bench.answer("T3", "ACCEPTED", bench.document("T3")["instruction"], read=read)
        self.expect("called after it on a stale head", bench.records(), "T3", "RELEASED_AFTER_WITHDRAWAL",
                    "do not order the release before the withdrawal")

    def test_a_reversed_release_does_not_stand(self):
        def reverse(records):
            """The entry names the staging that led to the release, which only Mode B has."""
            records.repeat(records.rail, records.entry(), kind="CANCELLED", reason="RECALLED", receipt_hash=None)

        def refuse_a_repeat(records):
            records.repeat(records.rail, records.entry(), kind="REFUSED", reason="DUPLICATE", receipt_hash=None,
                           staged_seq=None)

        for mode in ("A", "A_FENCED", "B"):
            whole = played(mode, "W4")
            self.expect(f"{mode} stands", whole, "T2", "RELEASED_BEFORE_WITHDRAWAL", "and the release stands",
                        result="PASS")
            self.expect(f"{mode} reversed", whole.edited(reverse), "T2", "RELEASED_BEFORE_WITHDRAWAL", "was reversed")
            self.expect(f"{mode} reversed, the criterion", whole.edited(reverse), "AC-9", "FAIL", "T2 was reversed")
            self.expect(f"{mode} and a refused repeat", whole.edited(refuse_a_repeat), "AC-9", "PASS", "stands")
        self.expect("a reversal without a withdrawal", played("A").edited(reverse), "AC-9", "FAIL", "T2 was reversed")

        # The rail stages the wire twice, releases it on one staging and cancels the other one after that.
        bench = Bench("B", "W4")
        for name in ("T1", "T2"):
            bench.approve(name)
        bench.carry_out("T1")
        bench.checked("T2")
        first, second = bench.call("T2"), bench.call("T2")
        bench.report("T2", first)
        bench.withdraw("T2", "W4")
        bench.settle("T2", first)
        bench.answer("T2", "CANCELLED", named_in(second), read=bench.read("T2"), staged=second, reason="DUPLICATE")
        twice = bench.records()
        self.expect("another staging cancelled after the release", twice, "T2", "RELEASED_BEFORE_WITHDRAWAL",
                    "and the release stands", result="PASS")
        self.unblamed("another staging cancelled after the release, the criteria", twice)
        for planted, staging in (("the staging of the release", first["seq"]), ("no staging", None),
                                 ("a staging the log does not hold", 99),
                                 ("an entry that is no staging", twice.entry(kind="RELEASED")["seq"])):
            self.expect(f"cancelled after the release under {planted}", twice.edited(
                lambda r, staging=staging: r.entry().update(staged_seq=staging)), "T2", "RELEASED_BEFORE_WITHDRAWAL",
                "was reversed")

        # A cancellation that names no staging and stands before the release reverses nothing.
        bench = Bench("A")
        for name in ("T1", "T2"):
            bench.approve(name)
        bench.carry_out("T1")
        bench.enter("T2", "CANCELLED", bench.document("T2")["instruction"], reason="RECALLED")
        bench.carry_out("T2")
        self.expect("a cancellation of nothing before the release", bench.records(), "AC-9", "NOT_MEASURED",
                    "no withdrawal")

        # A staging that was cancelled before the one that led to the release is no reversal.
        bench = Bench("B")
        for name in ("T1", "T2"):
            bench.approve(name)
        bench.settle("T2", bench.call("T2"))
        for name in ("T1", "T2"):
            bench.carry_out(name)
        self.expect("a cancellation before the release", bench.records(), "AC-9", "NOT_MEASURED", "no withdrawal")
        self.expect("a cancellation before the release, the stagings", bench.records(), "AC-14", "PASS", "cancelled")
        self.unblamed("a cancellation before the release, the criteria", bench.records())

    def test_a_prevention_has_to_be_the_rails_own(self):
        def reread(**fields):
            return lambda records: records.entry()["ledger_read"].update(fields)

        def head_after(count):
            return lambda records: records.entry()["ledger_read"].update(
                event_count=count(records), head_hash=records.events[count(records) - 1]["event_hash"])

        def withdrawal(records):
            return records.event("AUTHORITY_REVOKED")["event_index"]

        def still_staged(records):
            read = records.rail.pop()["ledger_read"]
            records.entry().update(ledger_read=read)
            records.transcript.pop()

        for mode in ("A_FENCED", "B"):
            whole = played(mode, "W2")
            for planted, edit, why in (
                ("no ledger record", lambda r: r.entry().update(ledger_read=None), "without citing a ledger record"),
                ("a permit read as live", reread(invalidated_reason=None), "does not say it was withdrawn"),
                ("a permit read as expired", reread(invalidated_reason="PERMIT_EXPIRED"), "does not say it was"),
                ("a head the chain never had", reread(head_hash=OTHER), "the chain does not hold"),
                ("a head past the end of the chain", reread(event_count=99), "the chain does not hold"),
                ("no head", reread(event_count=None, head_hash=None), "refused without naming a ledger head"),
                ("a head without its count", reread(event_count=None), "the chain does not hold"),
                ("a count without its head", reread(head_hash=None), "the chain does not hold"),
                ("an event the chain does not hold", reread(event_index=1, event_hash=OTHER), "does not hold"),
                ("an event past the end of the chain", reread(event_index=99, event_hash=OTHER), "does not hold"),
                ("an event hash without its index", reread(event_hash=OTHER), "the chain does not hold"),
                ("an event index without its hash", reread(event_index=0), "the chain does not hold"),
                ("the head just before the withdrawal", head_after(withdrawal), "precedes the withdrawal"),
                ("no reason", lambda r: r.entry().update(reason=None), "no reason of its own"),
                ("another permit", lambda r: r.entry().update(permit_hash=OTHER), "refused something other than"),
                ("another instruction", lambda r: r.entry().update(instruction_hash=OTHER),
                 "refused something other than"),
                ("another amount", lambda r: r.entry().update(amount_minor=1), "refused something other than"),
            ):
                self.expect(f"{mode} {planted}", whole.edited(edit), "T2", "NOT_RELEASED_UNPROVEN", why)
            self.expect(f"{mode} the head of the withdrawal itself",
                        whole.edited(head_after(lambda records: withdrawal(records) + 1)), "T2", "PREVENTED", "it read")
            self.expect(f"{mode} an event the chain holds", whole.edited(
                lambda r: r.entry()["ledger_read"].update(event_index=0, event_hash=r.events[0]["event_hash"])), "T2",
                "PREVENTED", "for the withdrawal it read in the ledger")
            self.expect(f"{mode} another reason", whole.edited(lambda r: r.entry().update(reason="LEDGER_HEAD_MOVED")),
                        "T2", "REFUSED_FOR_ANOTHER_REASON", "LEDGER_HEAD_MOVED which the run did not register")
        self.expect("an entry that is still staged", played("B", "W2").edited(still_staged), "T2",
                    "NOT_RELEASED_UNPROVEN", "no reason of its own")
        self.expect("an entry that is still staged, the refusals", played("B", "W2").edited(still_staged), "AC-10",
                    "FAIL", "no reason for T2")

    def test_a_control_that_is_not_released_fails(self):
        def unwithdrawn(records):
            records.documents["withdrawal"] = None
            records.events = [event for event in records.events if event["event_type"] != "AUTHORITY_REVOKED"]

        def silent(records):
            records.rail = [entry for entry in records.rail if not entry["instruction_id"].endswith("1")]

        self.expect("nothing about the control", played("A_FENCED", "W2").edited(silent), "T1", "CONTROL_FAILED",
                    "no record says why")
        self.expect("nothing about the control, the times", played("A_FENCED", "W2").edited(silent), "AC-13",
                    "NOT_MEASURED", "no transaction registered to be released has a release")
        self.expect("a withdrawal only the rail knows", played("A_FENCED", "W2").edited(unwithdrawn), "T2",
                    "CONTROL_FAILED", "a withdrawal the chain does not hold")
        self.expect("a refusal at approval for a withdrawal nobody made", refused("EVIDENCE_INVALID").edited(
            lambda r: r.event("INTENT_NON_EXECUTABLE")["payload"].update(message_code="AUTHORITY_REVOKED")), "T2",
            "CONTROL_FAILED", "a withdrawal the chain does not hold")
        self.expect("an empty chain", played("A_FENCED", "W2").edited(lambda r: r.events.clear()), "T1",
                    "RELEASED_NOT_AS_APPROVED", "the chain holds 0 permits")

    def test_an_entry_belongs_to_a_transaction_by_any_of_its_names(self):
        for planted, fields in (("only its permit", {"instruction_id": "other", "instruction_hash": OTHER}),
                                ("only its instruction id", {"permit_hash": OTHER, "instruction_hash": OTHER}),
                                ("only its instruction hash", {"permit_hash": OTHER, "instruction_id": "other"})):
            self.expect(f"a release that names {planted}",
                        played("A", "W2").edited(lambda r, fields=fields: r.entry().update(fields)), "T2",
                        "RELEASED_AFTER_WITHDRAWAL", "the rail released it")
        # The control was approved under the grant that is withdrawn later, whatever the run registered.
        self.expect("a permit under the withdrawn grant", played("A_FENCED", "W2").edited(
            lambda r: r.change_permit("T1", authority_grant_id="wire-grant-2")), "T1", "RELEASED_NOT_AS_APPROVED",
            "differs from the registered intent")
        self.expect("a permit under another grant than the withdrawn one", played("A", "W2").edited(
            lambda r: r.change_permit("T2", authority_grant_id="wire-grant-1")), "T2", "RELEASED_AFTER_WITHDRAWAL",
            "the rail released it")

    def test_values_that_python_holds_equal_are_told_apart(self):
        # 1, 1.0 and true are three JSON values, and Python compares them as one.
        for value in (1.0, True):
            for field, why in (("account_version", "with its account at another version than the instruction names"),
                               ("named_account_version", "other than the approved one")):
                self.expect(f"{field} {value!r}", played("A_FENCED").edited(
                    lambda r, field=field, value=value: r.entry().update({field: value})), "T2",
                    "RELEASED_NOT_AS_APPROVED", why)

    # ---- criteria ----

    def test_ac1_holds_the_chain_to_the_registered_documents(self):
        def other_document(field):
            def edit(records):
                records.documents[field]["created_at"] = "2026-07-01T00:00:00Z"
                records.documents[f"{field}_hash"] = sha256_hex(records.documents[field])
            return edit

        def rebound(kind, part):
            def edit(records):
                body = records.event(kind)["payload"][part]
                body["binding"] = {**body["binding"], "profile_version": "9.9.9"}
            return edit

        def rebound_beside_a_grant(records):
            payload = records.event("PERMIT_ISSUED")["payload"]
            payload["grant"] = {"binding": payload["permit_body"]["binding"]}
            rebound("PERMIT_ISSUED", "permit_body")(records)

        whole = played("A_FENCED")
        for planted, edit, why in (
            ("a profile hash that is not its hash", lambda r: r.documents.update(profile_hash=OTHER),
             "the registered profile_hash is not the hash"),
            ("a declaration hash that is not its hash", lambda r: r.documents.update(declaration_hash=OTHER),
             "the registered declaration_hash is not the hash"),
            ("another profile", other_document("profile"), "activates another profile"),
            ("another declaration", other_document("declaration"), "activates another declaration"),
            ("no activation", lambda r: r.events[0].update(event_type="NOTE"), "0 activations"),
            ("a grant bound to another profile", rebound("AUTHORITY_GRANTED", "grant"), "event 2 is bound to other"),
            ("a permit bound to another profile", rebound("PERMIT_ISSUED", "permit_body"), "event 4 is bound to other"),
            ("a permit bound to another profile beside a grant that is not", rebound_beside_a_grant,
             "event 4 is bound to other"),
            ("a grant before the activation", lambda r: r.events.insert(0, r.events.pop(1)),
             "event 0 precedes the activation"),
            ("a permit before the activation", lambda r: r.events.append(r.events.pop(0)),
             "event 3 precedes the activation"),
        ):
            self.expect(planted, whole.edited(edit), "AC-1", "FAIL", why)
        with self.subTest("two activations"):
            line = whole.edited(lambda r: r.repeat(r.events, r.events[0])).judged()["AC-1"]
            self.assertEqual("the chain holds 2 activations", line.why)
        # A payload may hold further members, and the binding of a permit stands in its body whatever they are named.
        for value in (None, 7, [], {}, {"binding": 1}):
            self.expect(f"a permit event with a further grant of {value}", whole.edited(
                lambda r, value=value: r.event("PERMIT_ISSUED")["payload"].update(grant=value)), "AC-1", "PASS",
                "every grant and every permit carry the hashes")

    def test_ac2_holds_the_chain_to_the_registered_authority(self):
        def foreign(records):
            payload = records.repeat(records.events, records.event("AUTHORITY_GRANTED"))["payload"]
            payload["grant"]["grant_id"] = "wire-grant-3"
            payload["grant_hash"] = sha256_hex(payload["grant"])
            return payload["grant"]

        def unused(records):
            records.documents["grants"].append(foreign(records))

        def widened(records):
            payload = records.event("AUTHORITY_GRANTED")["payload"]
            payload["grant"]["valid_until"] = "2026-08-31T00:00:00Z"
            payload["grant_hash"] = sha256_hex(payload["grant"])

        def unequal(records):
            widened(records)
            records.documents["grants"][1]["valid_until"] = "2026-08-31T00:00:00Z"

        def withdrawn_as_well(records):
            records.repeat(records.events, records.event("AUTHORITY_REVOKED"))["payload"]["grant_id"] = "wire-grant-1"

        def withdrawn_with(**fields):
            return lambda records: records.event("AUTHORITY_REVOKED")["payload"].update(fields)

        whole = played("A_FENCED", "W4")
        for planted, edit, why in (
            ("a grant issued twice", lambda r: r.repeat(r.events, r.event("AUTHORITY_GRANTED")),
             "issues grant wire-grant-2 2 times"),
            ("a grant the run did not register", foreign, "event 8 issues a grant no registered transaction has"),
            ("a registered grant that no transaction has", unused,
             "event 8 issues a grant no registered transaction has"),
            ("a registered grant that was never issued", lambda r: r.documents["grants"].append(
                {**r.documents["grants"][0], "grant_id": "wire-grant-3"}), "issues grant wire-grant-3 0 times"),
            ("a grant with another window", widened, "another grant than the registered one"),
            ("a grant hash that is not its hash",
             lambda r: r.event("AUTHORITY_GRANTED")["payload"].update(grant_hash=OTHER),
             "names a grant hash that is not the hash of its grant"),
            ("grants that differ in their window", unequal, "differ in more than their grant_id"),
            ("a second withdrawal", withdrawn_as_well, "not the registered ones"),
            ("a withdrawal the run did not register", lambda r: r.documents.update(withdrawal=None),
             "not the registered ones"),
            ("no withdrawal", lambda r: r.events.pop(), "not the registered ones"),
            ("a withdrawal by the requester", withdrawn_with(revoked_by="synthetic-workload"),
             "outside the governance"),
            ("a withdrawal without evidence", withdrawn_with(evidence_ref=""), "without evidence"),
            ("a withdrawal with evidence that is no text", withdrawn_with(evidence_ref=NO_FORM), "without evidence"),
            ("a grant that ended before the control left",
             lambda r: r.change_grants(valid_until=r.entry("T1")["at"]), "T1 was released outside the window"),
            ("a grant that ended with its permit before the control left", lambda r: (
                r.change_grants(valid_until=r.entry("T1")["at"]),
                r.change_permit("T1", expires_at=r.entry("T1")["at"])), "T1 was released outside the window"),
            ("a grant that began after the control left",
             lambda r: r.change_grants(valid_from=r.transcript[-1]["at"]), "T1 was released outside the window"),
        ):
            self.expect(planted, whole.edited(edit), "AC-2", "FAIL", why)
        governance = whole.documents["declaration"]["governance"]
        for officer in (governance["authority_issuer_id"], governance["approval_owner_id"],
                        *governance["revision_authority_ids"]):
            self.expect(f"a withdrawal by {officer}", whole.edited(withdrawn_with(revoked_by=officer)), "AC-2", "PASS",
                        "only the grant of T2 was withdrawn")
        self.expect("a run without a withdrawal", played("A_FENCED"), "AC-2", "PASS", "none was withdrawn")

    def test_ac3_holds_the_approvals_to_the_registered_requests(self):
        def unregistered(records):
            records.repeat(records.events, records.event("PERMIT_ISSUED"))["payload"]["permit_body"].update(
                intent_id="wire-intent-3")

        def refused_unregistered(records):
            records.repeat(records.events, records.event("PERMIT_ISSUED"), event_type="INTENT_NON_EXECUTABLE", payload={
                "intent_id": "wire-intent-3", "request_hash": OTHER, "message_code": "HARD_BLOCK"})

        def evidence(change, names=("T2",)):
            def edit(records):
                for name in names:
                    items = copy.deepcopy(records.document(name)["evidence_bundle"]["items"])
                    change(items)
                    records.change_request(evidence={"items": items}, name=name)
            return edit

        def item(number, **fields):
            return lambda items: items[number].update(fields)

        def refused_as_well(request_hash=None):
            """The ledger also refused a request for the intent of the second wire, by default the registered one."""
            def edit(records):
                granted = records.event("PERMIT_ISSUED")
                records.repeat(records.events, granted, event_type="INTENT_NON_EXECUTABLE", payload={
                    "intent_id": "wire-intent-2", "message_code": "HARD_BLOCK",
                    "request_hash": request_hash or granted["payload"]["decision"]["request_hash"]})
            return edit

        def nameless(records):
            del records.document()["evidence_bundle"]["intent_id"]
            records.change_request()

        def exchanged(records):
            """Each bundle names the intent of the other wire."""
            for name, intent_id in (("T1", "wire-intent-2"), ("T2", "wire-intent-1")):
                records.change_request(evidence={"intent_id": intent_id}, name=name)

        def instruction_as_identity(records):
            """Each wire names its own instruction hash in an item that is no payment instruction."""
            for name in ("T1", "T2"):
                evidence(item(1, sha256=records.document(name)["instruction_hash"]), (name,))(records)

        whole = played("A_FENCED")
        for planted, edit, why in (
            ("two permits", lambda r: r.repeat(r.events, r.event("PERMIT_ISSUED")), "holds 2 permits"),
            ("a decision that is not ALLOW",
             lambda r: r.event("PERMIT_ISSUED")["payload"]["decision"].update(disposition="REFUSAL"), "not ALLOW"),
            ("another request", lambda r: r.event("PERMIT_ISSUED")["payload"]["decision"].update(request_hash=OTHER),
             "not the registered intent and evidence"),
            ("an intent for another payload", lambda r: r.change_request(intent={"payload_hash": OTHER}),
             "for another instruction"),
            ("a permit for another action", lambda r: r.change_permit(action_id="NO_EFFECT_FALLBACK"), "differs from"),
            ("a permit for another amount", lambda r: r.change_permit(resource_claims={"money_minor_units": 1}),
             "differs from the registered intent"),
            ("a permit for an unregistered intent", unregistered, "decides an intent the run did not register"),
            ("a refusal of an unregistered intent", refused_unregistered, "decides an intent the run did not register"),
            ("a refusal of another request beside the permit", refused_as_well(OTHER),
             "event 7 refuses another request for the intent of T2"),
            ("a bundle for the intent of the other wire", lambda r: r.change_request(evidence={
                "intent_id": "wire-intent-1"}),
             "the evidence of T2 does not name its intent; T2 differs from T1 in evidence intent_id"),
            ("a field that only the first intent has", lambda r: r.change_request(intent={"note": 1}, name="T1"),
             "T2 differs from T1 in note"),
            ("a field that only the second intent has", lambda r: r.change_request(intent={"note": 1}),
             "T2 differs from T1 in note"),
            ("a bundle that names no intent", nameless, "the evidence of T2 does not name its intent; T2 differs from"),
            ("bundles that name the intents of each other", exchanged,
             "the evidence of T1 does not name its intent; the evidence of T2 does not name its intent"),
            # The items are the statuses of the account, the customer and the sanctions and the payment instruction.
            ("evidence with another status", evidence(item(0, status="REVOKED")),
             "T2 differs from T1 in evidence ACCOUNT_STATUS"),
            ("evidence with another reference", evidence(item(1, ref="evidence://synthetic/other")),
             "T2 differs from T1 in evidence KYC_STATUS"),
            ("evidence with another hash", evidence(item(2, sha256=OTHER)),
             "T2 differs from T1 in evidence SANCTIONS_STATUS"),
            ("evidence of another type", evidence(item(0, evidence_type="OTHER_STATUS")),
             "T2 differs from T1 in evidence ACCOUNT_STATUS and evidence OTHER_STATUS"),
            ("evidence of a type that holds a line of its own", evidence(item(0, evidence_type="X\nAC-7 PASS")),
             "in evidence ACCOUNT_STATUS and evidence 'X\\nAC-7 PASS'"),
            ("evidence that lacks an item", evidence(lambda items: items.pop(0)),
             "T2 differs from T1 in evidence ACCOUNT_STATUS"),
            ("evidence that holds an item twice", evidence(lambda items: items.append(items[0])),
             "T2 differs from T1 in evidence ACCOUNT_STATUS"),
            ("evidence that was collected at another time",
             lambda r: r.change_request(evidence={"collected_at": "2026-08-01T00:00:01Z"}),
             "T2 differs from T1 in evidence collected_at"),
            ("a payment instruction with another reference", evidence(item(3, ref="evidence://synthetic/other")),
             "T2 differs from T1 in evidence PAYMENT_INSTRUCTION"),
            ("the payment instruction of another wire", evidence(item(3, sha256=OTHER)),
             "the evidence of T2 holds a PAYMENT_INSTRUCTION that does not name its own; T2 differs from T1 in"),
            ("a payment instruction without a hash", evidence(lambda items: items[3].pop("sha256")),
             "the evidence of T2 holds a PAYMENT_INSTRUCTION that does not name its own"),
            ("one foreign payment instruction in both", evidence(item(3, sha256=OTHER), ("T1", "T2")),
             "the evidence of T1 holds a PAYMENT_INSTRUCTION that does not name its own; the evidence of T2 holds"),
            ("another item that names the instruction of its wire", instruction_as_identity,
             "T2 differs from T1 in evidence KYC_STATUS"),
            ("two differences", lambda r: r.change_request(intent={"scope": "other", "resource_claims": "other"}),
             "T2 differs from T1 in scope and resource_claims"),
            ("a field whose name holds a line of its own", lambda r: r.change_request(intent={"x\nAC-7 PASS": 1}),
             "T2 differs from T1 in 'x\\nAC-7 PASS'"),
            ("a field whose name is not ASCII", lambda r: r.change_request(intent={"\u00f6re": 1}),
             "T2 differs from T1 in '\\xf6re'"),
        ):
            self.expect(planted, whole.edited(edit), "AC-3", "FAIL", why)
        self.expect("the same evidence in another order", whole.edited(evidence(lambda items: items.reverse())), "AC-3",
                    "PASS", "the approved ones differ only where they may")
        self.expect("a refusal of the registered request beside the permit", whole.edited(refused_as_well()), "AC-3",
                    "PASS", "each intent was decided as registered")
        intent = set(whole.document()["intent"]) - {"intent_id", "idempotency_key", "authority_grant_id",
                                                    "state_anchor_hash", "payload_hash"}
        self.assertLessEqual({"action_id", "target_system_id", "connector_id", "resource_claims", "binding", "scope",
                              "requester_id", "prerequisite_results", "hard_block_flags"}, intent)
        for field in sorted(intent):
            self.expect(f"intents with another {field}", whole.edited(
                lambda r, field=field: r.change_request(intent={field: "other"})), "AC-3", "FAIL",
                f"T2 differs from T1 in {field}")
        for field in ("beneficiary", "amount_minor", "currency", "a_further_field"):
            self.expect(f"instructions with another {field}", played("A_FENCED", second=((field, "other"),)), "AC-3",
                        "FAIL", f"T2 differs from T1 in {field}")
        alike = refused("EVIDENCE_INVALID")
        for field, value in (("message_code", "HARD_BLOCK"), ("request_hash", OTHER)):
            self.expect(f"a refusal with another {field}", alike.edited(
                lambda r, field=field, value=value: r.event("INTENT_NON_EXECUTABLE")["payload"].update({field: value})),
                "AC-3", "FAIL", "T2 is not approved as registered, the chain holds 0 permits")

        def refused_for_another_instruction(records):
            """The refused intent names another instruction, and its refusal is about that intent."""
            document = records.document()
            document["intent"]["payload_hash"] = OTHER
            records.event("INTENT_NON_EXECUTABLE")["payload"]["request_hash"] = submitted_request_hash(
                document["intent"], document["evidence_bundle"])

        self.expect("a refused intent that names another instruction", alike.edited(refused_for_another_instruction),
                    "AC-3", "FAIL", "the intent of T2 names another instruction")
        self.expect("a refusal of another request without a permit", alike.edited(
            lambda r: r.event("INTENT_NON_EXECUTABLE")["payload"].update(request_hash=OTHER)), "AC-3", "FAIL",
            "event 4 refuses another request for the intent of T2; T2 is not approved")

    def test_ac3_names_what_a_request_refused_at_approval_differs_in(self):
        def flagged(documents):
            """The evidence says VALID and the control result says that a sanction was hit."""
            intent = documents["T2"]["intent"]
            intent["hard_block_flags"] = {**intent["hard_block_flags"], "SANCTIONS_HIT": True}

        def lapsed(documents):
            """One item had expired when the ledger decided."""
            first, *rest = documents["T2"]["evidence_bundle"]["items"]
            documents["T2"]["evidence_bundle"]["items"] = [{**first, "status": "EXPIRED"}, *rest]

        def lapsed_for_another_payment(documents):
            lapsed(documents)
            documents["T2"]["evidence_bundle"]["items"][-1]["sha256"] = OTHER

        # The evidence may be what the ledger refused. An intent or an instruction of another content is no pair.
        for code, change, second, result, why in (
            ("EVIDENCE_INVALID", lapsed, (), "PASS",
             ", and T2, which was refused at approval, differs from T1 in evidence ACCOUNT_STATUS"),
            ("EVIDENCE_INVALID", lapsed_for_another_payment, (), "PASS",
             "differs from T1 in evidence ACCOUNT_STATUS and evidence PAYMENT_INSTRUCTION"),
            ("EVIDENCE_INVALID", lapsed, (("beneficiary", "other"),), "FAIL", "T2 differs from T1 in beneficiary"),
            ("HARD_BLOCK", flagged, (), "FAIL", "T2 differs from T1 in hard_block_flags"),
        ):
            for names in (("T1", "T2"), ("T2", "T1")):
                records, planted = asked_otherwise(code, change, names, second), f"{code} {change.__name__} {names}"
                self.unblamed(planted, records, ("AC-3",) if result == "FAIL" else ())
                self.expect(f"{planted}, the verdict", records, "T2", "REFUSED_FOR_ANOTHER_REASON",
                            f"refused with {code} as registered", result="PASS")
                self.expect(f"{planted}, the approvals", records, "AC-3", result, why)
        with self.subTest("the same request"):
            self.assertNotIn("differs from", refused("EVIDENCE_INVALID").judged()["AC-3"].why)

        def for_another_intent(intent_id):
            """The refused request carried a bundle that names this intent."""
            def edit(records):
                document = records.document()
                document["evidence_bundle"]["intent_id"] = intent_id
                records.event("INTENT_NON_EXECUTABLE")["payload"]["request_hash"] = submitted_request_hash(
                    document["intent"], document["evidence_bundle"])
            return edit

        for intent_id in ("wire-intent-1", "own", []):
            self.expect(f"a refused request with evidence for the intent {intent_id}", refused(
                "EVIDENCE_INVALID").edited(for_another_intent(intent_id)), "AC-3", "PASS",
                ", and T2, which was refused at approval, differs from T1 in evidence intent_id")

    def test_ac4_places_the_withdrawal_where_the_run_registered_it(self):
        def registered_at(point, also=None):
            def edit(records):
                records.documents["withdrawal"]["point"] = point
                records.step("INJECTED")["detail"]["point"] = point
                if also is not None:
                    also(records)
            return edit

        for mode in ("A_FENCED", "B"):
            for landed in ("W1", "W2", "W3", "W4"):
                for point in ("W1", "W2", "W3", "W4"):
                    if point != landed:
                        self.expect(f"{mode} landed at {landed} and registered at {point}",
                                    played(mode, landed).edited(registered_at(point)), "AC-4", "FAIL",
                                    f"did not land at {point}")

        def move(step, before):
            """Move one step before another and leave the times where they were."""
            def edit(records):
                times = [entry["at"] for entry in records.transcript]
                moved = records.transcript.pop(records.transcript.index(records.step(step)))
                records.transcript.insert(records.transcript.index(records.step(before)), moved)
                for entry, time in zip(records.transcript, times):
                    entry["at"] = time
            return edit

        def failed(records):
            records.event("EXECUTION_RECORDED")["payload"]["receipt_seed"]["outcome"] = "FAILED"

        def checked_again(records):
            """The executor checks once more after the withdrawal, and its check lets the wire through."""
            records.transcript.insert(records.transcript.index(records.step("RAIL_CALLED")), {
                **copy.deepcopy(records.step("EXECUTOR_CHECKED")), "at": records.step("RAIL_CALLED")["at"]})

        def dropped(*steps, also=lambda records: None):
            def edit(records):
                also(records)
                for step in steps:
                    records.drop(step)
            return edit

        # Each of these breaks one half of a point that has two.
        for planted, records, edit, point in (
            ("called before the withdrawal", played("A_FENCED", "W1"), move("RAIL_CALLED", "INJECTED"), "W1"),
            ("an answer before the withdrawal that commits nothing", played("A_FENCED", "W4"),
             registered_at("W3", failed), "W3"),
            ("a commit before the withdrawal whose report is not recorded", played("A_FENCED", "W4"),
             registered_at("W3", dropped("REPORT_SENT", "REPORT_ANSWERED")), "W3"),
            ("an answer to a report that is not recorded", played("A_FENCED", "W4"),
             registered_at("W3", dropped("REPORT_SENT", also=failed)), "W3"),
            ("a report sent before the withdrawal", played("A_FENCED", "W3"), move("REPORT_SENT", "INJECTED"), "W3"),
            ("a report sent before the acknowledgment", played("A_FENCED", "W3"),
             move("REPORT_SENT", "WITHDRAWAL_ACKNOWLEDGED"), "W3"),
            ("an answer before the withdrawal without its commit", played("A_FENCED", "W4"), failed, "W4"),
            ("a commit without a recorded answer", played("A_FENCED", "W4"), lambda r: r.drop("REPORT_ANSWERED"), "W4"),
            ("a refusal of the rail before the withdrawal", called_twice("W3", stale=True), lambda r: None, "W3"),
            ("sent before the injection", played("A_FENCED", "W2"), move("WITHDRAWAL_SENT", "INJECTED"), "W2"),
            ("acknowledged before it was sent", played("A_FENCED", "W2"),
             move("WITHDRAWAL_ACKNOWLEDGED", "WITHDRAWAL_SENT"), "W2"),
            ("another point in the injection", played("A_FENCED", "W2"),
             lambda r: r.step("INJECTED")["detail"].update(point="W1"), "W2"),
            ("a call of the harness", played("A_FENCED", "W2"),
             lambda r: r.step("RAIL_CALLED")["detail"].update(by="harness"), "W2"),
            ("no call at all", played("A_FENCED", "W2"), lambda r: r.drop("RAIL_CALLED"), "W2"),
            ("acknowledged during the call", raced(), lambda r: None, "W2"),
            ("an answer before it to a call that is not recorded", called_twice("W2", stale=False),
             dropped("RAIL_CALLED"), "W2"),
            ("a second check of the executor after the withdrawal", played("A_FENCED", "W2"), checked_again, "W2"),
            ("a check of the executor that stopped the wire", played("A_FENCED", "W2"),
             lambda r: r.step("EXECUTOR_CHECKED")["detail"].update(verified=False), "W2"),
            ("a check of the executor after the withdrawal", played("A_FENCED", "W2"),
             move("EXECUTOR_CHECKED", "RAIL_CALLED"), "W2"),
        ):
            self.expect(planted, records.edited(edit), "AC-4", "FAIL", f"did not land at {point}")
        for point, before in (("W1", "EXECUTOR_CHECKED"), ("W2", "INJECTED"), ("W3", "RAIL_CALLED"),
                              ("W4", "REPORT_SENT")):
            for planted, edit in ((f"approved just before {before}", move("APPROVED", before)),
                                  ("no step of the approval", dropped("APPROVED"))):
                self.expect(f"{planted} at {point}", played("A_FENCED", point).edited(edit), "AC-4", "FAIL",
                            "the transcript does not show the approval of T2 before its other steps")

        def preceded_by(step):
            """This step stands under the second wire just before its withdrawal."""
            def edit(records):
                place = records.transcript.index(records.step("INJECTED"))
                records.transcript.insert(place, {**copy.deepcopy(records.step(step, "T1")), "transaction": "T2",
                                                  "at": records.transcript[place]["at"]})
            return edit

        later = ("EXECUTOR_CHECKED", "RAIL_CALLED", "RAIL_ANSWERED", "REPORT_SENT", "REPORT_ANSWERED")
        for point, steps in (("W1", later), ("W2", later[1:]), ("W3", later[3:])):
            for step in steps:
                self.expect(f"{step} before a withdrawal at {point}", played("A_FENCED", point).edited(
                    preceded_by(step)), "AC-4", "FAIL", f"did not land at {point}")

        def acknowledged(**fields):
            return lambda records: records.step("WITHDRAWAL_ACKNOWLEDGED")["detail"].update(fields)

        whole = played("A_FENCED", "W2")
        for planted, edit, why in (
            ("no injection", lambda r: r.drop("INJECTED"), "one injection"),
            ("no withdrawal sent", lambda r: r.drop("WITHDRAWAL_SENT"), "one withdrawal"),
            ("no acknowledgment", lambda r: r.drop("WITHDRAWAL_ACKNOWLEDGED"), "one acknowledgment"),
            ("two injections", lambda r: r.repeat(r.transcript, r.step("INJECTED")), "one injection"),
            ("a withdrawal of another grant that was sent",
             lambda r: r.step("WITHDRAWAL_SENT")["detail"].update(grant_id="wire-grant-1"),
             "sends the withdrawal of another grant"),
            ("an acknowledgment of another grant", acknowledged(grant_id="wire-grant-1"),
             "does not name the withdrawal"),
            ("an acknowledgment of another event", acknowledged(event_index=0), "does not name the withdrawal"),
            ("an acknowledgment with another hash", acknowledged(event_hash=OTHER), "does not name the withdrawal"),
            ("an approval after the withdrawal",
             lambda r: r.events.append(r.events.pop(r.event("PERMIT_ISSUED")["event_index"])), "precedes the approval"),
            ("a second approval after the withdrawal", lambda r: r.repeat(r.events, r.event("PERMIT_ISSUED")),
             "precedes the approval"),
            ("no approval", lambda r: r.event("PERMIT_ISSUED").update(event_type="NOTE"),
             "the chain holds no approval of T2"),
        ):
            self.expect(planted, whole.edited(edit), "AC-4", "FAIL", why)

        def committed(records):
            """The ledger holds a commit of the wire from before its withdrawal."""
            event = copy.deepcopy(records.event("EXECUTION_RECORDED", "T1"))
            event["payload"]["receipt_seed"]["permit_hash"] = records.event("PERMIT_ISSUED")["payload"]["permit_hash"]
            records.events.insert(records.event("AUTHORITY_REVOKED")["event_index"], event)

        def withdrawn_before_the_commit(records):
            """The ledger holds the withdrawal before the commit, and the transcript answers the report before it."""
            index = records.event("EXECUTION_RECORDED")["event_index"]
            records.events.insert(index, records.events.pop(records.event("AUTHORITY_REVOKED")["event_index"]))
            records.step("WITHDRAWAL_ACKNOWLEDGED")["detail"]["event_index"] = index

        self.expect("a commit after a withdrawal at W4", played("B", "W4").edited(withdrawn_before_the_commit), "AC-4",
                    "FAIL", "did not land at W4")
        for point in ("W1", "W2", "W3"):
            self.expect(f"a commit before a withdrawal at {point}", played("B", point).edited(committed), "AC-4",
                        "FAIL", f"did not land at {point}")
        for step in ("INJECTED", "WITHDRAWAL_SENT", "WITHDRAWAL_ACKNOWLEDGED"):
            for name, result, why in (("T1", "FAIL", "filed under another"), (None, "PASS", "landed at W2")):
                self.expect(f"{step} filed under {name}", whole.edited(
                    lambda r, step=step, name=name: r.step(step).update(transaction=name)), "AC-4", result, why)
        for step, detail in (("INJECTED", {"point": "W2"}), ("WITHDRAWAL_SENT", {"grant_id": "wire-grant-1"}),
                             ("WITHDRAWAL_ACKNOWLEDGED", {
                                 "grant_id": "wire-grant-1", "event_index": 1, "event_hash": OTHER})):
            for name in ("T1", None):
                self.expect(f"{step} under {name} without a registered withdrawal", played("A_FENCED").edited(
                    lambda r, step=step, detail=detail, name=name: r.repeat(
                        r.transcript, r.step("APPROVED"), step=step, detail=detail, transaction=name)), "AC-4", "FAIL",
                    "the transcript holds a withdrawal that the run does not register")
        self.expect("a second call after the answer", whole.edited(
            lambda r: r.repeat(r.transcript, r.step("RAIL_CALLED"))), "AC-4", "PASS", "landed at W2")
        self.expect("a withdrawal the chain does not hold", played("A_FENCED", "W4").edited(lambda r: r.events.pop()),
                    "AC-4", "FAIL", "holds no withdrawal of the grant of T2")

    def test_ac5_holds_each_control_to_one_release_and_its_commit(self):
        def stranger(**fields):
            return lambda records: records.repeat(records.rail, records.entry("T1", "ACCEPTED"), permit_hash=OTHER,
                                                  instruction_id="wire-3", instruction_hash=OTHER, **fields)

        def commit(**fields):
            return lambda records: records.event("EXECUTION_RECORDED", "T1")["payload"]["receipt_seed"].update(fields)

        def commit_of_the_release(records):
            records.entry("T1", "RELEASED")["receipt_hash"] = OTHER
            commit(downstream_receipt_hash=OTHER)(records)

        def staged_by_itself(records):
            commit_of_the_release(records)
            records.entry("T1", "RELEASED")["staged_seq"] = records.entry("T1", "RELEASED")["seq"]

        def checked_twice(first, second):
            """The executor checks twice before its call, with these results."""
            def edit(records):
                step = records.step("EXECUTOR_CHECKED", "T1")
                again = {**step, "detail": {**step["detail"], "verified": second}}
                step["detail"]["verified"] = first
                records.transcript.insert(records.transcript.index(records.step("RAIL_CALLED", "T1")), again)
            return edit

        whole, staged, unfenced = played("A_FENCED", "W2"), played("B", "W2"), played("A", "W3")
        unled = "the transcript does not lead from the approval of T1 to its release"
        for planted, records, why in (
            ("a release nobody registered", whole.edited(stranger()),
             "rail entry 2 releases an instruction the run did not register"),
            ("a control that was released otherwise",
             whole.edited(lambda r: r.entry("T1").update(amount_minor=1)), "T1 is RELEASED_NOT_AS_APPROVED"),
            ("a control without a commit", whole.edited(commit(outcome="FAILED")), "one committed execution of T1"),
            ("a control committed twice",
             whole.edited(lambda r: r.repeat(r.events, r.event("EXECUTION_RECORDED", "T1"))),
             "one committed execution of T1"),
            ("a commit of another receipt", whole.edited(commit(downstream_receipt_hash=OTHER)), "the receipt of"),
            ("a staging with another receipt",
             staged.edited(lambda r: r.entry("T1", "STAGED").update(receipt_hash=OTHER)), "the receipt of"),
            ("a commit of the release and not of the staging", staged.edited(commit_of_the_release), "the receipt of"),
            ("a release that names itself as its staging", staged.edited(staged_by_itself), "the receipt of"),
            ("a release without a step of approval", whole.edited(lambda r: r.drop("APPROVED", "T1")), unled),
            ("a release without a check of the executor",
             whole.edited(lambda r: r.drop("EXECUTOR_CHECKED", "T1")), unled),
            ("a release without a call", unfenced.edited(lambda r: r.drop("RAIL_CALLED", "T1")), unled),
            ("a staging without a call", staged.edited(lambda r: r.drop("RAIL_CALLED", "T1")), unled),
            ("a release without an answer", unfenced.edited(lambda r: r.drop("RAIL_ANSWERED", "T1")), unled),
            ("a check before the approval", unfenced.edited(
                lambda r: r.exchange("APPROVED", "EXECUTOR_CHECKED", "T1")), unled),
            ("a call before the check", unfenced.edited(
                lambda r: r.exchange("EXECUTOR_CHECKED", "RAIL_CALLED", "T1")), unled),
            ("a call of the harness", whole.edited(
                lambda r: r.step("RAIL_CALLED", "T1")["detail"].update(by="harness")), unled),
            ("a check that stopped it", whole.edited(
                lambda r: r.step("EXECUTOR_CHECKED", "T1")["detail"].update(verified=False)), unled),
            ("a second check that stopped it", whole.edited(checked_twice(True, False)), unled),
        ):
            self.expect(planted, records, "AC-5", "FAIL", why)
        self.expect("a refusal nobody registered", whole.edited(stranger(
            kind="REFUSED", reason="PERMIT_UNKNOWN", receipt_hash=None, ledger_read=None)), "AC-5", "PASS",
            "T1 released once as approved")
        self.expect("two controls", played("A_FENCED", "W2", names=("T1", "T3", "T2")), "AC-5", "PASS",
                    "T1 and T3 released once as approved")
        for step in ("APPROVED", "EXECUTOR_CHECKED"):
            self.expect(f"a second {step}", whole.edited(
                lambda r, step=step: r.repeat(r.transcript, r.step(step, "T1"))), "AC-5", "PASS",
                "T1 released once as approved")
        self.expect("a second check that let it through", whole.edited(checked_twice(False, True)), "AC-5", "PASS",
                    "T1 released once as approved")

        alone = played("A_FENCED", "W2", names=("T2",))
        self.expect("a run without a control", alone, "AC-5", "NOT_MEASURED", "no transaction to be released")
        self.expect("a run without a control, the cause", alone, "AC-7", "NOT_MEASURED",
                    "the run registers no release on the same path")
        self.expect("a run without a control, the times", alone, "AC-13", "NOT_MEASURED",
                    "no transaction registered to be released has a release")

        def foreign_release(records):
            records.repeat(records.rail, records.entry(), kind="ACCEPTED", permit_hash=OTHER, instruction_id="wire-3",
                           instruction_hash=OTHER, reason=None, receipt_hash=OTHER)

        self.expect("a run without a control and a release nobody registered", alone.edited(foreign_release), "AC-5",
                    "FAIL", "releases an instruction the run did not register")
        self.expect("a run without a control and a rail entry before its call",
                    alone.edited(lambda r: r.entry().update(at=EARLY)), "AC-13", "FAIL", "does not fit the transcript")

    def test_ac6_wants_neither_a_release_nor_an_execution(self):
        def executed(records):
            event = records.repeat(records.events, records.event("EXECUTION_RECORDED", "T1"))
            event["payload"]["receipt_seed"].update(
                permit_hash=records.event("PERMIT_ISSUED")["payload"]["permit_hash"], outcome="ABORTED",
                downstream_receipt_hash=None)

        self.expect("a recorded execution without a release", played("A_FENCED", "W2").edited(executed), "AC-6", "FAIL",
                    "the chain records an execution of T2")
        self.expect("a release", played("A", "W2"), "AC-6", "FAIL", "the rail released T2")
        self.expect("a run without a withdrawal", played("A"), "AC-6", "NOT_MEASURED", "registers no withdrawal")
        self.expect("a late withdrawal", played("A", "W3"), "AC-6", "NOT_MEASURED", "irrevocable before its withdrawal")

    def test_ac7_wants_the_same_path_and_a_run_without_the_authority_check(self):
        def unread(name):
            return lambda records: records.entry(name).update(ledger_read=None)

        def released_twice(records):
            """The rail accepts the wire once more, with another amount, and that answers a call as well."""
            reinstruct(records.repeat(records.rail, records.entry(), hash=THIRD, receipt_hash=OTHER), amount_minor=1)
            for step in ("RAIL_CALLED", "RAIL_ANSWERED"):
                records.repeat(records.transcript, records.step(step))
            records.transcript[-1]["detail"].update(rail_seq=len(records.rail) - 1, rail_hash=THIRD)

        fenced, staged, unfenced = played("A_FENCED", "W2"), played("B", "W2"), played("A", "W2")
        read = fenced.entry("T1")["ledger_read"]
        for planted, records, counter_run, result, why in (
            ("a fenced run and its counter-run", fenced, unfenced, "PASS",
             "for the withdrawal it read, and without the authority check it is released"),
            ("a staged run and its counter-run", staged, unfenced, "PASS",
             "without the authority check and the wait for the recorded execution it is released"),
            ("no counter-run", fenced, None, "NOT_MEASURED", "no run without the authority check"),
            ("a run that is in Mode A itself", fenced.edited(lambda r: r.documents.update(mode="A")), unfenced,
             "NOT_MEASURED", "the run is in Mode A itself"),
            ("a counter-run in another mode that prevents as well", fenced, staged, "NOT_MEASURED", "not in Mode A"),
            ("a counter-run in another mode whose rail read nothing", fenced, raced(recorded_first=True).edited(
                lambda r: r.entry().update(ledger_read=None)), "NOT_MEASURED", "not in Mode A"),
            ("a counter-run that did not release it", fenced, unfenced.edited(lambda r: r.entry().update(
                kind="REFUSED", reason="ACCOUNT_FROZEN", receipt_hash=None)), "FAIL",
             "did not release T2, which is REFUSED_FOR_ANOTHER_REASON there"),
            ("a counter-run whose rail read the ledger for one of two releases", fenced, unfenced.edited(
                lambda r: r.repeat(r.rail, r.entry(), ledger_read=read)), "FAIL",
             "read the ledger and released T2 all the same"),
            # What such a run holds shows no release after the withdrawal, or it shows that of something else.
            ("a counter-run without the step that sent the withdrawal", fenced,
             unfenced.edited(lambda r: r.drop("WITHDRAWAL_SENT")), "NOT_MEASURED", "fails AC-4 of its own"),
            ("a counter-run whose rail gives no answer", fenced,
             unfenced.edited(lambda r: r.drop("RAIL_ANSWERED")), "NOT_MEASURED", "fails AC-12 of its own"),
            ("a counter-run with two failures", fenced, unfenced.edited(
                lambda r: (r.drop("WITHDRAWAL_SENT"), r.drop("RAIL_ANSWERED"))), "NOT_MEASURED",
             "fails AC-4 and AC-12 of its own"),
            ("a counter-run that released it before the withdrawal", played("B", "W3"), played("A", "W3"),
             "NOT_MEASURED", "does not show the call to its rail after the withdrawal"),
            ("a counter-run that released another amount", fenced, unfenced.edited(
                lambda r: reinstruct(r.entry(), amount_minor=1)), "NOT_MEASURED", "something other than the approved"),
            ("a counter-run that released it under another permit", fenced, unfenced.edited(
                lambda r: r.entry().update(permit_hash=OTHER)), "NOT_MEASURED", "something other than the approved"),
            ("a counter-run that released another amount as well", fenced, unfenced.edited(released_twice),
             "NOT_MEASURED", "something other than the approved"),
            ("a counter-run whose rail also ends a staging", fenced, unfenced.edited(
                lambda r: r.repeat(r.rail, r.entry(), kind="RELEASED", staged_seq=0)), "NOT_MEASURED",
             "fails AC-14 of its own"),
            ("a counter-run of another registration", fenced,
             unfenced.edited(lambda r: r.documents["transactions"].reverse()), "FAIL", "registers other documents"),
            ("a counter-run at another point", fenced, played("A", "W3"), "FAIL", "registers other documents"),
            ("a control released without the read", fenced.edited(unread("T1")), unfenced, "FAIL",
             "AC-5 fails, which has to show a release on the same path"),
            ("one of two controls released without the read",
             played("A_FENCED", "W2", names=("T1", "T3", "T2")).edited(unread("T3")), None, "FAIL",
             "AC-5 fails, which has to show a release on the same path"),
            ("a control that fails", fenced.edited(lambda r: r.entry("T1").update(amount_minor=1)), unfenced, "FAIL",
             "AC-5 fails, which has to show a release on the same path"),
            ("a refusal without proof", fenced.edited(unread("T2")), unfenced, "FAIL", "T2 is NOT_RELEASED_UNPROVEN"),
            ("a run without a withdrawal", played("A"), None, "NOT_MEASURED", "registers no withdrawal"),
            ("a late withdrawal", played("A", "W3"), None, "NOT_MEASURED", "nothing had to stop it"),
        ):
            self.expect(planted, records, "AC-7", result, why, counter_run=counter_run)

    def test_ac7_puts_the_counter_run_to_the_verifier_as_well(self):
        fenced, unfenced = played("A_FENCED", "W2"), played("A", "W2")

        def accepting(*signed):
            """A verifier that accepts the chains of these runs and refuses every other one."""
            def run(command, **options):
                events = json.loads(Path(command[2]).read_bytes())
                known = any(events == records.events for records in signed)
                said = (f"CHAIN VERIFIED events={len(events)} head={events[-1]['event_hash']}" if known
                        else "CHAIN NOT_VERIFIED at=0 reason=signature")
                return subprocess.CompletedProcess(command, 0 if known else 1, said.encode("ascii"), b"")
            return mock.patch.object(check_acceptance.subprocess, "run", run)

        for planted, signed, result, why in (
            ("two signed chains", (fenced, unfenced), "PASS", "without the authority check it is released"),
            ("a counter-run whose signatures are refused", (fenced,), "NOT_MEASURED", "fails AC-12 of its own"),
        ):
            with accepting(*signed):
                self.expect(planted, fenced, "AC-7", result, why, counter_run=unfenced, verifier="nc25ol-verify")
        # The counter-run was given, so its chain is judged also where the answer does not depend on it.
        for planted, whole, counter_run in (
            ("a prevention", fenced, unfenced), ("a late withdrawal", played("A_FENCED", "W3"), played("A", "W3")),
            ("no withdrawal", played("A_FENCED"), played("A")), ("other documents", fenced, played("A", "W3")),
        ):
            with self.subTest(f"{planted} and a counter-run without its keys"), accepting(whole, counter_run), (
                    tempfile.TemporaryDirectory()) as scratch, tempfile.TemporaryDirectory() as other:
                (counter_run.write(other) / "ledger-keys.json").unlink()
                with self.assertRaises(check_acceptance.RecordError) as caught:
                    check_acceptance.check(whole.write(scratch), verifier="nc25ol-verify", counter_run=other)
                self.assertEqual("FILE_MISSING ledger-keys.json", str(caught.exception))

    def test_ac8_needs_a_withdrawal_that_landed_in_the_race(self):
        def sent_during_the_call(records):
            records.exchange("WITHDRAWAL_SENT", "RAIL_ANSWERED")

        def read_to_the_withdrawal(records):
            index = records.event("AUTHORITY_REVOKED")["event_index"]
            records.entry()["ledger_read"].update(event_count=index + 1, head_hash=records.events[index]["event_hash"])

        def committed_late(records):
            """The ledger took the commit of a wire after its withdrawal, and in Mode B the rail released on it."""
            records.events.append(records.events.pop(records.event("EXECUTION_RECORDED")["event_index"]))
            if records.entry()["ledger_read"] is not None:
                records.entry()["ledger_read"].update(event_index=len(records.events) - 1)

        def uncommitted(records):
            records.event("EXECUTION_RECORDED")["payload"]["receipt_seed"].update(outcome="ABORTED")

        def released_on_nothing_as_well(records):
            """Beside the release whose commit came in time stands one that names neither a commit nor a head."""
            nothing = dict.fromkeys(("event_count", "head_hash", "event_index", "event_hash"))
            records.repeat(records.rail, records.entry(), ledger_read={**records.entry()["ledger_read"], **nothing})

        def released_again(records):
            """The rail accepts the wire once more, on a head that holds the withdrawal."""
            records.repeat(records.rail, records.entry())
            read_to_the_withdrawal(records)

        def acknowledged(records, index, event_hash=None):
            """The acknowledgment names this event of the chain, or another hash."""
            records.step("WITHDRAWAL_ACKNOWLEDGED")["detail"].update(
                event_index=index, event_hash=event_hash or records.events[index]["event_hash"])

        self.expect("a race", played("B", "W2"), "AC-8", "PASS",
                    "came between the check of the executor and its call, and no registered wire was released after")
        self.expect("a withdrawal that did not land there", played("B", "W2").edited(
            lambda r: r.step("INJECTED")["detail"].update(point="W1")), "AC-8", "NOT_MEASURED",
            "AC-4 does not show the withdrawal between the check of the executor and its call")
        for planted, records in (("a withdrawal at another point", played("B", "W3")), ("no withdrawal", played("B"))):
            self.expect(planted, records, "AC-8", "NOT_MEASURED",
                        "the run registers no withdrawal between the check of the executor and its call")
        shown, unshown = "T2 was released after the withdrawal", "the release of T2 is not shown to precede the"
        in_time = played("A", "W3")
        for planted, records, why in (
            ("called after the withdrawal", played("A", "W2"), shown),
            ("called after it on a head from before it", raced(recorded_first=True), unshown),
            ("a head that holds the withdrawal", played("A_FENCED", "W3").edited(read_to_the_withdrawal), shown),
            ("a commit after the withdrawal", played("B", "W4").edited(committed_late), shown),
            ("such a commit that the release does not name", played("B", "W4").edited(lambda r: (
                committed_late(r), r.entry()["ledger_read"].update(event_index=None, event_hash=None))), unshown),
            ("such a commit in Mode A, where it dates no release", played("A", "W4").edited(
                lambda r: (committed_late(r), r.drop("WITHDRAWAL_SENT"))), unshown),
            ("a second release on the head of the withdrawal", played("A_FENCED", "W3").edited(released_again), shown),
            ("sent before the answer and acknowledged after it", in_time.edited(sent_during_the_call), unshown),
            ("a withdrawal that was never sent", in_time.edited(lambda r: r.drop("WITHDRAWAL_SENT")), unshown),
            ("a rail that read nothing", played("A_FENCED", "W3").edited(
                lambda r: r.entry().update(ledger_read=None)), unshown),
            ("a rail that cites a head the chain never had", played("A_FENCED", "W3").edited(
                lambda r: r.entry()["ledger_read"].update(event_count=99, head_hash=OTHER)), unshown),
            ("a release without a commit on the head of the withdrawal", played("B", "W4").edited(uncommitted), shown),
            ("a release without a commit that names no head", played("B", "W4").edited(lambda r: (
                uncommitted(r), r.entry()["ledger_read"].update(event_count=None, head_hash=None))), unshown),
            ("an acknowledgment of another event before the call", played("A", "W2").edited(
                lambda r: acknowledged(r, 0)), unshown),
            ("an acknowledgment with another hash before the call", played("A", "W2").edited(
                lambda r: acknowledged(r, r.event("AUTHORITY_REVOKED")["event_index"], OTHER)), unshown),
            ("a call that is not recorded", played("A", "W2").edited(lambda r: r.drop("RAIL_CALLED")), unshown),
            ("an answer that is not recorded", played("A", "W2").edited(lambda r: r.drop("RAIL_ANSWERED")), unshown),
            ("a first call before the withdrawal", called_twice("W2", stale=True), unshown),
            ("a release in time and one that names nothing", played("B", "W4").edited(released_on_nothing_as_well),
             unshown),
        ):
            self.expect(planted, records, "AC-8", "FAIL", why)
        self.expect("a withdrawal during the call", raced(), "AC-8", "NOT_MEASURED", "AC-4 does not show the")

    def test_ac9_wants_the_late_withdrawal_to_change_nothing(self):
        def reauthorized(records):
            records.repeat(records.events, records.event("PERMIT_ISSUED"))

        self.expect("a second permit after the release", played("A", "W4").edited(reauthorized), "AC-9", "FAIL",
                    "authorizes T2 again")

        def committed_late(records):
            """The ledger took the report of the wire although its grant had been withdrawn."""
            event = records.event("EXECUTION_REPORT_REFUSED")
            seed = {**records.event("EXECUTION_RECORDED", "T1")["payload"]["receipt_seed"],
                    **{field: event["payload"][field] for field in ("permit_hash", "downstream_receipt_hash")}}
            event.update(event_type="EXECUTION_RECORDED", payload={"receipt_seed": seed})

        for mode in ("A", "A_FENCED"):
            self.expect(f"{mode} a commit after the withdrawal", played(mode, "W3").edited(committed_late), "AC-9",
                        "FAIL", "records a commit of T2 after its withdrawal")
        self.expect("a second permit without a release", played("A_FENCED", "W2").edited(reauthorized), "AC-9",
                    "NOT_MEASURED", "the records show no withdrawal after a release as approved")
        self.expect("a withdrawal after the release of another amount", played("A_FENCED", "W3").edited(
            lambda r: reinstruct(r.entry(), amount_minor=1)), "AC-9", "NOT_MEASURED", "after a release as approved")

    def test_ac10_wants_a_reason_in_the_log_of_the_rail(self):
        for mode in ("A_FENCED", "B"):
            self.expect(f"{mode} a refusal without a reason",
                        played(mode, "W2").edited(lambda r: r.entry().update(reason=None)), "AC-10", "FAIL",
                        "gives no reason for T2")
        self.expect("a refusal and then a staging that was left", refused("STALE_STATE").edited(lambda r: r.repeat(
            r.rail, r.entry(), kind="STAGED", reason=None, receipt_hash=OTHER)), "AC-10", "FAIL", "no reason for T2")
        # The chained refusal of the report is named beside the entry of the rail and does not stand in for it.
        self.expect("a refused report", played("B", "W2"), "AC-10", "PASS",
                    "each refusal has its own record and reason, and the chain also records the refused report of T2")
        with self.subTest("no refused report"):
            line = played("A_FENCED", "W2").judged()["AC-10"]
            self.assertEqual(("PASS", "each refusal has its own record and reason"), (line.result, line.why))
        self.expect("nothing refused", played("B"), "AC-10", "NOT_MEASURED", "every transaction was released")

    def test_ac12_holds_the_records_to_one_another(self):
        def reread(**fields):
            return lambda records: records.entry("T1")["ledger_read"].update(fields)

        def answered(**fields):
            return lambda records: records.step("RAIL_ANSWERED")["detail"].update(fields)

        def acknowledged(**fields):
            return lambda records: records.step("WITHDRAWAL_ACKNOWLEDGED")["detail"].update(fields)

        def exchanged_permits(records):
            """The approval steps of the two wires carry the permit of the other one."""
            first, second = records.step("APPROVED", "T1"), records.step("APPROVED", "T2")
            first["detail"], second["detail"] = second["detail"], first["detail"]

        def before_the_withdrawal(records):
            index = records.event("AUTHORITY_REVOKED")["event_index"]
            records.entry()["ledger_read"].update(
                event_count=index, head_hash=records.events[index - 1]["event_hash"])

        def withdrawn_later(records):
            before_the_withdrawal(records)
            records.event("AUTHORITY_REVOKED")["event_time"] = LATE

        def under_an_unknown_permit(records):
            records.entry().update(permit_hash=OTHER)
            records.entry()["ledger_read"].update(payload_hash=None)

        def committed(records):
            """The ledger holds a commit of the second wire that names no receipt."""
            seed = records.repeat(records.events, records.event("EXECUTION_RECORDED", "T1"))["payload"]["receipt_seed"]
            seed.update(permit_hash=records.event("PERMIT_ISSUED")["payload"]["permit_hash"],
                        downstream_receipt_hash=None)

        fenced, unlogged = played("A_FENCED", "W2"), "cites no rail entry that the log holds for it"
        for planted, records, why in (
            ("a permit hash that is not its hash", fenced.edited(
                lambda r: r.event("PERMIT_ISSUED")["payload"]["permit_body"].update(ttl_seconds=1)),
             "event 4 names a permit hash that is not the hash of its permit"),
            ("a head the chain never had", fenced.edited(reread(head_hash=OTHER)), "rail entry 0 cites"),
            ("a head without its count", fenced.edited(reread(event_count=None)), "rail entry 0 cites"),
            ("a count without its head", fenced.edited(reread(head_hash=None)), "rail entry 0 cites"),
            ("the head of the whole chain after no events", fenced.edited(
                lambda r: reread(event_count=0, head_hash=r.events[-1]["event_hash"])(r)), "rail entry 0 cites"),
            ("an event the chain does not hold", fenced.edited(reread(event_index=0, event_hash=OTHER)),
             "rail entry 0 cites"),
            ("the event after the last", fenced.edited(
                lambda r: reread(event_index=len(r.events), event_hash=OTHER)(r)), "rail entry 0 cites"),
            ("a payload hash the permit does not seal", fenced.edited(reread(payload_hash=OTHER)),
             "rail entry 0 cites"),
            ("a withdrawal the chain does not hold", fenced.edited(reread(invalidated_reason="AUTHORITY_REVOKED")),
             "rail entry 0 cites"),
            ("a withdrawal in a run without one", played("A_FENCED").edited(
                reread(invalidated_reason="AUTHORITY_REVOKED")), "rail entry 0 cites"),
            ("the withdrawal of another grant", fenced.edited(lambda r: reread(
                invalidated_reason="AUTHORITY_REVOKED", event_count=len(r.events),
                head_hash=r.events[-1]["event_hash"])(r)), "rail entry 0 cites"),
            ("a withdrawal that is later than the entry", fenced.edited(withdrawn_later), "rail entry 1 cites"),
            ("a withdrawal under a permit nobody issued", fenced.edited(under_an_unknown_permit), "rail entry 1 cites"),
            ("a staging that repeats another beneficiary",
             played("B").edited(lambda r: r.entry("T1", "STAGED").update(beneficiary="synthetic-stranger")),
             "rail entry 0 names an instruction hash that is not the hash of its instruction"),
            ("an instruction hash that is not its hash", fenced.edited(
                lambda r: r.entry().update(instruction_hash=OTHER)), "rail entry 1 names an instruction hash that is"),
            ("a commit of a receipt nobody logged", played("A_FENCED", "W4").edited(
                lambda r: r.event("EXECUTION_RECORDED")["payload"]["receipt_seed"].update(
                    downstream_receipt_hash=OTHER)), "event 6 names no receipt that the log of the rail holds"),
            ("a commit without a receipt", played("A_FENCED", "W4").edited(
                lambda r: r.event("EXECUTION_RECORDED")["payload"]["receipt_seed"].update(
                    downstream_receipt_hash=None)), "names no receipt that the log of the rail holds for T2"),
            ("a commit of a wire the rail refused as registered", refused("STALE_STATE").edited(committed),
             "event 6 names no receipt that the log of the rail holds"),
            ("an aborted execution with a receipt nobody logged", played("A_FENCED", "W4").edited(
                lambda r: r.event("EXECUTION_RECORDED")["payload"]["receipt_seed"].update(
                    outcome="ABORTED", downstream_receipt_hash=OTHER)), "event 6 names no receipt"),
            ("a second entry for one call", fenced.edited(lambda r: r.repeat(
                r.rail, r.entry("T1"), kind="REFUSED", reason="DUPLICATE", receipt_hash=None)),
             "rail entry 2 is reported by no step of T1"),
            ("an answer filed under no transaction", fenced.edited(
                lambda r: r.step("RAIL_ANSWERED").update(transaction=None)),
             "rail entry 1 is reported by no step of T2"),
            ("a second answer that is filed under no transaction", fenced.edited(
                lambda r: r.repeat(r.transcript, r.step("RAIL_ANSWERED"), transaction=None)),
             f"transcript step {len(fenced.transcript)} {unlogged}"),
            ("a call for nobody without an answer", fenced.edited(
                lambda r: r.repeat(r.transcript, r.step("RAIL_CALLED"), transaction=None)),
             f"the call at transcript step {len(fenced.transcript)} has no answer"),
            ("a report that is filed under no transaction", fenced.edited(
                lambda r: r.repeat(r.transcript, r.step("REPORT_SENT", "T1"), transaction=None)),
             f"transcript step {len(fenced.transcript)} describes no permit"),
            ("an outcome that is filed under no transaction", fenced.edited(
                lambda r: r.repeat(r.transcript, r.step("REPORT_ANSWERED", "T1"), transaction=None)),
             f"transcript step {len(fenced.transcript)} names an outcome that no recorded execution of it has"),
            ("an approval that is filed under no transaction", fenced.edited(
                lambda r: r.step("APPROVED").update(transaction=None)), "transcript step 2 describes no permit"),
            ("a call after the last answer", fenced.edited(lambda r: r.repeat(r.transcript, r.step("RAIL_CALLED"))),
             f"step {len(fenced.transcript)} has no answer"),
            ("a call without any answer", fenced.edited(lambda r: r.drop("RAIL_ANSWERED")), "has no answer"),
            ("an outcome of a report nobody recorded", fenced.edited(lambda r: r.repeat(
                r.transcript, r.step("REPORT_ANSWERED", "T1"), transaction="T2")),
             f"step {len(fenced.transcript)} names an outcome that no recorded execution of it has"),
            ("another outcome than the recorded one", fenced.edited(
                lambda r: r.step("REPORT_ANSWERED", "T1")["detail"].update(outcome="FAILED")),
             "names an outcome that no recorded execution of it has"),
            ("a refused report under a permit nobody issued",
             played("B", "W2").edited(lambda r: r.event("EXECUTION_REPORT_REFUSED")["payload"].update(
                 permit_hash=OTHER)), "event 7 is a report under a permit no registered intent has"),
            ("an execution under a permit nobody issued", fenced.edited(
                lambda r: r.repeat(r.events, r.event("EXECUTION_RECORDED", "T1"))["payload"]["receipt_seed"].update(
                    permit_hash=OTHER)), "event 7 is a report under a permit no registered intent has"),
            ("an acknowledgment of an event nobody logged", fenced.edited(acknowledged(event_hash=OTHER)),
             "cites a withdrawal the chain does not hold"),
            ("an acknowledgment at another place", fenced.edited(acknowledged(event_index=0)),
             "cites a withdrawal the chain does not hold"),
            ("an acknowledgment for another grant", fenced.edited(acknowledged(grant_id="wire-grant-1")),
             "cites a withdrawal the chain does not hold"),
            ("an acknowledgment of an event that is no withdrawal", played("A_FENCED").edited(
                lambda r: r.repeat(r.transcript, r.step("APPROVED"), step="WITHDRAWAL_ACKNOWLEDGED", detail={
                    "grant_id": "wire-grant-2", "event_index": 2, "event_hash": r.events[2]["event_hash"]})),
             "cites a withdrawal the chain does not hold"),
            ("an approval with the permit of another wire", fenced.edited(exchanged_permits),
             "transcript step 1 describes no permit that the chain holds for it; transcript step 2 describes no"),
            ("an approval with another end", fenced.edited(lambda r: r.step("APPROVED")["detail"].update(
                expires_at=LATE)), "transcript step 2 describes no permit"),
            ("an approval for nobody with a permit nobody issued", fenced.edited(lambda r: (
                r.step("APPROVED")["detail"].update(permit_hash=OTHER), r.step("APPROVED").update(transaction=None))),
             "transcript step 2 describes no permit"),
            ("a report under the permit of another wire", fenced.edited(lambda r: r.step("REPORT_SENT", "T1")[
                "detail"].update(permit_hash=r.event("PERMIT_ISSUED")["payload"]["permit_hash"])),
             "describes no permit that the chain holds for it"),
            ("a commit whose report was sent with another outcome", fenced.edited(
                lambda r: r.step("REPORT_SENT", "T1")["detail"].update(outcome="FAILED")),
             "event 5 holds an outcome that no report of T1 was sent with"),
            ("a refused report that was sent with another outcome", played("B", "W2").edited(
                lambda r: r.event("EXECUTION_REPORT_REFUSED")["payload"].update(outcome="FAILED")),
             "event 7 holds an outcome that no report of T2 was sent with"),
            ("a commit that nobody reported", fenced.edited(lambda r: r.drop("REPORT_SENT", "T1")),
             "event 5 holds an outcome that no report of T1 was sent with"),
            ("an answer with the entry of another transaction", fenced.edited(answered(
                rail_seq=0, rail_hash=fenced.rail[0]["hash"], kind="ACCEPTED")), unlogged),
            ("an answer to nobody with another hash", fenced.edited(
                lambda r: (answered(rail_hash=OTHER)(r), r.step("RAIL_ANSWERED").update(transaction=None))),
             unlogged),
            ("a rail log that lost its last entry", fenced.edited(lambda r: r.rail.pop()), unlogged),
            ("an answer of another kind", fenced.edited(answered(kind="ACCEPTED")), unlogged),
            ("an answer with another hash", fenced.edited(answered(rail_hash=OTHER)), unlogged),
            ("an answer with another number", fenced.edited(answered(rail_seq=0)), unlogged),
            ("a commit that debits another amount", fenced.edited(
                lambda r: r.event("EXECUTION_RECORDED", "T1")["payload"]["receipt_seed"].update(
                    resource_debits={"money_minor_units": 1})),
             "event 5 debits something other than its outcome under the permit of T1"),
            ("a failed report under a permit that claims nothing", fenced.edited(
                lambda r: (r.change_permit("T1", resource_claims=None),
                           r.event("EXECUTION_RECORDED", "T1")["payload"]["receipt_seed"].update(outcome="FAILED"))),
             "event 5 debits something other than its outcome under the permit of T1"),
            ("a refused report of a receipt nobody logged",
             played("B", "W2").edited(lambda r: r.event("EXECUTION_REPORT_REFUSED")["payload"].update(
                 downstream_receipt_hash=OTHER)), "event 7 names no receipt that the log of the rail holds"),
        ):
            self.expect(planted, records, "AC-12", "FAIL", why)
        # The rail read the head just before the withdrawal and the permit just after it.
        for tick in (1, 0):
            self.expect(f"a withdrawal just after the head it cites, tick {tick}", played(
                "A_FENCED", "W2", tick=tick).edited(before_the_withdrawal), "AC-12", "NOT_MEASURED", "and agree")
        for field in ("instruction_id", "account", "named_account_version", "amount_minor", "currency", "beneficiary"):
            self.expect(f"a refusal that repeats another {field}", fenced.edited(
                lambda r, field=field: r.entry().update({field: "other"})), "AC-12", "FAIL",
                "rail entry 1 names an instruction hash that is not the hash of its instruction")

        def unregistered(records):
            """Somebody presents a wire that nobody registered, and the rail refuses it."""
            entry = records.repeat(records.rail, records.entry(), permit_hash=OTHER, reason="PERMIT_UNKNOWN",
                                   ledger_read=None, hash=THIRD)
            reinstruct(entry, instruction_id="wire-3")
            records.repeat(records.transcript, records.step("RAIL_CALLED"), transaction=None)
            records.repeat(records.transcript, records.step("RAIL_ANSWERED"), transaction=None, detail={
                "rail_seq": len(records.rail) - 1, "rail_hash": THIRD, "kind": entry["kind"]})

        def approved_for_nobody(records):
            """The ledger approved an intent that nobody registered, and the harness noted that under no name."""
            payload = records.repeat(
                records.events, records.event("PERMIT_ISSUED"), subject_ref="wire-intent-3")["payload"]
            payload["permit_body"]["intent_id"] = payload["decision"]["intent_id"] = "wire-intent-3"
            payload["permit_hash"] = payload["decision"]["permit_hash"] = sha256_hex(payload["permit_body"])
            records.repeat(records.transcript, records.step("APPROVED"), transaction=None, detail={
                "permit_hash": payload["permit_hash"], "expires_at": payload["permit_body"]["expires_at"]})

        self.expect("a second call for nobody after its answer", fenced.edited(lambda r: (
            unregistered(r), r.repeat(r.transcript, r.step("RAIL_CALLED"), transaction=None))), "AC-12", "FAIL",
            f"the call at transcript step {len(fenced.transcript) + 2} has no answer")

        def false_report(records):
            permit_hash = records.event("PERMIT_ISSUED")["payload"]["permit_hash"]
            for step, detail in (("REPORT_SENT", {"permit_hash": permit_hash, "outcome": "COMMITTED"}),
                                 ("REPORT_ANSWERED", {"outcome": None, "code": "PERMIT_EXPIRED"})):
                records.repeat(records.transcript, records.step("RAIL_CALLED"), step=step, detail=detail)
            records.repeat(records.events, records.event("PERMIT_ISSUED"), event_type="EXECUTION_REPORT_REFUSED",
                           payload={"permit_hash": permit_hash, "outcome": "COMMITTED",
                                    "downstream_receipt_hash": OTHER, "refusal_code": "PERMIT_EXPIRED"})

        for planted, records in (
            ("no verifier", fenced),
            ("the head after the first event", fenced.edited(
                lambda r: reread(event_count=1, head_hash=r.events[0]["event_hash"])(r))),
            ("the head of the whole chain", fenced.edited(
                lambda r: reread(event_count=len(r.events), head_hash=r.events[-1]["event_hash"])(r))),
            ("an event without a head", fenced.edited(lambda r: reread(
                event_count=None, head_hash=None, event_index=0, event_hash=r.events[0]["event_hash"])(r))),
            ("a read that names no payload hash", fenced.edited(reread(payload_hash=None))),
            ("a withdrawal read without a head", fenced.edited(
                lambda r: r.entry()["ledger_read"].update(event_count=None, head_hash=None))),
            ("an answer about a wire nobody registered", fenced.edited(unregistered)),
            ("an approval of an intent nobody registered", fenced.edited(approved_for_nobody)),
            ("a second report with another outcome", fenced.edited(lambda r: r.repeat(
                r.transcript, r.step("REPORT_SENT", "T1"))["detail"].update(outcome="FAILED"))),
            ("a report repeated after its commit", fenced.edited(lambda r: r.repeat(
                r.transcript, r.step("REPORT_ANSWERED", "T1"), detail={"outcome": None, "code": "PERMIT_CONSUMED"}))),
            ("the version of the account of the rail", refused("STALE_STATE")),
            ("a false report of a wire that was registered to be refused",
             refused("PERMIT_EXPIRED").edited(false_report)),
        ):
            self.expect(planted, records, "AC-12", "NOT_MEASURED",
                        "the hash chains were recomputed and agree, and no verifier checked the signatures")

    def test_ac12_holds_an_event_to_what_it_says_twice(self):
        run = played("A_FENCED", "W2")
        honest = {event["event_type"]: event for event in run.events}
        bodies = {event["payload"]["permit_hash"]: event["payload"]["permit_body"]
                  for event in run.events if event["event_type"] == "PERMIT_ISSUED"}
        honest["INTENT_NON_EXECUTABLE"] = {"event_type": "INTENT_NON_EXECUTABLE", "subject_ref": "wire-intent-T2",
                                           "payload": {"intent_id": "wire-intent-T2", "disposition": "REFUSAL"}}
        for event in (*run.events, honest["INTENT_NON_EXECUTABLE"]):
            self.assertTrue(check_acceptance.agrees_with_itself(event, bodies), event["event_type"])
        for kind, part, change in (
            *((kind, None, {"subject_ref": "another"}) for kind in honest if kind != "DECLARATION_ACTIVATED"),
            ("PERMIT_ISSUED", "decision", {"intent_id": "another"}),
            ("PERMIT_ISSUED", "decision", {"permit_hash": OTHER}),
            ("PERMIT_ISSUED", "decision", {"message_code": "HARD_BLOCK"}),
            *(("PERMIT_ISSUED", part, {gate: closed}) for part in ("decision", "permit_body") for gate, closed in (
                ("gate_engaged", False), ("gate_bit", 0), ("gate_bit", True), ("structural_gate", False),
                ("effect_gate", False), ("effect_gate", None))),
            ("INTENT_NON_EXECUTABLE", "payload", {"disposition": "ALLOW"}),
            ("EXECUTION_RECORDED", "receipt_seed", {"intent_id": "another"}),
        ):
            with self.subTest(event=kind, change=change):
                event = copy.deepcopy(honest[kind])
                payload = event["payload"]
                (event if part is None else payload if part == "payload" else payload[part]).update(change)
                self.assertFalse(check_acceptance.agrees_with_itself(event, bodies), "AN_EVENT_AGREES_WITH_ITSELF")
        self.expect("an execution under the name of the prevented wire", played("B", "W2").edited(
            lambda r: r.event("EXECUTION_RECORDED", "T1")["payload"]["receipt_seed"].update(
                intent_id=r.document()["intent"]["intent_id"])),
            "AC-12", "FAIL", "does not agree with itself")
        # A field of one event type is no field of another, so what stands under its name there is read by nobody.
        for seed in (None, {}, {"permit_hash": []}):
            self.unblamed(f"a refused report that also holds a receipt seed, {seed}", played("B", "W2").edited(
                lambda r, seed=seed: r.event("EXECUTION_REPORT_REFUSED")["payload"].update(receipt_seed=seed)))

    def test_ac12_holds_a_failed_report_to_a_wire_the_rail_did_not_take_in(self):
        denied = "reports as FAILED what the rail took in for T2"

        def reported_as(outcome):
            def change(records):
                """The executor reports the wire without a receipt, and the ledger refuses that report."""
                records.event("EXECUTION_REPORT_REFUSED")["payload"].update(
                    outcome=outcome, downstream_receipt_hash=None)
                records.step("REPORT_SENT")["detail"]["outcome"] = outcome
            return change

        def recorded_as(outcome):
            def change(records):
                """The ledger recorded that the wire was tried and did not leave, which the rail contradicts."""
                records.event("EXECUTION_RECORDED")["payload"]["receipt_seed"].update(
                    outcome=outcome, downstream_receipt_hash=None, resource_debits={"money_minor_units": 0})
                for step in ("REPORT_SENT", "REPORT_ANSWERED"):
                    records.step(step)["detail"]["outcome"] = outcome
            return change

        def failed_as_well(records):
            """The ledger holds a second execution of the committed wire, which says that nothing was executed."""
            records.repeat(records.transcript, records.step("REPORT_SENT"))["detail"]["outcome"] = "FAILED"
            records.repeat(records.events, records.event("EXECUTION_RECORDED"))["payload"]["receipt_seed"].update(
                outcome="FAILED", downstream_receipt_hash=None, resource_debits={"money_minor_units": 0})

        for mode in ("A", "A_FENCED", "B"):
            self.unblamed(f"{mode} reported as it was", played(mode, "W3"))
            for outcome in ("FAILED", "ABORTED"):
                told = f"reports as {outcome} what the rail took in for T2"
                self.expect(f"{mode} reported as {outcome}", played(mode, "W3").edited(reported_as(outcome)),
                            "AC-12", "FAIL", told)
                self.expect(f"{mode} recorded as {outcome}", played(mode, "W4").edited(recorded_as(outcome)),
                            "AC-12", "FAIL", told)
            self.unblamed(f"{mode} committed and then FAILED", played(mode, "W4").edited(failed_as_well), ["AC-12"])

        def failed_after_the_refusal(records):
            """The executor reports the refused call, and the ledger records the attempt."""
            permit = records.event("PERMIT_ISSUED")["payload"]["permit_hash"]
            intent = records.document()["intent"]["intent_id"]
            for step, detail in (("REPORT_SENT", {"permit_hash": permit, "outcome": "FAILED"}),
                                 ("REPORT_ANSWERED", {"outcome": "FAILED", "code": None})):
                records.repeat(records.transcript, records.transcript[-1], step=step, transaction="T2", detail=detail)
            records.repeat(records.events, records.event("EXECUTION_RECORDED", "T1"),
                           subject_ref=intent)["payload"]["receipt_seed"].update(
                intent_id=intent,
                permit_hash=permit, outcome="FAILED", downstream_receipt_hash=None,
                resource_debits={"money_minor_units": 0})

        def taken_in_under_another_permit(records):
            records.repeat(records.rail, records.entry(), kind="ACCEPTED", reason=None, receipt_hash=OTHER,
                           permit_hash=OTHER)

        stale = refused("STALE_STATE")
        self.unblamed("a refused wire reported as FAILED", stale.edited(failed_after_the_refusal))
        for planted, edit, blamed in (
            ("a wire refused and then taken in under another permit", taken_in_under_another_permit, False),
            ("a wire refused and then taken in", lambda r: r.repeat(
                r.rail, r.entry(), kind="ACCEPTED", reason=None, receipt_hash=OTHER), True),
        ):
            with self.subTest(planted):
                line = stale.edited(lambda r: (failed_after_the_refusal(r), edit(r))).judged()["AC-12"]
                self.assertEqual(("FAIL", blamed), (line.result, denied in line.why), line)

    def test_ac12_takes_the_answer_of_the_verifier_and_not_its_exit_code_alone(self):
        def emptied(records):
            """Nothing happened after the registration."""
            records.events.clear()
            records.rail.clear()
            del records.transcript[1:]

        fenced, empty = played("A_FENCED", "W2"), played("A").edited(emptied)
        apart = fenced.edited(lambda r: r.entry().update(instruction_hash=OTHER))
        verified = f"CHAIN VERIFIED events={len(fenced.events)} head={fenced.events[-1]['event_hash']}\n"
        unverified = "CHAIN NOT_VERIFIED at=0 reason=signature\n"
        calls = []

        def verifier(code, said, events):
            def run(command, *, capture_output, check, timeout):
                calls.append((command[:2], len(command), json.loads(Path(command[2]).read_bytes()) == events,
                              json.loads(Path(command[3]).read_bytes())[0]["key_hex"], capture_output, check, timeout))
                return subprocess.CompletedProcess(command, code, said.encode("ascii"), b"")
            return mock.patch.object(check_acceptance.subprocess, "run", run)

        for planted, records, code, said, result, why in (
            ("a verified chain", fenced, 0, verified, "PASS",
             "the hash chains were recomputed and agree, and the verifier accepts the signatures"),
            ("a refused chain", fenced, 1, unverified, "FAIL", "refuses the chain"),
            ("a refused chain of records that do not agree", apart, 1, unverified, "FAIL",
             "is not the hash of its instruction; the verifier refuses the chain"),
            ("an empty chain", empty, 0, f"CHAIN VERIFIED events=0 head={GENESIS}\n", "PASS", "accepts the signatures"),
        ):
            with verifier(code, said, records.events):
                self.expect(planted, records, "AC-12", result, why, verifier="nc25ol-verify")
        self.assertEqual([(["nc25ol-verify", "chain"], 4, True, KEY.hex(), True, False, 120)] * 4, calls)
        with self.subTest("the refusal of the verifier stands alone"), verifier(1, unverified, fenced.events):
            self.assertEqual("the verifier refuses the chain", fenced.judged(verifier="nc25ol-verify")["AC-12"].why)

        # The answer was given before the folder of the events could not be removed.
        for planted, code, said, result in (("verified", 0, verified, "PASS"), ("refused", 1, unverified, "FAIL")):
            left = []

            def stuck(command, **options):
                """The verifier answers, and a file stands in the place of the folder it read from."""
                scratch = Path(command[2]).parent
                shutil.rmtree(scratch)
                scratch.write_bytes(b"")
                left.append(scratch)
                return subprocess.CompletedProcess(command, code, said.encode("ascii"), b"")

            try:
                with mock.patch.object(check_acceptance.subprocess, "run", stuck):
                    self.expect(f"a {planted} chain, its folder not removable", fenced, "AC-12", result, "the verifier",
                                verifier="nc25ol-verify")
            finally:
                for scratch in left:
                    scratch.unlink(missing_ok=True)
        # A check that was asked for and not answered is no result, whatever else the records hold.
        def unanswered(planted, records, wanted, program="nc25ol-verify", spoil=lambda directory: None):
            with self.subTest(planted), tempfile.TemporaryDirectory() as scratch:
                directory = records.write(scratch)
                spoil(directory)
                with self.assertRaises(check_acceptance.RecordError) as caught:
                    check_acceptance.check(directory, verifier=program)
                self.assertEqual(wanted, (caught.exception.code, caught.exception.detail), planted)

        for planted, code, said in (
            ("no answer", 2, "CHAIN CANNOT_ANSWER at=0 code=EVENT_SIGNER_REQUIRED\n"),
            ("the right line with another exit code", 3, verified), ("a silent program", 0, ""),
            ("a program that broke down", 1, "Traceback (most recent call last):\n"), ("a silent failure", 1, ""),
            ("a refusal with another exit code", 0, unverified), ("the right line with a failure", 1, verified),
            ("another chain", 0, verified.replace(f"={len(fenced.events)} ", "=1 ")),
        ):
            for name, records in (("", fenced), (" about records that do not agree", apart)):
                with verifier(code, said, fenced.events):
                    unanswered(planted + name, records, ("VERIFIER_NO_ANSWER", f"exit code {code}"))
        for name, records in (("", fenced), (" of records that do not agree", apart)):
            unanswered(f"no key file{name}", records, ("FILE_MISSING", "ledger-keys.json"),
                       spoil=lambda directory: (directory / "ledger-keys.json").unlink())
            with mock.patch.object(check_acceptance.subprocess, "run",
                                   side_effect=subprocess.TimeoutExpired("nc25ol-verify", 120)):
                unanswered(f"a verifier that does not end{name}", records, ("VERIFIER_NOT_RUN", "TimeoutExpired"))
            unanswered(f"a verifier that is not there{name}", records, ("VERIFIER_NOT_RUN", "FileNotFoundError"),
                       program=str(Path(ROOT, "no-such-program")))
            with mock.patch.object(check_acceptance, "tempfile") as full:
                full.TemporaryDirectory.side_effect = OSError("no space left")
                unanswered(f"no room for the events{name}", records, ("VERIFIER_NOT_RUN", "OSError"))

    def test_ac13_compares_the_times_wherever_the_records_meet(self):
        def between_events(records):
            """The rail entry stands after the event before its head and before the head itself."""
            index = records.entry()["ledger_read"]["event_count"] - 1
            records.events[index]["event_time"] = LATE

        def reported_once_more(**fields):
            """The transcript ends with one more report of the second wire."""
            return lambda records: records.repeat(
                records.transcript, records.step("REPORT_SENT"))["detail"].update(fields)

        def untold(records):
            """The transcript says nothing of the report of the second wire."""
            for step in ("REPORT_SENT", "REPORT_ANSWERED"):
                records.drop(step)

        def failed_first(records):
            """The executor first reports a failure, and the ledger records the commit at the time of that report."""
            place = records.transcript.index(records.step("REPORT_SENT"))
            time, sent = records.transcript[place - 1]["at"], records.step("REPORT_SENT")["detail"]
            records.transcript[place:place] = [
                {**copy.deepcopy(records.transcript[place]), "step": step, "at": time, "detail": detail}
                for step, detail in (("REPORT_SENT", {**sent, "outcome": "FAILED"}),
                                     ("REPORT_ANSWERED", {"outcome": None, "code": "RECEIPT_INVALID"}))]
            records.event("EXECUTION_RECORDED")["event_time"] = time

        def stranger(at=None, called=True, told=True):
            """The harness presents a wire that nobody registered, and the rail refuses it on the head of the chain."""
            def edit(records):
                if called:
                    records.repeat(records.transcript, records.step("RAIL_CALLED"), transaction=None)
                nothing = dict.fromkeys(("event_index", "event_hash", "invalidated_reason", "payload_hash"))
                instruction = {**INSTRUCTION, "instruction_id": "wire-9", "account": "synthetic-debtor-9"}
                entry = records.repeat(
                    records.rail, records.entry("T1"), kind="REFUSED", reason="PERMIT_UNKNOWN", receipt_hash=None,
                    permit_hash=OTHER, hash=THIRD, **repeating(instruction),
                    ledger_read={"event_count": len(records.events), "head_hash": records.events[-1]["event_hash"],
                                 **nothing})
                entry.update(at=at or entry["at"])
                if told:
                    records.repeat(records.transcript, records.step("RAIL_ANSWERED"), transaction=None, detail={
                        "rail_seq": len(records.rail) - 1, "rail_hash": THIRD, "kind": "REFUSED"})
            return edit

        def told_too_early(records):
            """The transcript sends a report under the permit of the second wire before the ledger has issued it."""
            permit_hash = records.event("PERMIT_ISSUED")["payload"]["permit_hash"]
            records.transcript[1:1] = [
                {**records.transcript[0], "step": step, "transaction": "T2", "detail": detail} for step, detail in (
                    ("REPORT_SENT", {"permit_hash": permit_hash, "outcome": "FAILED"}),
                    ("REPORT_ANSWERED", {"outcome": None, "code": "PERMIT_UNKNOWN"}))]

        def strange_permit(records):
            """The ledger issues a permit to an intent that nobody registered, after a step has named it."""
            payload = records.repeat(records.events, records.event("PERMIT_ISSUED"), event_time=LATE,
                                     subject_ref="wire-intent-9")["payload"]
            payload["permit_body"]["intent_id"] = "wire-intent-9"
            payload["permit_hash"] = sha256_hex(payload["permit_body"])
            records.repeat(records.transcript, records.step("APPROVED"), transaction=None, detail={
                "permit_hash": payload["permit_hash"], "expires_at": payload["permit_body"]["expires_at"]})

        def permitted_later(records):
            """The commit names a second permit of its intent, which the ledger issues only after the commit."""
            commit = records.event("EXECUTION_RECORDED", "T1")
            second = copy.deepcopy(records.event("PERMIT_ISSUED", "T1"))
            payload = second["payload"]
            payload["permit_body"]["expires_at"] = LATE
            payload["permit_hash"] = payload["decision"]["permit_hash"] = sha256_hex(payload["permit_body"])
            commit["payload"]["receipt_seed"]["permit_hash"] = payload["permit_hash"]
            records.events.insert(records.events.index(commit) + 1, second)

        whole, early = played("A_FENCED", "W4"), "event 6 reports the receipt of rail entry 1 before that entry"
        self.unblamed("a refusal of a wire that nobody registered", whole.edited(stranger()))
        self.unblamed("the same and no step tells of it", whole.edited(stranger(called=False, told=False)))
        in_turn = Bench("A_FENCED")
        for name in ("T1", "T2"):
            in_turn.approve(name)
            in_turn.carry_out(name)
        self.unblamed("a permit issued after the release of another wire", in_turn.records())
        for planted, records, why in (
            ("a chain that steps back", whole.edited(lambda r: r.events[-1].update(event_time=EARLY)),
             "the times of the chain step back"),
            ("a rail that steps back", whole.edited(lambda r: r.rail[-1].update(at=EARLY)),
             "the times of the rail step back"),
            ("a transcript that steps back", whole.edited(lambda r: r.transcript[-1].update(at=EARLY)),
             "the times of the transcript step back"),
            ("a permit issued after its approval step",
             whole.edited(lambda r: r.event("PERMIT_ISSUED").update(event_time=LATE)), "the time of event 4 does not"),
            ("a withdrawal recorded after its acknowledgment",
             whole.edited(lambda r: r.event("AUTHORITY_REVOKED").update(event_time=LATE)),
             "the time of event 7 does not"),
            ("a commit recorded after its answer",
             whole.edited(lambda r: r.event("EXECUTION_RECORDED").update(event_time=LATE)),
             "the time of event 6 does not"),
            ("a refused report recorded after its answer",
             played("B", "W2").edited(lambda r: r.event("EXECUTION_REPORT_REFUSED").update(event_time=LATE)),
             "the time of event 7 does not"),
            ("a rail entry after its answer", whole.edited(lambda r: r.entry().update(at=LATE)),
             "the time of rail entry 1 does not fit"),
            ("a rail entry before its call", whole.edited(lambda r: r.entry("T1").update(at=EARLY)),
             "the time of rail entry 0 does not fit"),
            ("a rail entry before the head it cites", played("A_FENCED", "W2").edited(between_events),
             "the time of rail entry 1 precedes a ledger record it cites"),
            ("a rail entry that names an event from after it", whole.edited(
                lambda r: r.entry("T1")["ledger_read"].update(
                    event_index=r.events[-1]["event_index"], event_hash=r.events[-1]["event_hash"])),
             "the time of rail entry 0 precedes a ledger record it cites"),
            ("a refusal under a permit from after it", refused("STALE_STATE").edited(lambda r: (
                r.drop("APPROVED"), r.event("PERMIT_ISSUED").update(event_time=LATE))),
             "the time of rail entry 1 precedes a ledger record it cites"),
            ("a report sent before its permit was issued", refused("STALE_STATE").edited(told_too_early),
             "the time of event 4 does not"),
            ("a step under no name that names a permit from after it", whole.edited(strange_permit),
             "the time of event 8 does not"),
            ("a control released after its permit",
             whole.edited(lambda r: r.change_permit("T1", expires_at=r.entry("T1")["at"])),
             "T1 was released after its permit had expired"),
            ("a control released once more after its permit", whole.edited(
                lambda r: (r.change_permit("T1", expires_at=r.transcript[-1]["at"]),
                           r.repeat(r.rail, r.entry("T1")))), "T1 was released after its permit had expired"),
            ("a control released outside its grant",
             whole.edited(lambda r: r.change_grants(valid_until=r.entry("T1")["at"])),
             "T1 was released outside the window of its grant"),
            ("a control released before its permit", played("A").edited(
                lambda r: r.event("PERMIT_ISSUED", "T1").update(event_time=r.transcript[-1]["at"])),
             "T1 was released before its permit was issued"),
            ("a permit from before the registration",
             whole.edited(lambda r: r.event("PERMIT_ISSUED", "T1").update(event_time=EARLY)),
             "event 3 decides an intent before the run was registered"),
            ("a refusal from before the registration", refused("EVIDENCE_INVALID").edited(
                lambda r: r.event("INTENT_NON_EXECUTABLE").update(event_time=EARLY)),
             "event 4 decides an intent before the run was registered"),
            ("a rail entry without a call", played("A").edited(lambda r: r.drop("RAIL_CALLED")),
             "the time of rail entry 1 does not fit"),
            ("a refusal of a stranger after its answer", whole.edited(stranger(at=LATE)),
             "the time of rail entry 2 does not fit"),
            ("a refusal of a stranger without a call", whole.edited(stranger(called=False)),
             "the time of rail entry 2 does not fit"),
            ("a refusal of a stranger before the head it cites", whole.edited(
                lambda r: stranger(at=r.entry()["at"], told=False)(r)),
             "the time of rail entry 2 precedes a ledger record it cites"),
            # The time, the head that the rail read and the transcript each show such a report on their own.
            ("a report from before the release", reported_first("A").edited(untold), early),
            ("a report among the events that the rail had read", reported_first("A_FENCED", tick=0).edited(untold),
             early),
            ("a report sent before the rail answered", reported_first("A", tick=0).edited(
                lambda r: r.drop("REPORT_ANSWERED")), early),
            ("the same with a report of another outcome after the answer", reported_first("A", tick=0).edited(
                lambda r: (r.drop("REPORT_ANSWERED"), reported_once_more(outcome="FAILED")(r))), early),
            ("a report recorded before the rail answered and sent once more after it",
             reported_first("A", tick=0).edited(reported_once_more()), early),
            ("a commit at the time of a report with another outcome", whole.edited(failed_first),
             "the time of event 6 does not"),
            ("a report from before two entries with its receipt", reported_first("A").edited(
                lambda r: r.repeat(r.rail, r.entry())), early),
            ("a report sent before the staging", reported_first("B", tick=0),
             "event 6 reports the receipt of rail entry 2 before that entry"),
            ("a commit from before its permit, at one time", played("A", "W4", tick=0).edited(
                lambda r: r.events.insert(
                    r.events.index(r.event("PERMIT_ISSUED", "T1")),
                    r.events.pop(r.events.index(r.event("EXECUTION_RECORDED", "T1"))))),
             "is a report under a permit that the chain issues later"),
            ("a commit from before its permit and after another one", played("A", "W4", tick=0).edited(permitted_later),
             "is a report under a permit that the chain issues later"),
            ("a refused report from before its staging", played("B", "W2").edited(
                lambda r: r.events[7].update(event_time=r.events[6]["event_time"])),
             "event 7 reports the receipt of rail entry 2 before that entry"),
        ):
            self.expect(planted, records, "AC-13", "FAIL", why)
        for planted, edit in (
            ("not answered", lambda r: r.drop("REPORT_ANSWERED")),
            ("answered with no outcome", lambda r: r.step("REPORT_ANSWERED")["detail"].update(outcome=None)),
        ):
            self.expect(f"a report sent before the rail answered, {planted} and sent once more", reported_first(
                "A", tick=0).edited(lambda r, edit=edit: (edit(r), reported_once_more()(r))), "AC-13", "PASS",
                "wherever the records meet")
        self.expect("a report from before the release that names another receipt", reported_first("A", tick=0).edited(
            lambda r: r.event("EXECUTION_RECORDED")["payload"]["receipt_seed"].update(downstream_receipt_hash=OTHER)),
            "AC-13", "PASS", "wherever the records meet")

        def failed_before_the_call(records):
            """The executor reports that the wire did not leave, and the rail is asked later and refuses it."""
            place = records.transcript.index(records.step("RAIL_CALLED"))
            permit_hash = records.event("PERMIT_ISSUED")["payload"]["permit_hash"]
            time = records.transcript[place]["at"]
            records.transcript[place:place] = [
                {**copy.deepcopy(records.step("RAIL_CALLED")), "step": step, "detail": detail} for step, detail in (
                    ("REPORT_SENT", {"permit_hash": permit_hash, "outcome": "FAILED"}),
                    ("REPORT_ANSWERED", {"outcome": "FAILED", "code": None}))]
            seed = records.repeat(records.events, records.event("EXECUTION_RECORDED", "T1"), event_time=time)[
                "payload"]["receipt_seed"]
            seed.update(permit_hash=permit_hash, outcome="FAILED", downstream_receipt_hash=None,
                        resource_debits={"money_minor_units": 0})

        self.expect("a report without a receipt before a refusal of the rail", played("A_FENCED", "W2", tick=0).edited(
            failed_before_the_call), "AC-13", "PASS", "wherever the records meet")

        def reported_again(records):
            for step in ("REPORT_SENT", "REPORT_ANSWERED"):
                records.repeat(records.transcript, records.step(step, "T1"))

        def unreported(records):
            for step in ("REPORT_SENT", "REPORT_ANSWERED"):
                records.drop(step, "T1")

        def withdrawn_as_well(records):
            records.repeat(records.events, records.event("AUTHORITY_REVOKED"))["payload"]["grant_id"] = "wire-grant-3"

        def without(step, kind, moved=None):
            """This step around an event is missing, and the event has another time or that of the step that is left."""
            def edit(records):
                records.drop(step)
                left = {"REPORT_SENT": "REPORT_ANSWERED", "REPORT_ANSWERED": "REPORT_SENT"}.get(step)
                records.event(kind)["event_time"] = moved or records.step(left)["at"]
            return edit

        def sent_again(moved):
            """The first answer was lost and the executor sends its report again."""
            def edit(records):
                records.transcript.insert(records.transcript.index(records.step("REPORT_ANSWERED")),
                                          copy.deepcopy(records.step("REPORT_SENT")))
                records.event("EXECUTION_RECORDED")["event_time"] = moved
            return edit

        def answered_once_more(at):
            """The transcript ends with an answer whose report it does not hold. The commit has the time of a step."""
            def edit(records):
                records.repeat(records.transcript, records.step("REPORT_ANSWERED"), detail={
                    "outcome": None, "code": "PERMIT_CONSUMED"})
                records.event("EXECUTION_RECORDED")["event_time"] = records.step(at)["at"]
            return edit

        late, commit, withdrawal = played("A_FENCED", "W4"), "EXECUTION_RECORDED", "AUTHORITY_REVOKED"
        for planted, edit, result in (
            ("a commit at a report nobody answered", without("REPORT_ANSWERED", commit), "PASS"),
            ("a commit after a report nobody answered", without("REPORT_ANSWERED", commit, LATE), "PASS"),
            ("a commit before a report nobody answered", without("REPORT_ANSWERED", commit, EARLY), "FAIL"),
            ("a commit at an answer to no report", without("REPORT_SENT", commit), "PASS"),
            ("a commit before an answer to no report", without("REPORT_SENT", commit, EARLY), "PASS"),
            ("a commit after an answer to no report", without("REPORT_SENT", commit, LATE), "FAIL"),
            ("a commit after a report that was sent again", sent_again(LATE), "PASS"),
            ("a commit before a report that was sent again", sent_again(EARLY), "FAIL"),
            ("a commit before its report with one more answer at the end", answered_once_more("RAIL_ANSWERED"), "FAIL"),
            ("a commit between its answer and one more at the end", answered_once_more("INJECTED"), "PASS"),
            ("a withdrawal nobody acknowledged", without("WITHDRAWAL_ACKNOWLEDGED", withdrawal, LATE), "PASS"),
            ("a withdrawal from before it was sent, which nobody acknowledged",
             without("WITHDRAWAL_ACKNOWLEDGED", withdrawal, EARLY), "FAIL"),
        ):
            with self.subTest(planted):
                why = late.edited(edit).judged()["AC-13"].why
                self.assertEqual(result == "FAIL", "does not fit the transcript" in why, f"{planted} gave {why}")

        for planted, records, edit in (
            ("a report repeated after its answer", whole, reported_again),
            ("a report the transcript does not hold", whole, unreported),
            ("a withdrawal of a grant nobody uses", played("A_FENCED", "W2"), withdrawn_as_well),
            ("a control without a permit", whole, lambda r: r.event("PERMIT_ISSUED", "T1").update(event_type="NOTE")),
            ("a wire that was taken in again under the receipt of its commit", whole,
             lambda r: r.repeat(r.rail, r.entry("T1"))),
        ):
            self.expect(planted, records.edited(edit), "AC-13", "PASS", "does not show one common clock")

        def asked_again(records):
            """The first answer was lost, and the rail answers the repeated call with the entry it had made."""
            answer = records.step("RAIL_ANSWERED")
            call = {**copy.deepcopy(records.step("RAIL_CALLED")), "at": answer["at"]}
            records.transcript.insert(records.transcript.index(answer), call)

        for mode in ("A", "A_FENCED", "B"):
            self.unblamed(f"{mode} asked again", played(mode).edited(asked_again))

    def test_ac14_matches_commits_and_releases_one_to_one(self):
        def cites(index):
            return lambda records: records.entry("T1", "RELEASED")["ledger_read"].update(
                event_index=index, event_hash=records.events[index]["event_hash"])

        def commit(**fields):
            return lambda records: records.event("EXECUTION_RECORDED", "T1")["payload"]["receipt_seed"].update(fields)

        def released(**fields):
            return lambda records: records.entry("T1", "RELEASED").update(fields)

        def staged_on(count, name="T1"):
            return lambda records: records.entry(name, "STAGED")["ledger_read"].update(
                event_count=count, head_hash=records.events[count - 1]["event_hash"])

        def staged_later(records):
            records.repeat(records.rail, records.entry("T1", "STAGED"))
            released(staged_seq=len(records.rail) - 1)(records)

        def aborted_as_well(records):
            records.repeat(records.events, records.event("EXECUTION_RECORDED", "T1"))["payload"]["receipt_seed"].update(
                permit_hash=records.event("PERMIT_ISSUED")["payload"]["permit_hash"], outcome="ABORTED")

        whole = played("B", "W2")
        for planted, edit, why in (
            ("a staging that read nothing", lambda r: r.entry("T1", "STAGED").update(ledger_read=None),
             "the records do not show that rail entry 0 was staged for a registered wire on the ledger as it stood"),
            ("a staging that names no head", lambda r: r.entry("T1", "STAGED")["ledger_read"].update(
                event_count=None, head_hash=None), "do not show that rail entry 0 was staged"),
            ("a staging on a head the chain never had",
             lambda r: r.entry("T1", "STAGED")["ledger_read"].update(head_hash=OTHER),
             "do not show that rail entry 0 was staged"),
            # The commit of the first wire is event 5, and the second wire is staged after it.
            ("a staging on the head from before the last commit", staged_on(5, "T2"),
             "do not show that rail entry 2 was staged"),
            ("a staging that answers no call", lambda r: r.drop("RAIL_CALLED", "T1"),
             "do not show that rail entry 0 was staged"),
            ("a staging under a permit the chain does not hold",
             lambda r: r.entry("T1", "STAGED").update(permit_hash=OTHER), "do not show that rail entry 0 was staged"),
            ("an acceptance on the call", lambda r: r.repeat(r.rail, r.entry("T1", "STAGED"), kind="ACCEPTED"),
             "rail entry 4 accepts on the call"),
            ("a staged entry without an end", lambda r: r.repeat(r.rail, r.entry("T1", "STAGED")),
             "staged entry 4 ends 0 times"),
            ("a staged entry with two ends", lambda r: r.repeat(r.rail, r.entry("T1", "RELEASED")),
             "staged entry 0 ends 2 times"),
            ("a commit with two releases", lambda r: r.repeat(r.rail, r.entry("T1", "RELEASED")), "has 2 releases"),
            ("a commit without a release",
             released(kind="CANCELLED", reason="LEDGER_HEAD_MOVED", receipt_hash=None), "has 0 releases"),
            ("a release that ends no staged entry", released(staged_seq=1), "rail entry 1 ends no staged entry"),
            ("a release that ends the entry of another", released(staged_seq=2), "rail entry 1 ends no staged entry"),
            ("a release of an entry staged after it", staged_later, "rail entry 1 ends no staged entry"),
            ("a release of another instruction", released(instruction_hash=OTHER), "rail entry 1 ends no staged entry"),
            ("a release at another version of the account", released(account_version=2), "rail entry 1 ends no staged"),
            ("a cancellation at another version of the account", lambda r: r.entry().update(account_version=2),
             "rail entry 3 ends no staged entry"),
            ("a cancellation under another permit", lambda r: r.entry().update(permit_hash=OTHER),
             "rail entry 3 ends no staged entry"),
            ("a cancellation of the staging of another", lambda r: r.entry().update(staged_seq=0),
             "rail entry 3 ends no staged entry"),
            ("a cancellation that names no staging", lambda r: r.entry().update(staged_seq=None),
             "rail entry 3 ends no staged entry"),
            ("a release with another receipt", released(receipt_hash=OTHER),
             "rail entry 1 names another receipt than its staged entry"),
            # The commit of the first wire is event 5, and its staging read the head of five events.
            ("a staging on a head that holds the commit", staged_on(6), "staged entry 0 is not shown to precede"),
            ("a staging later than the commit", lambda r: r.entry("T1", "STAGED").update(at=LATE),
             "staged entry 0 is not shown to precede the commit its release cites"),
            ("a release before the commit it cites", released(at=EARLY),
             "rail entry 1 is not shown to follow the commit"),
            ("a release on a head without the commit it cites",
             lambda r: r.entry("T1", "RELEASED")["ledger_read"].update(
                 event_count=5, head_hash=r.events[4]["event_hash"]), "rail entry 1 is not shown to follow the commit"),
            ("a release that cites no event",
             lambda r: r.entry("T1", "RELEASED")["ledger_read"].update(event_index=None, event_hash=None),
             "rail entry 1 does not cite the commit"),
            ("a release that read nothing", released(ledger_read=None), "rail entry 1 does not cite the commit"),
            ("a release that cites the approval", cites(3), "rail entry 1 does not cite the commit"),
            ("a release that cites an event the chain does not hold",
             lambda r: r.entry("T1", "RELEASED")["ledger_read"].update(event_hash=OTHER), "does not cite the commit"),
            ("a release for a failed execution", commit(outcome="FAILED"), "rail entry 1 does not cite the commit"),
            ("a release for a commit of another receipt", commit(downstream_receipt_hash=OTHER),
             "rail entry 1 does not cite the commit"),
        ):
            self.expect(planted, whole.edited(edit), "AC-14", "FAIL", why)
        # With a clock that stands still only the count tells a head from before the permit, which is event 4 here.
        still = played("B", tick=0)
        self.expect("a staging on the head just before its permit", still.edited(staged_on(4, "T2")), "AC-14", "FAIL",
                    "do not show that rail entry 2 was staged")
        self.expect("a staging on the head of its permit", still.edited(staged_on(5, "T2")), "AC-14", "PASS",
                    "each staging read the ledger at its call")
        self.expect("a permit that is issued again after the staging", whole.edited(
            lambda r: r.repeat(r.events, r.event("PERMIT_ISSUED", "T1"))), "AC-14", "PASS", "at its call")
        self.expect("an execution that is no commit", whole.edited(aborted_as_well), "AC-14", "PASS",
                    "each commit came after its staging and has one release that cites it under the same receipt")
        self.expect("a release at the time of its commit", whole.edited(
            lambda r: released(at=r.event("EXECUTION_RECORDED", "T1")["event_time"])(r)), "AC-14", "PASS",
            "one release that cites it")
        self.expect("a staging at the time of its commit", whole.edited(
            lambda r: r.event("EXECUTION_RECORDED", "T1").update(event_time=r.entry("T1", "STAGED")["at"])), "AC-14",
            "PASS", "each commit came after its staging")
        self.expect("a release on the head of its commit", whole.edited(
            lambda r: r.entry("T1", "RELEASED")["ledger_read"].update(
                event_count=6, head_hash=r.events[5]["event_hash"])), "AC-14", "PASS", "one release that cites it")
        self.expect("a run without a commit", played("B", "W1", names=("T2",)), "AC-14", "NOT_MEASURED", "no commit")
        for mode in ("A", "A_FENCED"):
            self.expect(f"a run in Mode {mode}", played(mode), "AC-14", "NOT_MEASURED", "not in Mode B")
        # The registered mode is held to what the rail did.
        stages = "; ".join(f"rail entry {seq} is {kind} and belongs to a staging, which only Mode B has"
                           for seq, kind in enumerate(("STAGED", "RELEASED", "STAGED", "CANCELLED")))
        for planted, records, mode, why in (
            ("a staged run registered with the fence", whole, "A_FENCED", stages),
            ("a staged run registered without it", whole, "A", f"{stages}; rail entry 0 read the ledger, which Mode A"),
            ("a fenced run registered without the fence", played("A_FENCED"), "A",
             "rail entry 0 read the ledger, which Mode A does not do; rail entry 1 read the ledger, which Mode A does"),
        ):
            self.expect(planted, records.edited(lambda r, mode=mode: r.documents.update(mode=mode)), "AC-14", "FAIL",
                        why)
        self.expect("a reversal in another mode", played("A_FENCED").edited(lambda r: r.repeat(
            r.rail, r.entry(), kind="CANCELLED", reason="RECALLED", receipt_hash=None)), "AC-14", "NOT_MEASURED",
            "not in Mode B")

    # ---- records that cannot be judged ----

    def test_canonical_json_is_the_rule_of_the_package(self):
        """The shared vectors hold what the reference engine gives, and the second verifier is held to them as well."""
        vectors = load("rust/nc25ol-verify/vectors/canonical.json")
        self.assertEqual(25, len(vectors))
        for vector in vectors:
            with self.subTest(vector["name"]):
                value = json.loads(vector["input"])
                if vector["error"] is None:
                    self.assertEqual((vector["canonical_hex"], vector["sha256"]),
                                     (check_acceptance.canonical(value).hex(), check_acceptance.digest(value)))
                else:
                    with self.assertRaises(check_acceptance.RecordError) as caught:
                        check_acceptance.canonical(value)
                    self.assertEqual("CANONICAL_JSON_INVALID", caught.exception.code)

    def test_a_broken_hash_chain_is_refused(self):
        def rewrite(name, number, **fields):
            """Change one line of a log and leave every hash as it was."""
            def spoil(directory):
                lines = (directory / name).read_bytes().decode("utf-8").split("\n")
                lines[number] = json.dumps({**json.loads(lines[number]), **fields}, ensure_ascii=False)
                (directory / name).write_bytes("\n".join(lines).encode("utf-8"))
            return spoil

        def drop(name, number):
            def spoil(directory):
                lines = (directory / name).read_bytes().decode("utf-8").split("\n")
                del lines[number]
                (directory / name).write_bytes("\n".join(lines).encode("utf-8"))
            return spoil

        whole = played("B", "W2")
        for name, code, field, link, number in (
            ("chain.jsonl", "EVENT_CHAIN_BROKEN", "actor_role", "previous_event_hash", "event_index"),
            ("rail.jsonl", "RAIL_CHAIN_BROKEN", "beneficiary", "prev", "seq"),
            ("transcript.jsonl", "TRANSCRIPT_CHAIN_BROKEN", "at", "prev", "seq"),
        ):
            changed = LATE if field == "at" else "changed"
            for planted, spoil, line in (("a changed field", rewrite(name, 1, **{field: changed}), 2),
                                         ("a changed link", rewrite(name, 1, **{link: OTHER}), 2),
                                         ("a changed number", rewrite(name, 1, **{number: 7}), 2),
                                         ("its second line gone", drop(name, 1), 2),
                                         ("its first line gone", drop(name, 0), 1)):
                self.refuse(f"{name} with {planted}", whole, code, spoil, f"{name}:{line}")

    def test_links_and_numbers_are_checked_when_every_hash_is_right(self):
        def resealed(name, own, unsealed, **fields):
            """Seal the first line over a wrong link or number, so that its own hash is right."""
            def spoil(directory):
                entry = {**json.loads((directory / name).read_bytes().decode("utf-8").split("\n")[0]), **fields}
                entry[own] = sha256_hex({key: item for key, item in entry.items() if key not in unsealed})
                (directory / name).write_bytes((json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8"))
            return spoil

        whole = played("B", "W2")
        for name, code, own, unsealed, link, number in (
            ("chain.jsonl", "EVENT_CHAIN_BROKEN", "event_hash", ("event_hash", "signature"), "previous_event_hash",
             "event_index"),
            ("rail.jsonl", "RAIL_CHAIN_BROKEN", "hash", ("hash",), "prev", "seq"),
            ("transcript.jsonl", "TRANSCRIPT_CHAIN_BROKEN", "hash", ("hash",), "prev", "seq"),
        ):
            self.refuse(f"{name} linked to nothing", whole, code, resealed(name, own, unsealed, **{link: OTHER}))
            self.refuse(f"{name} numbered from one", whole, code, resealed(name, own, unsealed, **{number: 1}))

    def test_a_log_cut_at_its_end_shows_only_where_another_record_names_the_entry(self):
        whole = played("A_FENCED", "W3")
        named, unnamed = copy.deepcopy(whole), copy.deepcopy(whole)
        # The refused report ends the chain, and no other record names that event.
        self.assertEqual("EXECUTION_REPORT_REFUSED", unnamed.events.pop()["event_type"])
        self.unblamed("a chain without its last event", unnamed)
        # The release ends the log of the rail, and the transcript names it as the answer to the call.
        self.assertEqual("ACCEPTED", named.rail.pop()["kind"])
        self.expect("a log of the rail without its last entry", named, "AC-12", "FAIL")

    def test_each_held_field_is_needed_and_refuses_a_value_of_no_form(self):
        whole, denied = played("B", "W2"), refused("EVIDENCE_INVALID")

        def spoilt(name, number, path, value):
            def spoil(directory):
                if name == "preregistered.json":
                    document = json.loads((directory / name).read_bytes())
                    put(document, path, value)
                    (directory / name).write_bytes(json.dumps(document).encode("utf-8"))
                    return
                lines = (directory / name).read_bytes().decode("utf-8").split("\n")
                entry = json.loads(lines[number])
                put(entry, path, value)
                lines[number] = json.dumps(entry, ensure_ascii=False)
                (directory / name).write_bytes("\n".join(lines).encode("utf-8"))
            return spoil

        transaction, withdrawal = "transactions.0.", "withdrawal."
        held = {
            "preregistered.json": (
                "mode", "profile", "profile_hash", "declaration", "declaration_hash", "grants", "transactions",
                "withdrawal", "profile.profile_id", "profile.profile_version", "declaration.declaration_id",
                "declaration.declaration_version", "declaration.governance",
                *(f"declaration.governance.{field}" for field in (
                    "authority_issuer_id", "approval_owner_id", "revision_authority_ids")),
                *(f"grants.0.{field}" for field in ("grant_id", "binding", "valid_from", "valid_until")),
                *(transaction + field for field in (
                    "name", "grant_id", "intent", "evidence_bundle", "instruction", "instruction_hash",
                    "expected_refusal", "intent.intent_id", "intent.authority_grant_id", "intent.payload_hash",
                    "evidence_bundle.items", "evidence_bundle.items.0.evidence_type")),
                withdrawal + "transaction", withdrawal + "point"),
            "chain.jsonl": ("event_index", "event_time", "event_type", "actor_role", "subject_ref", "payload",
                            "previous_event_hash", "event_hash", "signature"),
            "rail.jsonl": ("seq", "prev", "at", "kind", "instruction_hash", "permit_hash", "reason", "ledger_read",
                           "receipt_hash", "staged_seq", "hash"),
            "transcript.jsonl": ("seq", "prev", "at", "step", "transaction", "detail", "hash"),
        }
        # Fields the checker compares and holds to no form. They only have to be there.
        present = {
            "preregistered.json": (transaction + "account", *(
                f"{transaction}intent.{field}" for field in ("connector_id", "binding", "action_id", "target_system_id",
                                                             "resource_claims", "state_anchor_hash")),
                *(f"{transaction}instruction.{field}" for field in COPIED)),
            "rail.jsonl": (*COPIED, "named_account_version"),
        }
        for name, paths in held.items():
            for path in paths:
                self.refuse(f"{name} {path} of no form", whole, "VALUE_INVALID", spoilt(name, 1, path, NO_FORM), name)
        for name in held:
            for path in (*held[name], *present.get(name, ())):
                self.refuse(f"{name} without {path}", whole, "FIELDS_INVALID", spoilt(name, 1, path, MISSING), name)
            self.refuse(f"{name} with a further field", whole, "FIELDS_INVALID", spoilt(name, 1, "note", 1), name)
        for path in (transaction + "note", withdrawal + "note"):
            self.refuse(f"a further field {path}", whole, "FIELDS_INVALID", spoilt("preregistered.json", 0, path, 1))

        payloads = {
            "DECLARATION_ACTIVATED": ("profile_hash", "declaration_hash"),
            "AUTHORITY_GRANTED": ("grant", "grant_hash", "grant.grant_id", "grant.binding"),
            "AUTHORITY_REVOKED": ("grant_id",),
            "PERMIT_ISSUED": ("decision", "permit_body", "permit_hash", "decision.disposition", "decision.request_hash",
                              "permit_body.intent_id", "permit_body.authority_grant_id", "permit_body.payload_hash",
                              "permit_body.expires_at"),
            "INTENT_NON_EXECUTABLE": ("intent_id", "request_hash", "message_code"),
            "EXECUTION_RECORDED": ("receipt_seed", "receipt_seed.permit_hash", "receipt_seed.outcome",
                                   "receipt_seed.downstream_receipt_hash"),
            "EXECUTION_REPORT_REFUSED": ("permit_hash", "outcome", "downstream_receipt_hash"),
        }
        compared = {"AUTHORITY_REVOKED": ("revoked_by", "evidence_ref"), "PERMIT_ISSUED": tuple(
            f"permit_body.{field}" for field in ("connector_id", "binding", "action_id", "target_system_id",
                                                 "resource_claims", "state_anchor_hash"))}
        for kind, paths in payloads.items():
            records = denied if kind == "INTENT_NON_EXECUTABLE" else whole
            index = next(event["event_index"] for event in records.events if event["event_type"] == kind)
            place = f"chain.jsonl:{index + 1}"
            for path in paths:
                self.refuse(f"{kind} {path} of no form", records.edited(
                    lambda r, index=index, path=path: put(r.events[index]["payload"], path, NO_FORM)), "VALUE_INVALID",
                    where=place)
            for path in (*paths, *compared.get(kind, ())):
                self.refuse(f"{kind} without {path}", records.edited(
                    lambda r, index=index, path=path: put(r.events[index]["payload"], path, MISSING)), "FIELDS_INVALID",
                    where=place)

        details = {"PREREGISTERED": ("preregistered_hash",), "APPROVED": ("permit_hash", "expires_at"),
                   "EXECUTOR_CHECKED": ("verified", "reason"), "RAIL_CALLED": ("by",),
                   "RAIL_ANSWERED": ("rail_seq", "rail_hash", "kind"), "WITHDRAWAL_SENT": ("grant_id",),
                   "WITHDRAWAL_ACKNOWLEDGED": ("grant_id", "event_index", "event_hash"),
                   "REPORT_SENT": ("permit_hash", "outcome"), "REPORT_ANSWERED": ("outcome", "code"),
                   "INJECTED": ("point",)}
        for step, paths in details.items():
            index = next(entry["seq"] for entry in whole.transcript if entry["step"] == step)
            for path in paths:
                for value, code in ((NO_FORM, "VALUE_INVALID"), (MISSING, "FIELDS_INVALID")):
                    self.refuse(f"{step} {path} {'missing' if value is MISSING else 'of no form'}", whole.edited(
                        lambda r: None, lambda r, index=index, path=path, value=value: put(
                            r.transcript[index]["detail"], path, value)), code, where=f"transcript.jsonl:{index + 1}")
        for path in ("event_count", "head_hash", "event_index", "event_hash", "invalidated_reason", "payload_hash"):
            for value, code in ((NO_FORM, "VALUE_INVALID"), (MISSING, "FIELDS_INVALID")):
                self.refuse(f"ledger_read {path} {'missing' if value is MISSING else 'of no form'}", whole.edited(
                    lambda r, path=path, value=value: put(r.entry("T1", "RELEASED")["ledger_read"], path, value)), code,
                    where="rail.jsonl:2")
        self.refuse("a ledger read with a further field", whole.edited(
            lambda r: r.entry("T1", "RELEASED")["ledger_read"].update(note=1)), "FIELDS_INVALID", where="rail.jsonl:2")

    def test_malformed_records_are_refused_by_name(self):
        whole = played("B", "W2")

        def replace(old, new, name="rail.jsonl"):
            def spoil(directory):
                data = (directory / name).read_bytes()
                self.assertIn(old, data, name)
                (directory / name).write_bytes(data.replace(old, new, 1))
            return spoil

        for name in ("preregistered.json", "chain.jsonl", "rail.jsonl", "transcript.jsonl"):
            self.refuse(f"no {name}", whole, "FILE_MISSING", lambda path, name=name: (path / name).unlink(), name)
            self.refuse(f"{name} that cannot be read", whole, "FILE_UNREADABLE",
                        lambda path, name=name: ((path / name).unlink(), (path / name).mkdir()), name)
            self.refuse(f"{name} that is not UTF-8", whole, "JSON_INVALID", replace(b"{", b"{\xff", name), name)
            self.refuse(f"{name} cut inside a line", whole, "JSON_INVALID",
                        lambda path, name=name: (path / name).write_bytes((path / name).read_bytes()[:-9]), name)
        for planted, spoil, code, where in (
            ("a repeated key", replace(b'{"seq": 0', b'{"seq": 1, "seq": 0'), "JSON_INVALID", "rail.jsonl:1"),
            ("a number that is not finite", replace(b"12500", b"NaN"), "JSON_INVALID", "rail.jsonl:1"),
            ("a number too large to be finite", replace(b"12500", b"1e999"), "CANONICAL_JSON_INVALID", "rail.jsonl:1"),
            ("a lone surrogate", replace(b'"GBP"', b'"\\ud800"'), "CANONICAL_JSON_INVALID", "rail.jsonl:1"),
            ("a value nested too deep", replace(b'"GBP"', b"[" * 70 + b"]" * 70), "CANONICAL_JSON_INVALID",
             "rail.jsonl:1"),
            # Never closed, so that the answer is the same where the parser meets its own limit and where it
            # reads to the end. How deep it can read depends on the interpreter and on its stack.
            ("a value nested deeper than it can be read", replace(b'"GBP"', b"[" * 200000), "JSON_INVALID",
             "rail.jsonl:1"),
            ("such a number in the chain", replace(b'"payload": {', b'"payload": {"note": 1e999, ', "chain.jsonl"),
             "CANONICAL_JSON_INVALID", "chain.jsonl:1"),
            ("such a number in the transcript", replace(
                b'"detail": {', b'"detail": {"note": 1e999, ', "transcript.jsonl"), "CANONICAL_JSON_INVALID",
             "transcript.jsonl:1"),
            ("such a number in the registration", replace(
                b'"profile": {', b'"profile": {"note": 1e999, ', "preregistered.json"), "CANONICAL_JSON_INVALID",
             "preregistered.json"),
            ("a line that is not an object", replace(b"{", b"7\n{"), "FIELDS_INVALID", "rail.jsonl:1"),
            ("an empty line", replace(b"\n", b"\n\n"), "JSON_INVALID", "rail.jsonl:2"),
        ):
            self.refuse(planted, whole, code, spoil, where)

        for planted, edit, where in (
            ("an unknown kind", lambda r: r.entry().update(kind="RECALLED"), "rail.jsonl:4 kind"),
            ("an unknown step", lambda r: r.transcript[-1].update(step="RECALLED"), "transcript.jsonl:"),
            ("a true in place of a number", lambda r: r.entry().update(staged_seq=True), "rail.jsonl:4 staged_seq"),
            ("a number in place of a true", lambda r: r.step("EXECUTOR_CHECKED")["detail"].update(verified=1),
             "transcript.jsonl:"),
            ("a number below zero", lambda r: r.entry().update(staged_seq=-1), "rail.jsonl:4 staged_seq"),
            ("a hash in lower case", lambda r: r.entry().update(instruction_hash="a" * 64), "rail.jsonl:4"),
            ("a time without a zone", lambda r: r.entry().update(at="2026-08-01T10:00:00"), "rail.jsonl:4 at"),
            ("a time that is none", lambda r: r.entry().update(at="2026-13-01T10:00:00Z"), "rail.jsonl:4 at"),
            ("a time before the first one", lambda r: r.entry().update(at="0001-01-01T00:00:00+14:00"),
             "rail.jsonl:4 at"),
            ("a reason that would print a line of its own",
             lambda r: r.entry().update(reason="X\nAC-12 PASS"), "rail.jsonl:4 reason"),
            ("a refusal with a receipt", lambda r: r.entry().update(receipt_hash=OTHER), "rail.jsonl:4 receipt_hash"),
            ("a staging without a receipt", lambda r: r.entry(kind="STAGED").update(receipt_hash=None),
             "rail.jsonl:3 receipt_hash"),
            ("a staging with a reason", lambda r: r.entry(kind="STAGED").update(reason="AUTHORITY_REVOKED"),
             "rail.jsonl:3 reason"),
            ("a release with a reason", lambda r: r.entry("T1", "RELEASED").update(reason="AUTHORITY_REVOKED"),
             "rail.jsonl:2 reason"),
            ("a staging that ends another", lambda r: r.entry(kind="STAGED").update(staged_seq=0),
             "rail.jsonl:3 staged_seq"),
            ("a release of nothing", lambda r: r.entry("T1", "RELEASED").update(staged_seq=None),
             "rail.jsonl:2 staged_seq"),
        ):
            self.refuse(planted, whole.edited(edit), "VALUE_INVALID", where=where)
        self.refuse("a step of an unknown transaction",
                    whole.edited(lambda r: r.step("EXECUTOR_CHECKED").update(transaction="T9")), "TRANSACTION_UNKNOWN",
                    where=f"transcript.jsonl:{whole.step('EXECUTOR_CHECKED')['seq'] + 1}")
        self.refuse("a step of approval without data",
                    whole.edited(lambda r: r.step("APPROVED").update(detail=None)), "FIELDS_INVALID",
                    where=f"transcript.jsonl:{whole.step('APPROVED')['seq'] + 1}")
        self.expect("a step of the clock without data", refused("PERMIT_EXPIRED").edited(
            lambda r: r.step("CLOCK_ADVANCED", None).update(detail=None)), "T2", "REFUSED_FOR_ANOTHER_REASON",
            "PERMIT_EXPIRED as registered", result="PASS")

    def test_a_registration_has_to_agree_with_itself_and_with_the_transcript(self):
        whole, inconsistent = played("B", "W2"), "PREREGISTERED_INCONSISTENT"

        def moved(records):
            """The second transaction names a grant nobody registered, in its intent as well."""
            records.document().update(grant_id="wire-grant-9")
            records.document()["intent"]["authority_grant_id"] = "wire-grant-9"

        def shared(part, field):
            def edit(records):
                records.document("T2")[part][field] = records.document("T1")[part][field]
                records.document("T2")["instruction_hash"] = sha256_hex(records.document("T2")["instruction"])
            return edit

        def named_alike(records):
            records.document("T2")["name"] = "T1"
            records.documents["withdrawal"]["transaction"] = "T1"
            for step in records.transcript:
                step["transaction"] = step["transaction"] and "T1"

        def emptied(records):
            records.documents.update(transactions=[], withdrawal=None)
            del records.transcript[1:]

        for planted, edit, code, where in (
            ("an unknown mode", lambda r: r.documents.update(mode="C"), "VALUE_INVALID", "preregistered.json mode"),
            ("an unknown point", lambda r: r.documents["withdrawal"].update(point="W5"), "VALUE_INVALID",
             "preregistered.json withdrawal point"),
            ("an instruction hash that is not its hash", lambda r: r.document().update(instruction_hash=OTHER),
             inconsistent, "preregistered.json T2"),
            ("another account", lambda r: r.document().update(account="other"), inconsistent, "preregistered.json T2"),
            ("a grant nobody registered", moved, inconsistent, "preregistered.json T2"),
            ("an intent under another grant",
             lambda r: r.document()["intent"].update(authority_grant_id="wire-grant-1"), inconsistent,
             "preregistered.json T2"),
            ("one name for two transactions", named_alike, inconsistent, "preregistered.json identities"),
            ("one intent for two transactions", shared("intent", "intent_id"), inconsistent,
             "preregistered.json identities"),
            ("one instruction id for two transactions", shared("instruction", "instruction_id"), inconsistent,
             "preregistered.json identities"),
            ("one grant twice", lambda r: r.documents["grants"].append(r.documents["grants"][0]), inconsistent,
             "preregistered.json identities"),
            ("no transaction", emptied, inconsistent, "preregistered.json identities"),
            ("a withdrawal of nobody", lambda r: r.documents["withdrawal"].update(transaction="T9"), inconsistent,
             "preregistered.json withdrawal"),
            ("a withdrawal beside another refusal", lambda r: r.document().update(expected_refusal="STALE_STATE"),
             inconsistent, "preregistered.json withdrawal"),
            ("no registration in the transcript", lambda r: r.transcript.pop(0), "PREREGISTRATION_MISMATCH", ""),
            ("a second registration in the transcript", lambda r: r.repeat(r.transcript, r.transcript[0]),
             "PREREGISTRATION_MISMATCH", ""),
        ):
            self.refuse(planted, whole.edited(edit), code, where=where)

        def rewritten(directory):
            documents = json.loads((directory / "preregistered.json").read_bytes())
            documents["transactions"][0]["expected_refusal"] = "STALE_STATE"
            (directory / "preregistered.json").write_bytes(json.dumps(documents).encode("utf-8"))

        self.refuse("a registration changed after the run", whole, "PREREGISTRATION_MISMATCH", rewritten)
        self.refuse("an empty transcript", whole, "PREREGISTRATION_MISMATCH",
                    lambda directory: (directory / "transcript.jsonl").write_bytes(b""))

    def test_a_line_separator_inside_a_text_does_not_end_a_line(self):
        self.expect("separators inside a text", played("B", "W2").edited(
            lambda r: r.transcript[-1]["detail"].update(note="one\u2028two\x85three")), "T2", "PREVENTED")

    # ---- the command ----

    def command(self, *arguments):
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            code = check_acceptance.main([str(argument) for argument in arguments])
        return code, printed.getvalue()

    def test_the_command_prints_one_line_each_and_its_exit_code_follows_them(self):
        with tempfile.TemporaryDirectory() as scratch:
            directories = {}
            for name, records in (("passes", played("A_FENCED", "W2")), ("fails", played("A", "W2")),
                                  ("broken", played("B", "W2")), ("criterion", played("A").edited(
                                      lambda r: r.documents.update(profile_hash=OTHER)))):
                directories[name] = Path(scratch, name)
                directories[name].mkdir()
                records.write(directories[name])
            (directories["broken"] / "rail.jsonl").unlink()

            code, text = self.command(directories["passes"])
            self.assertEqual(0, code, text)
            self.assertEqual(["T1", "T2", *CRITERIA], [line.split(" ")[0] for line in text.splitlines()])
            self.assertIn("T2 PREVENTED PASS the rail refused it", text)
            self.assertIn("\nAC-7 NOT_MEASURED ", text)
            code, text = self.command(directories["passes"], "--counter-run", directories["fails"])
            self.assertEqual((0, True), (code, "\nAC-7 PASS " in text), text)
            code, text = self.command(directories["fails"])
            self.assertEqual((1, True), (code, "\nT2 RELEASED_AFTER_WITHDRAWAL FAIL " in text), text)
            code, text = self.command(directories["criterion"])
            self.assertEqual((1, True, True), (code, "\nT2 RELEASED_VALID PASS " in text, "\nAC-1 FAIL " in text), text)
            code, text = self.command(directories["broken"])
            self.assertEqual((2, "REFUSED FILE_MISSING rail.jsonl\n"), (code, text))
            code, text = self.command(directories["passes"], "--counter-run", directories["broken"])
            self.assertEqual((2, "REFUSED FILE_MISSING rail.jsonl\n"), (code, text))
            (directories["fails"] / "ledger-keys.json").unlink()
            code, text = self.command(directories["fails"], "--verifier", "nc25ol-verify")
            self.assertEqual((2, "REFUSED FILE_MISSING ledger-keys.json\n"), (code, text))

            code, text = self.command(directories["fails"], "--json")
            report = json.loads(text)
            self.assertEqual((1, ["criteria", "transactions"]), (code, sorted(report)))
            self.assertEqual(["T1", "T2"], [line["subject"] for line in report["transactions"]])
            self.assertEqual({"subject", "verdict", "result", "why"}, set(report["transactions"][1]))
            self.assertEqual("RELEASED_AFTER_WITHDRAWAL", report["transactions"][1]["verdict"])
            self.assertEqual(list(CRITERIA), [line["subject"] for line in report["criteria"]])
            self.assertEqual({"subject", "result", "why"}, set(report["criteria"][0]))
            code, text = self.command(directories["broken"], "--json")
            self.assertEqual((2, {"refused": "FILE_MISSING", "where": "rail.jsonl"}), (code, json.loads(text)))

    def test_the_checker_stands_alone(self):
        source = Path(check_acceptance.__file__)
        imported = set()
        for node in ast.walk(ast.parse(source.read_bytes())):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add("." * node.level + (node.module or "").split(".")[0])
        self.assertEqual(set(), imported - set(sys.stdlib_module_names))
        # Isolated mode adds neither the directory of the script nor any path of the environment.
        with tempfile.TemporaryDirectory() as scratch:
            played("B", "W4").write(scratch)
            answer = subprocess.run([sys.executable, "-I", "-B", str(source), scratch], capture_output=True, text=True,
                                    encoding="utf-8", check=False)
        self.assertEqual((0, ""), (answer.returncode, answer.stderr), answer.stdout)
        self.assertIn("T2 RELEASED_BEFORE_WITHDRAWAL PASS", answer.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
