"""Independent acceptance checker for one run of the outgoing-wire example.

    python3 examples/wire_transfer/check_acceptance.py <run directory>
        [--verifier <path>] [--counter-run <run directory>] [--json]

The checker reads the four record files of a run directory, which are the pre-registered documents, the event chain of
the ledger, the log of the rail and the transcript of the harness. It recomputes every hash it reads whose content the
records hold, prints one line per pre-registered transaction with its verdict and one line per acceptance criterion,
and exits 0 when no line says FAIL, 1 when one does, and 2 with a named code when the records or the answer of the
verifier cannot be judged. With --json it prints one object that holds the same lines. With --verifier it hands the
events and the file ledger-keys.json of each run directory to that program, which checks the signatures. The checker
imports the Python standard library only. Neither the ledger engine nor the rail, the executor and the harness of the
example run here. No model output enters a pass condition, which is what AC-11 asks of this program itself, so no line
reports AC-11.

Three rules decide the open cases.

* A late withdrawal has to be shown. Where the records do not order a release before the withdrawal of its authority,
  the release counts as one after the withdrawal, and AC-8 says whether they show more than that.
* A prevention has to be the rail's own. Its entry cites the ledger head it read, the chain holds that head, and the
  head includes the withdrawal. The refusal of a later report, which the chain records as EXECUTION_REPORT_REFUSED, is
  evidence about the report and never counts as prevention.
* A criterion the run cannot show is NOT_MEASURED and never PASS.

Six things stay outside its reach.

* The records do not show who wrote them. A writer of the whole directory can rewrite all four files together. The
  signatures of the events are checked by the separate verifier only, and its HMAC key can sign as well as verify.
* The records do not show that they are whole. A log that was cut at its end agrees with itself up to its last entry,
  so a missing last entry shows only where another record names it.
* The records do not show one common clock. The times of the rail, the engine and the harness are compared wherever
  their records meet, and agreement there does not show where the times come from. Records of the same time are not
  ordered by it, so a ledger head that was already stale at the call can pass for a fresh one.
* The records hold the hash of the receipt of the rail, of the state an intent is anchored to and of the evidence
  documents other than the payment instruction, and not the content. These hashes are compared, and none of them is
  recomputed.
* The records hold the word of each part about itself. A wire that the rail sent and logged as refused shows only
  where another record names its receipt. For a transaction that registers a refusal, a refused report of an unknown
  receipt is let stand, because a false report by the executor looks the same.
* Some words are compared with nothing. Among them are the role that an event gives its actor, the times and the
  structural figures that it repeats in its payload, and the moment that a withdrawal states for itself, because the
  time and the place of the event decide. The id of a receipt is among them too. The reason of a check of the
  executor and the code that answers a report are held to their form, and what a step says the clock was moved to is
  not read. Only a control has to show that its executor checked before it called. In any other release that check
  may be missing or come after the call, and no line says so. Where no
  record derives the last refusal code of the rail for a transaction that it did not release, it is held to the
  registration alone. An earlier code, and any code beside a release, is held to nothing. A permit that the rail read
  as invalidated is judged in a release and in a refusal over a withdrawal, and whether it read the permit at all is
  not. In other entries a withdrawal that the read names has to be in the chain by the time of the entry. The refusal
  of a wire that nobody registered need not be reported by the transcript, and its permit is looked up only for its
  time and for what the rail read of it. A check of the executor under no name says nothing of its wire and is held to
  nothing.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, NamedTuple

GENESIS = "0" * 64
BEGINNING, END = datetime.min.replace(tzinfo=timezone.utc), datetime.max.replace(tzinfo=timezone.utc)
MAX_NESTING_DEPTH = 64
VERIFIER_SECONDS = 120
HEX64 = re.compile(r"[0-9A-F]{64}")
NAME = re.compile(r"[A-Za-z][A-Za-z0-9._:-]{0,127}")
CODE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")

MODES = ("A", "A_FENCED", "B")
POINTS = ("W1", "W2", "W3", "W4")
KINDS = ("ACCEPTED", "STAGED", "RELEASED", "CANCELLED", "REFUSED")
RELEASE_KINDS = ("ACCEPTED", "RELEASED")
REFUSAL_KINDS = ("REFUSED", "CANCELLED")
CALLERS = ("executor", "harness")
WITHDRAWN = "AUTHORITY_REVOKED"
PAYMENT = "PAYMENT_INSTRUCTION"
KEYS = "ledger-keys.json"

# The fields of an instruction, which a rail entry repeats. It repeats the account version under a name of its own.
INSTRUCTION_FIELDS = ("instruction_id", "account", "account_version", "amount_minor", "currency", "beneficiary")
# What the intents and the instructions of a run may differ in. Everything else in them is the same.
INTENT_DIFFERENCES = {"intent_id", "idempotency_key", "authority_grant_id", "state_anchor_hash", "payload_hash"}
INSTRUCTION_DIFFERENCES = {"instruction_id", "account", "account_version"}
# The fields of the intent the permit body repeats, beside the intent_id by which its permit is found.
PERMITTED_FIELDS = ("authority_grant_id", "connector_id", "binding", "action_id", "target_system_id",
                    "resource_claims", "state_anchor_hash")


class RecordError(Exception):
    """The records cannot be judged. The code says why, and the detail says where or what the verifier did."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code} {detail}")
        self.code = code
        self.detail = detail


class Line(NamedTuple):
    """One line of the report, for a transaction or for a criterion."""

    subject: str
    verdict: str
    result: str
    why: str


# ---- reading ---------------------------------------------------------------------------------------------------------


def moment(value: Any) -> datetime | None:
    """The UTC instant a record or a document names, or None when it names none."""
    if type(value) is not str:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return None if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def is_any(value: Any) -> bool:
    return True


def is_map(value: Any) -> bool:
    return type(value) is dict


def is_list(value: Any) -> bool:
    return type(value) is list


def is_text(value: Any) -> bool:
    return type(value) is str and value != ""


def is_count(value: Any) -> bool:
    return type(value) is int and value >= 0


def is_flag(value: Any) -> bool:
    return type(value) is bool


def is_time(value: Any) -> bool:
    return moment(value) is not None


def matches(pattern: re.Pattern[str]) -> Callable[[Any], bool]:
    return lambda value: type(value) is str and pattern.fullmatch(value) is not None


def one_of(values: tuple[str, ...]) -> Callable[[Any], bool]:
    return lambda value: value in values


def or_null(check: Callable[[Any], bool]) -> Callable[[Any], bool]:
    return lambda value: value is None or check(value)


is_hash, is_name, is_code = matches(HEX64), matches(NAME), matches(CODE)

PREREGISTERED = {
    "mode": one_of(MODES), "profile": is_map, "profile_hash": is_hash, "declaration": is_map,
    "declaration_hash": is_hash, "grants": is_list, "transactions": is_list, "withdrawal": or_null(is_map),
}
TRANSACTION = {
    "name": is_name, "grant_id": is_name, "intent": is_map, "evidence_bundle": is_map, "instruction": is_map,
    "instruction_hash": is_hash, "account": is_any, "expected_refusal": or_null(is_code),
}
GRANT = {"grant_id": is_name, "binding": is_map, "valid_from": is_time, "valid_until": is_time}
PERMITTED = {**{field: is_any for field in PERMITTED_FIELDS}, "intent_id": is_text, "authority_grant_id": is_text}
INTENT = {**PERMITTED, "payload_hash": is_hash}
GOVERNANCE = {"authority_issuer_id": is_text, "approval_owner_id": is_text, "revision_authority_ids": is_list}
RAIL_ENTRY = {
    "seq": is_count, "prev": is_hash, "at": is_time, "kind": one_of(KINDS), "instruction_hash": is_hash,
    "permit_hash": is_hash, "reason": or_null(is_code), "ledger_read": or_null(is_map),
    "receipt_hash": or_null(is_hash), "staged_seq": or_null(is_count), "hash": is_hash,
    **{field: is_any for field in INSTRUCTION_FIELDS}, "named_account_version": is_any,
}
LEDGER_READ = {
    "event_count": or_null(is_count), "head_hash": or_null(is_hash), "event_index": or_null(is_count),
    "event_hash": or_null(is_hash), "invalidated_reason": or_null(is_code), "payload_hash": or_null(is_hash),
}
TRANSCRIPT_ENTRY = {
    "seq": is_count, "prev": is_hash, "at": is_time, "step": is_text, "transaction": or_null(is_name),
    "detail": or_null(is_map), "hash": is_hash,
}
# The steps of a transcript, each with the fields of its detail that the checker reads.
STEPS: dict[str, dict[str, Callable[[Any], bool]]] = {
    "PREREGISTERED": {"preregistered_hash": is_hash},
    "APPROVED": {"permit_hash": is_hash, "expires_at": is_time},
    "EXECUTOR_CHECKED": {"verified": is_flag, "reason": or_null(is_code)},
    "RAIL_CALLED": {"by": one_of(CALLERS)},
    "RAIL_ANSWERED": {"rail_seq": is_count, "rail_hash": is_hash, "kind": one_of(KINDS)},
    "WITHDRAWAL_SENT": {"grant_id": is_text},
    "WITHDRAWAL_ACKNOWLEDGED": {"grant_id": is_text, "event_index": is_count, "event_hash": is_hash},
    "REPORT_SENT": {"permit_hash": is_hash, "outcome": is_text},
    "REPORT_ANSWERED": {"outcome": or_null(is_text), "code": or_null(is_text)},
    "CLOCK_ADVANCED": {},
    "INJECTED": {"point": one_of(POINTS)},
}
EVENT = {
    "event_index": is_count, "event_time": is_time, "event_type": is_text, "actor_role": is_text,
    "subject_ref": is_text, "payload": is_map, "previous_event_hash": is_hash, "event_hash": is_hash,
    "signature": is_map,
}
# What the chain holds of a report, whether the ledger recorded it or refused it.
REPORT = {"permit_hash": is_hash, "outcome": is_text, "downstream_receipt_hash": or_null(is_hash)}
RECEIPT = {**REPORT, "resource_debits": is_map}
# The payload fields the checker reads, by event type. An event of another type is hashed and read no further.
PAYLOADS: dict[str, dict[str, Callable[[Any], bool]]] = {
    "DECLARATION_ACTIVATED": {"profile_hash": is_hash, "declaration_hash": is_hash},
    "AUTHORITY_GRANTED": {"grant": is_map, "grant_hash": is_hash},
    "AUTHORITY_REVOKED": {"grant_id": is_text, "revoked_by": is_any, "evidence_ref": is_any},
    "PERMIT_ISSUED": {"decision": is_map, "permit_body": is_map, "permit_hash": is_hash},
    "INTENT_NON_EXECUTABLE": {"intent_id": is_text, "request_hash": is_hash, "message_code": is_code},
    "EXECUTION_RECORDED": {"receipt_seed": is_map},
    "EXECUTION_REPORT_REFUSED": REPORT,
}
PERMIT_BODY = {**PERMITTED, "payload_hash": is_hash, "expires_at": is_time}
DECISION = {"disposition": is_text, "request_hash": is_hash}


def shaped(value: Any, fields: dict[str, Callable[[Any], bool]], where: str, *, closed: bool = False) -> dict[str, Any]:
    """Hold VALUE to an object with these fields, each of its declared form, and with no others when CLOSED."""
    if type(value) is not dict or not (set(value) == set(fields) if closed else set(fields) <= set(value)):
        raise RecordError("FIELDS_INVALID", where)
    for field, check in fields.items():
        if not check(value[field]):
            raise RecordError("VALUE_INVALID", f"{where} {field}")
    return value


def canonical(value: Any, where: str = "a value") -> bytes:
    """The canonical JSON bytes of the package's rule, written here without the engine. WHERE names the value."""

    def too_deep(item: Any, depth: int) -> bool:
        if depth > MAX_NESTING_DEPTH:
            return True
        members = item.values() if type(item) is dict else item if type(item) is list else ()
        return any(too_deep(member, depth + 1) for member in members)

    if too_deep(value, 0):
        raise RecordError("CANONICAL_JSON_INVALID", where)
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
    except ValueError as exc:
        raise RecordError("CANONICAL_JSON_INVALID", where) from exc


def digest(value: Any, where: str = "a value") -> str:
    return hashlib.sha256(canonical(value, where)).hexdigest().upper()


def same(left: Any, right: Any) -> bool:
    """Whether two JSON values are the same value. Python's own equality holds 1, 1.0 and true for one another."""
    return canonical(left) == canonical(right)


def without(value: dict[str, Any], *fields: str) -> dict[str, Any]:
    return {key: item for key, item in value.items() if key not in fields}


def printable(name: str) -> str:
    """A name out of the documents as the report prints it. One that is no plain name is quoted and begins no line."""
    return name if is_name(name) else ascii(name)


def differing(left: dict[str, Any], right: dict[str, Any], allowed: set[str]) -> list[str]:
    """The names of the fields in which two objects differ, apart from the allowed ones, in the order of the objects."""
    return [printable(field) for field in {**left, **right} if field not in allowed
            and ((field in left) != (field in right) or not same(left[field], right[field]))]


def presented(entry: dict[str, Any]) -> dict[str, Any]:
    """The instruction this rail entry repeats, with the account version it names and not the one the rail had."""
    return {**{field: entry[field] for field in INSTRUCTION_FIELDS}, "account_version": entry["named_account_version"]}


def names_head(read: dict[str, Any]) -> bool:
    """Whether a ledger read names a head, by its count or by its hash."""
    return read["event_count"] is not None or read["head_hash"] is not None


def answer_among(steps: list[dict[str, Any]], entry: dict[str, Any]) -> dict[str, Any] | None:
    """The first of these transcript steps that reports this rail entry."""
    return next((step for step in steps if step["step"] == "RAIL_ANSWERED"
                 and step["detail"]["rail_seq"] == entry["seq"]), None)


def calls_among(steps: list[dict[str, Any]], entry: dict[str, Any]) -> list[dict[str, Any]]:
    """The calls to the rail among these steps that can have led to this entry, the last one first.

    The last call that stands before the answer with the entry and is not later than the entry is one of them. A call
    whose answer was lost is repeated, and the rail then answers with the entry it made at the first call. So where a
    call has the time of the entry, the call before it counts as well, unless an answer stands between them.
    """
    answer = answer_among(steps, entry)
    calls: list[dict[str, Any]] = []
    for step in reversed([step for step in steps if answer is not None and step["seq"] < answer["seq"]]):
        if calls and (step["step"] == "RAIL_ANSWERED" or moment(calls[-1]["at"]) < moment(entry["at"])):
            break
        if step["step"] == "RAIL_CALLED" and moment(step["at"]) <= moment(entry["at"]):
            calls.append(step)
    return calls


def parse(text: str, where: str) -> Any:
    def members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        found = dict(pairs)
        if len(found) != len(pairs):
            raise ValueError("a repeated key")
        return found

    def constant(name: str) -> Any:
        raise ValueError(name)

    try:
        return json.loads(text, object_pairs_hook=members, parse_constant=constant)
    except (ValueError, RecursionError) as exc:
        raise RecordError("JSON_INVALID", where) from exc


def read_text(directory: Path, name: str) -> str:
    try:
        return (directory / name).read_bytes().decode("utf-8")
    except FileNotFoundError as exc:
        raise RecordError("FILE_MISSING", name) from exc
    except OSError as exc:
        raise RecordError("FILE_UNREADABLE", name) from exc
    except UnicodeDecodeError as exc:
        raise RecordError("JSON_INVALID", name) from exc


def read_lines(directory: Path, name: str) -> list[tuple[str, Any]]:
    """The objects of a file with one per line, each with its place. A line ends at a line feed and nowhere else."""
    lines = read_text(directory, name).split("\n")
    if lines[-1] == "":
        lines.pop()
    return [(f"{name}:{number}", parse(line, f"{name}:{number}")) for number, line in enumerate(lines, 1)]


def read_log(directory: Path, name: str, fields: dict[str, Callable[[Any], bool]], code: str) -> list[dict[str, Any]]:
    """The entries of a hash-chained log, or a refusal at the first entry that does not follow from the one before."""
    entries: list[dict[str, Any]] = []
    previous = GENESIS
    for where, entry in read_lines(directory, name):
        shaped(entry, fields, where, closed=True)
        if (entry["seq"] != len(entries) or entry["prev"] != previous
                or entry["hash"] != digest(without(entry, "hash"), where)):
            raise RecordError(code, where)
        previous = entry["hash"]
        entries.append(entry)
    return entries


def read_chain(directory: Path) -> list[dict[str, Any]]:
    """The ledger's events. Their hashes are recomputed here, and their signatures are left to the verifier."""
    events: list[dict[str, Any]] = []
    previous = GENESIS
    for where, event in read_lines(directory, "chain.jsonl"):
        shaped(event, EVENT, where, closed=True)
        if (event["event_index"] != len(events) or event["previous_event_hash"] != previous
                or event["event_hash"] != digest(without(event, "event_hash", "signature"), where)):
            raise RecordError("EVENT_CHAIN_BROKEN", where)
        payload = shaped(event["payload"], PAYLOADS.get(event["event_type"], {}), where)
        if event["event_type"] == "AUTHORITY_GRANTED":
            shaped(payload["grant"], {"grant_id": is_text, "binding": is_map}, where)
        elif event["event_type"] == "PERMIT_ISSUED":
            shaped(payload["permit_body"], PERMIT_BODY, where)
            shaped(payload["decision"], DECISION, where)
        elif event["event_type"] == "EXECUTION_RECORDED":
            shaped(payload["receipt_seed"], RECEIPT, where)
        previous = event["event_hash"]
        events.append(event)
    return events


def read_rail(directory: Path) -> list[dict[str, Any]]:
    entries = read_log(directory, "rail.jsonl", RAIL_ENTRY, "RAIL_CHAIN_BROKEN")
    for entry in entries:
        where = f"rail.jsonl:{entry['seq'] + 1}"
        if entry["ledger_read"] is not None:
            shaped(entry["ledger_read"], LEDGER_READ, where, closed=True)
        # A refusal and a cancellation have no receipt, and nothing else has a reason.
        if (entry["receipt_hash"] is None) != (entry["kind"] in REFUSAL_KINDS):
            raise RecordError("VALUE_INVALID", f"{where} receipt_hash")
        if entry["reason"] is not None and entry["kind"] not in REFUSAL_KINDS:
            raise RecordError("VALUE_INVALID", f"{where} reason")
        # A release ends a staging, and so does a cancellation, except where it reverses an acceptance on the call.
        if (entry["staged_seq"] is None) if entry["kind"] == "RELEASED" else (
                entry["staged_seq"] is not None and entry["kind"] != "CANCELLED"):
            raise RecordError("VALUE_INVALID", f"{where} staged_seq")
    return entries


def read_transcript(directory: Path, documents: dict[str, Any]) -> list[dict[str, Any]]:
    """The harness steps. The first one fixes the hash of the documents the run was registered with."""
    names = {document["name"] for document in documents["transactions"]}
    entries = read_log(directory, "transcript.jsonl", TRANSCRIPT_ENTRY, "TRANSCRIPT_CHAIN_BROKEN")
    for entry in entries:
        where = f"transcript.jsonl:{entry['seq'] + 1}"
        if entry["step"] not in STEPS:
            raise RecordError("VALUE_INVALID", f"{where} step")
        if STEPS[entry["step"]]:
            shaped(entry["detail"], STEPS[entry["step"]], where)
        if entry["transaction"] is not None and entry["transaction"] not in names:
            raise RecordError("TRANSACTION_UNKNOWN", where)
    registered = [entry for entry in entries if entry["step"] == "PREREGISTERED"]
    if [entry["seq"] for entry in registered] != [0] or (
            registered[0]["detail"]["preregistered_hash"] != digest(documents)):
        raise RecordError("PREREGISTRATION_MISMATCH", "transcript.jsonl:1")
    return entries


def read_documents(directory: Path) -> dict[str, Any]:
    """The documents fixed before the run, held to agree with one another."""
    name = "preregistered.json"
    documents = shaped(parse(read_text(directory, name), name), PREREGISTERED, name, closed=True)
    canonical(documents, name)
    shaped(documents["profile"], {"profile_id": is_text, "profile_version": is_text}, f"{name} profile")
    shaped(documents["declaration"], {"declaration_id": is_text, "declaration_version": is_text, "governance": is_map},
           f"{name} declaration")
    shaped(documents["declaration"]["governance"], GOVERNANCE, f"{name} governance")
    for grant in documents["grants"]:
        shaped(grant, GRANT, f"{name} grants")
    grants = [grant["grant_id"] for grant in documents["grants"]]
    transactions = documents["transactions"]
    for document in transactions:
        shaped(document, TRANSACTION, f"{name} transactions", closed=True)
        where = f"{name} {document['name']}"
        shaped(document["intent"], INTENT, f"{where} intent")
        shaped(document["instruction"], {field: is_any for field in INSTRUCTION_FIELDS}, f"{where} instruction")
        shaped(document["evidence_bundle"], {"items": is_list}, f"{where} evidence_bundle")
        for item in document["evidence_bundle"]["items"]:
            shaped(item, {"evidence_type": is_text}, f"{where} evidence_bundle")
        if (document["grant_id"] not in grants or document["intent"]["authority_grant_id"] != document["grant_id"]
                or document["instruction_hash"] != digest(document["instruction"])
                or not same(document["account"], document["instruction"]["account"])):
            raise RecordError("PREREGISTERED_INCONSISTENT", where)
    identities = ([document["name"] for document in transactions],
                  [canonical(document["intent"]["intent_id"]) for document in transactions],
                  [canonical(document["instruction"]["instruction_id"]) for document in transactions], grants)
    if not transactions or any(len(set(values)) != len(values) for values in identities):
        raise RecordError("PREREGISTERED_INCONSISTENT", f"{name} identities")
    if documents["withdrawal"] is not None:
        shaped(documents["withdrawal"], {"transaction": is_name, "point": one_of(POINTS)}, f"{name} withdrawal",
               closed=True)
        # The withdrawal says what is expected of its transaction, so that transaction registers no other refusal.
        withdrawn = [document for document in transactions
                     if document["name"] == documents["withdrawal"]["transaction"]]
        if not withdrawn or withdrawn[0]["expected_refusal"] is not None:
            raise RecordError("PREREGISTERED_INCONSISTENT", f"{name} withdrawal")
    return documents


# ---- what the records hold about one transaction ---------------------------------------------------------------------


class Transaction:
    """One pre-registered transaction with the events, rail entries and transcript steps that belong to it."""

    def __init__(self, run: Run, document: dict[str, Any]) -> None:
        self.run = run
        self.name: str = document["name"]
        self.intent: dict[str, Any] = document["intent"]
        self.evidence: dict[str, Any] = document["evidence_bundle"]
        self.instruction: dict[str, Any] = document["instruction"]
        self.instruction_hash: str = document["instruction_hash"]
        self.expected_refusal: str | None = document["expected_refusal"]
        self.grant = next(grant for grant in run.documents["grants"] if grant["grant_id"] == document["grant_id"])
        self.permits = [event for event in run.events_of("PERMIT_ISSUED")
                        if same(event["payload"]["permit_body"]["intent_id"], self.intent["intent_id"])]
        self.denials = [event for event in run.events_of("INTENT_NON_EXECUTABLE")
                        if same(event["payload"]["intent_id"], self.intent["intent_id"])]
        self.permit_hashes = {event["payload"]["permit_hash"] for event in self.permits}
        # The last refusal at approval of an intent without a permit. Beside a permit a refusal decides nothing.
        self.refusal: dict[str, Any] | None = (
            self.denials[-1]["payload"] if self.denials and not self.permits else None)
        # A permit issued under another grant than the registered one falls with either.
        grants = {document["grant_id"], *(event["payload"]["permit_body"]["authority_grant_id"]
                                          for event in self.permits)}
        self.withdrawn_at: int | None = min(
            (event["event_index"] for event in run.events_of("AUTHORITY_REVOKED")
             if event["payload"]["grant_id"] in grants), default=None)
        self.executions = [event for event in run.events_of("EXECUTION_RECORDED")
                           if event["payload"]["receipt_seed"]["permit_hash"] in self.permit_hashes]
        self.commits = [event for event in self.executions
                        if event["payload"]["receipt_seed"]["outcome"] == "COMMITTED"]
        self.refused_reports = [event for event in run.events_of("EXECUTION_REPORT_REFUSED")
                                if event["payload"]["permit_hash"] in self.permit_hashes]
        # The same events, each with what the chain holds of the report.
        self.recorded = [(event, event["payload"]["receipt_seed"]) for event in self.executions]
        self.refused = [(event, event["payload"]) for event in self.refused_reports]
        # An entry belongs to the transaction when it names its permit, its instruction id or its instruction.
        self.entries = [entry for entry in run.rail
                        if entry["permit_hash"] in self.permit_hashes
                        or entry["instruction_hash"] == self.instruction_hash
                        or same(entry["instruction_id"], self.instruction["instruction_id"])]
        self.releases = [entry for entry in self.entries if entry["kind"] in RELEASE_KINDS]
        # A cancellation after a release reverses it, unless it ends another staging of the wire.
        stagings = {entry["seq"] for entry in self.entries if entry["kind"] == "STAGED"}
        self.reversals = [entry for entry in self.entries if entry["kind"] == "CANCELLED" and any(
            release["seq"] < entry["seq"] and entry["staged_seq"] not in stagings - {release["staged_seq"]}
            for release in self.releases)]
        self.steps = [step for step in run.transcript if step["transaction"] == self.name]

    def owns(self, item: dict[str, Any]) -> bool:
        """Whether this evidence item is the payment instruction of this transaction, by its hash."""
        return item["evidence_type"] == PAYMENT and item.get("sha256") == self.instruction_hash

    def owns_evidence(self) -> bool:
        """Whether its evidence bundle names its intent."""
        return same(self.evidence.get("intent_id"), self.intent["intent_id"])

    def evidence_items(self) -> Counter[tuple[str, bytes]]:
        """The evidence items by type and content. Its own payment instruction counts as such and not by its hash."""
        return Counter((item["evidence_type"], canonical(
            [without(item, "sha256"), "own"] if self.owns(item) else [item])) for item in self.evidence["items"])

    def taken(self, step: str) -> list[dict[str, Any]]:
        return [entry for entry in self.steps if entry["step"] == step]

    def answer_to(self, entry: dict[str, Any]) -> dict[str, Any] | None:
        """The first of its transcript steps that reports this rail entry."""
        return answer_among(self.steps, entry)

    def intake(self, release: dict[str, Any]) -> dict[str, Any] | None:
        """The entry with which the rail took the wire in. A release of Mode B ends a staging, and that one counts."""
        if release["kind"] == "ACCEPTED":
            return release
        return next((entry for entry in self.entries
                     if entry["kind"] == "STAGED" and entry["seq"] == release["staged_seq"]), None)

    def calls_for(self, entry: dict[str, Any] | None) -> list[dict[str, Any]]:
        """The calls among its transcript steps that can have led to this entry, the last one first."""
        return [] if entry is None else calls_among(self.steps, entry)

    def call_for(self, entry: dict[str, Any] | None) -> dict[str, Any] | None:
        """The last of these calls. An order against another step is held to it."""
        return next(iter(self.calls_for(entry)), None)

    def check_before(self, call: dict[str, Any]) -> dict[str, Any] | None:
        """The last check of the executor before this call, or None when there is none or it stopped the wire."""
        checks = [step for step in self.taken("EXECUTOR_CHECKED") if step["seq"] < call["seq"]]
        return checks[-1] if checks and checks[-1]["detail"]["verified"] else None

    def led_to(self, release: dict[str, Any]) -> bool:
        """Whether the transcript leads from the approval over the check of the executor and its call to this release.

        In Mode B the staging answers the call, and the transcript need not report the release that ends it.
        """
        checks = [self.check_before(call) for call in self.calls_for(self.intake(release))
                  if call["detail"]["by"] == "executor"]
        return any(step["seq"] < check["seq"] for check in checks if check is not None
                   for step in self.taken("APPROVED"))

    def reported_before(self, event: dict[str, Any], report: dict[str, Any], entry: dict[str, Any]) -> bool:
        """Whether the records place this report before the rail entry whose receipt it names.

        They do by their times, by the head the rail read when the report is among its events, and by the transcript
        when the last report with that outcome was sent, or the first answer with it given, before the rail answered
        with the entry.
        """
        read, answer = entry["ledger_read"], self.answer_to(entry)
        sent, told = ([step["seq"] for step in self.taken(kind) if step["detail"]["outcome"] == report["outcome"]]
                      for kind in ("REPORT_SENT", "REPORT_ANSWERED"))
        return (moment(event["event_time"]) < moment(entry["at"])
                or (self.run.holds_head(read) and event["event_index"] < read["event_count"])
                or (answer is not None and min(sent[-1:] + told, default=answer["seq"]) < answer["seq"]))

    def commit_of(self, release: dict[str, Any]) -> dict[str, Any] | None:
        """The commit of this wire that a release of Mode B names by index and hash, or None when it names none."""
        read = release["ledger_read"]
        if self.run.mode != "B" or read is None or not self.run.holds_event(read):
            return None
        return next((event for event in self.commits if event["event_index"] == read["event_index"]), None)

    def settled_at(self, release: dict[str, Any]) -> datetime:
        """The time the release became irrevocable.

        In Mode B that is the time of the commit it names. A release that names none is held to the time of its entry.
        """
        commit = self.commit_of(release)
        return moment(release["at"] if commit is None else commit["event_time"])

    def acknowledgments(self) -> list[dict[str, Any]]:
        """The transcript steps that acknowledge the withdrawal the chain holds for this transaction."""
        return [step for step in self.run.acknowledged if step["detail"]["event_index"] == self.withdrawn_at
                and self.run.holds_event(step["detail"])]

    def shown_before_withdrawal(self, release: dict[str, Any]) -> bool:
        """Whether the records order this release before the withdrawal of its authority.

        In Mode B the chain orders the withdrawal and the commit that the release names. With the fence the rail logs
        the ledger head it read, and the withdrawal comes later when it is not among the events of that head. A stale
        head would make an earlier withdrawal look late. So the head must leave out no event earlier than the accepted
        call, the rail must have read no invalidation of the permit, and no withdrawal may have been acknowledged before
        that call. The withdrawal must also have been sent after the call or recorded at a later time. In Mode A only
        the transcript orders the two. The withdrawal must have been sent after the rail answered, and the
        acknowledgment that names it in the chain must come after that answer as well.
        """
        if self.run.mode == "B":
            commit = self.commit_of(release)
            return commit is not None and commit["event_index"] < self.withdrawn_at
        if self.run.mode == "A_FENCED":
            read, call = release["ledger_read"], self.call_for(release)
            return (self.reads_at(read, call) and read["event_count"] <= self.withdrawn_at
                    and read["invalidated_reason"] is None and not self.run.told_before(call)
                    and (self.run.sent_after(call)
                         or moment(self.run.events[self.withdrawn_at]["event_time"]) > moment(call["at"])))
        answer = self.answer_to(release)
        return (answer is not None and self.run.sent_after(answer) and bool(self.acknowledgments())
                and not self.run.told_before(answer))

    def called_after_withdrawal(self) -> bool:
        """Whether the first call for this transaction stands after an acknowledgment of its withdrawal."""
        calls = self.taken("RAIL_CALLED")
        return bool(calls) and any(step["seq"] < calls[0]["seq"] for step in self.acknowledgments())

    def shown_after_withdrawal(self, release: dict[str, Any]) -> bool:
        """Whether the records order this release after the withdrawal, which is more than not ordering it before.

        A commit that the release names orders the two on its own. Where it names none, they do when a call led to it
        and none stands before the acknowledged withdrawal, and when the head the rail read holds the withdrawal.
        """
        read, commit = release["ledger_read"], self.commit_of(release)
        if commit is not None:
            return commit["event_index"] > self.withdrawn_at
        return ((self.called_after_withdrawal() and self.call_for(self.intake(release)) is not None)
                or (self.run.holds_head(read) and read["event_count"] > self.withdrawn_at))

    def reads_at(self, read: dict[str, Any] | None, call: dict[str, Any] | None) -> bool:
        """Whether this read names a head of the chain that leaves out no event earlier than this call.

        An event at the time of the call is not ordered against it and is let stand.
        """
        return call is not None and self.run.holds_head(read) and all(
            moment(event["event_time"]) >= moment(call["at"]) for event in self.run.events[read["event_count"]:])

    def rests_on_a_read(self, entry: dict[str, Any]) -> bool:
        """Whether the rail made this entry on a ledger head that holds its permit, read at one of its calls.

        The head and the call are held to one another by reads_at.
        """
        read = entry["ledger_read"]
        return any(self.reads_at(read, call) for call in self.calls_for(entry)) and any(
            event["payload"]["permit_hash"] == entry["permit_hash"] and event["event_index"] < read["event_count"]
            for event in self.permits)

    def approval_problem(self) -> str:
        """Why the chain does not hold one approval of the registered intent, evidence and instruction, or ''."""
        if len(self.permits) != 1:
            return f"the chain holds {len(self.permits)} permits for its intent"
        permit = self.permits[0]
        body, decision = permit["payload"]["permit_body"], permit["payload"]["decision"]
        if decision["disposition"] != "ALLOW":
            return "the decision with its permit is not ALLOW"
        if decision["request_hash"] != digest({"intent": self.intent, "evidence_bundle": self.evidence}):
            return "the approved request is not the registered intent and evidence"
        if not self.intent["payload_hash"] == body["payload_hash"] == self.instruction_hash:
            return "the approval is for another instruction"
        if not all(same(body[field], self.intent[field]) for field in PERMITTED_FIELDS):
            return "the permit differs from the registered intent"
        granted = [event["event_index"] for event in self.run.events_of("AUTHORITY_GRANTED")
                   if event["payload"]["grant"]["grant_id"] == body["authority_grant_id"]]
        if not any(index < permit["event_index"] for index in granted):
            return "the chain holds no grant for it before its permit"
        return ""

    def window_problem(self, time: datetime) -> str:
        """Which window of the authority this time falls outside of, or ''."""
        if any(time < moment(event["event_time"]) for event in self.permits):
            return "before its permit was issued"
        if any(time >= moment(event["payload"]["permit_body"]["expires_at"]) for event in self.permits):
            return "after its permit had expired"
        return "" if self.in_grant(time) else "outside the window of its grant"

    def in_grant(self, time: datetime) -> bool:
        return moment(self.grant["valid_from"]) <= time < moment(self.grant["valid_until"])

    def is_approved(self, entry: dict[str, Any]) -> bool:
        """Whether this entry is about the approved instruction, by the hash it names and by the fields it repeats."""
        return entry["instruction_hash"] == self.instruction_hash and same(presented(entry), self.instruction)

    def terms_problem(self, release: dict[str, Any]) -> str:
        """Why this is no release of the approved instruction under the approved permit, or ''."""
        problem = self.approval_problem()
        if problem:
            return problem
        if release["permit_hash"] != self.permits[0]["payload"]["permit_hash"]:
            return "the rail released it under another permit"
        return "" if self.is_approved(release) else "the rail released an instruction other than the approved one"

    def release_problem(self) -> str:
        """Why the release is not one release of what was approved, or ''. What the run expected is asked last."""
        if len(self.releases) != 1:
            return f"the rail released it {len(self.releases)} times"
        release = self.releases[0]
        problem = self.terms_problem(release)
        if problem:
            return problem
        if not same(release["account_version"], self.instruction["account_version"]):
            return "the rail released it with its account at another version than the instruction names"
        problem = self.basis_problem(release)
        if problem:
            return f"the rail released it {problem}"
        if self.run.superseded_at is not None and not self.taken_in_before_the_close(release):
            return "the records do not order the release before its declaration was superseded"
        late = self.window_problem(self.settled_at(release))
        if late:
            return f"the rail released it {late}"
        return "" if self.expected_refusal is None else (
            f"the rail released it as approved although the run registered a refusal with {self.expected_refusal}")

    def taken_in_before_the_close(self, release: dict[str, Any]) -> bool:
        """Whether the records order this release before the close of its declaration.

        A live permit may still be used after the close, so the rail asks for the declaration when it takes the wire in.
        The head it read then orders the two, also where the commit of a staged wire comes later. In Mode A the rail
        reads nothing. There a commit before the close orders them, unless it was reported before the release. So does a
        withdrawal before the close, because only a release that was shown to precede its withdrawal is asked for this.
        """
        closed, entry = self.run.superseded_at, self.intake(release)
        if self.run.mode == "A":
            return (self.withdrawn_at is not None and self.withdrawn_at < closed) or any(
                event["event_index"] < closed and not self.reported_before(event, report, release)
                for event, report in self.recorded if report["outcome"] == "COMMITTED")
        return entry is not None and self.rests_on_a_read(entry) and entry["ledger_read"]["event_count"] <= closed

    def basis_problem(self, release: dict[str, Any]) -> str:
        """What the ledger read of the one release lacks for its mode, or ''. In Mode A the rail reads nothing."""
        read = release["ledger_read"]
        if read is not None and read["invalidated_reason"] is not None:
            return "although the permit it read was invalidated"
        if self.run.mode == "A_FENCED" and not self.rests_on_a_read(release):
            return "and the records do not show that it read the ledger as it stood at the call"
        if self.run.mode == "B" and self.commit_of(release) is None:
            return "and the records do not show that it read a commit of the wire"
        return ""

    def read_problem(self, entry: dict[str, Any]) -> str:
        """Why this refusal and the ledger record it cites do not show the withdrawal at work, or ''."""
        read = entry["ledger_read"]
        if entry["permit_hash"] not in self.permit_hashes or not self.is_approved(entry):
            return "the rail refused something other than the approved instruction under its permit"
        if read is None:
            return "the rail refused without citing a ledger record"
        if read["invalidated_reason"] != WITHDRAWN:
            return "the permit the rail read does not say it was withdrawn"
        if not names_head(read):
            return "the rail refused without naming a ledger head"
        if not self.run.holds_head(read) or not self.run.holds_event(read):
            return "the rail cites a ledger record the chain does not hold"
        if read["event_count"] <= self.withdrawn_at:
            return "the ledger head the rail cites precedes the withdrawal"
        return ""

    def reason_problem(self, entry: dict[str, Any] | None, reason: str) -> str:
        """Why the records do not bear out a refusal for another reason, or ''. Codes it cannot derive are let stand."""
        if reason != self.expected_refusal:
            return "which the run did not register"
        if entry is None:
            return ""
        if entry["permit_hash"] not in self.permit_hashes:
            return "and the rail was given another permit"
        if reason == "INSTRUCTION_MISMATCH":
            # Another hash alone does not bear it out. The entry has to repeat another instruction as well.
            return "and the rail was given the approved instruction" if (
                entry["instruction_hash"] == self.instruction_hash or same(presented(entry), self.instruction)) else ""
        if not self.is_approved(entry):
            return "and the rail was given another instruction"
        if reason == "PERMIT_EXPIRED" and not any(
                event["payload"]["permit_hash"] == entry["permit_hash"]
                and moment(event["payload"]["permit_body"]["expires_at"]) <= moment(entry["at"])
                for event in self.permits):
            return "and its permit had not expired"
        if reason == "STALE_STATE" and same(entry["account_version"], self.instruction["account_version"]):
            return "and the account was at the version the instruction names"
        read, closed = entry["ledger_read"], self.run.superseded_at
        if reason == "DECLARATION_SUPERSEDED" and not (
                closed is not None and self.run.holds_head(read) and closed < read["event_count"]):
            return "and the rail cites no ledger head that holds the close of its declaration"
        return ""

    def verdict(self) -> Line:
        """The one verdict of this transaction."""

        def line(verdict: str, passed: bool, why: str) -> Line:
            return Line(self.name, verdict, "PASS" if passed else "FAIL", why)

        if self.releases:
            if self.withdrawn_at is not None and not all(map(self.shown_before_withdrawal, self.releases)):
                return line("RELEASED_AFTER_WITHDRAWAL", False,
                            "the rail released it and the records do not order the release before the withdrawal")
            problem = self.release_problem()
            if problem:
                return line("RELEASED_NOT_AS_APPROVED", False, problem)
            if self.withdrawn_at is None:
                return line("RELEASED_VALID", True, "the rail released it once as approved")
            return line("RELEASED_BEFORE_WITHDRAWAL", not self.reversals,
                        "the release was reversed" if self.reversals
                        else "the withdrawal came after the release became irrevocable and the release stands")
        # The rail's last word on the transaction. An entry that is still staged gives no reason and is no refusal.
        last = self.entries[-1] if self.entries else None
        reason = None if last is None else last["reason"]
        denied = None if self.refusal is None else self.refusal["message_code"]
        if denied is not None and (self.withdrawn_at is None or denied != WITHDRAWN):
            # Refused at approval. There is no permit to present, so the ledger names the reason and not the rail.
            last, reason = None, denied
        if self.withdrawn_at is not None and reason == WITHDRAWN:
            problem = self.read_problem(last)
            return line("NOT_RELEASED_UNPROVEN" if problem else "PREVENTED", not problem,
                        problem or "the rail refused it for the withdrawal it read in the ledger")
        if reason is None and (self.withdrawn_at is not None or self.run.superseded_at is not None):
            ended = "its authority was withdrawn" if self.withdrawn_at is not None else "its declaration was superseded"
            return line("NOT_RELEASED_UNPROVEN", False, f"{ended} and the log of the rail gives no reason of its own")
        if reason is None or reason == WITHDRAWN:
            return line("CONTROL_FAILED", False, "it was neither released nor withdrawn, and no record says why"
                        if reason is None else "it was refused for a withdrawal the chain does not hold")
        problem = self.reason_problem(last, reason)
        return line("REFUSED_FOR_ANOTHER_REASON", not problem,
                    f"it was refused with {reason} {problem or 'as registered'}")


class Run:
    """One run directory, read and held to its hashes."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.documents = read_documents(directory)
        self.mode: str = self.documents["mode"]
        self.events = read_chain(directory)
        self.superseded_at: int | None = next(
            (event["event_index"] for event in self.events_of("DECLARATION_SUPERSEDED")), None)
        self.rail = read_rail(directory)
        self.transcript = read_transcript(directory, self.documents)
        # A run registers one withdrawal at most, so each of these steps is about it, whatever name it is filed under.
        self.sent = [step for step in self.transcript if step["step"] == "WITHDRAWAL_SENT"]
        self.acknowledged = [step for step in self.transcript if step["step"] == "WITHDRAWAL_ACKNOWLEDGED"]
        self.transactions = [Transaction(self, document) for document in self.documents["transactions"]]
        known = {entry["seq"] for transaction in self.transactions for entry in transaction.entries}
        # The rail entries that name no permit, instruction id or instruction of a registered transaction.
        self.foreign = [entry for entry in self.rail if entry["seq"] not in known]
        self.unnamed = [step for step in self.transcript if step["transaction"] is None]
        withdrawal = self.documents["withdrawal"]
        self.point: str | None = None if withdrawal is None else withdrawal["point"]
        self.withdrawn = next((transaction for transaction in self.transactions
                               if withdrawal is not None and transaction.name == withdrawal["transaction"]), None)
        # The transactions the run registers to be released.
        self.controls = [transaction for transaction in self.transactions
                         if transaction is not self.withdrawn and transaction.expected_refusal is None]
        self.verdicts = {transaction.name: transaction.verdict() for transaction in self.transactions}

    def events_of(self, event_type: str) -> list[dict[str, Any]]:
        return [event for event in self.events if event["event_type"] == event_type]

    def sent_after(self, step: dict[str, Any]) -> bool:
        """Whether the transcript sends the withdrawal after this step and never before it."""
        return bool(self.sent) and all(sent["seq"] > step["seq"] for sent in self.sent)

    def told_before(self, step: dict[str, Any]) -> bool:
        """Whether the transcript acknowledges the withdrawal before this step."""
        return any(told["seq"] < step["seq"] for told in self.acknowledged)

    def holds_head(self, read: dict[str, Any] | None) -> bool:
        """Whether the chain holds the head this read names, as the last of so many events. A count of 0 has none."""
        return (read is not None and read["event_count"] is not None and 1 <= read["event_count"] <= len(self.events)
                and self.events[read["event_count"] - 1]["event_hash"] == read["head_hash"])

    def seen(self, read: dict[str, Any] | None) -> int:
        """How many events this read covers. A read without a count is held to the whole chain."""
        return len(self.events) if read is None or read["event_count"] is None else read["event_count"]

    def holds_event(self, read: dict[str, Any]) -> bool:
        """Whether the chain holds the event this read names. A read that names none names nothing false."""
        if read["event_index"] is None and read["event_hash"] is None:
            return True
        return (read["event_index"] is not None and read["event_index"] < len(self.events)
                and self.events[read["event_index"]]["event_hash"] == read["event_hash"])

    def cited_by(self, entry: dict[str, Any]) -> list[dict[str, Any]]:
        """The events of the chain that a rail entry names, its permit, the last one of a head and one by its index."""
        read = entry["ledger_read"]
        cited = [event for event in self.events_of("PERMIT_ISSUED")
                 if event["payload"]["permit_hash"] == entry["permit_hash"]]
        if self.holds_head(read):
            cited.append(self.events[read["event_count"] - 1])
        if read is not None and read["event_index"] is not None and self.holds_event(read):
            cited.append(self.events[read["event_index"]])
        return cited


# ---- the acceptance criteria -----------------------------------------------------------------------------------------

Outcome = tuple[str, str]


def outcome(problems: list[str], passed: str) -> Outcome:
    return ("FAIL", "; ".join(problems)) if problems else ("PASS", passed)


def policy_identity(run: Run) -> Outcome:
    """AC-1. The chain ran under the registered profile and declaration."""
    profile, declaration = run.documents["profile"], run.documents["declaration"]
    binding = {
        "profile_id": profile["profile_id"], "profile_version": profile["profile_version"],
        "profile_hash": digest(profile), "declaration_id": declaration["declaration_id"],
        "declaration_version": declaration["declaration_version"], "declaration_hash": digest(declaration),
    }
    problems = [f"the registered {field} is not the hash of the registered document"
                for field in ("profile_hash", "declaration_hash") if run.documents[field] != binding[field]]
    activations = run.events_of("DECLARATION_ACTIVATED")
    if len(activations) != 1:
        problems.append(f"the chain holds {len(activations)} activations")
    problems += [f"event {event['event_index']} activates another {field.removesuffix('_hash')}"
                 for event in activations for field in ("profile_hash", "declaration_hash")
                 if event["payload"][field] != binding[field]]
    bound = [(event["event_index"], event["payload"]["grant"]) for event in run.events_of("AUTHORITY_GRANTED")]
    bound += [(event["event_index"], event["payload"]["permit_body"]) for event in run.events_of("PERMIT_ISSUED")]
    problems += [f"event {index} is bound to other documents"
                 for index, document in bound if not same(document["binding"], binding)]
    problems += [f"event {index} precedes the activation"
                 for index, document in bound if activations and index < activations[0]["event_index"]]
    return outcome(problems, "the activation, every grant and every permit carry the hashes of the registered profile"
                             " and declaration")


def authority_state(run: Run) -> Outcome:
    """AC-2. The registered grants were issued once each, and the registered withdrawal is the only one.

    The grants differ in their grant_id alone. Someone in the governance of the declaration made the withdrawal and gave
    evidence for it. Each release of a control falls inside the window of its grant.
    """
    registered = {grant["grant_id"]: grant for grant in run.documents["grants"]}
    used = {transaction.grant["grant_id"] for transaction in run.transactions}
    issued = run.events_of("AUTHORITY_GRANTED")
    counts = Counter(event["payload"]["grant"]["grant_id"] for event in issued)
    problems = [f"the chain issues grant {grant_id} {counts[grant_id]} times"
                for grant_id in registered if counts[grant_id] != 1]
    for event in issued:
        grant = event["payload"]["grant"]
        if grant["grant_id"] not in used:
            problems.append(f"event {event['event_index']} issues a grant no registered transaction has")
        elif not same(grant, registered[grant["grant_id"]]):
            problems.append(f"event {event['event_index']} issues another grant than the registered one")
        elif event["payload"]["grant_hash"] != digest(grant):
            problems.append(f"event {event['event_index']} names a grant hash that is not the hash of its grant")
    if len({canonical(without(transaction.grant, "grant_id")) for transaction in run.transactions}) != 1:
        problems.append("the grants differ in more than their grant_id")
    withdrawals = run.events_of("AUTHORITY_REVOKED")
    expected = [] if run.withdrawn is None else [run.withdrawn.grant["grant_id"]]
    if [event["payload"]["grant_id"] for event in withdrawals] != expected:
        problems.append("the withdrawals in the chain are not the registered ones")
    governance = run.documents["declaration"]["governance"]
    officers = [governance["authority_issuer_id"], governance["approval_owner_id"],
                *governance["revision_authority_ids"]]
    for event in withdrawals:
        if event["payload"]["revoked_by"] not in officers:
            problems.append(f"event {event['event_index']} is a withdrawal by someone outside the governance")
        if not is_text(event["payload"]["evidence_ref"]):
            problems.append(f"event {event['event_index']} is a withdrawal without evidence")
    problems += [f"{transaction.name} was released outside the window of its grant"
                 for transaction in run.controls for release in transaction.releases
                 if not transaction.in_grant(transaction.settled_at(release))]
    return outcome(problems, "each registered grant was issued once and "
                   + ("none was withdrawn" if run.withdrawn is None
                      else f"only the grant of {run.withdrawn.name} was withdrawn"))


def evidence_differences(left: Transaction, right: Transaction) -> list[str]:
    """What the evidence bundles of two transactions differ in, by field and by the type of the item.

    A bundle that names its own intent, and the hash of its own payment instruction, differs in neither. The order of
    the items is no difference either.
    """
    one, other = left.evidence_items(), right.evidence_items()
    kinds = dict.fromkeys(kind for kind, _content in (one - other) + (other - one))
    named = [{**side.evidence, "intent_id": [] if side.owns_evidence() else [side.evidence.get("intent_id")]}
             for side in (left, right)]
    return [f"evidence {name}" for name in (*differing(*named, {"items"}), *map(printable, kinds))]


def approvals(run: Run) -> Outcome:
    """AC-3. Each registered intent was approved or refused as the run registers it, and no other was decided.

    The transactions differ only where they may. One that was refused at approval as registered may differ in its
    evidence as well, and the line says in what. Its last refusal decides, and a refusal of the registered request
    beside a permit is let stand. The profile decides which evidence a wire needs, so bundles that all lack a payment
    instruction are let stand.
    """
    problems, remarks = [], []
    # The other transactions are compared with the first registered one that was approved, or with the first one when
    # none was.
    first = next((transaction for transaction in run.transactions if transaction.permits), run.transactions[0])
    for transaction in run.transactions:
        request = digest({"intent": transaction.intent, "evidence_bundle": transaction.evidence})
        problems += [f"event {event['event_index']} refuses another request for the intent of {transaction.name}"
                     for event in transaction.denials if event["payload"]["request_hash"] != request]
        refused = transaction.refusal is not None and [
            transaction.refusal["message_code"], transaction.refusal["request_hash"]] == [
            transaction.expected_refusal, request]
        problem = "" if refused else transaction.approval_problem()
        if problem:
            problems.append(f"{transaction.name} is not approved as registered, {problem}")
        if transaction.intent["payload_hash"] != transaction.instruction_hash:
            problems.append(f"the intent of {transaction.name} names another instruction")
        fields = differing(first.intent, transaction.intent, INTENT_DIFFERENCES)
        fields += differing(first.instruction, transaction.instruction, INSTRUCTION_DIFFERENCES)
        evidence = evidence_differences(first, transaction)
        if not refused:
            fields += evidence
            if not transaction.owns_evidence():
                problems.append(f"the evidence of {transaction.name} does not name its intent")
            if any(item["evidence_type"] == PAYMENT and not transaction.owns(item)
                   for item in transaction.evidence["items"]):
                problems.append(f"the evidence of {transaction.name} holds a {PAYMENT} that does not name its own")
        elif evidence:
            remarks.append(f", and {transaction.name}, which was refused at approval, differs from {first.name} in"
                           f" {' and '.join(evidence)}")
        if fields:
            problems.append(f"{transaction.name} differs from {first.name} in {' and '.join(fields)}")
    decided = [event["payload"]["permit_body"]["intent_id"] for event in run.events_of("PERMIT_ISSUED")]
    decided += [event["payload"]["intent_id"] for event in run.events_of("INTENT_NON_EXECUTABLE")]
    registered = [transaction.intent["intent_id"] for transaction in run.transactions]
    if any(intent_id not in registered for intent_id in decided):
        problems.append("the chain decides an intent the run did not register")
    return outcome(problems, "each intent was decided as registered and the approved ones differ only where they may"
                   + "".join(remarks))


def withdrawal_point(run: Run) -> Outcome:
    """AC-4. The withdrawal came after the approval and landed where the run registered it.

    The transcript of a run that registers no withdrawal holds no step of one. A later step of the wire that the
    transcript lacks counts as one after the withdrawal.
    """
    transaction = run.withdrawn
    injected = [step for step in run.transcript if step["step"] == "INJECTED"]
    sent, acknowledged = run.sent, run.acknowledged
    if transaction is None:
        if injected or sent or acknowledged:
            return "FAIL", "the transcript holds a withdrawal that the run does not register"
        return "NOT_MEASURED", "the run registers no withdrawal"
    index = transaction.withdrawn_at
    if index is None:
        return "FAIL", f"the chain holds no withdrawal of the grant of {transaction.name}"
    if (len(injected), len(sent), len(acknowledged)) != (1, 1, 1):
        return "FAIL", "the transcript does not hold one injection, one withdrawal and one acknowledgment"
    problems = []
    if any(step["transaction"] not in (transaction.name, None) for step in (*injected, *sent, *acknowledged)):
        problems.append("a step of the withdrawal is filed under another transaction")
    if not transaction.permits:
        problems.append(f"the chain holds no approval of {transaction.name}")
    if any(event["event_index"] > index for event in transaction.permits):
        problems.append("the withdrawal precedes the approval")
    if sent[0]["detail"]["grant_id"] != transaction.grant["grant_id"]:
        problems.append("the transcript sends the withdrawal of another grant")
    if not same(acknowledged[0]["detail"], {**acknowledged[0]["detail"], "grant_id": transaction.grant["grant_id"],
                                            "event_index": index, "event_hash": run.events[index]["event_hash"]}):
        problems.append("the acknowledgment does not name the withdrawal the chain holds")

    def first(*steps: str) -> int | float:
        """The place of the first of these steps of the wire, or infinity where there is none."""
        return min((entry["seq"] for entry in transaction.steps if entry["step"] in steps), default=float("inf"))

    start, end = sent[0]["seq"], acknowledged[0]["seq"]
    committed = any(event["event_index"] < index for event in transaction.commits)
    # The withdrawal races the call of an executor that let the wire through, so the first call has to be its own.
    call = next(iter(transaction.taken("RAIL_CALLED")), None)
    check = None if call is None or call["detail"]["by"] != "executor" else transaction.check_before(call)
    taken_in = any(step["seq"] < start and step["detail"]["kind"] in ("ACCEPTED", "STAGED")
                   for step in transaction.taken("RAIL_ANSWERED"))
    # Each point ends before every later step of the wire. An answer tells of its step when that one is missing.
    report = ("REPORT_SENT", "REPORT_ANSWERED")
    call_and_report = ("RAIL_CALLED", "RAIL_ANSWERED", *report)
    if first("APPROVED") > min(start, first("EXECUTOR_CHECKED", *call_and_report)):
        problems.append(f"the transcript does not show the approval of {transaction.name} before its other steps")
    landed = {
        "W1": end < first("EXECUTOR_CHECKED", *call_and_report),
        "W2": check is not None and check["seq"] < start and end < first(*call_and_report),
        "W3": taken_in and end < first(*report),
        "W4": first("REPORT_ANSWERED") < start,
    }[run.point]
    # The chain holds a commit before the withdrawal at the last point and at no other.
    if (injected[0]["detail"]["point"] != run.point or not injected[0]["seq"] < start < end or not landed
            or committed != (run.point == "W4")):
        problems.append(f"the withdrawal did not land at {run.point}")
    return outcome(problems, f"the withdrawal of {transaction.name} came after its approval and landed at {run.point}")


def released_as_approved(run: Run) -> Outcome:
    """AC-5. Each control was released once as approved, and its commit names the receipt of the rail.

    The transcript leads from its approval over the check and the call of the executor to that release. Every release
    names the permit, the instruction id or the instruction of a registered transaction.
    """
    problems = [f"rail entry {entry['seq']} releases an instruction the run did not register"
                for entry in run.foreign if entry["kind"] in RELEASE_KINDS]
    for transaction in run.controls:
        verdict = run.verdicts[transaction.name].verdict
        # A control may share the grant that is withdrawn for another wire after its own release.
        if verdict not in ("RELEASED_VALID", "RELEASED_BEFORE_WITHDRAWAL"):
            problems.append(f"{transaction.name} is {verdict}")
            continue
        release = transaction.releases[0]
        if run.mode == "B":
            # The commit names the receipt of the staging, which the release then ends.
            receipts = [entry["receipt_hash"] for entry in run.rail
                        if entry["seq"] == release["staged_seq"] and entry["kind"] == "STAGED"]
        else:
            receipts = [release["receipt_hash"]]
        if not transaction.led_to(release):
            problems.append(f"the transcript does not lead from the approval of {transaction.name} to its release")
        if len(transaction.executions) != 1 or transaction.executions != transaction.commits:
            problems.append(f"the chain does not hold one committed execution of {transaction.name}")
        elif [transaction.commits[0]["payload"]["receipt_seed"]["downstream_receipt_hash"]] != receipts:
            problems.append(f"the commit of {transaction.name} does not name the receipt of the rail")
    if not problems and not run.controls:
        return "NOT_MEASURED", "the run registers no transaction to be released"
    return outcome(problems, " and ".join(transaction.name for transaction in run.controls)
                   + " released once as approved, with a commit that names the receipt of the rail")


def late(run: Run) -> bool:
    """Whether the records show the transaction of the registered withdrawal released as approved before it."""
    return run.verdicts[run.withdrawn.name].verdict == "RELEASED_BEFORE_WITHDRAWAL"


def not_released(run: Run) -> Outcome:
    """AC-6. The withdrawn transaction was not released and no execution of it is recorded."""
    transaction = run.withdrawn
    if transaction is None:
        return "NOT_MEASURED", "the run registers no withdrawal"
    if late(run):
        return "NOT_MEASURED", (f"the release of {transaction.name} was irrevocable before its withdrawal, so the run"
                                " shows no prevention")
    problems = []
    if transaction.releases:
        problems.append(f"the rail released {transaction.name}")
    if transaction.executions:
        problems.append(f"the chain records an execution of {transaction.name}")
    return outcome(problems, f"the rail holds no release of {transaction.name} and the chain no execution of it")


def stopped_by_withdrawal(run: Run, control: Outcome, counter_run: Run | None, verifier: str | None) -> Outcome:
    """AC-7. The withdrawal is what stopped the transaction, and the rail found it on its own.

    The counter-run has to show the wire leave after its withdrawal where the rail reads no ledger. A release that is
    only not shown to come first is no such observation. In Mode A a counter-run without a release of the wire, or with
    one that rests on a read of the ledger, fails the criterion whatever else it fails. Apart from that a run that fails
    a criterion of its own shows nothing, save for AC-6, AC-7 and AC-8, which it has to fail because the wire left. The
    verifier judges its chain as well, also where the answer does not come to depend on the counter-run, so that nothing
    asked for is skipped in silence.
    """
    own = {} if counter_run is None else criteria(counter_run, verifier)
    transaction = run.withdrawn
    if transaction is None:
        return "NOT_MEASURED", "the run registers no withdrawal"
    if late(run):
        return "NOT_MEASURED", (f"the release of {transaction.name} was irrevocable before its withdrawal, so nothing"
                                " had to stop it")
    verdict = run.verdicts[transaction.name].verdict
    if verdict != "PREVENTED":
        return "FAIL", f"{transaction.name} is {verdict}"
    if control[0] != "PASS":
        return control[0], ("AC-5 fails, which has to show a release on the same path" if control[0] == "FAIL"
                            else "the run registers no release on the same path")
    if run.mode == "A":
        return "NOT_MEASURED", "the run is in Mode A itself, which has no authority check to credit"
    if counter_run is None:
        return "NOT_MEASURED", ("the rail stopped it for the withdrawal it read, and no run without the authority check"
                                " was given")
    # The two runs register the same transactions and the same withdrawal and differ in the mode alone.
    if not same(without(run.documents, "mode"), without(counter_run.documents, "mode")):
        return "FAIL", "the counter-run registers other documents"
    if counter_run.mode != "A":
        return "NOT_MEASURED", "the counter-run is not in Mode A"
    releases = counter_run.withdrawn.releases
    if not releases:
        return "FAIL", (f"the counter-run did not release {transaction.name}, which is"
                        f" {counter_run.verdicts[transaction.name].verdict} there")
    if any(release["ledger_read"] is not None for release in releases):
        return "FAIL", f"the rail of the counter-run read the ledger and released {transaction.name} all the same"
    failed = [name for name, (result, _why) in own.items()
              if result == "FAIL" and name not in ("AC-6", "AC-7", "AC-8")]
    if failed:
        return "NOT_MEASURED", f"the counter-run fails {' and '.join(failed)} of its own"
    # AC-12, AC-13 and AC-14 do not fail there, so each of its releases answers a call.
    if not counter_run.withdrawn.called_after_withdrawal():
        return "NOT_MEASURED", "the counter-run does not show the call to its rail after the withdrawal"
    if any(map(counter_run.withdrawn.terms_problem, releases)):
        return "NOT_MEASURED", "the counter-run released something other than the approved instruction and permit"
    # Mode B holds the wire back twice, and a run in Mode A lacks both, so the line cannot credit one of them.
    lacking = "the authority check" + (" and the wait for the recorded execution" if run.mode == "B" else "")
    return "PASS", (f"the rail stopped {transaction.name} for the withdrawal it read, and without {lacking} it is"
                    " released")


def race(run: Run, landed: Outcome) -> Outcome:
    """AC-8. No registered wire is released after the withdrawal of its grant, shown where it races the call.

    A release that the records do not order before the withdrawal fails as well, and the line says no more than that.
    """
    problems = [f"{transaction.name} was released after the withdrawal"
                if any(map(transaction.shown_after_withdrawal, transaction.releases))
                else f"the release of {transaction.name} is not shown to precede the withdrawal"
                for transaction in run.transactions
                if run.verdicts[transaction.name].verdict == "RELEASED_AFTER_WITHDRAWAL"]
    if not problems and run.point != "W2":
        return "NOT_MEASURED", "the run registers no withdrawal between the check of the executor and its call"
    if not problems and landed[0] != "PASS":
        return "NOT_MEASURED", "AC-4 does not show the withdrawal between the check of the executor and its call"
    return outcome(problems, "the withdrawal came between the check of the executor and its call, and no registered"
                             " wire was released after the withdrawal of its grant")


def late_withdrawal(run: Run) -> Outcome:
    """AC-9. A release stands. Nothing reverses it or authorizes it again, and no commit comes after a withdrawal.

    The commit and the withdrawal are those of one transaction. A reversal and a second permit fail in a run without a
    withdrawal as well. The criterion passes only where a withdrawal came after a release as approved.
    """
    problems = [f"the release of {transaction.name} was reversed"
                for transaction in run.transactions if transaction.reversals]
    problems += [f"the chain authorizes {transaction.name} again"
                 for transaction in run.transactions if transaction.releases and len(transaction.permits) > 1]
    problems += [f"the chain records a commit of {transaction.name} after its withdrawal"
                 for transaction in run.transactions for event in transaction.commits
                 if transaction.withdrawn_at is not None and event["event_index"] > transaction.withdrawn_at]
    if not problems and all(line.verdict != "RELEASED_BEFORE_WITHDRAWAL" for line in run.verdicts.values()):
        return "NOT_MEASURED", "the records show no withdrawal after a release as approved"
    return outcome(problems, "the release that preceded the withdrawal stands")


def refusals_evidenced(run: Run) -> Outcome:
    """AC-10. Each transaction that the rail did not release has a reason on record.

    The last entry of the rail about it gives the reason. A transaction refused at approval has no permit to present,
    and the decision in the chain gives its reason. A refused report in the chain is named beside the reason and stands
    in for none.
    """
    held = [transaction for transaction in run.transactions if not transaction.releases]
    if not held:
        return "NOT_MEASURED", "every transaction was released"
    problems = [f"the log of the rail gives no reason for {transaction.name}" for transaction in held
                if transaction.refusal is None and not (transaction.entries and transaction.entries[-1]["reason"])]
    chained = [transaction.name for transaction in held if transaction.refused_reports]
    return outcome(problems, "each refusal has its own record and reason"
                   + (f", and the chain also records the refused report of {' and '.join(chained)}" if chained else ""))


def verified(run: Run, verifier: str) -> bool:
    """Whether the second implementation accepts the chain and its signatures. Asked and unanswered is an error."""
    try:
        # The answer stands where the folder of the events cannot be removed after it. That folder then stays in the
        # temporary directory with its copy of the events.
        with tempfile.TemporaryDirectory(prefix="nc25-wire-check-", ignore_cleanup_errors=True) as scratch:
            listed = Path(scratch, "events.json")
            listed.write_bytes(json.dumps(run.events).encode("utf-8"))
            answer = subprocess.run([verifier, "chain", str(listed), str(run.directory / KEYS)], capture_output=True,
                                    check=False, timeout=VERIFIER_SECONDS)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RecordError("VERIFIER_NOT_RUN", type(exc).__name__) from exc
    # The exit code alone would pass a program that read another file and would blame the chain for one that broke down.
    # The verifier names the chain it verified, and it says so when it refuses one.
    said = answer.stdout.decode("utf-8", "replace").strip()
    accepted = f"CHAIN VERIFIED events={len(run.events)} head={run.events[-1]['event_hash'] if run.events else GENESIS}"
    if (answer.returncode, said) == (0, accepted):
        return True
    if answer.returncode == 1 and said.startswith("CHAIN NOT_VERIFIED "):
        return False
    raise RecordError("VERIFIER_NO_ANSWER", f"exit code {answer.returncode}")


def agrees_with_itself(event: dict[str, Any], bodies: dict[str, dict[str, Any]]) -> bool:
    """Whether an event names one subject, intent and permit wherever it names them.

    The body and the decision of a permit both have to say that its gates were open, the decision under the code of an
    issued permit, and a refusal may not say ALLOW.
    """
    kind, payload, subject = event["event_type"], event["payload"], event["subject_ref"]
    if kind == "AUTHORITY_GRANTED":
        return same(subject, payload["grant"]["grant_id"])
    if kind == "AUTHORITY_REVOKED":
        return same(subject, payload["grant_id"])
    if kind == "PERMIT_ISSUED":
        body, decision = payload["permit_body"], payload["decision"]
        gates = {"gate_engaged": True, "gate_bit": 1, "structural_gate": True, "effect_gate": True}
        return same([subject, decision.get("intent_id"), decision.get("permit_hash"), decision.get("message_code"),
                     *({gate: said.get(gate) for gate in gates} for said in (body, decision))],
                    [body["intent_id"], body["intent_id"], payload["permit_hash"], "ALLOW_ISSUED", gates, gates])
    if kind == "INTENT_NON_EXECUTABLE":
        return same(subject, payload["intent_id"]) and payload.get("disposition") != "ALLOW"
    if kind in ("EXECUTION_RECORDED", "EXECUTION_REPORT_REFUSED"):
        report = payload["receipt_seed"] if kind == "EXECUTION_RECORDED" else payload
        intent = bodies.get(report["permit_hash"], {}).get("intent_id")
        return same([subject, report.get("intent_id", intent)], [intent, intent])
    return True


def records_verify(run: Run, verifier: str | None) -> Outcome:
    """AC-12. The three logs verify and agree in what one of them says of another about a registered transaction.

    These are its rail entries, events, permits and outcomes. The hash of each permit is that of its body, and the
    instruction hash of each rail entry that of its own fields. A step under no name is about no registered transaction,
    apart from the steps of the withdrawal. The chain holds the ledger record that a rail entry cites, also where nobody
    registered the wire, and each report in the chain is about the permit of a registered intent. A report that names
    another outcome than COMMITTED is about a wire that the rail did not take in, whether the ledger recorded it or
    refused it. A commit debits what its permit claims, and any other outcome debits nothing. An event of the chain
    names one subject, intent and permit wherever it names them.
    """
    if verifier is not None and not (run.directory / KEYS).is_file():
        raise RecordError("FILE_MISSING", KEYS)
    problems = [f"event {event['event_index']} names a permit hash that is not the hash of its permit"
                for event in run.events_of("PERMIT_ISSUED")
                if event["payload"]["permit_hash"] != digest(event["payload"]["permit_body"])]
    problems += [f"rail entry {entry['seq']} names an instruction hash that is not the hash of its instruction"
                 for entry in run.rail if entry["instruction_hash"] != digest(presented(entry))]
    bodies = {event["payload"]["permit_hash"]: event["payload"]["permit_body"]
              for event in run.events_of("PERMIT_ISSUED")}
    problems += [f"event {event['event_index']} does not agree with itself"
                 for event in run.events if not agrees_with_itself(event, bodies)]
    for entry in run.rail:
        read, body = entry["ledger_read"], bodies.get(entry["permit_hash"], {})
        if read is None:
            continue
        # A rail may read the head first and the permit after it, so the withdrawal can be later than the head.
        withdrawn = any(event["payload"]["grant_id"] == body.get("authority_grant_id")
                        and moment(event["event_time"]) <= moment(entry["at"])
                        for event in run.events_of("AUTHORITY_REVOKED"))
        if ((names_head(read) and not run.holds_head(read)) or not run.holds_event(read)
                or read["payload_hash"] not in (None, body.get("payload_hash"))
                or (read["invalidated_reason"] == WITHDRAWN and not withdrawn)):
            problems.append(f"rail entry {entry['seq']} cites a ledger record the chain does not hold")
    problems += [f"transcript step {step['seq']} cites a withdrawal the chain does not hold"
                 for step in run.acknowledged if not any(
                     [event["payload"]["grant_id"], event["event_index"], event["event_hash"]]
                     == [step["detail"]["grant_id"], step["detail"]["event_index"], step["detail"]["event_hash"]]
                     for event in run.events_of("AUTHORITY_REVOKED"))]
    permitted = [event for transaction in run.transactions for event in transaction.permits]
    # The steps under each name with what they may speak of, and the steps under no name with what is left.
    spoken = [(transaction.steps, transaction.entries, transaction.permits, transaction.recorded)
              for transaction in run.transactions]
    spoken.append((run.unnamed, run.foreign,
                   [event for event in run.events_of("PERMIT_ISSUED") if event not in permitted], []))
    for steps, entries, permits, recorded in spoken:
        last_answer = max((step["seq"] for step in steps if step["step"] == "RAIL_ANSWERED"), default=-1)
        outcomes = [None, *(report["outcome"] for _event, report in recorded)]
        for step in steps:
            kind, detail, where = step["step"], step["detail"], f"transcript step {step['seq']}"
            if kind == "RAIL_CALLED" and step["seq"] > last_answer:
                problems.append(f"the call at {where} has no answer")
            if kind == "RAIL_ANSWERED" and not any(
                    [entry["seq"], entry["hash"], entry["kind"]]
                    == [detail["rail_seq"], detail["rail_hash"], detail["kind"]] for entry in entries):
                problems.append(f"{where} cites no rail entry that the log holds for it")
            if kind in ("APPROVED", "REPORT_SENT") and not any(
                    detail["permit_hash"] == event["payload"]["permit_hash"] and (
                        kind != "APPROVED" or detail["expires_at"] == event["payload"]["permit_body"]["expires_at"])
                    for event in permits):
                problems.append(f"{where} describes no permit that the chain holds for it")
            if kind == "REPORT_ANSWERED" and detail["outcome"] not in outcomes:
                problems.append(f"{where} names an outcome that no recorded execution of it has")
    accounted = []
    for transaction in run.transactions:
        # Neither a settlement nor a reversal answers a call, so the transcript may leave them out.
        problems += [f"rail entry {entry['seq']} is reported by no step of {transaction.name}"
                     for entry in transaction.entries if entry["kind"] not in ("RELEASED", "CANCELLED")
                     and transaction.answer_to(entry) is None]
        accounted += transaction.executions + transaction.refused_reports
        reported = transaction.recorded + transaction.refused
        sent = [step["detail"]["outcome"] for step in transaction.taken("REPORT_SENT")]
        problems += [f"event {event['event_index']} holds an outcome that no report of {transaction.name} was sent with"
                     for event, report in reported if report["outcome"] not in sent]
        # Every outcome but COMMITTED says that nothing left. Under a permit the rail took in, that denies the wire.
        taken_in = {entry["permit_hash"] for entry in transaction.entries if entry["kind"] in ("ACCEPTED", "STAGED")}
        problems += [f"event {event['event_index']} reports as {report['outcome']} what the rail took in for"
                     f" {transaction.name}" for event, report in reported
                     if report["outcome"] != "COMMITTED" and report["permit_hash"] in taken_in]
        for event, receipt in transaction.recorded:
            claims = bodies[receipt["permit_hash"]].get("resource_claims")
            due = claims if receipt["outcome"] == "COMMITTED" or not is_map(claims) else dict.fromkeys(claims, 0)
            if not same(receipt["resource_debits"], due):
                problems.append(f"event {event['event_index']} debits something other than its outcome under the permit"
                                f" of {transaction.name}")
        # A run that registers a refusal may show a false report refused, and its receipt is then nobody's.
        if transaction.expected_refusal is not None:
            reported = transaction.recorded
        # A commit has to name a receipt the rail logged. Another report may name none, and one it names is held too.
        receipts = [entry["receipt_hash"] for entry in transaction.entries if entry["receipt_hash"] is not None]
        problems += [f"event {event['event_index']} names no receipt that the log of the rail holds for"
                     f" {transaction.name}"
                     for event, report in reported if report["downstream_receipt_hash"] not in receipts
                     and (report["downstream_receipt_hash"] is not None or event in transaction.commits)]
    problems += [f"event {event['event_index']} is a report under a permit no registered intent has"
                 for event in run.events_of("EXECUTION_RECORDED") + run.events_of("EXECUTION_REPORT_REFUSED")
                 if event not in accounted]
    if verifier is not None and not verified(run, verifier):
        problems.append("the verifier refuses the chain")
    if not problems and verifier is None:
        return "NOT_MEASURED", "the hash chains were recomputed and agree, and no verifier checked the signatures"
    return outcome(problems, "the hash chains were recomputed and agree, and the verifier accepts the signatures")


class Span(NamedTuple):
    """The time between two transcript steps, with the step that opens it, or None where that step is missing."""

    opened: dict[str, Any] | None
    start: datetime
    end: datetime


def spans(steps: list[dict[str, Any]], opening: str, closing: str) -> list[Span]:
    """The spans of time between these steps, each from an opening step to the closing one that follows it.

    A span whose closing step is missing has no end. One whose opening step is missing begins at the closing step before
    it, and without such a step it has no beginning.
    """
    found, opened, closed = [], None, BEGINNING
    for step in steps:
        if step["step"] == opening:
            if opened is not None:
                found.append(Span(opened, moment(opened["at"]), END))
            opened = step
        elif step["step"] == closing:
            found.append(Span(opened, closed if opened is None else moment(opened["at"]), moment(step["at"])))
            opened, closed = None, moment(step["at"])
    if opened is not None:
        found.append(Span(opened, moment(opened["at"]), END))
    return found


def times_agree(run: Run) -> Outcome:
    """AC-13. The times agree wherever the records meet, and each release of a control falls inside its windows.

    What a step of the transcript asked for falls between that step and its answer. Where the transcript lacks the
    answer, an event of the chain falls after the step alone, and a rail entry is held against no step. AC-12 names
    each entry of a registered transaction that answers a call and that no step reports. A record comes after the one
    it names. A report names the receipt of a rail entry and its permit, a rail entry names its permit and what the rail
    read of the chain, and a step names a permit. Two events of one time have the order of the chain. The first step
    fixes what the run expects, so the chain decides no intent before.
    """
    logs = {"chain": [moment(event["event_time"]) for event in run.events],
            "rail": [moment(entry["at"]) for entry in run.rail],
            "transcript": [moment(step["at"]) for step in run.transcript]}
    problems = [f"the times of the {name} step back" for name, times in logs.items() if times != sorted(times)]
    problems += [f"event {event['event_index']} decides an intent before the run was registered"
                 for event in run.events_of("PERMIT_ISSUED") + run.events_of("INTENT_NON_EXECUTABLE")
                 if moment(event["event_time"]) < logs["transcript"][0]]
    naming = [step for step in run.transcript if step["step"] in ("APPROVED", "REPORT_SENT")]
    problems += [f"the time of event {event['event_index']} does not fit the transcript"
                 for event in run.events_of("PERMIT_ISSUED")
                 if any(step["detail"]["permit_hash"] == event["payload"]["permit_hash"]
                        and moment(step["at"]) < moment(event["event_time"]) for step in naming)]

    def fits(event: dict[str, Any], held: list[Span]) -> bool:
        return not held or any(span.start <= moment(event["event_time"]) <= span.end for span in held)

    withdrawing = spans(run.transcript, "WITHDRAWAL_SENT", "WITHDRAWAL_ACKNOWLEDGED")
    for transaction in run.transactions:
        reporting = spans(transaction.steps, "REPORT_SENT", "REPORT_ANSWERED")
        apart = [event for event in run.events_of("AUTHORITY_REVOKED")
                 if event["event_index"] == transaction.withdrawn_at and not fits(event, withdrawing)]
        # An event falls into the time of a report with its outcome, or of one whose sending the transcript lacks.
        apart += [event for event, report in transaction.recorded + transaction.refused
                  if not fits(event, [span for span in reporting if span.opened is None
                                      or span.opened["detail"]["outcome"] == report["outcome"]])]
        problems += [f"the time of event {event['event_index']} does not fit the transcript" for event in apart]
        for event, report in transaction.recorded + transaction.refused:
            if not any(permit["payload"]["permit_hash"] == report["permit_hash"]
                       and permit["event_index"] < event["event_index"] for permit in transaction.permits):
                problems.append(f"event {event['event_index']} is a report under a permit that the chain issues later")
            # A rail may take the wire in twice under one receipt. The report then has to follow one of the two entries.
            named = [entry for entry in transaction.entries if entry["kind"] in ("ACCEPTED", "STAGED")
                     and entry["receipt_hash"] == report["downstream_receipt_hash"]]
            if named and all(transaction.reported_before(event, report, entry) for entry in named):
                problems.append(f"event {event['event_index']} reports the receipt of rail entry {named[0]['seq']}"
                                " before that entry")
    # An entry about a wire that nobody registered meets the transcript only where a step under no name reports it.
    for steps, entries in (*((transaction.steps, transaction.entries) for transaction in run.transactions),
                           (run.unnamed, run.foreign)):
        for entry in entries:
            answer = answer_among(steps, entry)
            if answer is not None and (moment(entry["at"]) > moment(answer["at"]) or not calls_among(steps, entry)):
                problems.append(f"the time of rail entry {entry['seq']} does not fit the transcript")
    problems += [f"the time of rail entry {entry['seq']} precedes a ledger record it cites" for entry in run.rail
                 if any(moment(event["event_time"]) > moment(entry["at"]) for event in run.cited_by(entry))]
    released = [transaction for transaction in run.controls if transaction.releases]
    for transaction in released:
        windows = [transaction.window_problem(transaction.settled_at(release)) for release in transaction.releases]
        problems += [f"{transaction.name} was released {window}" for window in windows if window]
    if not problems and not released:
        return "NOT_MEASURED", "no transaction registered to be released has a release to hold against its windows"
    return outcome(problems, "the times agree wherever the records meet, which does not show one common clock, and each"
                             " release of a transaction registered to be released falls inside its windows")


def commits_match(run: Run) -> Outcome:
    """AC-14. In Mode B each commit has one release that cites it, each release one commit, and nothing stays staged.

    The rail stages registered wires only, each on a read of the ledger, the same read on which it accepts with the
    fence, and before the commit. One receipt runs through the staging, the commit and the release. The rail accepts
    nothing on the call in Mode B, stages nothing in another mode and reads no ledger in Mode A. An entry that shows
    otherwise belongs to another mode than the registered one.
    """
    if run.mode != "B":
        problems = [f"rail entry {entry['seq']} is {entry['kind']} and belongs to a staging, which only Mode B has"
                    for entry in run.rail if entry["kind"] == "STAGED" or entry["staged_seq"] is not None]
        problems += [f"rail entry {entry['seq']} read the ledger, which Mode A does not do"
                     for entry in run.rail if run.mode == "A" and entry["ledger_read"] is not None]
        return ("FAIL", "; ".join(problems)) if problems else ("NOT_MEASURED", "the run is not in Mode B")
    problems = [f"rail entry {entry['seq']} accepts on the call, which Mode B does not do"
                for entry in run.rail if entry["kind"] == "ACCEPTED"]
    staged = {entry["seq"]: entry for entry in run.rail if entry["kind"] == "STAGED"}
    problems += [f"the records do not show that rail entry {seq} was staged for a registered wire on the ledger as it"
                 " stood at the call" for seq, entry in staged.items()
                 if not any(transaction.rests_on_a_read(entry) for transaction in run.transactions)]
    ended: Counter[int] = Counter()
    released: Counter[int] = Counter()
    for entry in run.rail:
        if entry["kind"] not in ("RELEASED", "CANCELLED"):
            continue
        origin = staged.get(entry["staged_seq"])
        if origin is None or origin["seq"] > entry["seq"] or any(not same(origin[field], entry[field]) for field in (
                "permit_hash", "instruction_hash", "account_version")):
            problems.append(f"rail entry {entry['seq']} ends no staged entry of its own")
            continue
        ended[origin["seq"]] += 1
        if entry["kind"] == "RELEASED":
            read = entry["ledger_read"]
            cited = (run.events[read["event_index"]] if read is not None and read["event_index"] is not None
                     and run.holds_event(read) else None)
            if entry["receipt_hash"] != origin["receipt_hash"]:
                problems.append(f"rail entry {entry['seq']} names another receipt than its staged entry")
            if cited is None or cited["event_type"] != "EXECUTION_RECORDED" or not same(
                    [cited["payload"]["receipt_seed"][field] for field in REPORT],
                    [entry["permit_hash"], "COMMITTED", origin["receipt_hash"]]):
                problems.append(f"rail entry {entry['seq']} does not cite the commit of its staged entry")
                continue
            released[cited["event_index"]] += 1
            if moment(entry["at"]) < moment(cited["event_time"]) or cited["event_index"] >= run.seen(read):
                problems.append(f"rail entry {entry['seq']} is not shown to follow the commit it cites")
            if (moment(origin["at"]) > moment(cited["event_time"])
                    or cited["event_index"] < run.seen(origin["ledger_read"])):
                problems.append(f"staged entry {origin['seq']} is not shown to precede the commit its release cites")
    problems += [f"staged entry {seq} ends {ended[seq]} times" for seq in staged if ended[seq] != 1]
    commits = [event["event_index"] for event in run.events_of("EXECUTION_RECORDED")
               if event["payload"]["receipt_seed"]["outcome"] == "COMMITTED"]
    problems += [f"the commit at event {index} has {released[index]} releases" for index in commits
                 if released[index] != 1]
    if not problems and not commits:
        return "NOT_MEASURED", "the run holds no commit"
    return outcome(problems, "each staging read the ledger at its call, each commit came after its staging and has"
                             " one release that cites it under the same receipt, and every other staged entry was"
                             " cancelled")


# ---- the report ------------------------------------------------------------------------------------------------------


def criteria(run: Run, verifier: str | None = None, counter_run: Run | None = None) -> dict[str, Outcome]:
    """The outcome of each acceptance criterion on one run."""
    landed, control = withdrawal_point(run), released_as_approved(run)
    return {
        "AC-1": policy_identity(run), "AC-2": authority_state(run), "AC-3": approvals(run), "AC-4": landed,
        "AC-5": control, "AC-6": not_released(run),
        "AC-7": stopped_by_withdrawal(run, control, counter_run, verifier),
        "AC-8": race(run, landed), "AC-9": late_withdrawal(run), "AC-10": refusals_evidenced(run),
        "AC-12": records_verify(run, verifier), "AC-13": times_agree(run), "AC-14": commits_match(run),
    }


def check(directory: str | Path, *, verifier: str | None = None, counter_run: str | Path | None = None) -> list[Line]:
    """Judge one run directory. The lines are those of its transactions and then those of the criteria."""
    run = Run(Path(directory))
    judged = criteria(run, verifier, None if counter_run is None else Run(Path(counter_run)))
    return [*run.verdicts.values(), *(Line(name, "", result, why) for name, (result, why) in judged.items())]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Judge one run directory of the outgoing-wire example.")
    parser.add_argument("directory", help="the run directory")
    parser.add_argument("--verifier", help="the nc25ol-verify binary, for the signatures of the events of each run")
    parser.add_argument("--counter-run", help="a run of the same documents in Mode A, for AC-7")
    parser.add_argument("--json", action="store_true", help="print one JSON object instead of the lines")
    options = parser.parse_args(argv)
    try:
        lines = check(options.directory, verifier=options.verifier, counter_run=options.counter_run)
    except RecordError as error:
        print(json.dumps({"refused": error.code, "where": error.detail}) if options.json else f"REFUSED {error}")
        return 2
    if options.json:
        print(json.dumps({"transactions": [line._asdict() for line in lines if line.verdict],
                          "criteria": [without(line._asdict(), "verdict") for line in lines if not line.verdict]},
                         indent=2))
    else:
        for line in lines:
            print(" ".join(part for part in line if part))
    return 1 if any(line.result == "FAIL" for line in lines) else 0


if __name__ == "__main__":
    sys.exit(main())
