"""Task delegation and return through the Ledger SDK and a local transport."""

from collections.abc import Mapping
import hashlib
import json
from pathlib import Path
import re
import sys

import capsule as C

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "sdk" / "python"))
import nc25_universal_ledger as ledger

PROFILE = ROOT / "profiles" / "task-handoff" / "reference-connection.json"
MAX_DEPTH = 2
TERMINAL = ("committed", "failed")
IN_FLIGHT = ("delivering", "uncertain", "stored", "undelivered")
# The statuses with which a transport refuses an envelope; any other status is no refusal.
REFUSALS = ("CONFLICT", "REFUSED")
ROW_FIELDS = ("slot", "attempt", "key", "payload")
HEX64 = re.compile("[0-9a-fA-F]{64}")
# A caller's key of an operation; it becomes part of the intent identifier, so it keeps to the identifier's alphabet.
OPERATION_KEY = re.compile("[A-Za-z0-9][A-Za-z0-9._:-]{0,63}")
ZERO = "0" * 64
TASK_ACTIONS = {
    "TASK_DELEGATE": ("task_capsule", "delegation_units", ("TASK_CAPSULE", "HOLDER_RECEIPT")),
    "RESULT_RETURN": ("result_record", "return_units", ("RESULT_RECORD", "DELEGATION_RECEIPT")),
    "TASK_ESCALATE": ("escalation_record", "escalation_units", ("TASK_CAPSULE", "DELEGATION_RECEIPT")),
}
FALLBACK = "NO_EFFECT_FALLBACK"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def extra_items(action, items):
    """The caller's additional evidence items for one handoff, as evidence-bundle items in the given order.

    The fallback takes no items. Each item has exactly the keys evidence_type, ref and sha256, a non-empty type and
    reference, a 64-digit hexadecimal sha256, and a type that occurs once and is not one the handoff itself puts
    in for this action. Anything else is refused with EXTRA_EVIDENCE before the handoff takes a step. The claimed
    status is VALID like every other item; the evidence resolver decides it.
    """
    try:
        items = tuple(items)
    except TypeError:
        raise ValueError("EXTRA_EVIDENCE") from None
    if not items:
        return []
    if action == FALLBACK:
        raise ValueError("EXTRA_EVIDENCE")
    builtin, seen, out = TASK_ACTIONS[action][2], set(), []
    for item in items:
        if (not isinstance(item, Mapping) or set(item) != {"evidence_type", "ref", "sha256"}
                or not isinstance(item["evidence_type"], str) or not item["evidence_type"]
                or not isinstance(item["ref"], str) or not item["ref"]
                or not isinstance(item["sha256"], str) or HEX64.fullmatch(item["sha256"]) is None
                or item["evidence_type"] in builtin or item["evidence_type"] in seen):
            raise ValueError("EXTRA_EVIDENCE")
        seen.add(item["evidence_type"])
        out.append({"evidence_type": item["evidence_type"], "ref": item["ref"],
                    "sha256": item["sha256"].upper(), "status": "VALID"})
    return out


def transport_row_ok(row):
    """Whether a transport row is complete enough to name a delivery.

    A complete row is a mapping with every row field, a nonempty string slot and attempt, a key shaped like a
    permit hash in either case, and the stored bytes. An incomplete row names no delivery at all.
    """
    return (isinstance(row, Mapping) and all(field in row for field in ROW_FIELDS)
            and all(isinstance(row[field], str) and row[field] for field in ("slot", "attempt"))
            and isinstance(row["key"], str) and HEX64.fullmatch(row["key"]) is not None
            and isinstance(row["payload"], bytes))


def bound_connection(path=PROFILE):
    bundle = json.loads(Path(path).read_text(encoding="utf-8"))
    return bundle["profile"], bundle["declaration"], bundle["grant"]


class MemoryTransport:
    """Local reference transport. A storage receipt identifies one exact envelope."""

    def __init__(self):
        self.inbox = {}
        self.rows = {}
        self.acknowledged = set()

    def send(self, destination, key, payload):
        attempt = sha(C.canonical([destination, key]))
        row = {"slot": destination, "attempt": attempt, "key": key, "payload": payload}
        previous = self.rows.get(attempt)
        if previous is not None and previous != row:
            return {"status": "CONFLICT", "attempt_id": attempt}
        self.rows[attempt] = row
        # A send interrupted before the envelope reached the inbox queues it on
        # retry; an envelope already queued or acknowledged is not queued again.
        queued = any(item["attempt"] == attempt for item in self.inbox.get(destination, []))
        if not queued and attempt not in self.acknowledged:
            self.inbox.setdefault(destination, []).append(self.rows[attempt])
        return {"status": "STORED", "attempt_id": attempt, "payload_hash": sha(payload)}

    def row(self, destination, attempt):
        row = self.rows.get(attempt)
        return dict(row) if row is not None and row["slot"] == destination else None

    def show(self, slot):
        """Copies of the envelopes queued for a slot; they stay queued until the reader acknowledges them."""
        return [dict(row) for row in self.inbox.get(slot, [])]

    def ack(self, slot, attempts):
        """Take acknowledged envelopes off the slot's queue; an acknowledged attempt is never queued again.

        Only attempts stored for this slot are marked: an attempt of another slot, or one with no
        stored row, is left as it was.
        """
        done = {attempt for attempt in attempts
                if attempt in self.rows and self.rows[attempt]["slot"] == slot}
        self.acknowledged.update(done)
        self.inbox[slot] = [row for row in self.inbox.get(slot, []) if row["attempt"] not in done]


class TaskHandoff:
    """Reference orchestrator for one process and a serial sender and reader.

    CONNECTION names the reference connection it binds; a subclass for a derived profile names its own.
    """

    CONNECTION = PROFILE

    def __init__(self, workdir, clock, transport=None, *, intake=False):
        self.workdir = Path(workdir)  # The Ledger creates the directory with its journal.
        # A persisted Ledger with a fresh process-local task registry is inconsistent.
        state_path = self.workdir / "ledger.sqlite"
        if state_path.exists():
            raise ValueError("HANDOFF_STATE_EXISTS")
        self.clock = clock
        self.transport = transport if transport is not None else MemoryTransport()
        self.blobs = {}
        self.tasks, self.openings, self.capsules = {}, {}, {}
        self.pending, self.held = {}, {}
        self.attempt_bindings, self.accepted_attempts = {}, set()
        self.receipts = set()
        self.intent_task, self.reasons = {}, {}
        self._evaluating = {}  # One unresolved evaluation per task, in this instance only.
        # In intake mode the commit of a stored delivery waits for the receiver's intake receipt (take_in) and
        # records it as the delivery's downstream receipt instead of the transport's storage receipt.
        self.intake, self.intakes = bool(intake), {}
        self.operations = {}  # The handoffs a caller named with a key of its own, by that key.
        self.step = 0
        self.profile, self.declaration, self.grant = bound_connection(self.CONNECTION)
        self.engine = ledger.UniversalConnectionLedger(
            self.profile, self.declaration,
            signing_key=b"synthetic-task-handoff-signing-key",
            clock=clock, control_resolver=self.resolve_controls, evidence_resolver=self.resolve_evidence,
            state_path=state_path, runtime_mode="demonstration",
        )
        self.engine.activate(
            self.declaration["governance"]["approval_owner_id"],
            "evidence://synthetic/task-handoff/activation", actor_scope="nc25.governance",
        )
        self.engine.issue_grant(self.grant, actor_scope="nc25.governance")

    def get(self, digest):
        data = self.blobs.get(digest.lower())
        return json.loads(data) if data is not None and sha(data) == digest.lower() else None

    def open_task(self, opening):
        reason = C.opening_reason(opening)
        if reason:
            raise ValueError(reason)
        data = C.canonical(opening)
        digest = sha(data)
        opening = json.loads(data)
        task_id = opening["task_id"]
        known = self.tasks.get(task_id)
        if known is not None:
            if known["opening"] != digest:
                raise ValueError("TASK_EXISTS")
            return known["head"]
        self.blobs[digest] = data
        self.openings[task_id] = {"doc": opening, "used": 0, "delegatee": "root"}
        self.tasks[task_id] = {"holder": "root", "stack": [], "head": digest,
                               "closed": False, "opening": digest, "depth": 0}
        return digest

    @property
    def revisions(self):
        """The capsule revisions in use, by task and parent, derived from the queued deliveries.

        A queued delegation holds its revision while it is unsettled and keeps it once a send of it may
        have started. One settled as failed or refused without ever being marked as sent holds none: the
        transport was never given that delivery. Whether a new capsule may then take the revision follows
        from the remaining holdings, other deliveries of the same document included. Reads of the
        stored bytes by code in this process are outside this rule. The map is derived, so no
        interruption can leave it disagreeing with the queue.
        """
        held = {}
        for record in self.pending.values():
            doc = record["doc"]
            if doc is None or (record["state"] in ("failed", "refused") and not record.get("sent", True)):
                continue
            # The revision check refuses another document at a held revision, so a revision names one document.
            held.setdefault((record["task_id"], doc["provenance"]["parent"]), {}).setdefault(
                doc["revision"], record["blob"])
        return held

    def capsule_reason(self, action, task_id, task, payload, digest, now):
        top = task["stack"][-1][2] if task is not None and task["stack"] else None
        if action != "TASK_DELEGATE":
            reason = C.record_reason(payload, TASK_ACTIONS[action][0], task_id=task_id, top=top)
            # A record that names the top capsule names an open task, so the opening is there.
            if reason is None and not C.open_at(self.openings[task_id]["doc"], now):
                reason = "TASK_WINDOW"
            return reason
        parent = self.capsules[top] if top else self.openings.get(task_id)
        return C.delegation_reason(
            payload, now=now, head=task["head"] if task is not None else None,
            task_id=task_id, parent=top, parent_record=parent["doc"] if parent else None,
            parent_used=parent["used"] if parent else 0,
            issuer=parent["delegatee"] if parent else None, holder=task["holder"] if task else None,
            registered=self.revisions.get((task_id, top), {}),
            in_flight=any(p["blob"] == digest and p["state"] in IN_FLIGHT for p in self.pending.values()),
        )

    def _document(self, intent_id, digest):
        """The document of a digest: the bytes under evaluation for this intent, or a retained one."""
        entry = self._evaluating.get(self.intent_task.get(intent_id))
        if (entry is not None and entry["intent_id"] == intent_id and entry["blob"] == digest
                and entry["data"] is not None):
            return json.loads(entry["data"])
        return self.get(digest)

    def resolve_controls(self, intent, now):
        action, scope = intent["action_id"], intent["scope"]
        src, dst = scope["from_slot"], scope["to_slot"]
        intent_id = intent["intent_id"]
        task_id = self.intent_task.get(intent_id)
        task = self.tasks.get(task_id)
        effectful = action in TASK_ACTIONS
        reason = None
        continuous = not effectful
        if effectful:
            digest = intent["payload_hash"].lower()
            payload = self._document(intent_id, digest)
            reason = self.capsule_reason(action, task_id, task, payload, digest, now)
            if reason:
                self.reasons[intent_id] = reason
            if task is not None:
                anchored = (intent["state_anchor_hash"].lower() == task["head"]
                            and task["holder"] == src and src != dst)
                returning = task["stack"] and task["stack"][-1][0] == dst
                continuous = bool(anchored and (action == "TASK_DELEGATE" or returning))
        return {
            "prerequisite_results": {"CAPSULE_BOUND": reason is None, "CHAIN_CONTINUOUS": continuous},
            "hard_block_flags": {"TASK_CLOSED": bool(effectful and task and task["closed"]),
                                 "DEPTH_EXCEEDED": bool(action == "TASK_DELEGATE" and task
                                                        and len(task["stack"]) >= MAX_DEPTH)},
            "manual_review_flags": {"BOUNDS_UNCERTAIN": False},
            "ambiguity_flags": [],
        }

    def resolve_evidence(self, intent, evidence, now):
        action = intent["action_id"]
        task = self.tasks.get(self.intent_task.get(intent["intent_id"]))
        stack = task["stack"] if task is not None else []
        items = []
        for item in evidence["items"]:
            kind, digest = item["evidence_type"], item["sha256"].lower()
            if kind in ("TASK_CAPSULE", "RESULT_RECORD"):
                if self._document(intent["intent_id"], digest) is None:
                    continue
                if kind == "TASK_CAPSULE" and action == "TASK_ESCALATE":
                    valid = bool(stack and digest == stack[-1][2])
                else:
                    valid = digest == intent["payload_hash"].lower()
            elif kind == "HOLDER_RECEIPT":
                valid = task is not None and digest == task["head"]
            elif kind == "DELEGATION_RECEIPT":
                valid = bool(stack and digest == stack[-1][1] and digest in self.receipts)
            else:
                valid = kind == "DECLARATION_BINDING" and digest == self.engine.declaration_hash.lower()
            items.append(dict(item, status="VALID" if valid else "INVALID"))
        return dict(evidence, items=items)

    def executions(self, permit):
        """Yield this permit's receipt seed if the Ledger recorded its execution.

        The SDK's architect read verifies the chain and reads the receipt and its
        event under one lock. A permit the Ledger does not know, or one without a
        recorded execution, yields nothing.
        """
        try:
            view = self.engine.architect_execution(permit, actor_scope="nc25.architect")
        except ledger.ContractViolation as error:
            if error.code in ("EXECUTION_UNKNOWN", "PERMIT_UNKNOWN"):
                return
            raise
        yield view["event"]["payload"]["receipt_seed"]

    def recorded(self, permit, downstream):
        return any(seed["outcome"] == "COMMITTED" and seed["downstream_receipt_hash"].lower() == downstream
                   for seed in self.executions(permit))

    def unreconciled(self, task_id, exclude=None):
        """Staged permits of the task whose execution the Ledger records and this orchestrator has not marked applied.

        Any recorded execution counts, a failed one included, while its delivery
        is stored or undelivered here. An application that an interruption cut
        short after its last change is listed too, and keeps the task waiting
        until resume() marks it applied.
        """
        permits = [permit for permit, record in self.pending.items()
                   if permit != exclude and record["task_id"] == task_id
                   and record["state"] in ("stored", "undelivered")]
        if not permits:
            return []
        # One read under one Ledger lock for all of them, rather than one read each.
        recorded = self.engine.architect_executions(permits, actor_scope="nc25.architect")
        return [permit for permit in permits if recorded[permit] is not None]

    def assignment(self, task_id, slot):
        """The digest of the capsule the slot holds for the task by its current delegation, or None.

        The capsule is the top of the task's stack, the one whose delegation made
        the slot the task's holder. None when the task is unknown or closed, when
        the slot does not hold it, or when its stack is empty. While a transition
        of the task that the Ledger records is not settled here, the holder and
        stack may still describe the earlier assignment, so this raises ValueError
        TASK_UNRECONCILED until resume() settles it; a failed Ledger read of that
        check raises too.
        """
        if self.unreconciled(task_id):
            raise ValueError("TASK_UNRECONCILED")
        task = self.tasks.get(task_id) if isinstance(task_id, str) else None
        if task is None or task["holder"] != slot or not task["stack"]:  # A closed task has an empty stack.
            return None
        return task["stack"][-1][2]

    def accept(self, slot):
        """Return accepted, rejected and held payload digests for a local slot.

        Distinct rows are read separately. An exact unconfirmed row is retained
        locally until the Ledger records an execution for its permit, or until
        this orchestrator marks the permit refused after reading the Ledger's
        invalidation of it: a commit refused with the invalidation's reason, or
        an authority refusal of a delivery never marked as sent; an invalidation
        that this orchestrator has not read does not release it. An exact confirmed row of a delivery still being
        made, uncertain or stored is retained until this orchestrator settles it locally: it is
        accepted once the recorded commit is applied and rejected once the
        delivery is marked failed or its permit definitively refused; a readable
        Ledger record alone does not release it. A confirmed row of a delivery this orchestrator
        has given up (undelivered) is rejected and acknowledged at once: its
        commit can record only a failed delivery. An unconfirmed row cannot
        acknowledge its attempt, and a row of an attempt the delivery record
        does not name is treated like one. A row matching
        the sole confirmed binding can acknowledge it and remove other rows for
        that attempt from the transport queue. An accepted attempt is reported
        at most once during the life of this reader. An accepted digest reports
        a delivery the Ledger recorded and this orchestrator applied; it does not
        say that the slot still holds the task, since a later transition of the
        task can already be recorded. A row the transport shows incomplete is
        left out, as if it were absent; accept_report() names it.
        """
        report = self.accept_report(slot)
        return report["accepted"], report["rejected"], report["held"]

    def accept_report(self, slot):
        """accept() with the rows it could not read.

        Returns accepted, rejected and held as accept() does, and malformed, with
        one entry for each row the transport showed that transport_row_ok() does not
        admit, with its attempt when that is a nonempty string and the reason
        TRANSPORT_ROW_INCOMPLETE. Such a row is neither held nor acknowledged, the
        other rows of the slot are read as if it were absent, and it stays in the
        transport's queue until an acknowledgment of its attempt removes all rows
        of that attempt. A row's key compares in upper case, as the permit does.
        """
        seen, messages, malformed = set(), [], []
        for row in [*self.held.get(slot, []), *self.transport.show(slot)]:
            if not transport_row_ok(row):
                attempt = row.get("attempt") if isinstance(row, Mapping) else None
                malformed.append({"attempt": attempt if isinstance(attempt, str) and attempt else None,
                                  "reason": "TRANSPORT_ROW_INCOMPLETE"})
                continue
            identity = (row["slot"], row["attempt"], row["key"].upper(), sha(row["payload"]))
            if identity not in seen:
                seen.add(identity)
                messages.append(row)
        # An interrupted Ledger read or ACK leaves the entire snapshot available for retry.
        self.held[slot] = messages
        records = {record["permit"]: dict(record) for record in self.pending.values() if record["dst"] == slot}
        bindings = {attempt: {binding} for (dst, attempt), binding in self.attempt_bindings.items() if dst == slot}
        for record in records.values():
            if record["downstream"] is not None:
                bindings.setdefault(record["attempt"], set()).add((record["permit"], record["blob"]))

        accepted, rejected, held = [], [], []
        acknowledge, newly_accepted = {}, set()
        for message in messages:
            digest = sha(message["payload"])
            attempt, permit = message["attempt"], message["key"].upper()
            record = records.get(permit)
            candidates = bindings.get(attempt, ())
            confirmed = (permit, digest) in candidates
            if message["slot"] != slot or record is None or record["blob"] != digest:
                rejected.append(digest)
                continue
            if not confirmed or record["attempt"] not in (None, attempt):
                # A sibling's ACK can empty the queue before this permit is settled.
                if record["state"] == "refused" or any(self.executions(permit)):
                    rejected.append(digest)
                else:
                    held.append(message)
                continue
            if len(candidates) > 1:
                held.append(message)
                continue

            identity = (slot, attempt)
            acknowledge[attempt] = None
            if identity in self.accepted_attempts:
                continue
            if record["state"] in ("delivering", "uncertain", "stored"):
                if record.get("request") is not None:
                    # An interrupted commit may have reached disk. Keep the queue
                    # row when its recorded state cannot be checked.
                    next(self.executions(permit), None)
                held.append(message)
            elif record["state"] == "committed" and self.recorded(
                    permit, self.intakes.get(permit) if self.intake else record["downstream"]):
                accepted.append(digest)
                newly_accepted.add(identity)
            else:
                rejected.append(digest)

        if acknowledge:
            self.transport.ack(slot, list(acknowledge))
        self.accepted_attempts.update(newly_accepted)
        if held:
            self.held[slot] = held
        else:
            self.held.pop(slot, None)
        return {"accepted": accepted, "rejected": rejected,
                "held": [sha(message["payload"]) for message in held], "malformed": malformed}

    def take_in(self, slot):
        """In intake mode, confirm the identity of each envelope a stored delivery left for the slot.

        For every complete row of the slot whose key names a delivery to this slot
        that the transport stored, under the attempt that delivery recorded and
        with its bytes, the receiver keeps the envelope and makes an intake
        receipt, the SHA-256 of the canonical [slot, attempt, permit, payload
        digest]. The receipt says that the receiver holds that exact envelope; it
        does not start the work, which waits for accept() and assignment() after
        the commit. It reads the rows the reader already holds and those the
        transport shows, and returns the receipt of each such delivery by its
        permit. It keeps each such row with the rows the reader holds, as
        accept() keeps rows, unless a row of the same slot, attempt, key and
        bytes is already there; it acknowledges none, so the transport's queue
        is left as it was. Outside intake mode it raises ValueError INTAKE_MODE.
        """
        if not self.intake:
            raise ValueError("INTAKE_MODE")
        receipts, held = {}, self.held.get(slot, [])
        kept = {(row["slot"], row["attempt"], row["key"].upper(), sha(row["payload"]))
                for row in held if transport_row_ok(row)}
        for row in [*held, *self.transport.show(slot)]:
            if not transport_row_ok(row) or row["slot"] != slot:
                continue
            permit, digest = row["key"].upper(), sha(row["payload"])
            record = self.pending.get(permit)
            if (record is None or record["dst"] != slot or record["state"] != "stored"
                    or record["attempt"] != row["attempt"] or record["blob"] != digest):
                continue
            if (slot, row["attempt"], permit, digest) not in kept:
                # The receipt says that the receiver holds this envelope, so the reader keeps it as accept() keeps rows,
                # and it does so before the receipt exists, so that an interruption leaves no receipt without its row.
                kept.add((slot, row["attempt"], permit, digest))
                self.held.setdefault(slot, []).append(row)
            receipts[permit] = self.intakes.setdefault(
                permit, sha(C.canonical([slot, row["attempt"], permit, digest])))
        return receipts

    def handoff(self, action, task_id, src, dst, payload=None, *, hold_before_commit=False, extra_evidence=(),
                operation=None):
        """Evaluate one transition and, for an issued permit, send its envelope and commit it.

        operation is the caller's own key for this handoff, used once. The intent
        and its idempotency key are made from it. It is registered after the checks
        of this method and right before the Ledger is asked to evaluate, and
        operation() answers for it after a reply lost from then on; an error before
        that leaves the key unknown and free. A key
        outside OPERATION_KEY raises ValueError OPERATION_KEY, and a key used
        before raises OPERATION_EXISTS, both before a step. Without a key the
        intent and idempotency key are made from the task and step as before.
        """
        if not C.task_id_ok(task_id):
            raise ValueError("TASK_ID")
        if not isinstance(action, str) or (action != FALLBACK and action not in TASK_ACTIONS):
            raise ValueError("HANDOFF_ACTION")
        if operation is not None:
            if not isinstance(operation, str) or OPERATION_KEY.fullmatch(operation) is None:
                raise ValueError("OPERATION_KEY")
            if operation in self.operations:
                raise ValueError("OPERATION_EXISTS")
        extra = extra_items(action, extra_evidence)
        if task_id in self._evaluating or self.unreconciled(task_id):
            # Resolve the original decision or recorded execution before another handoff.
            raise ValueError("TASK_UNRECONCILED")
        effectful = action != FALLBACK
        data = None
        if effectful and payload is not None:
            try:
                json.dumps(payload, allow_nan=False)  # The capsule encoder writes NaN and the infinities.
                data = C.canonical(payload)
                # How deep a process can read depends on its stack, so the limit is that of the Ledger's documents.
                if ledger._nesting_exceeds(json.loads(data), ledger.MAX_NESTING_DEPTH):
                    raise ValueError("NESTING_DEPTH")
            except (TypeError, ValueError, RecursionError):
                # A payload with no JSON form, or with a string that UTF-8 cannot encode, is refused before a step.
                raise ValueError("DOCUMENT_ENCODING") from None
        self.step += 1
        task = self.tasks.get(task_id)
        head = task["head"] if task is not None else ZERO
        stack = task["stack"] if task is not None else []
        digest = sha(data) if data is not None else ZERO
        now = ledger.utc_text(self.clock.now())
        intent_id = f"intent-{task_id}-{self.step}"
        idempotency_key = f"idem-{task_id}-{self.step}"
        if operation is not None:
            # A caller's key takes a colon, which a task-and-step name never has, so the two cannot meet.
            intent_id, idempotency_key = f"intent:{operation}", f"idem:{operation}"
        intent = {
            "message_type": "intent", "intent_id": intent_id,
            "idempotency_key": idempotency_key, "connector_id": self.grant["connector_id"],
            "requester_id": self.grant["subject_id"], "authority_grant_id": self.grant["grant_id"],
            "binding": self.grant["binding"], "action_id": action,
            "target_system_id": "local-task-transport" if effectful else "local-fallback",
            "scope": {"from_slot": src, "to_slot": dst},
            "resource_claims": {TASK_ACTIONS[action][1]: 1} if effectful else {},
            "received_at": now, "payload_hash": digest, "history_summary_hash": head,
            "state_anchor_hash": head,
            "prerequisite_results": {"CAPSULE_BOUND": True, "CHAIN_CONTINUOUS": True},
            "hard_block_flags": {"TASK_CLOSED": False, "DEPTH_EXCEEDED": False},
            "manual_review_flags": {"BOUNDS_UNCERTAIN": False}, "ambiguity_flags": [],
        }
        capsule_evidence = stack[-1][2] if action == "TASK_ESCALATE" and stack else digest
        refs = {"TASK_CAPSULE": capsule_evidence, "RESULT_RECORD": digest, "HOLDER_RECEIPT": head,
                "DELEGATION_RECEIPT": stack[-1][1] if stack else ZERO,
                "DECLARATION_BINDING": self.engine.declaration_hash.lower()}
        kinds = TASK_ACTIONS[action][2] if effectful else ("DECLARATION_BINDING",)
        evidence = {
            "message_type": "evidence_bundle", "intent_id": intent_id, "collected_at": now,
            "items": [{"evidence_type": kind, "ref": f"evidence://synthetic/task-handoff/{kind.lower()}",
                       "sha256": refs[kind].upper(), "status": "VALID"} for kind in kinds] + extra,
        }
        # Use the SDK's submitted identity. The permit itself binds resolved evidence.
        request_hash = ledger.submitted_request_hash(intent, evidence)
        if effectful:
            self._evaluating[task_id] = {
                "request_hash": request_hash, "intent_id": intent_id,
                "action": action, "src": src, "dst": dst, "head": head, "blob": digest, "data": data,
                # A release of an unused permit removes the bytes only if no earlier call stored them.
                "fresh": digest not in self.blobs,
            }
        # The resolvers read the bytes under evaluation from the record above; the
        # store receives them only when a permit is issued and the delivery is staged.
        self.intent_task[intent_id] = task_id
        if operation is not None:
            # Registered before the Ledger is asked, so a reply lost from here on can still be read by the key.
            self.operations[operation] = {"task_id": task_id, "action": action, "intent": intent_id,
                                          "request_hash": request_hash}
        try:
            result = self.engine.evaluate_intent(intent, evidence, "nc25.operator")
        finally:
            self.intent_task.pop(intent_id, None)
        permit = result.get("permit_hash")
        out = {"disposition": result["disposition"], "code": result["message_code"], "permit": permit,
               "request_hash": result["request_hash"], "intent": intent_id, "operation": operation}
        if not effectful:
            return out
        if result["disposition"] in ledger.NON_EXECUTABLE:
            del self._evaluating[task_id]
            return out
        if result["disposition"] != "ALLOW":
            raise ledger.IntegrityViolation("HANDOFF_DECISION")
        view = self._permit_view(permit, self._evaluating[task_id])
        record = self._stage(task_id, permit, view["permit_body"])
        # The first send makes the checks of every resend: an ALLOW that arrives late sends nothing.
        out["transport"], stopped = self.send_checked(record)
        if stopped is not None:
            out.update(stopped)
            return out
        if not hold_before_commit:
            out.update(self.commit(permit))
        return out

    def operation(self, key):
        """What the Ledger and this orchestrator hold for the handoff a caller named with this key.

        Reads the Ledger's decision for the request that handoff submitted and,
        when the decision issued a permit, the Ledger's recorded execution of it
        and the delivery staged here for it. The answer holds the key, task,
        action, intent and request hash; the disposition and the Ledger's
        decision code, both None while the Ledger records no decision; the
        permit; the local delivery state and the commit code of a delivery
        settled as refused, None while nothing is staged here; and the recorded
        outcome and receipt hash, None while the Ledger records no execution. A
        decision that names another request or intent raises IntegrityViolation
        OPERATION_DECISION. An unknown key raises ValueError OPERATION_UNKNOWN,
        and a failed Ledger read raises.
        """
        entry = self.operations.get(key) if isinstance(key, str) else None
        if entry is None:
            raise ValueError("OPERATION_UNKNOWN")
        out = {"operation": key, "task_id": entry["task_id"], "action": entry["action"], "intent": entry["intent"],
               "request_hash": entry["request_hash"], "disposition": None, "decision_code": None, "permit": None,
               "delivery": None, "commit_code": None, "outcome": None, "receipt": None}
        try:
            decision = self.engine.architect_decision(entry["request_hash"], actor_scope="nc25.architect")
        except ledger.ContractViolation as error:
            if type(error) is not ledger.ContractViolation or error.code != "DECISION_UNKNOWN":
                raise
            return out
        if decision["request_hash"] != entry["request_hash"] or decision["intent_id"] != entry["intent"]:
            raise ledger.IntegrityViolation("OPERATION_DECISION")
        out.update(disposition=decision["disposition"], decision_code=decision["message_code"],
                   permit=decision.get("permit_hash"))
        if out["permit"] is None:
            return out
        record = self.pending.get(out["permit"])
        if record is not None:
            out.update(delivery=record["state"], commit_code=record.get("commit_code"))
        try:
            view = self.engine.architect_execution(out["permit"], actor_scope="nc25.architect")
        except ledger.ContractViolation as error:
            if type(error) is not ledger.ContractViolation or error.code != "EXECUTION_UNKNOWN":
                raise
            return out
        out.update(outcome=view["receipt"]["outcome"], receipt=view["receipt"]["receipt_hash"].lower())
        return out

    def _permit_view(self, permit, entry):
        """Read the permit an evaluation issued and check that it is the one that evaluation asked for.

        The payload hash the permit seals must be the hash of the document about to be sent. A permit
        that seals none, which is the earlier form of the body, is refused like one that seals another.
        """
        view = self.engine.architect_permit(permit, actor_scope="nc25.architect")
        body = view["permit_body"]
        if (view["permit_hash"] != permit or ledger.sha256_hex(body) != permit
                or body["intent_id"] != entry["intent_id"] or body["action_id"] != entry["action"]
                or body["state_anchor_hash"] != entry["head"].upper()
                or body.get("payload_hash") != entry["blob"].upper()):
            raise ledger.IntegrityViolation("HANDOFF_PERMIT")
        return view

    def _stage(self, task_id, permit, body):
        """Hand the original bytes to the delivery queue before forgetting the evaluation."""
        entry = self._evaluating[task_id]
        digest, data, action = entry["blob"], entry["data"], entry["action"]
        if data is None or sha(data) != digest:
            raise ledger.IntegrityViolation("HANDOFF_PAYLOAD")
        doc = json.loads(data) if action == "TASK_DELEGATE" else None
        self.blobs[digest] = data
        # Recovery finishes a stage whose permit is already queued, and an interruption after insertion must
        # never reset an existing delivery. The capsule revision follows from the queue entry itself.
        # The permit's time bounds are kept for the clock reading immediately before each send.
        record = self.pending.setdefault(permit, {
            "permit": permit, "task_id": task_id, "action": action, "src": entry["src"], "dst": entry["dst"],
            "blob": digest, "attempt": None, "downstream": None, "state": "delivering",
            "doc": doc, "reason": None, "issued_at": body["issued_at"], "expires_at": body["expires_at"],
            "sent": False,
        })
        del self._evaluating[task_id]
        return record

    def _recover_evaluation(self, task_id):
        """Consult the original decision without submitting another request."""
        entry = self._evaluating[task_id]
        try:
            decision = self.engine.architect_decision(entry["request_hash"], actor_scope="nc25.architect")
        except ledger.ContractViolation as error:
            # Only a completed lookup with no decision releases this serial task.
            if type(error) is not ledger.ContractViolation or error.code != "DECISION_UNKNOWN":
                raise
            del self._evaluating[task_id]
            return
        if (decision["request_hash"] != entry["request_hash"] or decision["intent_id"] != entry["intent_id"]):
            raise ledger.IntegrityViolation("HANDOFF_DECISION")
        if decision["disposition"] in ledger.NON_EXECUTABLE:
            del self._evaluating[task_id]
            return
        if decision["disposition"] != "ALLOW":
            raise ledger.IntegrityViolation("HANDOFF_DECISION")
        permit = decision["permit_hash"]
        view = self._permit_view(permit, entry)
        body = view["permit_body"]
        if permit in self.pending:
            # An interrupted stage already queued this permit; its delivery settles as any other.
            self._stage(task_id, permit, body)
            return
        if view["consumed"]:
            # This orchestrator never staged the permit, so nothing here can have executed it.
            raise ledger.IntegrityViolation("HANDOFF_PERMIT")
        if not view["reservation_active"] or view["invalidated_reason"]:
            # The Ledger reports the permit unusable: release the task without staging the delivery.
            # A permit the shared clock reads expired, with no recorded invalidation, is staged; the check before a send finds it
            # expired, the never-sent delivery is given up, and its commit lets the Ledger settle the permit.
            # A stage interrupted before its queue entry may have stored the bytes; they leave again.
            if entry["fresh"]:
                self.blobs.pop(entry["blob"], None)
            del self._evaluating[task_id]
            return
        self._stage(task_id, permit, body)

    def deliver(self, record):
        """Store the envelope under its permit and classify the transport answer.

        A complete acknowledgment says STORED, with a nonempty string attempt_id
        and a 64-digit hexadecimal payload_hash, and the transport's row of that
        attempt carries a nonempty string slot and attempt, a key shaped like a
        permit hash, and the stored bytes. A complete acknowledgment whose digest
        and row name this slot, attempt, permit and bytes is a delivery. A
        refusal status (CONFLICT or REFUSED), or a complete acknowledgment whose
        digest or row names another slot, attempt, permit or bytes, is a failed
        delivery. Any other answer, an incomplete one included, or an answer that
        raises while it is read, leaves the delivery uncertain. Resume can
        resend it under the same permit after checking current authority. A confirmation that disagrees with
        the existing binding for a slot and attempt returns TRANSPORT_ATTEMPT_CONFLICT
        and also leaves the delivery uncertain. Only a delivery being made or left
        uncertain is sent: any other record raises DELIVERY_STATE before the
        transport is called, so a settled delivery cannot be sent again. This
        method does not check authority, task head or windows: send_checked()
        checks them before the first send of a handoff and before every resend,
        and other code in the process is trusted.
        The record marks the send before calling the transport: a false mark means the transport
        was certainly never called, a true one only that a send may have started. Once the mark is
        set, the delegation keeps its capsule revision even if the call never happened.
        """
        if record["state"] not in ("delivering", "uncertain"):
            # A stored, refused or settled delivery keeps its state; a resend could reset it.
            raise ValueError("DELIVERY_STATE")
        permit, dst, digest = record["permit"], record["dst"], record["blob"]
        # Noted before the call, so a false mark proves that the transport was never called, and a true
        # one means only that a send may have started.
        record["sent"] = True
        try:
            receipt = self.transport.send(dst, permit, self.blobs[digest])
            state, attempt, downstream, status = self.classify(receipt, permit, dst, digest)
        except BaseException:
            # The envelope may be stored; resume() checks authority before any resend.
            record["state"] = "uncertain"
            raise
        record.update(attempt=attempt, downstream=downstream, state=state)
        return status

    def classify(self, receipt, permit, dst, digest):
        """Return the delivery state, attempt, downstream digest and status that an answer establishes.

        The answer is read once, as one canonical snapshot: the fields checked and the digest
        recorded come from the same bytes, whatever the transport does to its object afterwards.
        """
        permit = permit.upper()
        if not isinstance(receipt, Mapping):
            return "uncertain", None, None, None
        snapshot = C.canonical(dict(receipt))
        answer = json.loads(snapshot)
        status = answer.get("status")
        if status == "STORED":
            attempt, stored = answer.get("attempt_id"), answer.get("payload_hash")
            row = None
            if isinstance(attempt, str) and attempt and isinstance(stored, str) and HEX64.fullmatch(stored):
                row = self.transport.row(dst, attempt)
            # Missing or unusable evidence is not evidence of another permit: an incomplete
            # answer stays uncertain.
            if not transport_row_ok(row):
                return "uncertain", attempt, None, status
            # The row's key may come back in either case; the permit is held in the Ledger's upper case.
            if (stored.lower() == digest and row["slot"] == dst and row["attempt"] == attempt
                    and row["key"].upper() == permit and sha(row["payload"]) == digest):
                binding = (permit, digest)
                if self.attempt_bindings.setdefault((dst, attempt), binding) != binding:
                    return "uncertain", attempt, None, "TRANSPORT_ATTEMPT_CONFLICT"
                return "stored", attempt, sha(snapshot), status
            return "undelivered", attempt, None, status
        if status in REFUSALS:
            return "undelivered", answer.get("attempt_id"), None, status
        return "uncertain", None, None, status

    def commit(self, permit):
        if not isinstance(permit, str) or not HEX64.fullmatch(permit):
            return {"outcome": "NOT_STAGED"}
        # A permit hash is accepted in either case; the queue keeps the Ledger's upper case.
        permit = permit.upper()
        record = self.pending.get(permit)
        if record is None:
            # A fallback permit or an unknown permit has no staged delivery here.
            return {"outcome": "NOT_STAGED"}
        if record["state"] in TERMINAL:
            # A settled permit is not committed again; the answer names the outcome the Ledger recorded.
            return {"outcome": "REPLAY_REFUSED", "receipt": record["receipt"],
                    "recorded": "COMMITTED" if record["state"] == "committed" else "FAILED"}
        if record["state"] in ("delivering", "uncertain"):
            return {"outcome": "PENDING"}
        if record["state"] == "refused":
            return {"outcome": "REFUSED", "commit_code": record["commit_code"]}
        if self.unreconciled(record["task_id"], exclude=permit):
            return {"outcome": "PENDING", "reason": "TASK_UNRECONCILED"}
        task = self.tasks[record["task_id"]]
        request = record.get("request")
        # Refresh the store before deciding absence permits a new request.
        already_recorded = any(self.executions(permit))
        if already_recorded and request is None:
            return {"outcome": "PENDING", "reason": "EXECUTION_REQUEST_UNAVAILABLE"}
        if not already_recorded:
            now = self.clock.now()
            record["reason"] = self.closed_window(record, now)
            downstream = None if record["reason"] else record["downstream"]
            if downstream is not None and self.intake:
                # The receiver's confirmation that it holds this envelope, not the transport's, is the evidence.
                downstream = self.intakes.get(permit)
                if downstream is None:
                    return {"outcome": "PENDING", "reason": "INTAKE_PENDING"}
            request = {
                "message_type": "execution_request", "permit_hash": permit,
                "connector_id": self.grant["connector_id"], "binding": self.grant["binding"],
                "state_anchor_hash": task["head"], "outcome": "COMMITTED" if downstream else "FAILED",
                "downstream_receipt_hash": downstream, "committed_at": ledger.utc_text(now),
            }
            # An exact retry returns the stored receipt if the Ledger response was lost.
            record["request"] = request
        try:
            done = self.engine.commit_execution(dict(request), "nc25.executor", route_permit_hash=permit)
        except ledger.IntegrityViolation as error:
            # The Ledger reports its own record or the permit's integrity broken. That is not a refusal,
            # so no permit read follows it; the delivery keeps its state and a later commit tries again.
            return {"outcome": "INTEGRITY_FAILURE", "commit_code": error.code}
        except ledger.ContractViolation as error:
            # The orchestrator reads its local Ledger. The transport receives no reader scope.
            pending = {"outcome": "PENDING", "commit_code": error.code}
            try:
                status = self.engine.architect_permit(permit, actor_scope="nc25.architect")
            except Exception:
                # The refusal of this commit alone does not establish a terminal permit state.
                return pending
            if (status["permit_hash"] == permit and status["consumed"] is False
                    and status["reservation_active"] is False and status["invalidated_reason"] == error.code):
                record.update(state="refused", commit_code=error.code)
                return {"outcome": "REFUSED", "commit_code": error.code}
            return pending
        receipt_hash = done["receipt_hash"].lower()
        record["receipt"] = receipt_hash
        if done["outcome"] == "COMMITTED":
            self.apply_transition(record, task, receipt_hash)
            record["state"] = "committed"
        else:
            record["state"] = "failed"
        return {"outcome": done["outcome"], "receipt": receipt_hash}

    def closed_window(self, record, now):
        """The reason, CAPSULE_WINDOW or TASK_WINDOW, why a staged transition's window does not hold now, or None.

        The window has closed, or, after the clock stepped back, has not yet opened.
        """
        if record["doc"] is not None and not C.open_at(record["doc"], now):
            return "CAPSULE_WINDOW"
        if not C.open_at(self.openings[record["task_id"]]["doc"], now):
            return "TASK_WINDOW"
        return None

    def apply_transition(self, record, task, receipt):
        # A retry after an interrupted commit gets the stored receipt. The plan holds
        # absolute values computed once, so applying it again leaves the same state.
        plan = record.get("plan")
        if plan is None:
            stack = list(task["stack"])
            used = {blob: self.capsules[blob]["used"] + 1 for _, _, blob in stack}
            closed = task["closed"]
            if record["action"] == "TASK_DELEGATE":
                stack.append((record["src"], receipt, record["blob"]))
            else:
                stack.pop()
                # The first delegation came from the root, so a return that empties the stack goes to the root.
                closed = record["action"] == "RESULT_RETURN" and not stack
            plan = {"opening_used": self.openings[record["task_id"]]["used"] + 1, "capsules_used": used,
                    "task": {"stack": stack, "holder": record["dst"], "head": receipt,
                             "depth": len(stack), "closed": closed}}
            record["plan"] = plan
        self.openings[record["task_id"]]["used"] = plan["opening_used"]
        if record["action"] == "TASK_DELEGATE":
            self.capsules[record["blob"]] = {"doc": record["doc"], "used": 1, "delegatee": record["dst"]}
        for blob, used in plan["capsules_used"].items():
            self.capsules[blob]["used"] = used
        task.update(plan["task"], stack=list(plan["task"]["stack"]))
        self.receipts.add(receipt)

    def unsent_permit_invalidation(self, record):
        """The Ledger's invalidation reason for the unused permit of a delivery never marked as sent, or None.

        Such a delivery cannot have reached a receiver; once the Ledger reports its permit unconsumed, its
        reservation inactive and an invalidation reason, the permit can never execute. A failed read raises,
        as the other reads of a resend do; any other report gives None.
        """
        if record.get("sent", True):
            return None
        status = self.engine.architect_permit(record["permit"], actor_scope="nc25.architect")
        reason = status.get("invalidated_reason")
        if (status.get("permit_hash") == record["permit"] and status.get("consumed") is False
                and status.get("reservation_active") is False and isinstance(reason, str) and reason):
            return reason
        return None

    def retry_delivery_refusal(self, record):
        """Check authority against the current task head, and the bytes, before a send.

        Returns the reason of a refusal, or an empty string when the send may go
        ahead. An integrity failure the Ledger raises, an answer that is not one
        about this permit or neither verifies it nor names a reason, and stored
        bytes or a digest in the queue entry that
        are not those of the payload hash the permit seals raise
        IntegrityViolation; send_checked() reports each as INTEGRITY_FAILURE.
        """
        permit = record["permit"]
        if self.unreconciled(record["task_id"], exclude=permit):
            return "TASK_UNRECONCILED"
        head = self.tasks[record["task_id"]]["head"]
        if not isinstance(head, str) or not HEX64.fullmatch(head):
            return "EXECUTION_STATE_ANCHOR"
        try:
            proof = self.engine.architect_permit_verification(
                permit, actor_scope="nc25.architect", state_anchor_hash=head,
            )
        except ledger.IntegrityViolation:
            raise
        except ledger.ContractViolation as error:
            return error.code
        if isinstance(proof, dict) and proof.get("permit_hash") == permit.upper():
            if proof.get("verified") is True:
                try:
                    self._require_approved_bytes(record)
                except ledger.IntegrityViolation:
                    raise
                except ledger.ContractViolation as error:
                    return error.code
                return ""
            reason = proof.get("reason")
            if proof.get("verified") is False and isinstance(reason, str) and reason:
                return reason
        raise ledger.IntegrityViolation("RETRY_PERMIT_UNVERIFIED")

    def _require_approved_bytes(self, record):
        """Refuse a delivery whose stored bytes are not the document its permit approved.

        The queue entry names the bytes by their digest, and both live in this process and may
        have changed since the entry was staged. The payload hash is read from the Ledger's
        permit. Other code in the process is trusted between this check and the send.
        """
        body = self.engine.architect_permit(record["permit"], actor_scope="nc25.architect")["permit_body"]
        data, sealed = self.blobs.get(record["blob"]), body.get("payload_hash")
        if type(data) is not bytes or sealed != sha(data).upper() or sealed != record["blob"].upper():
            raise ledger.IntegrityViolation("HANDOFF_PERMIT")

    def send_checked(self, record):
        """Send a staged delivery only while the checks of a send still hold.

        The first send of a handoff and every resend take this path. Only a
        delivery being made or left uncertain is taken, by the rule of deliver():
        any other record raises DELIVERY_STATE before a window is read, so a
        stored or settled delivery keeps its state. The capsule
        and task windows are read first; the Ledger then checks the permit
        against the current task head, and the bytes about to be sent are compared
        with the payload hash the permit seals; the clock is read once more immediately
        before the send, and the windows and the permit's time bounds are checked
        against that reading, by the Ledger's own rule for those bounds. The
        declaration's and the grant's periods are not read again there, since
        the permit's expiry is capped by their ends. Both had begun when the
        permit was issued, so of them the Ledger's check asks only for the ends. Returns
        the status of deliver() and None once the envelope is handed to the
        transport. Otherwise returns None and what stopped the send: None when a
        window reads closed, or when the permit of a delivery never marked as
        sent reads expired at the Ledger's check or at the last reading, after
        marking the delivery undelivered, so that its commit asks the Ledger to
        record a failed delivery, and a refusal of that commit settles the
        delivery as refused only when the permit's recorded invalidation reason
        matches the refusal code; PENDING with the reason of a refused
        check; INTEGRITY_FAILURE with the code of an integrity failure the check
        met, the delivery keeping its state; or REFUSED with the Ledger's
        invalidation reason for a delivery never marked as sent whose permit the
        Ledger reports unusable. A window that closes after the last reading can
        still let the envelope reach the transport.
        """
        if record["state"] not in ("delivering", "uncertain"):
            # A stored, refused or settled delivery keeps its state: a closed window would reset it.
            raise ValueError("DELIVERY_STATE")
        if self.closed_window(record, self.clock.now()):
            record["state"] = "undelivered"
            return None, None
        try:
            refusal = self.retry_delivery_refusal(record)
        except ledger.IntegrityViolation as error:
            # Not a refusal of this send, so no permit read follows; nothing is sent and the state is kept.
            return None, {"outcome": "INTEGRITY_FAILURE", "reason": error.code}
        if refusal:
            invalidated = self.unsent_permit_invalidation(record)
            if invalidated:
                # Never sent, and the Ledger's own record says the permit can never execute.
                record.update(state="refused", commit_code=invalidated)
                return None, {"outcome": "REFUSED", "commit_code": invalidated}
            if refusal == "PERMIT_EXPIRED" and not record.get("sent", True):
                # Never sent, and the Ledger's own check reads the permit expired, so no send can follow. The
                # delivery is given up; its commit asks the Ledger to record the failed delivery, and the Ledger
                # settles the permit at its own clock and under its own lock. It records the failure or refuses
                # the commit, and a refusal settles the delivery only when the permit's recorded invalidation
                # reason matches the refusal code.
                record["state"] = "undelivered"
                return None, None
            return None, {"outcome": "PENDING", "reason": refusal}
        # The authority check reads the Ledger; a window or a permit that closed
        # during those reads is caught here, immediately before the send.
        now = self.clock.now()
        if self.closed_window(record, now):
            record["state"] = "undelivered"
            return None, None
        expired = ledger._permit_time_refusal(record, now)
        if expired == "PERMIT_EXPIRED" and not record.get("sent", True):
            # A delivery never sent whose permit the authority check read as live and this last reading finds
            # expired is given up and settled by the Ledger as above.
            record["state"] = "undelivered"
            return None, None
        if expired:
            # The check would now refuse: the delivery waits as that refusal would leave it.
            return None, {"outcome": "PENDING", "reason": expired}
        return self.deliver(record), None

    def resume(self):
        """Complete staged transitions while this orchestrator is still alive.

        First, executions that the Ledger already records are read back and
        applied; one whose read-back is refused stays recorded and waiting, and
        its task keeps refusing new transitions. Next, the staged deliveries that
        need no transport are committed. A missing evaluation reply is resolved
        by reading the original decision. A failed read leaves the evaluation
        pending and blocks new handoffs of that task; it does not hold a delivery
        that an interrupted stage already queued, which is handled as any other
        unsettled one: that delivery can be sent and committed in the same call
        that then raises the read's error, and commit() reports its outcome.
        Once the read succeeds, an issued permit that an
        interrupted stage already queued is only finished. One never staged and found consumed raises
        IntegrityViolation and the task stays on hold; one never staged whose
        reservation the Ledger reports inactive or invalidated releases the
        task, resume stages nothing for it, and bytes an interrupted stage
        stored leave the store unless an earlier call stored them. A permit
        that the clock, shared with the Ledger, reads expired without a
        recorded invalidation is staged like any other. The authority check
        before a send finds it expired, and a delivery never marked as sent is
        then given up, and its commit asks the Ledger to record a failed
        delivery, which lets the Ledger settle the permit at its own clock and
        under its own lock; a refusal of that commit settles the delivery as
        refused only under the commit-refusal rule below, when the permit's
        recorded invalidation reason matches the refusal code. Each unresolved delivery,
        including one left in flight, can be sent again under its permit
        after a read-only check of current authority and task head. A refusal
        of that check leaves the delivery unsent and unsettled, uncertain or still
        in flight, and yields PENDING with the refusal code, unless the delivery
        was never marked as sent and the Ledger reports its permit unconsumed,
        its reservation inactive and an invalidation reason: that delivery is
        settled as refused with the reason. A delegation settled as failed or
        refused without ever being marked as sent holds no capsule revision.
        The check and the remote send are separate operations. The commit of a
        delivery still waits for any recorded execution of its task that is not
        yet settled locally.
        A delivery whose capsule or task window is found closed is not sent again:
        the window is checked before the authority check and again right
        after it, immediately before the send; a window that closes after that
        last check can still let the envelope reach the transport. The permit's time bounds are checked
        there too, after the window, by the Ledger's rule. A permit that the authority check read as live
        and this last reading finds expired, while the windows are still open, gives up a delivery never marked
        as sent, as above, and leaves one that was marked as sent unsent and
        unsettled, yielding PENDING with PERMIT_EXPIRED; if a window closed
        too, the commit asks the Ledger to record a failed delivery, which it
        refuses; while the declaration still accepts commits, the commit-refusal
        rule below then settles the delivery as refused. A reading more than
        five seconds before the permit's issue, after the clock stepped back,
        yields PENDING with EXECUTION_TIME_PRECEDES_PERMIT; a commit stamped at
        such a reading is refused with that code once the Ledger's earlier
        checks pass, and that refusal records no invalidation, so the delivery
        stays PENDING; a commit stamped once the clock reads no more than five
        seconds before the permit's issue passes that check, so the Ledger
        records the failed delivery when its other checks pass, and an expired
        permit is refused as above. When the authority check itself refuses, resume
        yields PENDING with that cause without reading the window again, or
        settles as refused, which is final, a never-sent delivery whose permit
        the Ledger reports invalidated; for a delivery left PENDING, a later
        resume that finds the window closed asks for the failed delivery, which
        the Ledger refuses if the permit has expired by then.
        If the window closes during the
        send itself, the envelope may still reach the transport; the commit
        asks the Ledger to record a failed delivery if the window is closed
        when it builds its request. For an unsettled delivery whose window it finds closed,
        resume asks the Ledger to record a failed delivery. A recorded failure
        returns FAILED with its
        receipt hash. On commit refusal, the orchestrator queries the permit and
        returns REFUSED only if that permit is unused, its reservation is
        inactive and its invalidation reason matches the refusal code. Otherwise
        it returns PENDING, including when the permit cannot be read. Both
        outcomes retain the original commit code. While another recorded
        transition of the task waits, the orchestrator returns PENDING after
        reading recorded executions and before submitting a commit. Resume
        commits stored and undelivered permits, then handles each evaluation
        lookup independently, then retries unsettled deliveries per permit.
        An Exception, other than an evaluation lookup refused with
        DECISION_UNKNOWN, which releases its task, leaves its own evaluation or permit unsettled,
        and while that permit's recorded execution stays unsettled the other
        commits of its task wait too. A commit, and the authority check before
        a resend, also read the recorded executions of the task's other permits
        in the stored or undelivered state: while that read fails, the permit
        waits too, even if no other
        transition is recorded. A refusal the Ledger returns to a commit
        is an outcome, PENDING or REFUSED, not an error. An integrity failure the
        Ledger raises at a commit, or at the authority check before a resend, is
        the outcome INTEGRITY_FAILURE with its code, and the delivery keeps its
        state for a later call. The calls are serial: a
        slow call delays the permits after it and can let their windows close,
        and a call that does not return holds them back. If a call raised, the
        first such error reaches the caller after the other permits were tried;
        the call then returns no results. The permit read after a commit refusal
        is the exception: its error leaves that commit PENDING, as said above. For an execution already settled
        locally, commit() returns REPLAY_REFUSED and its recorded COMMITTED or
        FAILED outcome. A permit already marked as definitively refused returns
        REFUSED again. Otherwise the result holds
        the outcome of each permit this call declined to retry, committed or
        tried to commit. A delivery still uncertain after a transport retry
        has no result in this call, unless the resend met TRANSPORT_ATTEMPT_CONFLICT,
        which this call reports as PENDING with that reason; commit() answers it PENDING.
        """
        results, tried, failure = {}, set(), None

        def guarded(call, *arguments):
            """Return the call's value, or None if it raised; the first error is kept for the caller."""
            nonlocal failure
            try:
                return call(*arguments)
            except Exception as error:
                if failure is None:
                    failure = error
                return None

        def commit_one(permit):
            tried.add(permit)
            results[permit] = self.commit(permit)

        def recorded_execution(permit):
            return any(self.executions(permit))

        for recorded_only in (True, False):
            for permit, record in list(self.pending.items()):
                if permit in tried or record["state"] not in ("stored", "undelivered"):
                    continue
                if recorded_only:
                    # The read is a Ledger call too: if it raises, this permit stays
                    # unsettled and the other permits are still tried.
                    recorded = guarded(recorded_execution, permit)
                    if recorded is None:
                        tried.add(permit)
                    if not recorded:
                        continue
                guarded(commit_one, permit)

        def retry_one(permit, record):
            """Close, refuse or send again one unsettled delivery; the clock reads are guarded with it."""
            status, stopped = self.send_checked(record)
            if stopped is not None:
                results[permit] = stopped
            elif status == "TRANSPORT_ATTEMPT_CONFLICT":
                # The resend met a binding that disagrees with this delivery. It stays uncertain, and
                # the reason is reported here, since no later call can recover it from the record.
                results[permit] = {"outcome": "PENDING", "reason": status}

        for task_id in list(self._evaluating):
            guarded(self._recover_evaluation, task_id)
        for permit, record in list(self.pending.items()):
            if record["state"] not in ("delivering", "uncertain"):
                continue
            guarded(retry_one, permit, record)
            if record["state"] in ("stored", "undelivered"):
                guarded(commit_one, permit)
        if failure is not None:
            raise failure
        return results
