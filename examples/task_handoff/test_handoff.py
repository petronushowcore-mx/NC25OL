"""Exercise the task handoff example with the real SDK and a local transport."""

import hashlib
import json
import sys
import tempfile
import unittest
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1] / "sdk" / "python")]

from unittest import mock

from handoff import MemoryTransport, TaskHandoff
from nc25_universal_ledger import ContractViolation, FixedClock, IntegrityViolation


TASK = "sample-task"
OTHER = "other-task"


def digest(document):
    data = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def capsule(head, *, issuer="root", parent=None, revision=1, horizon=6, expires="2026-12-05T12:00:00Z"):
    return {
        "kind": "task_capsule", "schema": 1, "task_id": TASK, "revision": revision,
        "goal": "Check the sample report",
        "bounds": {"horizon": horizon, "issued_at": "2026-12-05T09:30:00Z",
                   "expires_at": expires},
        "acceptance": [{"id": "report", "kind": "file_digest",
                        "spec": "path=report.txt;sha256=" + hashlib.sha256(b"ok").hexdigest()}],
        "state_ref": {"head": head},
        "provenance": {"issuer": issuer, "parent": parent},
    }


def record(kind, document):
    return {"kind": kind, "schema": 1, "task_id": TASK, "capsule": digest(document),
            "body": "Sample response"}


class UnavailableTransport(MemoryTransport):
    """Refuse every envelope with the given status."""

    def __init__(self, status="REFUSED"):
        super().__init__()
        self.status = status

    def send(self, destination, key, payload):
        return {"status": self.status, "attempt_id": "unavailable"}


class StaleTransport(MemoryTransport):
    """Answer every send with the receipt of one envelope stored under another permit's key."""

    def __init__(self):
        super().__init__()
        self.stale = None

    def send(self, destination, key, payload):
        if self.stale is None:
            self.stale = super().send(destination, "ab" * 32, payload)
        return dict(self.stale)


class LostRowTransport(MemoryTransport):
    """Store the envelope, then lose the connection before its row is read."""

    def row(self, destination, attempt):
        raise ConnectionError("TRANSPORT_LOST")


class LostExecutorRowTransport(MemoryTransport):
    """Store every envelope, but lose the connection before an executor row is read."""

    def row(self, destination, attempt):
        if destination == "executor":
            raise ConnectionError("TRANSPORT_LOST")
        return super().row(destination, attempt)


class LostAckTransport(MemoryTransport):
    """Store the envelope, then lose the first acknowledgment."""

    lost = False

    def send(self, destination, key, payload):
        receipt = super().send(destination, key, payload)
        if not self.lost:
            self.lost = True
            raise ConnectionError("ACKNOWLEDGMENT_LOST")
        return receipt


class RepeatingShowTransport(MemoryTransport):
    """List every queued row twice."""

    def show(self, slot):
        rows = super().show(slot)
        return rows + [dict(row) for row in rows]


class ForeignCopyTransport(MemoryTransport):
    """List, beside every queued row, a copy of it under another key: before it or after it."""

    def __init__(self, foreign_first):
        super().__init__()
        self.foreign_first = foreign_first

    def show(self, slot):
        rows = super().show(slot)
        foreign = [{**row, "key": "f" * 64} for row in rows]
        return foreign + rows if self.foreign_first else rows + foreign


class MutatingAckTransport(MemoryTransport):
    """Answer a send, then change that answer object when the row of the attempt is read."""

    def send(self, destination, key, payload):
        self.answer = super().send(destination, key, payload)
        self.sent = json.dumps(self.answer, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return self.answer

    def row(self, destination, attempt):
        # Another well-formed digest: a classifier that read this field from the live object would see
        # an acknowledgment of other bytes.
        self.answer["payload_hash"] = hashlib.sha256(b"changed after the answer was given").hexdigest()
        return super().row(destination, attempt)


class IncompleteRowTransport(MemoryTransport):
    """Answer the first row read with the given field missing or replaced, then answer normally."""

    MISSING = object()

    def __init__(self, field, value=MISSING):
        super().__init__()
        self.field, self.value = field, value
        self.incomplete = True

    def row(self, destination, attempt):
        row = super().row(destination, attempt)
        if row is not None and self.incomplete:
            self.incomplete = False
            if self.value is self.MISSING:
                del row[self.field]
            else:
                row[self.field] = self.value
        return row


class IncompleteAckTransport(MemoryTransport):
    """Store the envelope, then answer the first send with what the given function makes of the receipt."""

    def __init__(self, first=lambda receipt: {"status": "STORED"}):
        super().__init__()
        self.first = first
        self.sends = 0

    def send(self, destination, key, payload):
        receipt = super().send(destination, key, payload)
        self.sends += 1
        if self.sends == 1:
            return self.first(receipt)
        return receipt


class NeverCompleteTransport(MemoryTransport):
    """Store every envelope and answer every send with a bare status."""

    sends = 0

    def send(self, destination, key, payload):
        super().send(destination, key, payload)
        self.sends += 1
        return {"status": "STORED"}


class UnreadableAck(dict):
    """An acknowledgment that answers lookups but fails when it is copied."""

    def __iter__(self):
        raise ConnectionError("ACKNOWLEDGMENT_UNREADABLE")

    def keys(self):
        raise ConnectionError("ACKNOWLEDGMENT_UNREADABLE")


class UnreadableAckTransport(MemoryTransport):
    """Store the envelope, then answer the first send with an acknowledgment that cannot be copied."""

    unreadable = True

    def send(self, destination, key, payload):
        receipt = super().send(destination, key, payload)
        if self.unreadable:
            self.unreadable = False
            return UnreadableAck(receipt)
        return receipt


class InterruptedAckTransport(MemoryTransport):
    """Interrupt the first acknowledgment of a read, before the transport applies it or after."""

    def __init__(self, applied):
        super().__init__()
        self.applied = applied
        self.interrupted = False

    def ack(self, slot, attempts):
        if self.interrupted:
            return super().ack(slot, attempts)
        self.interrupted = True
        if self.applied:
            super().ack(slot, attempts)
        raise RuntimeError("INTERRUPTED_ACK")


class LostExecutorCoordinatorOnceTransport(MemoryTransport):
    """Lose every executor row, and the coordinator row only the first time."""

    coordinator_lost = False

    def row(self, destination, attempt):
        if destination == "executor":
            raise ConnectionError("TRANSPORT_LOST")
        if destination == "coordinator" and not self.coordinator_lost:
            self.coordinator_lost = True
            raise ConnectionError("COORDINATOR_LOST")
        return super().row(destination, attempt)


class Interruption(BaseException):
    """An interruption that is not an ordinary error."""


class InterruptedBeforeSend(TaskHandoff):
    """Stop the first delivery before the transport is called, as an interruption would."""

    stopped = False

    def deliver(self, record):
        if not self.stopped:
            self.stopped = True
            raise Interruption("INTERRUPTED_BEFORE_SEND")
        return super().deliver(record)


class ForeignKeyTransport(MemoryTransport):
    """Show every queued row under the key the test names, once it names one."""

    foreign = None

    def show(self, slot):
        rows = super().show(slot)
        return [dict(row, key=self.foreign) for row in rows] if self.foreign else rows


class SlowExecutorRowTransport(MemoryTransport):
    """Lose the executor row at once the first time, then only after ten seconds of the given clock."""

    def __init__(self, clock):
        super().__init__()
        self.clock = clock
        self.reads = 0

    def row(self, destination, attempt):
        if destination == "executor":
            self.reads += 1
            if self.reads > 1:
                self.clock.advance(seconds=10)
            raise ConnectionError("TRANSPORT_LOST")
        return super().row(destination, attempt)


class SlowRetryTransport(MemoryTransport):
    """Lose the first row read of each slot; on retry, answer the coordinator at once and fail the
    executor only after ten seconds of the given clock."""

    def __init__(self, clock):
        super().__init__()
        self.clock = clock
        self.reads = {}

    def row(self, destination, attempt):
        self.reads[destination] = self.reads.get(destination, 0) + 1
        if self.reads[destination] == 1:
            raise ConnectionError(destination.upper() + "_LOST")
        if destination == "executor":
            self.clock.advance(seconds=10)
            raise ConnectionError("TRANSPORT_LOST")
        return super().row(destination, attempt)


class FalseError(ConnectionError):
    """A transport error that is false in a Boolean context."""

    def __bool__(self):
        return False


class TwoLostRowsTransport(MemoryTransport):
    """Lose the executor row with a false error and the coordinator row with an ordinary one."""

    def row(self, destination, attempt):
        if destination == "executor":
            raise FalseError("EXECUTOR_LOST")
        if destination == "coordinator":
            raise ConnectionError("COORDINATOR_LOST")
        return super().row(destination, attempt)


class FlakyInbox(dict):
    """Raise once when an envelope is queued, after its row is stored."""

    raised = False

    def setdefault(self, key, default=None):
        if not self.raised:
            self.raised = True
            raise RuntimeError("INTERRUPTED_BEFORE_QUEUE")
        return super().setdefault(key, default)



class ObservedHandoff(TaskHandoff):
    def resolve_evidence(self, intent, evidence, now):
        result = super().resolve_evidence(intent, evidence, now)
        self.last_evidence = {item["evidence_type"]: item["sha256"].lower()
                              for item in result["items"] if item["status"] == "VALID"}
        return result


class FlakyCapsules(dict):
    """Raise once when a capsule is registered, inside the local application."""

    raised = False

    def __setitem__(self, key, value):
        if not self.raised:
            self.raised = True
            raise RuntimeError("INTERRUPTED_INSIDE_APPLY")
        super().__setitem__(key, value)


class InterruptedStage(dict):
    """Raise once after a delivery is queued, before the evaluation is forgotten."""

    raised = False

    def setdefault(self, key, default=None):
        value = super().setdefault(key, default)
        if not self.raised:
            self.raised = True
            raise RuntimeError("INTERRUPTED_INSIDE_STAGE")
        return value


class InterruptedBeforeQueue(dict):
    """Raise once when a delivery is about to be queued, before the queue entry exists."""

    raised = False

    def setdefault(self, key, default=None):
        if not self.raised:
            self.raised = True
            raise RuntimeError("INTERRUPTED_BEFORE_QUEUE")
        return super().setdefault(key, default)


class WatchedBlobs(dict):
    """Record every digest inserted into the store by item assignment, setdefault, update or |=."""

    def __init__(self, *args):
        super().__init__(*args)
        self.written = []

    def __setitem__(self, key, value):
        self.written.append(key)
        super().__setitem__(key, value)

    def setdefault(self, key, default=None):
        self.written.append(key)
        return super().setdefault(key, default)

    def update(self, *args, **kwargs):
        added = dict(*args, **kwargs)
        self.written.extend(added)
        super().update(added)

    def __ior__(self, other):
        self.update(other)
        return self


class InterruptedApply(TaskHandoff):
    """Interrupt the first local transition after it has been applied."""

    interrupted = False

    def apply_transition(self, record, task, receipt):
        super().apply_transition(record, task, receipt)
        if not self.interrupted:
            self.interrupted = True
            raise RuntimeError("INTERRUPTED_AFTER_APPLY")


class HandoffTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.clock = FixedClock(datetime(2026, 12, 5, 10, tzinfo=timezone.utc))
        self.work = Path(directory.name)
        self.opening = {
            "kind": "task_opening", "schema": 1, "task_id": TASK, "horizon": 12,
            "issued_at": "2026-12-05T09:00:00Z", "expires_at": "2026-12-06T09:00:00Z",
            "body": "Review a report",
        }
        self.family = ObservedHandoff(self.work, self.clock)
        self.head = self.family.open_task(self.opening)
        self.document = capsule(self.head)

    def delegate(self, *, hold=False):
        return self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator",
                                   self.document, hold_before_commit=hold)

    def test_return_closes_task_and_delivers_one_result(self):
        self.assertEqual(self.head, digest(self.opening))
        delegated = self.delegate()
        self.assertEqual(delegated["outcome"], "COMMITTED")
        result = record("result_record", self.document)
        returned = self.family.handoff("RESULT_RETURN", TASK, "coordinator", "root", result)
        self.assertEqual(returned["outcome"], "COMMITTED")
        task = self.family.tasks[TASK]
        self.assertEqual((task["holder"], task["stack"], task["closed"]), ("root", [], True))
        self.assertEqual(task["head"], returned["receipt"])
        self.assertEqual(self.family.accept("root"), ([digest(result)], [], []))
        self.assertEqual(self.family.accept("root"), ([], [], []))
        # A settled delivery is not sent again, so its saved plan cannot be applied a second time.
        closed = deepcopy(self.family.tasks[TASK])
        with mock.patch.object(self.family.transport, "send", wraps=self.family.transport.send) as send:
            with self.assertRaisesRegex(ValueError, "DELIVERY_STATE", msg="SETTLED_DELIVERY_SENT"):
                self.family.deliver(self.family.pending[delegated["permit"]])
        send.assert_not_called()
        self.assertEqual(self.family.commit(delegated["permit"])["outcome"], "REPLAY_REFUSED")
        self.assertEqual(self.family.tasks[TASK], closed, "SETTLED_DELIVERY_REAPPLIED")

    def test_nested_escalation_restores_parent_and_a_later_return_closes_task(self):
        first = self.delegate()
        child = capsule(first["receipt"], issuer="coordinator", parent=digest(self.document), horizon=4)
        second = self.family.handoff("TASK_DELEGATE", TASK, "coordinator", "executor", child)
        self.assertEqual(second["outcome"], "COMMITTED")
        raised = self.family.handoff("TASK_ESCALATE", TASK, "executor", "coordinator",
                                     record("escalation_record", child))
        self.assertEqual(raised["outcome"], "COMMITTED")
        self.assertEqual(self.family.last_evidence, {"TASK_CAPSULE": digest(child),
                                                     "DELEGATION_RECEIPT": second["receipt"]})
        task = self.family.tasks[TASK]
        self.assertEqual((task["holder"], task["depth"], task["closed"]), ("coordinator", 1, False))
        self.assertEqual(self.family.openings[TASK]["used"], 3)
        self.assertEqual(self.family.capsules[digest(self.document)]["used"], 3)
        self.assertEqual(self.family.capsules[digest(child)]["used"], 2)
        returned = self.family.handoff("RESULT_RETURN", TASK, "coordinator", "root",
                                       record("result_record", self.document))
        self.assertEqual(returned["outcome"], "COMMITTED")
        self.assertTrue(task["closed"])

    def test_early_reader_waits_until_resume_and_replay_has_no_effect(self):
        pending = self.delegate(hold=True)
        permit = pending["permit"]
        blob = digest(self.document)
        self.assertEqual(self.family.accept("coordinator"), ([], [], [blob]))
        self.assertEqual(self.family.tasks[TASK]["head"], self.head)
        done = self.family.resume()[permit]
        self.assertEqual(done["outcome"], "COMMITTED")
        self.assertEqual(self.family.accept("coordinator"), ([blob], [], []))
        before = deepcopy(self.family.tasks)
        self.assertEqual(self.family.commit(permit),
                         {"outcome": "REPLAY_REFUSED", "receipt": done["receipt"], "recorded": "COMMITTED"})
        self.assertEqual(self.family.resume(), {})
        self.assertEqual(self.family.tasks, before)
        self.assertEqual(self.family.openings[TASK]["used"], 1)
        self.assertEqual(self.family.accept("coordinator"), ([], [], []))

    def test_declaration_expiry_holds_until_ledger_confirms_invalidation(self):
        from handoff import bound_connection

        profile, declaration, grant = bound_connection()
        for deadline, status, code, rejected in (
            ("2026-12-05T10:00:30Z", "PENDING", "DECLARATION_OUTSIDE_VALIDITY", False),
            ("2026-12-05T11:00:00Z", "REFUSED", "PERMIT_EXPIRED", True),
        ):
            with self.subTest(code=code):
                clock = FixedClock(datetime(2026, 12, 5, 10, tzinfo=timezone.utc))
                fixture_declaration = dict(declaration, expires_at=deadline)
                fixture_grant = dict(grant, binding=dict(
                    grant["binding"], declaration_hash=digest(fixture_declaration).upper()))
                with mock.patch("handoff.bound_connection", return_value=(profile, fixture_declaration, fixture_grant)):
                    family = TaskHandoff(self.work / code, clock)
                head = family.open_task(self.opening)
                document = capsule(head)
                staged = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", document,
                                        hold_before_commit=True)
                blob = digest(document)
                (confirmed,) = family.transport.show("coordinator")
                unknown_attempt = "unconfirmed-" + confirmed["attempt"]
                unconfirmed = dict(confirmed, attempt=unknown_attempt)
                with mock.patch.object(family.transport, "show", return_value=[confirmed, unconfirmed]), \
                     mock.patch.object(family.transport, "ack", wraps=family.transport.ack) as ack:
                    self.assertEqual(family.accept("coordinator"), ([], [], [blob, blob]))
                ack.assert_called_once_with("coordinator", [confirmed["attempt"]])
                clock.advance(seconds=301)
                self.assertEqual(family.commit(staged["permit"]), {"outcome": status, "commit_code": code})
                expected = ([], [blob, blob], []) if rejected else ([], [], [blob, blob])
                self.assertEqual(family.accept("coordinator"), expected)
                if rejected:
                    self.assertNotIn("coordinator", family.held)
                else:
                    self.assertEqual({row["attempt"] for row in family.held["coordinator"]},
                                     {confirmed["attempt"], unknown_attempt})
                self.assertFalse(any(family.executions(staged["permit"])))
                self.assertEqual(family.tasks[TASK]["head"], head)

    def test_commit_rechecks_head_after_another_revision_wins(self):
        older = self.delegate(hold=True)
        newer = capsule(self.head, revision=2)
        pending = self.family.handoff("TASK_DELEGATE", TASK, "root", "executor", newer,
                                      hold_before_commit=True)
        winner = self.family.commit(pending["permit"])
        self.assertEqual(winner["outcome"], "COMMITTED")
        stale = self.family.commit(older["permit"])
        self.assertEqual(stale, {"outcome": "REFUSED", "commit_code": "STATE_ANCHOR_CHANGED"})
        task = self.family.tasks[TASK]
        self.assertEqual((task["holder"], task["head"]), ("executor", winner["receipt"]))
        self.assertEqual(self.family.openings[TASK]["used"], 1)
        self.assertEqual(self.family.accept("coordinator"), ([], [digest(self.document)], []))
        self.assertEqual(self.family.accept("executor"), ([digest(newer)], [], []))

    def test_missing_capsule_and_wrong_return_are_refused_before_delivery(self):
        absent = self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator")
        self.assertEqual(absent["disposition"], "REFUSAL")
        self.assertIsNone(absent.get("permit"))
        self.assertEqual(self.family.accept("coordinator"), ([], [], []))
        first = self.delegate()
        wrong = record("result_record", capsule(self.head, revision=2))
        refused = self.family.handoff("RESULT_RETURN", TASK, "coordinator", "root", wrong)
        self.assertEqual(refused["disposition"], "REFUSAL")
        self.assertIsNone(refused.get("permit"))
        decision = self.family.engine.architect_decision(
            refused["request_hash"], actor_scope="nc25.architect")
        self.assertEqual(decision["message_code"], "PREREQUISITE_FALSE")
        self.assertEqual(self.family.reasons[refused["intent"]], "RECORD_CAPSULE")
        self.assertEqual(self.family.tasks[TASK]["head"], first["receipt"])
        self.assertEqual(self.family.accept("root"), ([], [], []))

    def test_failed_delivery_consumes_permit_without_transferring_task(self):
        for status in ("REFUSED", "CONFLICT"):
            with self.subTest(status=status):
                family = TaskHandoff(self.work / f"offline-{status}", self.clock,
                                     transport=UnavailableTransport(status))
                family.open_task(self.opening)
                other = family.open_task({**self.opening, "task_id": OTHER})
                before = deepcopy(family.tasks)
                # Two failed deliveries in one Ledger: each permit's receipt is the one issued for it.
                failures = [family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document),
                            family.handoff("TASK_DELEGATE", OTHER, "root", "coordinator",
                                           {**capsule(other), "task_id": OTHER})]
                for failed in failures:
                    self.assertEqual((failed["transport"], failed["outcome"]), (status, "FAILED"))
                    permit = failed["permit"]
                    self.assertEqual(family.commit(permit),
                                     {"outcome": "REPLAY_REFUSED", "receipt": failed["receipt"], "recorded": "FAILED"})
                    # The Ledger itself records one failed execution of this permit and issues its receipt.
                    seeds = [event.get("body", event)["payload"]["receipt_seed"]
                             for event in family.engine.ledger.events_copy()
                             if event.get("body", event).get("event_type") == "EXECUTION_RECORDED"]
                    seeds = [seed for seed in seeds if seed["permit_hash"].lower() == permit.lower()]
                    self.assertEqual([seed["outcome"] for seed in seeds], ["FAILED"], "LEDGER_RECORDS_FAILED")
                    issued = [receipt["receipt_hash"].lower() for key, (_, receipt)
                              in family.engine.execution_replays.items() if key.lower() == permit.lower()]
                    self.assertEqual(issued, [failed["receipt"]], "LEDGER_RECEIPT_OF_THIS_PERMIT")
                    # The permit itself is spent, read apart from the event and the local state.
                    spent = family.engine.architect_permit(permit, actor_scope="nc25.architect")
                    self.assertEqual((spent["consumed"], spent["reservation_active"]), (True, False),
                                     "FAILED_PERMIT_CONSUMED")
                # The two receipts differ, so each check above told one permit's receipt from the other's.
                self.assertNotEqual(failures[0]["receipt"], failures[1]["receipt"], "TWO_DISTINCT_RECEIPTS")
                self.assertEqual(family.tasks, before)
                self.assertEqual((family.openings[TASK]["used"], family.openings[OTHER]["used"]), (0, 0))
                self.assertEqual(family.resume(), {})
                self.assertEqual(family.accept("coordinator"), ([], [], []))

    def test_receipt_of_another_permit_does_not_deliver(self):
        family = TaskHandoff(self.work / "stale", self.clock, transport=StaleTransport())
        family.open_task(self.opening)
        failed = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
        self.assertEqual((failed["transport"], failed["outcome"]), ("STORED", "FAILED"))
        self.assertEqual((family.tasks[TASK]["head"], family.openings[TASK]["used"]), (self.head, 0))
        self.assertEqual(family.accept("coordinator"), ([], [digest(self.document)], []))

    def test_reader_takes_each_attempt_once(self):
        family = TaskHandoff(self.work / "repeating-show", self.clock, transport=RepeatingShowTransport())
        family.open_task(self.opening)
        done = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
        self.assertEqual(done["outcome"], "COMMITTED")
        self.assertEqual(family.accept("coordinator"), ([digest(self.document)], [], []), "EACH_ATTEMPT_ONCE")

    def test_reader_keeps_the_copy_that_names_the_permit(self):
        # A copy of an attempt under another key, listed before or after the copy that names the
        # permit, does not hide it: the attempt is accepted once and the foreign copy is rejected.
        for foreign_first in (True, False):
            with self.subTest(foreign_first=foreign_first):
                family = TaskHandoff(self.work / f"foreign-copy-{foreign_first}", self.clock,
                                     transport=ForeignCopyTransport(foreign_first))
                family.open_task(self.opening)
                done = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
                self.assertEqual(done["outcome"], "COMMITTED")
                self.assertEqual(family.accept("coordinator"),
                                 ([digest(self.document)], [digest(self.document)], []), "VALID_COPY_KEPT")
                self.assertEqual(family.accept("coordinator"), ([], [], []))

    def test_reader_keeps_the_copy_that_names_the_data(self):
        for changed_first in (True, False):
            with self.subTest(changed_first=changed_first):
                family = TaskHandoff(self.work / f"different-data-{changed_first}", self.clock)
                family.open_task(self.opening)
                done = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
                self.assertEqual(done["outcome"], "COMMITTED")
                row, = family.transport.show("coordinator")
                other_payload = b'{"goal":"Check a different sample"}'
                changed = dict(row, payload=other_payload)
                shown = [changed, row] if changed_first else [row, changed]
                with mock.patch.object(family.transport, "show", return_value=shown):
                    self.assertEqual(family.accept("coordinator"),
                                     ([digest(self.document)], [hashlib.sha256(other_payload).hexdigest()], []),
                                     "VALID_DATA_COPY_KEPT")

    def test_reader_acknowledges_only_a_visible_bound_copy(self):
        self.family.open_task(self.opening)
        done = self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
        self.assertEqual(done["outcome"], "COMMITTED")
        row, = self.family.transport.show("coordinator")
        blob = digest(self.document)
        with mock.patch.object(self.family.transport, "show", return_value=[dict(row, key="f" * 64)]):
            self.assertEqual(self.family.accept("coordinator"), ([], [blob], []))
        self.assertEqual(self.family.accept("coordinator"), ([blob], [], []), "ACK_REQUIRES_BOUND_ROW")

    def test_reader_holds_only_a_row_matching_a_pending_permit(self):
        family = TaskHandoff(self.work / "pending-copy", self.clock, transport=LostAckTransport())
        family.open_task(self.opening)
        with self.assertRaisesRegex(ConnectionError, "ACKNOWLEDGMENT_LOST"):
            family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
        row, = family.transport.show("coordinator")
        blob = digest(self.document)
        with mock.patch.object(family.transport, "show", return_value=[row, dict(row, key="f" * 64)]):
            self.assertEqual(family.accept("coordinator"), ([], [blob], [blob]), "PENDING_ROW_REQUIRES_PERMIT")
        self.assertEqual(family.resume()[row["key"]]["outcome"], "COMMITTED")
        self.assertEqual(family.accept("coordinator"), ([blob], [], []))

    def test_receipt_keeps_an_attempt_bound_to_one_permit(self):
        self.family.open_task(self.opening)
        done = self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
        self.assertEqual(done["outcome"], "COMMITTED")
        row, = self.family.transport.show("coordinator")
        slot, attempt, permit = row["slot"], row["attempt"], row["key"]
        blob = digest(self.document)
        receipt = {"status": "STORED", "attempt_id": attempt, "payload_hash": blob}

        self.assertEqual(self.family.classify(receipt, permit, slot, blob)[0], "stored")
        other_permit = "f" * 64
        with mock.patch.object(self.family.transport, "row", return_value=dict(row, key=other_permit)):
            self.assertEqual(self.family.classify(receipt, other_permit, slot, blob),
                             ("uncertain", attempt, None, "TRANSPORT_ATTEMPT_CONFLICT"),
                             "ATTEMPT_BINDING_CONFLICT")
        self.assertEqual(self.family.accept(slot), ([blob], [], []))

    def test_reader_retains_an_exact_conflicting_delivery(self):
        for read_first in (True, False):
            with self.subTest(read_first=read_first):
                family = TaskHandoff(self.work / f"retained-conflict-{read_first}", self.clock)
                family.open_task(self.opening)
                slot = "coordinator"
                first = family.handoff("TASK_DELEGATE", TASK, "root", slot, self.document)
                self.assertEqual(first["outcome"], "COMMITTED")
                transport = family.transport
                confirmed, = transport.show(slot)
                attempt = confirmed["attempt"]
                first_blob = digest(self.document)
                if read_first:
                    self.assertEqual(family.accept(slot), ([first_blob], [], []))

                other_head = family.open_task(dict(self.opening, task_id=OTHER))
                other_document = dict(capsule(other_head), task_id=OTHER)
                other_blob = digest(other_document)

                def conflicting_delivery(destination, key, payload):
                    row = {"slot": destination, "attempt": attempt, "key": key, "payload": payload}
                    transport.inbox.setdefault(destination, []).append(row)
                    return {"status": "STORED", "attempt_id": attempt, "payload_hash": other_blob}

                with (mock.patch.object(transport, "send", side_effect=conflicting_delivery),
                      mock.patch.object(transport, "row", side_effect=lambda dst, _: transport.show(dst)[-1])):
                    second = family.handoff("TASK_DELEGATE", OTHER, "root", slot, other_document)
                self.assertEqual((second["outcome"], second["transport"]),
                                 ("PENDING", "TRANSPORT_ATTEMPT_CONFLICT"))
                self.assertFalse(any(family.executions(second["permit"])))

                with mock.patch.object(transport, "ack", wraps=transport.ack) as ack:
                    accepted = [] if read_first else [first_blob]
                    self.assertEqual(family.accept(slot), (accepted, [], [other_blob]), "EXACT_CONFLICT_HELD")
                    if read_first:
                        ack.assert_not_called()
                    else:
                        ack.assert_called_once_with(slot, [attempt])
                    self.assertEqual(len(transport.show(slot)), int(read_first))
                    ack.reset_mock()
                    self.assertEqual(family.accept(slot), ([], [], [other_blob]), "EXACT_CONFLICT_RETAINED")
                    ack.assert_not_called()

                    # Neither a lost answer nor an incomplete answer about another
                    # attempt settles the conflict, even if the queue was emptied.
                    incomplete = {"status": "STORED", "attempt_id": "unverified"}
                    for reply in (None, incomplete):
                        with self.subTest(reply=reply), mock.patch.object(transport, "send", return_value=reply):
                            self.assertEqual(family.resume(), {})
                            self.assertEqual(family.accept(slot), ([], [], [other_blob]),
                                             "EXACT_CONFLICT_SURVIVES_RETRY")
                            ack.assert_not_called()
                    self.assertFalse(any(family.executions(second["permit"])))

                    # A complete receipt for a fresh attempt resolves the delivery.
                    # Accept its row once and discard the old disputed copy.
                    self.assertEqual(family.resume()[second["permit"]]["outcome"], "COMMITTED")
                    fresh, = [row for row in transport.show(slot) if row["attempt"] != attempt]
                    self.assertEqual(family.accept(slot), ([other_blob], [other_blob], []),
                                     "EXACT_CONFLICT_RESOLVED")
                    ack.assert_called_once_with(slot, [fresh["attempt"]])
                    self.assertEqual(len(list(family.executions(second["permit"]))), 1)
                    ack.reset_mock()
                    self.assertEqual(family.accept(slot), ([], [other_blob] if read_first else [], []))
                    ack.assert_not_called()

    def test_exact_row_waits_for_the_ledger_outcome(self):
        for first_reply in ("incomplete", "conflict"):
            for resolution in ("stored", "refused", "expired", "permit_expired"):
                with self.subTest(first_reply=first_reply, resolution=resolution):
                    slot = "coordinator"
                    clock = FixedClock(datetime(2026, 12, 5, 10, tzinfo=timezone.utc))
                    family = TaskHandoff(self.work / f"{first_reply}-{resolution}", clock)
                    family.open_task(self.opening)
                    self.assertEqual(family.handoff("TASK_DELEGATE", TASK, "root", slot,
                                                    self.document)["outcome"], "COMMITTED")
                    transport = family.transport
                    original, = transport.show(slot)
                    reused = original["attempt"]
                    head = family.open_task(dict(self.opening, task_id=OTHER))
                    document = dict(capsule(head, expires="2026-12-05T10:00:30Z"), task_id=OTHER)
                    blob = digest(document)

                    def send(dst, permit, payload):
                        transport.inbox[dst].append(dict(original, key=permit, payload=payload))
                        if first_reply == "incomplete":
                            return {"status": "STORED", "attempt_id": "unverified"}
                        return {"status": "STORED", "attempt_id": reused, "payload_hash": blob}

                    with (mock.patch.object(transport, "send", side_effect=send),
                          mock.patch.object(transport, "row", side_effect=lambda dst, _: transport.show(dst)[-1])):
                        pending = family.handoff("TASK_DELEGATE", OTHER, "root", slot, document)
                    permit = pending["permit"]
                    self.assertEqual(pending["outcome"], "PENDING")
                    self.assertEqual(family.accept(slot), ([digest(self.document)], [], [blob]),
                                     "PENDING_COPY_SURVIVES_SHARED_ACK")
                    self.assertEqual(transport.show(slot), [])

                    # Pause after the reply, before the Ledger can record the execution.
                    if resolution == "refused":
                        with mock.patch.object(transport, "send", return_value={"status": "REFUSED"}):
                            family.deliver(family.pending[permit])
                    else:
                        family.deliver(family.pending[permit])
                    self.assertFalse(any(family.executions(permit)))
                    copies = 1 if resolution == "refused" else 2
                    self.assertEqual(family.accept(slot), ([], [], [blob] * copies),
                                     "PENDING_COPY_WAITS_FOR_LEDGER")
                    if resolution == "expired":
                        clock.advance(seconds=31)
                    if resolution == "permit_expired":
                        clock.advance(seconds=301)
                        self.assertEqual(family.commit(permit),
                                         {"outcome": "REFUSED", "commit_code": "PERMIT_EXPIRED"})
                        self.assertFalse(any(family.executions(permit)))
                        self.assertEqual(family.accept(slot), ([], [blob] * copies, []),
                                         "TERMINAL_REFUSAL_RELEASES_SNAPSHOT")
                        self.assertEqual(family.accept(slot), ([], [], []))
                        continue
                    outcome = family.commit(permit)["outcome"]
                    self.assertEqual(outcome, "COMMITTED" if resolution == "stored" else "FAILED")
                    self.assertEqual([entry["outcome"] for entry in family.executions(permit)], [outcome])
                    accepted = [blob] if resolution == "stored" else []
                    self.assertEqual(family.accept(slot), (accepted, [blob] * (copies - len(accepted)), []))
                    self.assertEqual(family.accept(slot), ([], [], []))

    def test_reader_holds_a_disputed_binding_without_acknowledging(self):
        self.family.open_task(self.opening)
        done = self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
        self.assertEqual(done["outcome"], "COMMITTED")
        permit = done["permit"]
        # An inconsistent local snapshot contains two confirmed bindings for the same attempt.
        other_permit = "f" * 64
        self.family.pending[other_permit] = dict(self.family.pending[permit], permit=other_permit)
        with mock.patch.object(self.family.transport, "ack", wraps=self.family.transport.ack) as ack:
            self.assertEqual(self.family.accept("coordinator"), ([], [], [digest(self.document)]),
                             "ATTEMPT_BINDING_AMBIGUOUS")
            ack.assert_not_called()

    def test_reader_does_not_repeat_an_acknowledged_attempt(self):
        self.family.open_task(self.opening)
        done = self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
        self.assertEqual(done["outcome"], "COMMITTED")
        observed = self.family.transport.show("coordinator")
        self.assertEqual(self.family.accept("coordinator"), ([digest(self.document)], [], []))
        with mock.patch.object(self.family.transport, "show", return_value=observed):
            self.assertEqual(self.family.accept("coordinator"), ([], [], []), "ATTEMPT_ACCEPTED_ONCE")

    def test_recorded_digest_is_the_answer_as_given(self):
        # The digest the Ledger records is the acknowledgment as the transport gave it, even when the
        # transport changes its answer object while the row of the attempt is read.
        transport = MutatingAckTransport()
        family = TaskHandoff(self.work / "mutating-ack", self.clock, transport=transport)
        family.open_task(self.opening)
        done = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
        self.assertEqual(done["outcome"], "COMMITTED")
        self.assertNotEqual(transport.answer["payload_hash"], json.loads(transport.sent)["payload_hash"])
        permit = done["permit"]
        given = hashlib.sha256(transport.sent).hexdigest()
        self.assertEqual(family.pending[permit]["downstream"], given, "DIGEST_OF_THE_ANSWER_AS_GIVEN")
        recorded = [event.get("body", event)["payload"]["receipt_seed"]
                    for event in family.engine.ledger.events_copy()
                    if event.get("body", event).get("event_type") == "EXECUTION_RECORDED"]
        self.assertEqual([seed["downstream_receipt_hash"].lower() for seed in recorded
                          if seed["permit_hash"].lower() == permit.lower()], [given])

    def test_reader_accepts_only_the_recorded_pair(self):
        answers = []
        send = self.family.transport.send

        def observed_send(*arguments):
            answer = send(*arguments)
            answers.append(json.dumps(answer, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
            return answer

        self.family.transport.send = observed_send
        permit = self.delegate(hold=True)["permit"]
        done = self.family.resume()[permit]
        stored = self.family.pending[permit]
        downstream = stored["downstream"]
        # The pair names the acknowledgment the transport gave: its digest, computed here from that
        # answer, is what the Ledger records for this permit.
        acknowledged = hashlib.sha256(answers[0]).hexdigest()
        self.assertEqual(downstream, acknowledged, "PAIR_NAMES_THE_ACKNOWLEDGMENT")
        recorded = [event.get("body", event)["payload"]["receipt_seed"]
                    for event in self.family.engine.ledger.events_copy()
                    if event.get("body", event).get("event_type") == "EXECUTION_RECORDED"]
        self.assertEqual([seed["downstream_receipt_hash"].lower() for seed in recorded
                          if seed["permit_hash"].lower() == permit.lower()], [acknowledged])
        self.assertTrue(self.family.recorded(permit, downstream))
        self.assertFalse(self.family.recorded(permit, None))
        self.assertFalse(self.family.recorded(permit, "0" * 64))
        self.assertFalse(self.family.recorded(done["receipt"], downstream))
        # With a second recorded execution, each permit is accepted only with its own receipt.
        returned = self.family.handoff("RESULT_RETURN", TASK, "coordinator", "root",
                                       record("result_record", self.document))
        other = self.family.pending[returned["permit"]]["downstream"]
        self.assertTrue(self.family.recorded(returned["permit"], other))
        self.assertFalse(self.family.recorded(permit, other))
        self.assertFalse(self.family.recorded(returned["permit"], downstream))
        # Through the reader itself: the return's envelope, whose record now carries the
        # delegation's genuine receipt, is rejected; the delegation's envelope with its own
        # receipt is accepted.
        self.family.pending[returned["permit"]]["downstream"] = downstream
        result = record("result_record", self.document)
        self.assertEqual(self.family.accept("root"), ([], [digest(result)], []), "READER_CROSSED_PAIR")
        self.assertEqual(self.family.accept("coordinator"), ([digest(self.document)], [], []), "READER_OWN_PAIR")

    def test_reopening_returns_the_head_and_another_opening_is_refused(self):
        first = self.delegate()
        self.assertEqual(self.family.open_task(self.opening), first["receipt"])
        before = deepcopy((self.family.tasks, self.family.openings, self.family.blobs))
        with self.assertRaisesRegex(ValueError, "^TASK_EXISTS$"):
            self.family.open_task(dict(self.opening, body="Review another report"))
        self.assertEqual((self.family.tasks, self.family.openings, self.family.blobs), before)

    def test_revision_registry_outlives_a_failed_attempt(self):
        family = TaskHandoff(self.work / "registry", self.clock, transport=UnavailableTransport())
        family.open_task(self.opening)
        first = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
        self.assertEqual(first["outcome"], "FAILED")
        retry = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
        self.assertEqual((retry["disposition"], retry["outcome"]), ("ALLOW", "FAILED"))
        other = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", capsule(self.head, horizon=5))
        # Both attempts reached the transport, so their revision stays registered.
        self.assertEqual(other["disposition"], "REFUSAL", "SENT_REVISION_FREED")
        self.assertEqual(family.reasons[other["intent"]], "CAPSULE_REVISION")
        higher = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator",
                                capsule(self.head, revision=2, horizon=5))
        self.assertEqual(higher["disposition"], "ALLOW")

    def test_escalation_needs_the_remembered_receipt(self):
        first = self.delegate()
        child = capsule(first["receipt"], issuer="coordinator", parent=digest(self.document), horizon=4)
        second = self.family.handoff("TASK_DELEGATE", TASK, "coordinator", "executor", child)
        escalation = record("escalation_record", child)
        self.family.receipts.discard(second["receipt"])
        refused = self.family.handoff("TASK_ESCALATE", TASK, "executor", "coordinator", escalation)
        self.assertEqual(refused["disposition"], "REFUSAL")
        self.assertIsNone(refused.get("permit"))
        self.assertNotIn("DELEGATION_RECEIPT", self.family.last_evidence)
        self.assertEqual(self.family.tasks[TASK]["head"], second["receipt"])
        self.family.receipts.add(second["receipt"])
        raised = self.family.handoff("TASK_ESCALATE", TASK, "executor", "coordinator", escalation)
        self.assertEqual(raised["outcome"], "COMMITTED")

    def test_commit_at_the_capsule_close_fails_without_transfer(self):
        self.document = capsule(self.head, expires="2026-12-05T10:00:30Z")
        twin = TaskHandoff(self.work / "twin", self.clock)
        twin.open_task(self.opening)
        inside = twin.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document,
                              hold_before_commit=True)
        closing = self.delegate(hold=True)
        self.clock.advance(seconds=29)
        self.assertEqual(twin.commit(inside["permit"])["outcome"], "COMMITTED")
        self.clock.advance(seconds=1)
        self.assertEqual(self.family.commit(closing["permit"])["outcome"], "FAILED")
        self.assertEqual(self.family.pending[closing["permit"]]["reason"], "CAPSULE_WINDOW")
        self.assertEqual((self.family.tasks[TASK]["head"], self.family.openings[TASK]["used"]), (self.head, 0))
        self.assertEqual(self.family.accept("coordinator"), ([], [digest(self.document)], []))

    def test_lost_acknowledgment_is_recovered_by_resume(self):
        family = TaskHandoff(self.work / "lost-ack", self.clock, transport=LostAckTransport())
        family.open_task(self.opening)
        with self.assertRaisesRegex(ConnectionError, "ACKNOWLEDGMENT_LOST"):
            family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
        (permit, stored), = family.pending.items()
        self.assertEqual((stored["state"], family.commit(permit)), ("uncertain", {"outcome": "PENDING"}))
        blob = digest(self.document)
        self.assertEqual(family.accept("coordinator"), ([], [], [blob]))
        self.assertEqual(family.resume()[permit]["outcome"], "COMMITTED")
        self.assertEqual((len(family.transport.rows), family.openings[TASK]["used"]), (1, 1))
        self.assertEqual(family.accept("coordinator"), ([blob], [], []))

    def test_retry_checks_live_authority_before_contacting_transport(self):
        for case, reason in (
            ("permit", "PERMIT_EXPIRED"),
            ("declaration", "DECLARATION_OUTSIDE_VALIDITY"),
            ("grant", "AUTHORITY_EXPIRED"),
            ("head", "STATE_ANCHOR_CHANGED"),
            ("unavailable", None),
        ):
            with self.subTest(case=case):
                transport = NeverCompleteTransport()
                family = TaskHandoff(self.work / ("retry-authority-" + case), self.clock, transport=transport)
                family.open_task(self.opening)
                queued = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
                self.assertEqual(queued["outcome"], "PENDING")
                permit = queued["permit"]
                when = self.clock.now()
                view = family.engine.architect_permit(permit, actor_scope="nc25.architect")
                if case == "permit":
                    until = datetime.fromisoformat(view["permit_body"]["expires_at"])
                    self.clock.advance(seconds=(until - when).total_seconds())
                if case == "head":
                    family.tasks[TASK]["head"] = "9" * 64
                if case == "declaration":
                    # Feed the verified snapshot API the named refusal without moving the task clock.
                    with mock.patch.object(family.engine, "_assert_active",
                                           side_effect=ContractViolation(reason)):
                        with mock.patch.object(transport, "send") as send:
                            self.assertEqual(family.resume()[permit], {"outcome": "PENDING", "reason": reason})
                            send.assert_not_called()
                elif case == "grant":
                    # A grant that is no longer valid refuses the resend with its own reason and nothing
                    # is sent. Which of a grant end and the permit's expiry the SDK names first is not
                    # measured here.
                    with mock.patch.object(family.engine, "_grant_validity", return_value=(None, reason)):
                        with mock.patch.object(transport, "send",
                                               side_effect=AssertionError("GRANT_FAILURE_NOT_REFUSED")) as send:
                            self.assertEqual(family.resume().get(permit), {"outcome": "PENDING", "reason": reason},
                                             "GRANT_FAILURE_NOT_REFUSED")
                            send.assert_not_called()
                elif case == "unavailable":
                    with mock.patch.object(family.engine, "architect_permit_verification",
                                           side_effect=OSError("PERMIT_READ_UNAVAILABLE")):
                        with mock.patch.object(transport, "send") as send:
                            with self.assertRaisesRegex(OSError, "PERMIT_READ_UNAVAILABLE"):
                                family.resume()
                            send.assert_not_called()
                else:
                    with mock.patch.object(transport, "send") as send:
                        self.assertEqual(family.resume()[permit], {"outcome": "PENDING", "reason": reason})
                        send.assert_not_called()
                self.assertEqual(family.pending[permit]["state"], "uncertain")
                self.assertEqual(family.engine.architect_permit(permit, actor_scope="nc25.architect"), view)
                if case == "permit":
                    self.clock = FixedClock(when)

    def test_unanswered_delivery_stays_pending(self):
        family = TaskHandoff(self.work / "lost-row", self.clock, transport=LostRowTransport())
        family.open_task(self.opening)
        with self.assertRaisesRegex(ConnectionError, "TRANSPORT_LOST"):
            family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
        (permit, stored), = family.pending.items()
        with self.assertRaisesRegex(ConnectionError, "TRANSPORT_LOST"):
            family.resume()
        self.assertEqual((stored["state"], family.commit(permit)), ("uncertain", {"outcome": "PENDING"}))
        self.assertEqual((family.tasks[TASK]["head"], family.openings[TASK]["used"]), (self.head, 0))
        self.assertEqual(family.accept("coordinator"), ([], [], [digest(self.document)]))

    def test_unrecorded_first_commit_is_rebuilt_from_the_current_head(self):
        commit = self.family.engine.commit_execution
        failures = []

        def fail_before_recording(*args, **kwargs):
            if not failures:
                failures.append(True)
                raise ConnectionError("LEDGER_UNREACHABLE")
            return commit(*args, **kwargs)

        self.family.engine.commit_execution = fail_before_recording
        older = self.delegate(hold=True)
        with self.assertRaisesRegex(ConnectionError, "LEDGER_UNREACHABLE"):
            self.family.commit(older["permit"])
        newer = self.family.handoff("TASK_DELEGATE", TASK, "root", "executor", capsule(self.head, revision=2))
        self.assertEqual(newer["outcome"], "COMMITTED")
        stale = self.family.resume()[older["permit"]]
        self.assertEqual(stale, {"outcome": "REFUSED", "commit_code": "STATE_ANCHOR_CHANGED"})
        self.assertEqual((self.family.tasks[TASK]["head"], self.family.openings[TASK]["used"]),
                         (newer["receipt"], 1))

    def test_unencodable_document_is_refused_before_staging(self):
        before = (self.family.step, dict(self.family.blobs))
        broken = capsule(self.head)
        broken["goal"] = "Check the \ud800 report"
        with self.assertRaisesRegex(ValueError, "^DOCUMENT_ENCODING$"):
            self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", broken)
        self.assertEqual((self.family.step, self.family.blobs, self.family.pending), (*before, {}))
        self.document["goal"] = "Check the \U0001F600 report"
        self.assertEqual(self.delegate()["outcome"], "COMMITTED")

    def test_fallback_permit_has_no_staged_delivery(self):
        fallback = self.family.handoff("NO_EFFECT_FALLBACK", TASK, "root", "executor", hold_before_commit=True)
        self.assertEqual(fallback["disposition"], "ALLOW")
        before = deepcopy(self.family.tasks)
        self.assertEqual(self.family.commit(fallback["permit"]), {"outcome": "NOT_STAGED"})
        self.assertEqual(self.family.commit("0" * 64), {"outcome": "NOT_STAGED"})
        self.assertEqual((self.family.tasks, self.family.resume()), (before, {}))
        self.assertEqual(self.family.accept("executor"), ([], [], []))

    def test_lost_ledger_response_is_recovered_by_an_exact_retry(self):
        commit = self.family.engine.commit_execution
        answers = []

        def lose_first_response(*args, **kwargs):
            done = commit(*args, **kwargs)
            if not answers:
                answers.append(done)
                raise ConnectionError("LEDGER_RESPONSE_LOST")
            return done

        self.family.engine.commit_execution = lose_first_response
        permit = self.delegate(hold=True)["permit"]
        with self.assertRaisesRegex(ConnectionError, "LEDGER_RESPONSE_LOST"):
            self.family.commit(permit)
        # The execution is recorded and readable but not applied yet: the reader holds the envelope.
        self.assertTrue(any(self.family.executions(permit)))
        self.assertEqual(self.family.tasks[TASK]["head"], self.head)
        self.assertEqual(self.family.accept("coordinator"), ([], [], [digest(self.document)]),
                         "RECORDED_NOT_APPLIED_MUST_HOLD")
        self.clock.advance(seconds=5)
        done = self.family.resume()[permit]
        self.assertEqual(done, {"outcome": "COMMITTED", "receipt": answers[0]["receipt_hash"].lower()})
        self.assertEqual(self.family.openings[TASK]["used"], 1)
        self.assertEqual(self.family.accept("coordinator"), ([digest(self.document)], [], []))

    def test_sqlite_receipt_recovery_uses_the_staged_request(self):
        family = self.family
        engine = family.engine
        permit = self.delegate(hold=True)["permit"]
        original_commit = engine.commit_execution
        receipts = []

        def lose_observation(request, *args, **kwargs):
            before = engine._snapshot_state()
            done = original_commit(request, *args, **kwargs)
            if not receipts:
                receipts.append(done)
                # The durable commit succeeded, but the reply and updated local
                # view were lost. The temporary SQLite store is left intact.
                engine._restore_state(before)
                raise ConnectionError("LEDGER_REPLY_LOST")
            return done

        with mock.patch.object(engine, "commit_execution", side_effect=lose_observation):
            with self.assertRaisesRegex(ConnectionError, "LEDGER_REPLY_LOST"):
                family.commit(permit)
            self.assertEqual(engine.receipt_hashes, [])
            request = deepcopy(family.pending[permit]["request"])
            self.clock.advance(seconds=6)
            with mock.patch.object(engine, "ledger_head", side_effect=OSError("RECEIPT_READ_UNAVAILABLE")):
                with self.assertRaisesRegex(OSError, "RECEIPT_READ_UNAVAILABLE"):
                    family.commit(permit)
                with mock.patch.object(family.transport, "ack") as acknowledge:
                    with self.assertRaisesRegex(OSError, "RECEIPT_READ_UNAVAILABLE"):
                        family.accept("coordinator")
                    acknowledge.assert_not_called()
            self.assertEqual(family.pending[permit]["request"], request)
            self.assertEqual((family.tasks[TASK]["head"], family.openings[TASK]["used"]), (self.head, 0))

            done = family.resume()[permit]
        receipt = receipts[0]["receipt_hash"].lower()
        self.assertEqual(done, {"outcome": "COMMITTED", "receipt": receipt})
        self.assertEqual(family.pending[permit]["request"], request)
        self.assertEqual(engine.receipt_hashes, [receipts[0]["receipt_hash"]])
        self.assertEqual((family.tasks[TASK]["head"], family.openings[TASK]["used"]), (receipt, 1))
        self.assertEqual(family.accept("coordinator"), ([digest(self.document)], [], []))

    def test_retry_verification_observes_the_issue_time_lower_bound(self):
        self.clock.advance(seconds=15)
        permit = self.delegate(hold=True)["permit"]
        engine = self.family.engine
        view = engine.architect_permit(permit, actor_scope="nc25.architect")
        body = view["permit_body"]
        observed = datetime.fromisoformat(body["issued_at"])
        self.clock.advance(seconds=(observed - self.clock.now()).total_seconds() - 5)
        self.assertTrue(engine.architect_permit_verification(
            permit, actor_scope="nc25.architect", state_anchor_hash=body["state_anchor_hash"]
        )["verified"])
        self.clock.advance(seconds=-1)
        self.assertEqual(engine.architect_permit_verification(
            permit, actor_scope="nc25.architect", state_anchor_hash=body["state_anchor_hash"]
        ), {"permit_hash": view["permit_hash"], "verified": False, "reason": "EXECUTION_TIME_PRECEDES_PERMIT"})
        self.assertTrue(engine.architect_permit_verification(permit, actor_scope="nc25.architect")["verified"])

    def test_retry_verification_requires_a_native_sha256_anchor(self):
        class TextSubclass(str):
            pass

        permit = self.delegate(hold=True)["permit"]
        engine = self.family.engine
        view = engine.architect_permit(permit, actor_scope="nc25.architect")
        anchor = view["permit_body"]["state_anchor_hash"]
        self.assertTrue(engine.architect_permit_verification(
            permit, actor_scope="nc25.architect", state_anchor_hash=anchor.lower()
        )["verified"])
        for invalid in (TextSubclass(anchor), "not-a-sha256", "9" * 64):
            with self.subTest(anchor_type=type(invalid), length=len(invalid)):
                self.assertEqual(engine.architect_permit_verification(
                    permit, actor_scope="nc25.architect", state_anchor_hash=invalid
                ), {"permit_hash": view["permit_hash"], "verified": False, "reason": "STATE_ANCHOR_CHANGED"})


    def test_interrupted_local_apply_debits_once(self):
        family = InterruptedApply(self.work / "interrupted", self.clock)
        family.open_task(self.opening)
        permit = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document,
                                hold_before_commit=True)["permit"]
        with self.assertRaisesRegex(RuntimeError, "INTERRUPTED_AFTER_APPLY"):
            family.commit(permit)
        done = family.resume()[permit]
        self.assertEqual(done["outcome"], "COMMITTED")
        task = family.tasks[TASK]
        self.assertEqual((task["head"], len(task["stack"]), family.openings[TASK]["used"]),
                         (done["receipt"], 1, 1))
        self.assertEqual(family.accept("coordinator"), ([digest(self.document)], [], []))

    def test_recorded_transition_is_reconciled_before_the_next_one(self):
        commit = self.family.engine.commit_execution
        answers = []

        def lose_first_response(*args, **kwargs):
            done = commit(*args, **kwargs)
            if not answers:
                answers.append(done)
                raise ConnectionError("LEDGER_RESPONSE_LOST")
            return done

        # The waiting permit is staged first, so resume must reorder the recorded one ahead of it.
        waiting = self.delegate(hold=True)
        recorded = self.family.handoff("TASK_DELEGATE", TASK, "root", "executor", capsule(self.head, revision=2),
                                       hold_before_commit=True)
        self.family.engine.commit_execution = lose_first_response
        with self.assertRaisesRegex(ConnectionError, "LEDGER_RESPONSE_LOST"):
            self.family.commit(recorded["permit"])
        self.assertEqual(self.family.commit(waiting["permit"]), {"outcome": "PENDING", "reason": "TASK_UNRECONCILED"})
        with self.assertRaisesRegex(ValueError, "^TASK_UNRECONCILED$"):
            self.family.handoff("NO_EFFECT_FALLBACK", TASK, "root", "executor")
        receipt = answers[0]["receipt_hash"].lower()
        self.assertEqual(self.family.resume(), {
            recorded["permit"]: {"outcome": "COMMITTED", "receipt": receipt},
            waiting["permit"]: {"outcome": "REFUSED", "commit_code": "STATE_ANCHOR_CHANGED"},
        })
        self.assertEqual((self.family.tasks[TASK]["head"], self.family.openings[TASK]["used"]), (receipt, 1))

    def test_failed_read_of_another_staged_permit_holds_the_commit(self):
        # Two deliveries of one task are staged. Reading the recorded executions of the other one
        # fails only in the scan of the task's other permits: the commit stops there and records nothing.
        waiting = self.delegate(hold=True)
        other = self.family.handoff("TASK_DELEGATE", TASK, "root", "executor", capsule(self.head, revision=2),
                                    hold_before_commit=True)
        executions = self.family.executions

        def other_read_fails(permit):
            if permit == other["permit"]:
                raise OSError("OTHER_PERMIT_READ_LOST")
            return executions(permit)

        self.family.executions = other_read_fails
        with self.assertRaisesRegex(OSError, "^OTHER_PERMIT_READ_LOST$", msg="OTHER_READ_FAILURE_COMMITTED"):
            self.family.commit(waiting["permit"])
        del self.family.executions
        self.assertFalse(any(self.family.executions(waiting["permit"])), "OTHER_READ_FAILURE_RECORDED")
        self.assertEqual((self.family.tasks[TASK]["head"], self.family.openings[TASK]["used"]), (self.head, 0))

    def lose_next_evaluation_reply(self, *, decide=True):
        """Lose the reply of the next evaluation, after the Ledger decided or before it was asked."""
        evaluate = self.family.engine.evaluate_intent
        decided = []

        def reply_lost(*args, **kwargs):
            if decide:
                decided.append(evaluate(*args, **kwargs))
            raise ConnectionError("EVALUATION_REPLY_LOST")

        return mock.patch.object(self.family.engine, "evaluate_intent", side_effect=reply_lost), decided

    def test_lost_evaluation_reply_after_allow_is_recovered_under_the_first_permit(self):
        # The Ledger issues the permit and the reply is lost. The task waits; resume reads the
        # original decision and delivers and applies that permit once, without a second evaluation.
        lost, decided = self.lose_next_evaluation_reply()
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.delegate()
        self.assertEqual(decided[0]["disposition"], "ALLOW")
        permit = decided[0]["permit_hash"]
        self.assertNotIn(permit, self.family.pending)
        with self.assertRaisesRegex(ValueError, "^TASK_UNRECONCILED$", msg="UNRESOLVED_EVALUATION_NOT_BLOCKING"):
            self.delegate()
        evaluate, send = self.family.engine.evaluate_intent, self.family.transport.send
        with mock.patch.object(self.family.engine, "evaluate_intent", wraps=evaluate) as again, \
                mock.patch.object(self.family.transport, "send", wraps=send) as sent:
            done = self.family.resume()
            self.assertEqual(set(done), {permit}, "LOST_REPLY_NOT_RECOVERED")
            self.assertEqual(done[permit]["outcome"], "COMMITTED")
            self.assertEqual(self.family.resume(), {})
        self.assertEqual((again.call_count, sent.call_count), (0, 1), "LOST_REPLY_EVALUATED_OR_SENT_TWICE")
        task = self.family.tasks[TASK]
        self.assertEqual((task["holder"], task["head"], self.family.openings[TASK]["used"]),
                         ("coordinator", done[permit]["receipt"], 1))
        spent = self.family.engine.architect_permit(permit, actor_scope="nc25.architect")
        self.assertEqual((spent["consumed"], spent["reservation_active"]), (True, False))
        self.assertEqual(self.family.accept("coordinator"), ([digest(self.document)], [], []))

    def test_lost_evaluation_reply_after_refusal_releases_the_task_without_a_send(self):
        lost, decided = self.lose_next_evaluation_reply()
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator")
        self.assertEqual((decided[0]["disposition"], decided[0].get("permit_hash")), ("REFUSAL", None))
        with mock.patch.object(self.family.transport, "send", wraps=self.family.transport.send) as sent:
            self.assertEqual(self.family.resume(), {})
        sent.assert_not_called()
        try:
            after = self.delegate()
        except ValueError as error:
            self.fail(f"REFUSED_EVALUATION_NOT_RELEASED {error}")
        self.assertEqual(after["outcome"], "COMMITTED")

    def test_evaluation_lost_before_a_decision_releases_the_task(self):
        lost, _ = self.lose_next_evaluation_reply(decide=False)
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.delegate()
        with mock.patch.object(self.family.transport, "send", wraps=self.family.transport.send) as sent:
            self.assertEqual(self.family.resume(), {})
        sent.assert_not_called()
        try:
            after = self.delegate()
        except ValueError as error:
            self.fail(f"UNKNOWN_EVALUATION_NOT_RELEASED {error}")
        self.assertEqual(after["outcome"], "COMMITTED")

    def test_failed_read_of_the_original_decision_keeps_the_task_waiting(self):
        lost, decided = self.lose_next_evaluation_reply()
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.delegate()
        permit = decided[0]["permit_hash"]
        with mock.patch.object(self.family.engine, "architect_decision", side_effect=OSError("DECISION_READ_LOST")):
            with self.assertRaisesRegex(OSError, "^DECISION_READ_LOST$"):
                self.family.resume()
        self.assertNotIn(permit, self.family.pending)
        with self.assertRaisesRegex(ValueError, "^TASK_UNRECONCILED$", msg="UNREAD_DECISION_RELEASED_THE_TASK"):
            self.delegate()
        done = self.family.resume()
        self.assertEqual((set(done), done[permit]["outcome"]), ({permit}, "COMMITTED"))

    def test_durable_decision_is_recovered_after_the_local_view_is_lost(self):
        # The Ledger records the decision; its reply and the updated local view are lost, and the
        # SQLite store is left intact. Resume reads the store and recovers the issued permit.
        engine = self.family.engine
        evaluate = engine.evaluate_intent
        decided = []

        def lose_view(*args, **kwargs):
            before = engine._snapshot_state()
            decided.append(evaluate(*args, **kwargs))
            engine._restore_state(before)
            raise ConnectionError("EVALUATION_REPLY_LOST")

        with mock.patch.object(engine, "evaluate_intent", side_effect=lose_view):
            with self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
                self.delegate()
        permit, request = decided[0]["permit_hash"], decided[0]["request_hash"].upper()
        self.assertFalse(any(key.upper() == request for key in engine.decisions))
        done = self.family.resume()
        self.assertEqual(set(done), {permit}, "DURABLE_DECISION_NOT_RECOVERED")
        self.assertEqual(done[permit]["outcome"], "COMMITTED")

    def test_lost_reply_recovery_sends_the_bytes_submitted_before_the_loss(self):
        original = digest(self.document)
        lost, decided = self.lose_next_evaluation_reply()
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.delegate()
        self.document["goal"] = "Check a different report"
        with mock.patch.object(self.family.transport, "send", wraps=self.family.transport.send) as sent:
            try:
                done = self.family.resume()
            except Exception as error:
                self.fail(f"LOST_REPLY_ORIGINAL_BYTES_NOT_SENT {error!r}")
        self.assertEqual(done[decided[0]["permit_hash"]]["outcome"], "COMMITTED")
        self.assertEqual([hashlib.sha256(call.args[2]).hexdigest() for call in sent.call_args_list], [original],
                         "LOST_REPLY_ORIGINAL_BYTES_NOT_SENT")

    def purge_expired_reservations(self):
        """Evaluate an eligible delegation of another task; the Ledger then accounts its reservations and purges expired ones."""
        head = self.family.open_task(dict(self.opening, task_id="other-task"))
        done = self.family.handoff("TASK_DELEGATE", "other-task", "root", "coordinator",
                                   dict(capsule(head), task_id="other-task"))
        self.assertEqual(done["disposition"], "ALLOW")

    def test_permit_the_ledger_invalidated_releases_the_task_unstaged(self):
        # The reply of an issued permit is lost; by recovery the Ledger has purged its expired reservation.
        # Resume releases the task without staging the delivery.
        lost, decided = self.lose_next_evaluation_reply()
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.delegate()
        permit = decided[0]["permit_hash"]
        self.clock.advance(seconds=301)
        self.purge_expired_reservations()
        view = self.family.engine.architect_permit(permit, actor_scope="nc25.architect")
        self.assertEqual((view["consumed"], view["reservation_active"], view["invalidated_reason"]),
                         (False, False, "PERMIT_EXPIRED"))
        with mock.patch.object(self.family.transport, "send", wraps=self.family.transport.send) as sent:
            done = self.family.resume()
            sent.assert_not_called()
        self.assertNotIn(permit, self.family.pending, "INVALIDATED_RECOVERY_STAGED")
        self.assertEqual(done, {})
        self.assertEqual(self.delegate()["outcome"], "COMMITTED")

    def test_expired_permit_at_recovery_is_staged_and_its_unsent_revision_freed(self):
        # The permit has expired by this clock but the Ledger has not purged it: resume stages the delivery
        # and the resend check refuses it, so nothing is sent. Once the capsule window closes, the commit of a
        # failed delivery is refused and closes the delegation; it was never marked as sent, so it holds no
        # revision and a new capsule at the highest revision commits at the same head.
        top = 2 ** 31  # the highest revision a capsule may carry
        self.document = capsule(self.head, revision=top, expires="2026-12-05T10:10:00Z")
        lost, decided = self.lose_next_evaluation_reply()
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.delegate()
        permit = decided[0]["permit_hash"]
        self.clock.advance(seconds=301)
        with mock.patch.object(self.family.transport, "send", wraps=self.family.transport.send) as sent:
            done = self.family.resume()
            sent.assert_not_called()
        self.assertEqual(done, {permit: {"outcome": "PENDING", "reason": "PERMIT_EXPIRED"}},
                         "EXPIRED_PERMIT_RELEASED_ON_LOCAL_CLOCK")
        self.assertEqual(self.family.revisions[(TASK, None)], {top: digest(self.document)})
        self.clock.advance(seconds=300)
        closed = self.family.resume()
        self.assertEqual((closed[permit]["outcome"], closed[permit]["commit_code"]), ("REFUSED", "PERMIT_EXPIRED"))
        fresh = self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", capsule(self.head, revision=top))
        self.assertEqual((fresh["disposition"], fresh.get("outcome")), ("ALLOW", "COMMITTED"),
                         "UNSENT_REVISION_NOT_FREED")

    def late_evaluation(self, seconds):
        """The evaluation answers after the clock has moved on by the given number of seconds."""
        evaluate = self.family.engine.evaluate_intent

        def late(*args, **kwargs):
            answer = evaluate(*args, **kwargs)
            self.clock.advance(seconds=seconds)
            return answer

        return mock.patch.object(self.family.engine, "evaluate_intent", side_effect=late)

    def test_first_send_finds_the_capsule_window_closed_after_a_late_allow(self):
        # The ALLOW arrives after the capsule window closed. The first send reads the window as every resend
        # does: nothing reaches the transport, and the commit records the failed delivery.
        self.document = capsule(self.head, expires="2026-12-05T10:01:00Z")
        with self.late_evaluation(120), mock.patch.object(
                self.family.transport, "send", wraps=self.family.transport.send) as sent:
            out = self.delegate()
        self.assertEqual((out["disposition"], out.get("transport"), out.get("outcome")), ("ALLOW", None, "FAILED"),
                         "LATE_ALLOW_SENT")
        sent.assert_not_called()
        self.assertEqual(self.family.tasks[TASK]["holder"], "root")

    def test_first_send_waits_when_the_permit_expired_before_it(self):
        # The ALLOW arrives after the permit's lifetime. The Ledger's check before the send refuses the expired
        # permit: the delivery stays unsent and PENDING, as a resend would leave it.
        with self.late_evaluation(301), mock.patch.object(
                self.family.transport, "send", wraps=self.family.transport.send) as sent:
            out = self.delegate()
        self.assertEqual((out.get("transport"), out.get("outcome"), out.get("reason")),
                         (None, "PENDING", "PERMIT_EXPIRED"), "EXPIRED_PERMIT_SENT")
        sent.assert_not_called()
        self.assertFalse(self.family.pending[out["permit"]]["sent"])

    def test_last_reading_before_a_send_observes_the_issue_time_bound(self):
        # The clock steps back after the Ledger's check and before the reading that precedes the send, to more
        # than five seconds before the permit's issue, which the Ledger's own rule refuses. Neither the first
        # send nor a resend goes out; the delivery goes once the clock is back at the permit's issue.
        check = self.family.retry_delivery_refusal

        def stepped_back(record):
            refusal = check(record)
            self.clock.advance(seconds=-60)
            return refusal

        with mock.patch.object(self.family, "retry_delivery_refusal", side_effect=stepped_back), \
                mock.patch.object(self.family.transport, "send", wraps=self.family.transport.send) as sent:
            out = self.delegate()
            self.assertEqual((out.get("outcome"), out.get("reason")), ("PENDING", "EXECUTION_TIME_PRECEDES_PERMIT"),
                             "FIRST_SEND_BEFORE_ISSUE")
            self.clock.advance(seconds=60)
            self.assertEqual(self.family.resume(),
                             {out["permit"]: {"outcome": "PENDING", "reason": "EXECUTION_TIME_PRECEDES_PERMIT"}},
                             "RESEND_BEFORE_ISSUE")
            sent.assert_not_called()
        self.clock.advance(seconds=60)
        self.assertEqual(self.family.resume()[out["permit"]]["outcome"], "COMMITTED")

    def test_a_direct_send_of_a_settled_delivery_leaves_it_and_its_task_alone(self):
        # send_checked() takes the rule of deliver(). With the capsule window closed, a direct call for a
        # committed delivery once marked it undelivered, and its next commit applied the transition again.
        self.document = capsule(self.head, expires="2026-12-05T10:01:00Z")
        out = self.delegate()
        self.assertEqual(out["outcome"], "COMMITTED")
        record = self.family.pending[out["permit"]]
        task = deepcopy(self.family.tasks[TASK])
        self.clock.advance(seconds=120)
        with self.assertRaisesRegex(ValueError, "^DELIVERY_STATE$", msg="SETTLED_DELIVERY_RESET"):
            self.family.send_checked(record)
        self.assertEqual(record["state"], "committed")
        self.assertEqual(self.family.commit(out["permit"])["outcome"], "REPLAY_REFUSED")
        self.assertEqual(self.family.tasks[TASK], task)

    def test_commit_finds_a_staged_delivery_by_its_permit_in_either_case(self):
        permit = self.delegate(hold=True)["permit"]
        self.assertNotEqual(permit, permit.lower(), "the permit carries no case to change")
        self.assertEqual(self.family.commit(permit.lower())["outcome"], "COMMITTED",
                         "LOWER_CASE_PERMIT_NOT_STAGED")

    def test_unsent_restage_keeps_the_revision_of_a_document_that_reached_the_transport(self):
        # The first delivery of a capsule reached the transport, which refused it; the commit recorded the
        # failure and the revision stays. The same capsule is staged again under a new permit whose reply
        # is lost; that delivery never reaches the transport and a refused commit closes it after its window.
        # The revision still stays, because a delivery of the same document was marked as sent.
        self.family = TaskHandoff(self.work / "restaged", self.clock, transport=UnavailableTransport())
        head = self.family.open_task(self.opening)
        self.document = capsule(head, expires="2026-12-05T10:10:00Z")
        self.assertEqual(self.delegate()["outcome"], "FAILED")
        lost, decided = self.lose_next_evaluation_reply()
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.delegate()
        permit = decided[0]["permit_hash"]
        self.clock.advance(seconds=301)
        self.assertEqual(self.family.resume()[permit], {"outcome": "PENDING", "reason": "PERMIT_EXPIRED"})
        self.clock.advance(seconds=300)
        self.assertEqual(self.family.resume()[permit]["outcome"], "REFUSED")
        self.assertFalse(self.family.pending[permit]["sent"])
        other = self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", capsule(head))
        self.assertEqual((other["disposition"], self.family.reasons.get(other["intent"])),
                         ("REFUSAL", "CAPSULE_REVISION"), "SENT_SIBLING_REVISION_FREED")

    def test_finishing_a_stage_does_not_repin_the_revision_of_an_unsent_settled_delivery(self):
        # The stage queued the delivery and was interrupted before it finished. With the decision unreadable,
        # resume closes the queued delivery unsent after its capsule window and the Ledger records the failure.
        # The next resume finishes the stage and the settled delivery holds no revision, so a new capsule at the
        # highest revision commits at the same head.
        top = 2 ** 31  # the highest revision a capsule may carry
        self.document = capsule(self.head, revision=top, expires="2026-12-05T10:04:00Z")
        self.family.pending = InterruptedStage()
        with self.assertRaisesRegex(RuntimeError, "^INTERRUPTED_INSIDE_STAGE$"):
            self.delegate()
        (permit, record), = self.family.pending.items()
        self.clock.advance(seconds=241)
        with mock.patch.object(self.family.engine, "architect_decision",
                               side_effect=OSError("DECISION_READ_UNAVAILABLE")):
            with mock.patch.object(self.family.transport, "send", wraps=self.family.transport.send) as sent:
                with self.assertRaisesRegex(OSError, "^DECISION_READ_UNAVAILABLE$"):
                    self.family.resume()
                sent.assert_not_called()
        self.assertEqual((record["state"], record["sent"]), ("failed", False))
        self.assertEqual(self.family.resume(), {})
        fresh = self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", capsule(self.head, revision=top))
        self.assertEqual((fresh["disposition"], fresh.get("outcome")), ("ALLOW", "COMMITTED"),
                         "FINISHED_STAGE_REPINNED_REVISION")

    def test_unsent_delivery_settles_once_the_ledger_invalidates_its_permit(self):
        # A lost evaluation reply leaves a highest-revision delegation staged and never sent after its permit
        # expired by this clock. Once the Ledger itself invalidates the permit, resume settles the delivery as
        # refused while the windows are still open, and a new capsule at that revision commits at the same head.
        top = 2 ** 31  # the highest revision a capsule may carry
        self.document = capsule(self.head, revision=top, expires="2026-12-05T10:30:00Z")
        lost, decided = self.lose_next_evaluation_reply()
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.delegate()
        permit = decided[0]["permit_hash"]
        self.clock.advance(seconds=301)
        self.assertEqual(self.family.resume(), {permit: {"outcome": "PENDING", "reason": "PERMIT_EXPIRED"}})
        self.purge_expired_reservations()
        with mock.patch.object(self.family.transport, "send", wraps=self.family.transport.send) as sent:
            settled = self.family.resume()
            sent.assert_not_called()
        self.assertEqual(settled.get(permit), {"outcome": "REFUSED", "commit_code": "PERMIT_EXPIRED"},
                         "INVALIDATED_UNSENT_LEFT_PENDING")
        fresh = self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", capsule(self.head, revision=top))
        self.assertEqual((fresh["disposition"], fresh.get("outcome")), ("ALLOW", "COMMITTED"),
                         "SETTLED_UNSENT_REVISION_HELD")

    def test_failed_permit_read_of_a_never_sent_delivery_reaches_the_caller(self):
        # The Ledger has invalidated the permit of a never-sent delivery, but the read that would establish it
        # fails: the error reaches the caller and the delivery stays unsettled. The next resume reads the
        # invalidation and settles the delivery as refused.
        self.document = capsule(self.head, expires="2026-12-05T10:30:00Z")
        lost, decided = self.lose_next_evaluation_reply()
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.delegate()
        permit = decided[0]["permit_hash"]
        self.clock.advance(seconds=301)
        self.assertEqual(self.family.resume(), {permit: {"outcome": "PENDING", "reason": "PERMIT_EXPIRED"}})
        self.purge_expired_reservations()
        with mock.patch.object(self.family.engine, "architect_permit",
                               side_effect=OSError("PERMIT_READ_UNAVAILABLE")):
            with self.assertRaisesRegex(OSError, "^PERMIT_READ_UNAVAILABLE$", msg="PERMIT_READ_ERROR_SWALLOWED"):
                self.family.resume()
        self.assertEqual(self.family.pending[permit]["state"], "delivering")
        self.assertEqual(self.family.resume().get(permit), {"outcome": "REFUSED", "commit_code": "PERMIT_EXPIRED"})

    def test_settled_unsent_delivery_carries_the_ledger_invalidation_reason(self):
        # The authority check refuses a never-sent delivery with a reason of its own while the Ledger reports
        # the permit invalidated as expired: the delivery is settled with the Ledger's reason, and a later
        # commit reports the same outcome. Nothing is sent.
        self.document = capsule(self.head, expires="2026-12-05T10:30:00Z")
        lost, decided = self.lose_next_evaluation_reply()
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.delegate()
        permit = decided[0]["permit_hash"]
        self.clock.advance(seconds=301)
        self.assertEqual(self.family.resume(), {permit: {"outcome": "PENDING", "reason": "PERMIT_EXPIRED"}})
        self.purge_expired_reservations()
        with mock.patch.object(self.family, "retry_delivery_refusal", return_value="DECLARATION_OUTSIDE_VALIDITY"):
            with mock.patch.object(self.family.transport, "send", wraps=self.family.transport.send) as sent:
                settled = self.family.resume()
                sent.assert_not_called()
        self.assertEqual((settled.get(permit), self.family.commit(permit)),
                         ({"outcome": "REFUSED", "commit_code": "PERMIT_EXPIRED"},) * 2, "WRONG_INVALIDATION_SOURCE")

    def test_send_whose_reply_was_lost_keeps_the_revision(self):
        # The transport stored the envelope and lost its reply, so a reader may have the document. The delivery
        # closes after its window with a refused commit, and its revision stays: the send was marked before the
        # transport was called, so a different capsule at that revision is refused.
        self.family = TaskHandoff(self.work / "lost-send-reply", self.clock, transport=LostAckTransport())
        head = self.family.open_task(self.opening)
        self.document = capsule(head, expires="2026-12-05T10:10:00Z")
        with self.assertRaisesRegex(ConnectionError, "^ACKNOWLEDGMENT_LOST$"):
            self.delegate()
        (permit, record), = self.family.pending.items()
        self.assertEqual(record["state"], "uncertain")
        self.clock.advance(seconds=601)
        self.assertEqual(self.family.resume()[permit]["outcome"], "REFUSED")
        other = self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", capsule(head))
        self.assertEqual((other["disposition"], self.family.reasons.get(other["intent"])),
                         ("REFUSAL", "CAPSULE_REVISION"), "LOST_SEND_REPLY_FREED_REVISION")

    def test_sent_delivery_waits_for_its_window_after_the_ledger_invalidates_its_permit(self):
        # A send whose reply was lost may have reached a reader. Its permit expires and the Ledger invalidates
        # it; resume leaves the delivery unsettled, since only a delivery never marked as sent is settled on
        # the Ledger's report. This one closes through the commit once its window has closed.
        self.family = TaskHandoff(self.work / "sent-invalidated", self.clock, transport=LostAckTransport())
        head = self.family.open_task(self.opening)
        self.document = capsule(head, expires="2026-12-05T10:30:00Z")
        with self.assertRaisesRegex(ConnectionError, "^ACKNOWLEDGMENT_LOST$"):
            self.delegate()
        (permit, record), = self.family.pending.items()
        self.clock.advance(seconds=301)
        self.purge_expired_reservations()
        with mock.patch.object(self.family.transport, "send", wraps=self.family.transport.send) as sent:
            waiting = self.family.resume()
            sent.assert_not_called()
        self.assertEqual((waiting[permit]["outcome"], record["state"]), ("PENDING", "uncertain"),
                         "SENT_DELIVERY_SETTLED_ON_INVALIDATION")

    def test_release_keeps_bytes_an_earlier_delivery_stored(self):
        # An earlier delivery of a capsule reached the transport and failed; its bytes stay in the store. The
        # same capsule is staged again and the stage is interrupted before its queue entry; the Ledger then
        # invalidates that permit and resume releases it. The bytes the earlier delivery stored stay readable.
        self.family = TaskHandoff(self.work / "kept-bytes", self.clock, transport=UnavailableTransport())
        head = self.family.open_task(self.opening)
        self.document = capsule(head)
        self.assertEqual(self.delegate()["outcome"], "FAILED")
        self.family.pending = InterruptedBeforeQueue(self.family.pending)
        with self.assertRaisesRegex(RuntimeError, "^INTERRUPTED_BEFORE_QUEUE$"):
            self.delegate()
        self.clock.advance(seconds=301)
        self.purge_expired_reservations()
        self.assertEqual(self.family.resume(), {})
        self.assertEqual(self.family.get(digest(self.document)), self.document, "EARLIER_BYTES_REMOVED_ON_RELEASE")

    def test_stage_interrupted_before_queueing_leaves_nothing_after_release(self):
        # The stage stored the bytes and was interrupted before the queue entry. By recovery the Ledger has
        # purged the expired permit: the release leaves no bytes, and a new capsule
        # at the same revision commits at the same head.
        self.family.pending = InterruptedBeforeQueue()
        with self.assertRaisesRegex(RuntimeError, "^INTERRUPTED_BEFORE_QUEUE$"):
            self.delegate()
        self.assertEqual((dict(self.family.pending), list(self.family._evaluating)), ({}, [TASK]))
        self.clock.advance(seconds=301)
        self.purge_expired_reservations()
        self.assertEqual(self.family.resume(), {})
        self.assertNotIn(digest(self.document), self.family.blobs, "UNQUEUED_RECOVERY_LEFT_BYTES")
        fresh = self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator",
                                    capsule(self.head, expires="2026-12-05T11:00:00Z"))
        self.assertEqual((fresh["disposition"], fresh.get("outcome")), ("ALLOW", "COMMITTED"))

    def test_consumed_permit_found_at_recovery_keeps_the_task_blocked(self):
        # This orchestrator never staged the permit, so a consumed one is an integrity failure:
        # resume raises and the task stays on hold instead of being released.
        lost, decided = self.lose_next_evaluation_reply()
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.delegate()
        read = self.family.engine.architect_permit

        def consumed(permit, **kwargs):
            return dict(read(permit, **kwargs), consumed=True, reservation_active=False)

        with mock.patch.object(self.family.engine, "architect_permit", side_effect=consumed):
            with self.assertRaisesRegex(IntegrityViolation, "HANDOFF_PERMIT", msg="CONSUMED_RECOVERY_RELEASED"):
                self.family.resume()
        self.assertEqual(self.family.pending, {})
        with self.assertRaisesRegex(ValueError, "TASK_UNRECONCILED", msg="CONSUMED_RECOVERY_RELEASED"):
            self.delegate()

    def test_recovery_finishes_a_stage_an_interruption_cut_short(self):
        # The stage queued the delivery and was interrupted before forgetting the evaluation. A first
        # resume fails to read the decision but sends and commits the queued delivery; the next resume
        # finds its own, now consumed, permit staged and only finishes the stage.
        self.family.pending = InterruptedStage()
        with self.assertRaisesRegex(RuntimeError, "^INTERRUPTED_INSIDE_STAGE$"):
            self.delegate()
        (permit, record), = self.family.pending.items()
        self.assertEqual((record["state"], list(self.family._evaluating)), ("delivering", [TASK]))
        with mock.patch.object(self.family.engine, "architect_decision",
                               side_effect=OSError("DECISION_READ_UNAVAILABLE")):
            with self.assertRaisesRegex(OSError, "^DECISION_READ_UNAVAILABLE$"):
                self.family.resume()
        self.assertEqual((record["state"], self.family.tasks[TASK]["holder"]), ("committed", "coordinator"))
        try:
            self.assertEqual(self.family.resume(), {})
        except IntegrityViolation as error:
            self.fail(f"STAGED_PERMIT_REJECTED_AT_RECOVERY {error!r}")
        self.assertEqual(self.family._evaluating, {}, "STAGED_PERMIT_REJECTED_AT_RECOVERY")
        self.assertEqual(self.family.pending[permit]["state"], "committed")

    def test_refused_fresh_bytes_never_enter_the_store(self):
        # The resolvers read a fresh payload from the evaluation's own record. A refused one never
        # enters the store: not during the evaluation, nor after a lost reply and resume.
        large = capsule(self.head)
        large["acceptance"] = [{"id": f"item-{index}", "kind": "file_digest", "spec": "漢" * 600}
                               for index in range(4)]
        evaluate = self.family.engine.evaluate_intent
        # Every insertion into the store, by item assignment, setdefault, update or |=, is recorded, so an
        # insertion that is undone before the evaluation returns is seen too.
        self.family.blobs = WatchedBlobs(self.family.blobs)

        def observe(*args, **kwargs):
            decided = evaluate(*args, **kwargs)
            self.assertEqual(decided["disposition"], "REFUSAL")
            raise ConnectionError("EVALUATION_REPLY_LOST")

        with mock.patch.object(self.family.engine, "evaluate_intent", side_effect=observe):
            with self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
                self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", large)
        self.assertNotIn(digest(large), self.family.blobs.written, "REFUSED_BYTES_PUBLISHED")
        self.assertEqual(self.family.resume(), {})
        self.assertNotIn(digest(large), self.family.blobs.written, "REFUSED_BYTES_PUBLISHED")
        self.assertIsNone(self.family.get(digest(large)), "REFUSED_BYTES_PUBLISHED")
        self.assertEqual(self.delegate()["outcome"], "COMMITTED")

    def test_clock_failure_in_resume_does_not_hold_back_other_permits(self):
        # Two tasks each have an uncertain delivery. The clock raises once, at the first window check
        # of resume: that delivery stays uncertain, the other is sent again and committed, and the
        # clock error reaches the caller.
        family = TaskHandoff(self.work / "clock-error", self.clock, transport=LostAckTransport())
        family.open_task(self.opening)
        second_head = family.open_task(dict(self.opening, task_id="second-task"))
        with self.assertRaisesRegex(ConnectionError, "ACKNOWLEDGMENT_LOST"):
            family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
        family.transport.lost = False
        with self.assertRaisesRegex(ConnectionError, "ACKNOWLEDGMENT_LOST"):
            family.handoff("TASK_DELEGATE", "second-task", "root", "coordinator",
                           dict(capsule(second_head), task_id="second-task"))
        now, calls = self.clock.now, []

        def first_read_fails():
            calls.append(True)
            if len(calls) == 1:
                raise OSError("CLOCK_UNAVAILABLE")
            return now()

        with mock.patch.object(self.clock, "now", side_effect=first_read_fails):
            with self.assertRaisesRegex(OSError, "^CLOCK_UNAVAILABLE$"):
                family.resume()
        self.assertEqual((family.tasks[TASK]["holder"], family.tasks["second-task"]["holder"]),
                         ("root", "coordinator"), "CLOCK_FAILURE_STOPPED_OTHER_PERMITS")

    def test_recorded_transition_recovers_before_retrying_the_previous_head(self):
        # Recovery applies the recorded transition without transport. The uncertain delivery
        # belongs to the previous task head and must remain pending at the new head.
        family = TaskHandoff(self.work / "lost-executor-row", self.clock, transport=LostExecutorRowTransport())
        family.open_task(self.opening)
        with self.assertRaisesRegex(ConnectionError, "TRANSPORT_LOST"):
            family.handoff("TASK_DELEGATE", TASK, "root", "executor", self.document)
        recorded = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", capsule(self.head, revision=2),
                                  hold_before_commit=True)
        commit = family.engine.commit_execution
        answers = []

        def lose_first_response(*args, **kwargs):
            done = commit(*args, **kwargs)
            if not answers:
                answers.append(done)
                raise ConnectionError("LEDGER_RESPONSE_LOST")
            return done

        family.engine.commit_execution = lose_first_response
        with self.assertRaisesRegex(ConnectionError, "LEDGER_RESPONSE_LOST"):
            family.commit(recorded["permit"])
        self.assertEqual(family.unreconciled(TASK), [recorded["permit"]])
        waiting = next(permit for permit in family.pending if permit != recorded["permit"])
        receipt = answers[0]["receipt_hash"].lower()
        with mock.patch.object(family.transport, "send") as send:
            self.assertEqual(family.resume(), {
                recorded["permit"]: {"outcome": "COMMITTED", "receipt": receipt},
                waiting: {"outcome": "PENDING", "reason": "STATE_ANCHOR_CHANGED"},
            })
            send.assert_not_called()
        self.assertEqual(sorted(record["state"] for record in family.pending.values()), ["committed", "uncertain"])
        self.assertEqual((family.tasks[TASK]["head"], family.openings[TASK]["used"]), (receipt, 1))
        self.assertEqual(family.unreconciled(TASK), [])

    def test_unconfirmed_commit_refusal_keeps_an_envelope_for_retry(self):
        family = self.family
        permit = self.delegate(hold=True)["permit"]
        blob = digest(self.document)
        engine = family.engine
        with mock.patch.object(engine, "_verify_permit_signature", side_effect=IntegrityViolation("PERMIT_SIGNATURE_FAILURE")):
            pending = family.commit(permit)
        self.assertEqual(pending, {"outcome": "PENDING", "commit_code": "PERMIT_SIGNATURE_FAILURE"},
                         "COMMIT_REFUSAL_REQUIRES_INVALIDATION")
        status = engine.architect_permit(permit, actor_scope="nc25.architect")
        self.assertEqual((status["consumed"], status["reservation_active"], status["invalidated_reason"]),
                         (False, True, None))
        self.assertEqual(family.accept("coordinator"), ([], [], [blob]))

        # A refusal code alone cannot establish that the permit expired.
        with mock.patch.object(engine, "commit_execution", side_effect=IntegrityViolation("PERMIT_EXPIRED")):
            self.assertEqual(family.commit(permit), {"outcome": "PENDING", "commit_code": "PERMIT_EXPIRED"})
            with mock.patch.object(engine, "architect_permit", side_effect=OSError("snapshot unavailable")):
                self.assertEqual(family.commit(permit), {"outcome": "PENDING", "commit_code": "PERMIT_EXPIRED"})
        self.assertEqual(family.accept("coordinator"), ([], [], [blob]))
        self.assertEqual(family.resume()[permit]["outcome"], "COMMITTED")
        self.assertEqual(family.accept("coordinator"), ([blob], [], []))
        self.assertEqual(family.accept("coordinator"), ([], [], []))
        self.assertEqual(family.openings[TASK]["used"], 1)

    def test_refused_read_back_keeps_the_recorded_transition_blocking(self):
        # The first commit is recorded but its response is lost, and the first read-back is refused.
        # The Ledger still records the execution, so the task stays blocked until a retry returns it.
        commit = self.family.engine.commit_execution
        answers = []

        def lose_then_refuse(*args, **kwargs):
            if len(answers) == 1:
                answers.append("refused")
                raise IntegrityViolation("READ_BACK_HALTED")
            done = commit(*args, **kwargs)
            if not answers:
                answers.append(done)
                raise ConnectionError("LEDGER_RESPONSE_LOST")
            return done

        self.family.engine.commit_execution = lose_then_refuse
        permit = self.delegate(hold=True)["permit"]
        with self.assertRaisesRegex(ConnectionError, "LEDGER_RESPONSE_LOST"):
            self.family.commit(permit)
        self.assertEqual(self.family.commit(permit), {"outcome": "PENDING", "commit_code": "READ_BACK_HALTED"})
        self.assertEqual(self.family.unreconciled(TASK), [permit])
        with self.assertRaisesRegex(ValueError, "^TASK_UNRECONCILED$"):
            self.family.handoff("NO_EFFECT_FALLBACK", TASK, "root", "executor")
        done = self.family.resume()[permit]
        self.assertEqual(done, {"outcome": "COMMITTED", "receipt": answers[0]["receipt_hash"].lower()})
        self.assertEqual(self.family.openings[TASK]["used"], 1)
        self.assertEqual(self.family.accept("coordinator"), ([digest(self.document)], [], []))

    def test_row_without_usable_identity_is_retried_under_the_same_permit(self):
        # A row without its bytes or its key, or whose slot, attempt or key cannot name a delivery,
        # is no evidence of another permit.
        cases = {"no payload": ("payload",), "no key": ("key",), "null key": ("key", None),
                 "key of no permit": ("key", "not-a-permit"), "null slot": ("slot", None),
                 "empty attempt": ("attempt", ""), "non-string slot": ("slot", 7),
                 "non-string attempt": ("attempt", 7)}
        for name, change in cases.items():
            with self.subTest(row=name):
                family = TaskHandoff(self.work / f"incomplete-row-{name.replace(' ', '-')}", self.clock,
                                     transport=IncompleteRowTransport(*change))
                family.open_task(self.opening)
                pending = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
                self.assertEqual((pending["transport"], pending["outcome"]), ("STORED", "PENDING"))
                permit = pending["permit"]
                self.assertEqual(family.pending[permit]["state"], "uncertain")
                self.assertEqual(family.resume()[permit]["outcome"], "COMMITTED")
                self.assertEqual((len(family.transport.rows), family.openings[TASK]["used"]), (1, 1))
                # The reference transport queues the retried envelope once.
                self.assertEqual(len(family.transport.show("coordinator")), 1, "QUEUED_ONCE")
                self.assertEqual(family.accept("coordinator"), ([digest(self.document)], [], []))

    def test_envelope_interrupted_before_the_inbox_is_queued_once_on_retry(self):
        transport = MemoryTransport()
        transport.inbox = FlakyInbox()
        family = TaskHandoff(self.work / "flaky-inbox", self.clock, transport=transport)
        family.open_task(self.opening)
        with self.assertRaisesRegex(RuntimeError, "INTERRUPTED_BEFORE_QUEUE"):
            family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
        (permit, stored), = family.pending.items()
        self.assertEqual(stored["state"], "uncertain")
        self.assertEqual(family.resume()[permit]["outcome"], "COMMITTED")
        blob = digest(self.document)
        self.assertEqual((family.accept("coordinator"), family.openings[TASK]["used"]), (([blob], [], []), 1))
        # A send repeated after the envelope was acknowledged does not queue it again.
        self.assertEqual(transport.send("coordinator", permit, family.blobs[blob])["status"], "STORED")
        self.assertEqual(family.accept("coordinator"), ([], [], []))

    def test_failing_delivery_of_one_task_does_not_hold_another(self):
        family = TaskHandoff(self.work / "two-tasks", self.clock, transport=LostExecutorRowTransport())
        family.open_task(self.opening)
        second_head = family.open_task(dict(self.opening, task_id="second-task"))
        with self.assertRaisesRegex(ConnectionError, "TRANSPORT_LOST"):
            family.handoff("TASK_DELEGATE", TASK, "root", "executor", self.document)
        document = dict(capsule(second_head), task_id="second-task")
        waiting = family.handoff("TASK_DELEGATE", "second-task", "root", "coordinator", document,
                                 hold_before_commit=True)
        with self.assertRaisesRegex(ConnectionError, "TRANSPORT_LOST"):
            family.resume()
        self.assertEqual(family.pending[waiting["permit"]]["state"], "committed")
        self.assertEqual(family.tasks["second-task"]["holder"], "coordinator")
        self.assertEqual(family.accept("coordinator"), ([digest(document)], [], []))

    def test_slow_transport_does_not_spend_another_task_window(self):
        # Task A's delivery is uncertain, and its transport takes ten seconds before it fails again.
        # Task B's staged delegation has five seconds left. Resume commits B before it retries A.
        clock = FixedClock(datetime(2026, 12, 5, 10, tzinfo=timezone.utc))
        family = TaskHandoff(self.work / "slow-transport", clock, transport=SlowExecutorRowTransport(clock))
        family.open_task(self.opening)
        second_head = family.open_task(dict(self.opening, task_id="second-task", expires_at="2026-12-05T10:00:05Z"))
        with self.assertRaisesRegex(ConnectionError, "TRANSPORT_LOST"):
            family.handoff("TASK_DELEGATE", TASK, "root", "executor", self.document)
        document = dict(capsule(second_head, expires="2026-12-05T10:00:05Z"), task_id="second-task")
        waiting = family.handoff("TASK_DELEGATE", "second-task", "root", "coordinator", document,
                                 hold_before_commit=True)
        with self.assertRaisesRegex(ConnectionError, "TRANSPORT_LOST"):
            family.resume()
        self.assertEqual(family.pending[waiting["permit"]]["state"], "committed")
        self.assertEqual(family.tasks["second-task"]["holder"], "coordinator")

    def test_first_of_two_transport_errors_reaches_the_caller(self):
        family = TaskHandoff(self.work / "two-errors", self.clock, transport=TwoLostRowsTransport())
        family.open_task(self.opening)
        second_head = family.open_task(dict(self.opening, task_id="second-task"))
        with self.assertRaises(FalseError):
            family.handoff("TASK_DELEGATE", TASK, "root", "executor", self.document)
        document = dict(capsule(second_head), task_id="second-task")
        with self.assertRaisesRegex(ConnectionError, "COORDINATOR_LOST"):
            family.handoff("TASK_DELEGATE", "second-task", "root", "coordinator", document)
        with self.assertRaises(FalseError):
            family.resume()
        self.assertEqual(sorted(record["state"] for record in family.pending.values()), ["uncertain", "uncertain"])

    def test_incomplete_acknowledgment_is_retried_under_the_same_permit(self):
        # Each first answer leaves the stored envelope's delivery uncertain. A reader that comes
        # before the retry holds the envelope, whether the answer kept its attempt or lost it.
        answers = {
            "bare status": lambda receipt: {"status": "STORED"},
            "attempt without digest": lambda receipt: {"status": "STORED", "attempt_id": receipt["attempt_id"]},
            "blank digest": lambda receipt: dict(receipt, payload_hash=""),
            "short digest": lambda receipt: dict(receipt, payload_hash=receipt["payload_hash"][:63]),
            "digest of no hex": lambda receipt: dict(receipt, payload_hash="g" * 64),
            "progress status": lambda receipt: {"status": "PENDING", "attempt_id": receipt["attempt_id"]},
        }
        for name, first in answers.items():
            with self.subTest(answer=name):
                family = TaskHandoff(self.work / f"incomplete-ack-{name.replace(' ', '-')}", self.clock,
                                     transport=IncompleteAckTransport(first))
                family.open_task(self.opening)
                pending = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
                self.assertEqual(pending["outcome"], "PENDING")
                permit = pending["permit"]
                self.assertEqual(family.pending[permit]["state"], "uncertain")
                blob = digest(self.document)
                self.assertEqual(family.accept("coordinator"), ([], [], [blob]))
                self.assertEqual(family.resume()[permit]["outcome"], "COMMITTED")
                self.assertEqual((len(family.transport.rows), family.openings[TASK]["used"]), (1, 1))
                self.assertEqual(family.accept("coordinator"), ([blob], [], []))
                self.assertEqual(family.accept("coordinator"), ([], [], []))

    def test_retried_delivery_is_committed_before_the_next_retry(self):
        # Both deliveries are uncertain. The second task's retry settles with five seconds left in its
        # window; the first task's retry then takes ten seconds and fails. The settled one commits first.
        clock = FixedClock(datetime(2026, 12, 5, 10, tzinfo=timezone.utc))
        family = TaskHandoff(self.work / "settled-first", clock, transport=SlowRetryTransport(clock))
        family.open_task(self.opening)
        second_head = family.open_task(dict(self.opening, task_id="second-task", expires_at="2026-12-05T10:00:05Z"))
        document = dict(capsule(second_head, expires="2026-12-05T10:00:05Z"), task_id="second-task")
        with self.assertRaisesRegex(ConnectionError, "COORDINATOR_LOST"):
            family.handoff("TASK_DELEGATE", "second-task", "root", "coordinator", document)
        with self.assertRaisesRegex(ConnectionError, "EXECUTOR_LOST"):
            family.handoff("TASK_DELEGATE", TASK, "root", "executor", self.document)
        settled = next(permit for permit, staged in family.pending.items() if staged["task_id"] == "second-task")
        with self.assertRaisesRegex(ConnectionError, "TRANSPORT_LOST"):
            family.resume()
        self.assertEqual(family.tasks["second-task"]["holder"], "coordinator")
        answer = family.commit(settled)
        self.assertEqual((answer["outcome"], answer["recorded"]), ("REPLAY_REFUSED", "COMMITTED"))
        self.assertEqual(family.accept("coordinator"), ([digest(document)], [], []))

    def test_ledger_error_in_resume_does_not_hold_back_a_retry(self):
        # The staged commit of one task loses its Ledger response inside resume; the other task's
        # uncertain delivery is still sent again and committed, and the Ledger error reaches the caller.
        family = TaskHandoff(self.work / "ledger-error", self.clock, transport=LostAckTransport())
        family.open_task(self.opening)
        second_head = family.open_task(dict(self.opening, task_id="second-task"))
        document = dict(capsule(second_head), task_id="second-task")
        with self.assertRaisesRegex(ConnectionError, "ACKNOWLEDGMENT_LOST"):
            family.handoff("TASK_DELEGATE", "second-task", "root", "coordinator", document)
        staged = family.handoff("TASK_DELEGATE", TASK, "root", "executor", self.document, hold_before_commit=True)
        commit = family.engine.commit_execution
        answers = []

        def lose_first_response(*args, **kwargs):
            done = commit(*args, **kwargs)
            if not answers:
                answers.append(done)
                raise ConnectionError("LEDGER_RESPONSE_LOST")
            return done

        family.engine.commit_execution = lose_first_response
        with self.assertRaisesRegex(ConnectionError, "LEDGER_RESPONSE_LOST"):
            family.resume()
        self.assertEqual(family.tasks["second-task"]["holder"], "coordinator")
        self.assertEqual(family.resume()[staged["permit"]],
                         {"outcome": "COMMITTED", "receipt": answers[0]["receipt_hash"].lower()})
        self.assertEqual(family.tasks[TASK]["holder"], "executor")

    def test_ledger_read_error_in_resume_does_not_hold_back_a_retry(self):
        # The read of the recorded executions fails once inside resume. The other task's uncertain
        # delivery is still sent again and committed, the read error reaches the caller, and the
        # next resume commits the first task.
        family = TaskHandoff(self.work / "ledger-read-error", self.clock, transport=LostAckTransport())
        family.open_task(self.opening)
        second_head = family.open_task(dict(self.opening, task_id="second-task"))
        document = dict(capsule(second_head), task_id="second-task")
        with self.assertRaisesRegex(ConnectionError, "ACKNOWLEDGMENT_LOST"):
            family.handoff("TASK_DELEGATE", "second-task", "root", "coordinator", document)
        staged = family.handoff("TASK_DELEGATE", TASK, "root", "executor", self.document, hold_before_commit=True)
        events_copy = family.engine.ledger.events_copy
        lost = []

        def lose_first_read():
            if not lost:
                lost.append(True)
                raise OSError("LEDGER_READ_LOST")
            return events_copy()

        family.engine.ledger.events_copy = lose_first_read
        with self.assertRaisesRegex(OSError, "LEDGER_READ_LOST"):
            family.resume()
        self.assertEqual(family.tasks["second-task"]["holder"], "coordinator", "READ_ERROR_ISOLATED")
        self.assertEqual(family.pending[staged["permit"]]["state"], "stored")
        self.assertEqual(family.resume()[staged["permit"]]["outcome"], "COMMITTED")
        self.assertEqual(family.tasks[TASK]["holder"], "executor")

    def test_delivery_past_its_window_is_not_sent_again(self):
        # The transport never completes its answer. Once the capsule window has closed, resume commits
        # the delivery as failed instead of sending it again.
        transport = NeverCompleteTransport()
        family = TaskHandoff(self.work / "never-complete", self.clock, transport=transport)
        family.open_task(self.opening)
        document = capsule(self.head, expires="2026-12-05T10:00:30Z")
        pending = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", document)
        self.assertEqual(pending["outcome"], "PENDING")
        self.assertEqual(family.resume(), {})
        self.assertEqual(transport.sends, 2)
        self.clock.advance(seconds=31)
        done = family.resume()[pending["permit"]]
        self.assertEqual((done["outcome"], transport.sends), ("FAILED", 2))
        self.assertEqual(family.pending[pending["permit"]]["reason"], "CAPSULE_WINDOW")
        self.assertEqual((family.tasks[TASK]["head"], family.openings[TASK]["used"]), (self.head, 0))
        self.assertEqual(family.accept("coordinator"), ([], [digest(document)], []))

    def test_window_that_closes_during_the_authority_check_stops_the_send(self):
        # The authority check reads the Ledger. A window that closes during those reads stops the
        # resend: with the permit still valid, resume records a failed delivery and sends nothing.
        # A permit that expires during those reads, inside a window still open, stops it too.
        for closing, expires, seconds in (("window", "2026-12-05T10:00:30Z", 31),
                                          ("permit", "2026-12-05T12:00:00Z", 301)):
            with self.subTest(closing=closing):
                clock = FixedClock(datetime(2026, 12, 5, 10, tzinfo=timezone.utc))
                transport = NeverCompleteTransport()
                family = TaskHandoff(self.work / f"closing-during-check-{closing}", clock, transport=transport)
                family.open_task(self.opening)
                document = capsule(self.head, expires=expires)
                pending = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", document)
                self.assertEqual((pending["outcome"], transport.sends), ("PENDING", 1))
                verify = family.engine.architect_permit_verification
                proofs = []

                def slow_verification(*args, _verify=verify, _proofs=proofs, _clock=clock, _seconds=seconds,
                                      **kwargs):
                    _proofs.append(_verify(*args, **kwargs))
                    _clock.advance(seconds=_seconds)
                    return _proofs[-1]

                family.engine.architect_permit_verification = slow_verification
                results = family.resume()
                self.assertEqual([proof["verified"] for proof in proofs], [True])
                if closing == "window":
                    self.assertEqual(transport.sends, 1, "RESEND_AFTER_WINDOW_CLOSED")
                    self.assertEqual(results[pending["permit"]]["outcome"], "FAILED")
                    self.assertEqual(family.pending[pending["permit"]]["reason"], "CAPSULE_WINDOW")
                else:
                    self.assertEqual(transport.sends, 1, "RESEND_AFTER_PERMIT_EXPIRED")
                    self.assertEqual(results[pending["permit"]], {"outcome": "PENDING", "reason": "PERMIT_EXPIRED"})
                    self.assertEqual(family.pending[pending["permit"]]["state"], "uncertain")

    def test_acknowledgment_marks_only_attempts_of_its_slot(self):
        # An ACK naming an attempt of another slot leaves that attempt queueable: its interrupted
        # send is still queued on retry. An ACK of its own slot removes the row for good.
        transport = MemoryTransport()
        stored = transport.send("executor", "ab" * 32, b"envelope")
        transport.inbox.pop("executor")
        transport.ack("coordinator", [stored["attempt_id"]])
        transport.send("executor", "ab" * 32, b"envelope")
        self.assertEqual([row["attempt"] for row in transport.show("executor")], [stored["attempt_id"]],
                         "FOREIGN_ACK_SUPPRESSED_RETRY")
        transport.ack("executor", [stored["attempt_id"]])
        self.assertEqual(transport.show("executor"), [])
        transport.send("executor", "ab" * 32, b"envelope")
        self.assertEqual(transport.show("executor"), [], "OWN_ACK_REQUEUED")
        # An attempt with no stored row is not marked, whatever slot the ACK names.
        unknown = "cd" * 32
        transport.ack(None, [unknown])
        transport.ack("executor", [unknown])
        self.assertNotIn(unknown, transport.acknowledged, "ABSENT_ATTEMPT_ACKNOWLEDGED")

    def test_acknowledgment_that_fails_when_copied_is_retried(self):
        family = TaskHandoff(self.work / "unreadable-ack", self.clock, transport=UnreadableAckTransport())
        family.open_task(self.opening)
        with self.assertRaisesRegex(ConnectionError, "ACKNOWLEDGMENT_UNREADABLE"):
            family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
        (permit, stored), = family.pending.items()
        self.assertEqual((stored["state"], family.commit(permit)), ("uncertain", {"outcome": "PENDING"}))
        self.assertEqual(family.resume()[permit]["outcome"], "COMMITTED")
        self.assertEqual(family.accept("coordinator"), ([digest(self.document)], [], []))

    def test_interrupted_read_keeps_the_committed_envelope(self):
        # The acknowledgment is interrupted before the transport applies it, and after: either way the
        # reader keeps the envelope, accepts it once and does not see it queued again.
        for applied in (False, True):
            with self.subTest(applied=applied):
                family = TaskHandoff(self.work / f"interrupted-read-{applied}", self.clock,
                                     transport=InterruptedAckTransport(applied))
                family.open_task(self.opening)
                done = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
                self.assertEqual(done["outcome"], "COMMITTED")
                with self.assertRaisesRegex(RuntimeError, "INTERRUPTED_ACK"):
                    family.accept("coordinator")
                blob = digest(self.document)
                self.assertEqual(family.accept("coordinator"), ([blob], [], []))
                self.assertEqual(family.accept("coordinator"), ([], [], []))
                # A send repeated after the acknowledgment does not queue the envelope again.
                self.assertEqual(family.transport.send("coordinator", done["permit"], family.blobs[blob])["status"],
                                 "STORED")
                self.assertEqual(family.accept("coordinator"), ([], [], []))

    def test_delivery_interrupted_before_the_send_is_resumed(self):
        family = InterruptedBeforeSend(self.work / "interrupted-send", self.clock)
        family.open_task(self.opening)
        with self.assertRaisesRegex(Interruption, "INTERRUPTED_BEFORE_SEND"):
            family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
        (permit, staged), = family.pending.items()
        self.assertEqual((staged["state"], family.commit(permit)), ("delivering", {"outcome": "PENDING"}))
        self.assertEqual(family.resume()[permit]["outcome"], "COMMITTED")
        self.assertEqual(family.accept("coordinator"), ([digest(self.document)], [], []))

    def test_failing_retry_does_not_hold_back_another_retry(self):
        family = TaskHandoff(self.work / "two-retries", self.clock, transport=LostExecutorCoordinatorOnceTransport())
        family.open_task(self.opening)
        second_head = family.open_task(dict(self.opening, task_id="second-task"))
        with self.assertRaisesRegex(ConnectionError, "TRANSPORT_LOST"):
            family.handoff("TASK_DELEGATE", TASK, "root", "executor", self.document)
        document = dict(capsule(second_head), task_id="second-task")
        with self.assertRaisesRegex(ConnectionError, "COORDINATOR_LOST"):
            family.handoff("TASK_DELEGATE", "second-task", "root", "coordinator", document)
        with self.assertRaisesRegex(ConnectionError, "TRANSPORT_LOST"):
            family.resume()
        self.assertEqual(family.tasks["second-task"]["holder"], "coordinator")
        self.assertEqual(family.accept("coordinator"), ([digest(document)], [], []))

    def test_reader_rejects_a_row_shown_under_another_key(self):
        # The row is shown under another genuine permit, one staged for another task.
        transport = ForeignKeyTransport()
        family = TaskHandoff(self.work / "foreign-key", self.clock, transport=transport)
        family.open_task(self.opening)
        second_head = family.open_task(dict(self.opening, task_id="second-task"))
        self.assertEqual(family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)["outcome"],
                         "COMMITTED")
        other = family.handoff("TASK_DELEGATE", "second-task", "root", "executor",
                               dict(capsule(second_head), task_id="second-task"), hold_before_commit=True)
        transport.foreign = other["permit"]
        self.assertEqual(family.accept("coordinator"), ([], [digest(self.document)], []))

    def test_nested_capsule_naming_another_parent_is_refused(self):
        # The foreign parent is a capsule the orchestrator knows, delegated in another task.
        second_head = self.family.open_task(dict(self.opening, task_id="second-task"))
        other = dict(capsule(second_head), task_id="second-task")
        self.assertEqual(self.family.handoff("TASK_DELEGATE", "second-task", "root", "coordinator", other)["outcome"],
                         "COMMITTED")
        self.assertIn(digest(other), self.family.capsules)
        first = self.delegate()
        foreign = capsule(first["receipt"], issuer="coordinator", parent=digest(other), horizon=4)
        refused = self.family.handoff("TASK_DELEGATE", TASK, "coordinator", "executor", foreign)
        self.assertEqual(refused["disposition"], "REFUSAL")
        self.assertEqual(self.family.reasons[refused["intent"]], "CAPSULE_PROVENANCE")
        self.assertEqual(self.family.accept("executor"), ([], [], []))
        child = capsule(first["receipt"], issuer="coordinator", parent=digest(self.document), horizon=4)
        self.assertEqual(self.family.handoff("TASK_DELEGATE", TASK, "coordinator", "executor", child)["outcome"],
                         "COMMITTED")

    def test_quickstart_names_a_refused_return(self):
        import quickstart

        original = TaskHandoff.handoff

        def refuse_return(flow, action, *args, **kwargs):
            if action == "RESULT_RETURN":
                return {"disposition": "REFUSAL", "code": "EXECUTION_DENIED", "permit": None,
                        "request_hash": "0" * 64, "intent": "refused-return"}
            return original(flow, action, *args, **kwargs)

        with mock.patch.object(TaskHandoff, "handoff", refuse_return):
            with self.assertRaisesRegex(RuntimeError, "^RETURN_NOT_COMMITTED$"):
                quickstart.run()

    def test_interrupted_application_is_completed_once(self):
        family = TaskHandoff(self.work / "flaky", self.clock)
        family.capsules = FlakyCapsules()
        family.open_task(self.opening)
        permit = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document,
                                hold_before_commit=True)["permit"]
        with self.assertRaisesRegex(RuntimeError, "INTERRUPTED_INSIDE_APPLY"):
            family.commit(permit)
        done = family.resume()[permit]
        self.assertEqual(done["outcome"], "COMMITTED")
        task = family.tasks[TASK]
        self.assertEqual((task["head"], len(task["stack"]), family.openings[TASK]["used"],
                          family.capsules[digest(self.document)]["used"]), (done["receipt"], 1, 1, 1))

    def test_refused_payload_is_not_stored_and_an_earlier_copy_stays(self):
        large = capsule(self.head)
        large["acceptance"] = [{"id": f"item-{index}", "kind": "file_digest", "spec": "\u6f22" * 600}
                               for index in range(4)]
        refused = self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", large)
        self.assertEqual(refused["disposition"], "REFUSAL")
        self.assertEqual(self.family.reasons[refused["intent"]], "CAPSULE_SHAPE")
        self.assertNotIn(digest(large), self.family.blobs)
        pending = self.delegate(hold=True)
        repeated = self.delegate()
        self.assertEqual(repeated["disposition"], "REFUSAL")
        self.assertIn(digest(self.document), self.family.blobs)
        self.assertEqual(self.family.resume()[pending["permit"]]["outcome"], "COMMITTED")
        self.assertEqual(self.family.accept("coordinator"), ([digest(self.document)], [], []))

    def test_return_outside_the_task_window_fails_or_is_refused(self):
        self.opening["expires_at"] = "2026-12-05T10:01:00Z"
        family = TaskHandoff(self.work / "window", self.clock)
        head = family.open_task(self.opening)
        document = capsule(head, expires="2026-12-05T10:00:30Z")
        self.assertEqual(family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", document)["outcome"],
                         "COMMITTED")
        result = record("result_record", document)
        self.clock.advance(seconds=50)
        staged = family.handoff("RESULT_RETURN", TASK, "coordinator", "root", result, hold_before_commit=True)
        self.assertEqual(staged["disposition"], "ALLOW")
        self.clock.advance(seconds=10)
        self.assertEqual(family.commit(staged["permit"])["outcome"], "FAILED")
        self.assertEqual(family.pending[staged["permit"]]["reason"], "TASK_WINDOW")
        late = family.handoff("RESULT_RETURN", TASK, "coordinator", "root", result)
        self.assertEqual(late["disposition"], "REFUSAL")
        self.assertEqual(family.reasons[late["intent"]], "TASK_WINDOW")
        task = family.tasks[TASK]
        self.assertEqual((task["holder"], task["closed"]), ("coordinator", False))
        self.assertEqual(family.accept("root"), ([], [digest(result)], []))


if __name__ == "__main__":
    unittest.main()
