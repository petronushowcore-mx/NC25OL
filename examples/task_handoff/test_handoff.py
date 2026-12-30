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

from handoff import TASK_ACTIONS, MemoryTransport, TaskHandoff
from nc25_universal_ledger import ContractViolation, FixedClock, IntegrityViolation, utc_text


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


class InterruptedRows(list):
    """The rows a reader holds for a slot, whose first append stops right before or right after it keeps the row."""

    def __init__(self, moment):
        super().__init__()
        self.moment = moment

    def append(self, row):
        moment, self.moment = self.moment, None
        if moment == "before":
            raise InterruptedError(moment)
        super().append(row)
        if moment == "after":
            raise InterruptedError(moment)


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


class MalformedRowsTransport(MemoryTransport):
    """Show, before the slot's real rows, rows that name no delivery."""

    def show(self, slot):
        return [{"slot": slot, "attempt": "no-payload", "key": "AB" * 32},
                {"slot": slot, "attempt": "text-payload", "key": "AB" * 32, "payload": "not bytes"},
                ["not", "a", "mapping"], *super().show(slot)]


class LowerKeyTransport(MemoryTransport):
    """Hand back every row with its key in lower case."""

    def row(self, destination, attempt):
        row = super().row(destination, attempt)
        return None if row is None else dict(row, key=row["key"].lower())

    def show(self, slot):
        return [dict(row, key=row["key"].lower()) for row in super().show(slot)]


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


class FreshAttemptTransport(MemoryTransport):
    """Store every send as an attempt of its own, a repeated one included."""

    def send(self, destination, key, payload):
        attempt = f"attempt-{len(self.rows) + 1}"
        self.rows[attempt] = {"slot": destination, "attempt": attempt, "key": key, "payload": payload}
        self.inbox.setdefault(destination, []).append(self.rows[attempt])
        return {"status": "STORED", "attempt_id": attempt, "payload_hash": hashlib.sha256(payload).hexdigest()}


class InterruptedAfterAnswer(TaskHandoff):
    """Stop the first delivery after its answer is confirmed, before the delivery record names the attempt."""

    stopped = False

    def classify(self, *arguments):
        answer = super().classify(*arguments)
        if not self.stopped:
            self.stopped = True
            raise Interruption("INTERRUPTED_AFTER_ANSWER")
        return answer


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

    def test_a_task_takes_two_delegations_and_no_third(self):
        first = self.delegate()
        child = capsule(first["receipt"], issuer="coordinator", parent=digest(self.document), horizon=4)
        second = self.family.handoff("TASK_DELEGATE", TASK, "coordinator", "executor", child)
        self.assertEqual((second["outcome"], self.family.tasks[TASK]["depth"]), ("COMMITTED", 2))
        deeper = capsule(second["receipt"], issuer="executor", parent=digest(child), horizon=2)
        third = self.family.handoff("TASK_DELEGATE", TASK, "executor", "coordinator", deeper)
        self.assertEqual((third["disposition"], third["permit"]), ("REFUSAL", None), "THIRD_DELEGATION_TAKEN")
        self.assertIsNone(self.family.reasons.get(third["intent"]), "REFUSED_FOR_THE_CAPSULE_AND_NOT_THE_DEPTH")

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

    def test_assignment_names_the_current_capsule_after_an_escalation_and_a_new_delegation(self):
        family = self.family
        self.assertIsNone(family.assignment("unknown-task", "root"), "UNKNOWN_TASK_ASSIGNED")
        self.assertIsNone(family.assignment(TASK, "root"), "ASSIGNED_WITHOUT_A_DELEGATION")
        first = self.delegate()
        self.assertEqual(first["outcome"], "COMMITTED")
        self.assertEqual(family.assignment(TASK, "coordinator"), digest(self.document), "ASSIGNED_BY_DELEGATION")
        self.assertIsNone(family.assignment(TASK, "root"), "ONLY_THE_HOLDER")
        self.assertIsNone(family.assignment(TASK, "executor"))
        child = capsule(first["receipt"], issuer="coordinator", parent=digest(self.document), horizon=4)
        self.assertEqual(family.handoff("TASK_DELEGATE", TASK, "coordinator", "executor", child)["outcome"],
                         "COMMITTED")
        self.assertEqual(family.assignment(TASK, "executor"), digest(child), "ASSIGNED_AT_THE_TOP")
        self.assertIsNone(family.assignment(TASK, "coordinator"))
        back = family.handoff("TASK_ESCALATE", TASK, "executor", "coordinator", record("escalation_record", child))
        self.assertEqual(back["outcome"], "COMMITTED")
        self.assertEqual(family.assignment(TASK, "coordinator"), digest(self.document))
        raised = family.handoff("TASK_ESCALATE", TASK, "coordinator", "root",
                                record("escalation_record", self.document))
        self.assertEqual(raised["outcome"], "COMMITTED")
        self.assertIsNone(family.assignment(TASK, "coordinator"), "ESCALATED_IS_NOT_ASSIGNED")
        # A new delegation to the same slot whose Ledger answer is lost: the Ledger records it, and until
        # resume() settles it here the holder and stack still describe the escalation.
        newer = capsule(raised["receipt"], revision=2)
        again = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", newer, hold_before_commit=True)
        commit = family.engine.commit_execution

        def lose_answer(*args, **kwargs):
            commit(*args, **kwargs)
            raise ConnectionError("LEDGER_RESPONSE_LOST")

        with mock.patch.object(family.engine, "commit_execution", side_effect=lose_answer):
            with self.assertRaisesRegex(ConnectionError, "LEDGER_RESPONSE_LOST"):
                family.commit(again["permit"])
        with self.assertRaisesRegex(ValueError, "^TASK_UNRECONCILED$", msg="UNSETTLED_HAS_NO_ASSIGNMENT"):
            family.assignment(TASK, "coordinator")
        self.assertEqual(family.resume()[again["permit"]]["outcome"], "COMMITTED")
        # One call accepts both capsules of the slot; only the newer one is its current assignment.
        accepted, _, _ = family.accept("coordinator")
        self.assertLessEqual({digest(self.document), digest(newer)}, set(accepted))
        self.assertEqual(family.assignment(TASK, "coordinator"), digest(newer), "ASSIGNED_AFTER_NEW_DELEGATION")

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
        with mock.patch.object(self.family.engine, "commit_execution",
                               side_effect=AssertionError("REFUSED_PERMIT_REPORTED_AGAIN")):
            self.assertEqual(self.family.commit(older["permit"]), stale)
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

    def test_a_resend_that_meets_a_conflict_is_reported_by_resume(self):
        """A resend in resume() that meets TRANSPORT_ATTEMPT_CONFLICT names it, and the delivery stays uncertain."""
        family, slot = self.family, "coordinator"
        self.assertEqual(family.handoff("TASK_DELEGATE", TASK, "root", slot, self.document)["outcome"], "COMMITTED")
        transport = family.transport
        attempt = transport.show(slot)[0]["attempt"]
        other_head = family.open_task(dict(self.opening, task_id=OTHER))
        other_document = dict(capsule(other_head), task_id=OTHER)
        other_blob = digest(other_document)
        # The first send of the second delivery loses its answer, so the delivery is left uncertain.
        with mock.patch.object(transport, "send", return_value=None):
            second = family.handoff("TASK_DELEGATE", OTHER, "root", slot, other_document)
        self.assertEqual(second["outcome"], "PENDING")

        def conflicting_delivery(destination, key, payload):
            row = {"slot": destination, "attempt": attempt, "key": key, "payload": payload}
            transport.inbox.setdefault(destination, []).append(row)
            return {"status": "STORED", "attempt_id": attempt, "payload_hash": other_blob}

        with (mock.patch.object(transport, "send", side_effect=conflicting_delivery),
              mock.patch.object(transport, "row", side_effect=lambda dst, _: transport.show(dst)[-1])):
            self.assertEqual(family.resume(), {
                second["permit"]: {"outcome": "PENDING", "reason": "TRANSPORT_ATTEMPT_CONFLICT"}},
                "RESEND_CONFLICT_REPORTED")
        self.assertEqual(family.pending[second["permit"]]["state"], "uncertain")
        self.assertFalse(any(family.executions(second["permit"])))
        self.assertEqual(family.commit(second["permit"]), {"outcome": "PENDING"})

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
            with mock.patch.object(engine, "architect_execution", side_effect=OSError("RECEIPT_READ_UNAVAILABLE")):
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
        engine = self.family.engine
        batch = engine.architect_executions

        def other_read_fails(permits, **kwargs):
            if other["permit"] in permits:
                raise OSError("OTHER_PERMIT_READ_LOST")
            return batch(permits, **kwargs)

        with mock.patch.object(engine, "architect_executions", side_effect=other_read_fails):
            with self.assertRaisesRegex(OSError, "^OTHER_PERMIT_READ_LOST$", msg="OTHER_READ_FAILURE_COMMITTED"):
                self.family.commit(waiting["permit"])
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

    def test_expired_permit_at_recovery_is_settled_by_the_ledger_and_its_unsent_revision_freed(self):
        # The permit has expired by this clock but the Ledger has not purged it. Resume stages the delivery, the
        # check before a send finds the permit expired, and the never-sent delivery is given up. Its commit lets
        # the Ledger settle the permit. The Ledger refuses it as expired and records the invalidation, so the
        # delegation closes as refused while its capsule window is still open. It was never marked as sent, so
        # it holds no revision, and a new capsule at the highest revision commits at the same head.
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
        self.assertEqual(done, {permit: {"outcome": "REFUSED", "commit_code": "PERMIT_EXPIRED"}},
                         "EXPIRED_UNSENT_LEFT_PENDING")
        view = self.family.engine.architect_permit(permit, actor_scope="nc25.architect")
        self.assertEqual((view["consumed"], view["reservation_active"], view["invalidated_reason"]),
                         (False, False, "PERMIT_EXPIRED"), "SETTLED_WITHOUT_THE_LEDGER")
        self.assertEqual((self.family.tasks[TASK]["holder"], self.family.tasks[TASK]["head"]), ("root", self.head))
        fresh = self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", capsule(self.head, revision=top))
        self.assertEqual((fresh["disposition"], fresh.get("outcome")), ("ALLOW", "COMMITTED"),
                         "UNSENT_REVISION_NOT_FREED")

    def test_a_permit_that_expires_after_the_check_and_before_the_send_gives_up_a_never_sent_delivery(self):
        # The Ledger's check before the first send passes, and the permit expires after it and before the send. The
        # reading right before the send finds it expired, nothing is sent, and the commit lets the Ledger settle the
        # permit as refused.
        check = self.family.retry_delivery_refusal

        def slow_check(record):
            refusal = check(record)
            self.clock.advance(seconds=301)
            return refusal

        with mock.patch.object(self.family, "retry_delivery_refusal", side_effect=slow_check), \
                mock.patch.object(self.family.transport, "send", wraps=self.family.transport.send) as sent:
            out = self.delegate()
        self.assertEqual((out.get("transport"), out.get("outcome"), out.get("commit_code")),
                         (None, "REFUSED", "PERMIT_EXPIRED"), "EXPIRED_AFTER_CHECK_BEFORE_SEND_LEFT_PENDING")
        sent.assert_not_called()
        self.assertFalse(self.family.pending[out["permit"]]["sent"])

    def test_an_expired_unsent_delivery_waits_while_the_ledger_records_no_invalidation(self):
        # The check before a send finds the permit expired and the never-sent delivery is given up, but the
        # Ledger refuses its commit without recording an invalidation. The delivery stays undelivered and
        # PENDING and keeps its revision, since this orchestrator frees nothing on its own reading of the
        # clock. Once the Ledger records the invalidation, the next resume settles it as refused. If the give-up
        # settled the delivery itself,
        # test_a_refused_commit_whose_reply_was_lost_is_settled_by_resume_and_then_read_by_key would fail first,
        # since it reads the delivery the commit left undelivered.
        top = 2 ** 31  # the highest revision a capsule may carry
        self.document = capsule(self.head, revision=top, expires="2026-12-05T10:30:00Z")
        lost, decided = self.lose_next_evaluation_reply()
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.delegate()
        permit = decided[0]["permit_hash"]
        self.clock.advance(seconds=301)
        unrecorded = ContractViolation("DECLARATION_OUTSIDE_VALIDITY")
        with mock.patch.object(self.family.engine, "commit_execution", side_effect=unrecorded):
            done = self.family.resume()
        self.assertEqual(done, {permit: {"outcome": "PENDING", "commit_code": "DECLARATION_OUTSIDE_VALIDITY"}},
                         "SETTLED_ON_THE_LOCAL_CLOCK")
        self.assertEqual(self.family.pending[permit]["state"], "undelivered")
        self.assertEqual(self.family.revisions[(TASK, None)], {top: digest(self.document)}, "REVISION_FREED_EARLY")
        self.assertEqual(self.family.resume(), {permit: {"outcome": "REFUSED", "commit_code": "PERMIT_EXPIRED"}})
        self.assertNotIn(top, self.family.revisions.get((TASK, None), {}))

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
        self.assertEqual((self.family.tasks[TASK]["holder"], self.family.tasks[TASK]["head"]), ("root", self.head),
                         "LATE_ALLOW_MOVED_THE_HEAD")

    def test_first_send_gives_up_a_permit_that_expired_before_it(self):
        # The ALLOW arrives after the permit's lifetime. The Ledger's check before the send finds the permit
        # expired, nothing is sent, and the delivery is given up. Its commit lets the Ledger refuse the expired
        # permit and record the invalidation, so the handoff returns REFUSED and the task takes the next one.
        # Without the give-up, test_a_refused_commit_whose_reply_was_lost_is_settled_by_resume_and_then_read_by_key
        # fails first, as it runs earlier and goes through the same give-up.
        with self.late_evaluation(301), mock.patch.object(
                self.family.transport, "send", wraps=self.family.transport.send) as sent:
            out = self.delegate()
        self.assertEqual((out.get("transport"), out.get("outcome"), out.get("commit_code")),
                         (None, "REFUSED", "PERMIT_EXPIRED"), "EXPIRED_UNSENT_LEFT_PENDING")
        sent.assert_not_called()
        record = self.family.pending[out["permit"]]
        self.assertEqual((record["sent"], record["state"]), (False, "refused"))
        self.assertEqual((self.family.tasks[TASK]["holder"], self.family.tasks[TASK]["head"]), ("root", self.head))
        self.assertEqual(self.delegate()["outcome"], "COMMITTED")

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
        # is lost; that delivery never reaches the transport, and once its permit expires a refused commit
        # closes it. The revision still stays, because a delivery of the same document was marked as sent.
        self.family = TaskHandoff(self.work / "restaged", self.clock, transport=UnavailableTransport())
        head = self.family.open_task(self.opening)
        self.document = capsule(head, expires="2026-12-05T10:10:00Z")
        self.assertEqual(self.delegate()["outcome"], "FAILED")
        lost, decided = self.lose_next_evaluation_reply()
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.delegate()
        permit = decided[0]["permit_hash"]
        self.clock.advance(seconds=301)
        self.assertEqual(self.family.resume()[permit], {"outcome": "REFUSED", "commit_code": "PERMIT_EXPIRED"})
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
        # A highest-revision delegation is staged and never sent, and its permit expires by this clock. Another
        # evaluation lets the Ledger invalidate the permit, and resume settles the delivery as refused with the
        # Ledger's reason while the windows are still open, without a commit, and a new capsule at that revision
        # commits at the same head.
        top = 2 ** 31  # the highest revision a capsule may carry
        self.document = capsule(self.head, revision=top, expires="2026-12-05T10:30:00Z")
        lost, decided = self.lose_next_evaluation_reply()
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.delegate()
        permit = decided[0]["permit_hash"]
        # Staged first while another check refuses the send, so the delivery is queued and never sent.
        with mock.patch.object(self.family, "retry_delivery_refusal", return_value="TASK_UNRECONCILED"):
            self.assertEqual(self.family.resume(), {permit: {"outcome": "PENDING", "reason": "TASK_UNRECONCILED"}})
        self.clock.advance(seconds=301)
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
        # Staged first while another check refuses the send, so the delivery is queued and never sent.
        with mock.patch.object(self.family, "retry_delivery_refusal", return_value="TASK_UNRECONCILED"):
            self.assertEqual(self.family.resume(), {permit: {"outcome": "PENDING", "reason": "TASK_UNRECONCILED"}})
        self.clock.advance(seconds=301)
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
        # Staged first while another check refuses the send, so the delivery is queued and never sent.
        with mock.patch.object(self.family, "retry_delivery_refusal", return_value="TASK_UNRECONCILED"):
            self.assertEqual(self.family.resume(), {permit: {"outcome": "PENDING", "reason": "TASK_UNRECONCILED"}})
        self.clock.advance(seconds=301)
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

    def test_another_document_than_the_permit_approved_is_not_sent(self):
        # The Ledger approved one document and its reply was lost. Other bytes, with a digest that
        # matches them, stand in its place when resume reads the permit back.
        lost, decided = self.lose_next_evaluation_reply()
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.delegate()
        permit = decided[0]["permit_hash"]
        entry = self.family._evaluating[TASK]
        approved = dict(entry)
        other = dict(self.document, goal="Send the sample elsewhere.")
        data = json.dumps(other, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        entry.update(data=data, blob=digest(other))
        with mock.patch.object(self.family.transport, "send", wraps=self.family.transport.send) as sent:
            try:
                self.family.resume()
            except IntegrityViolation as error:
                self.assertEqual(error.code, "HANDOFF_PERMIT")
            self.assertEqual(sent.call_count, 0, "UNAPPROVED_DOCUMENT_SENT")
            self.assertNotIn(permit, self.family.pending, "UNAPPROVED_DOCUMENT_STAGED")
            entry.update(approved)
            self.assertEqual(self.family.resume()[permit]["outcome"], "COMMITTED", "APPROVED_DOCUMENT_NOT_SENT")

    def test_a_resend_sends_only_the_document_the_permit_approved(self):
        # The first send failed, so the delivery waits for a resend. Its stored bytes then
        # change, once under the digest the queue entry names and once together with it.
        for change in ("bytes", "bytes and digest", "digest", "no bytes"):
            with self.subTest(change=change):
                self.setUp()
                with mock.patch.object(self.family.transport, "send", side_effect=ConnectionError("DOWN")):
                    with self.assertRaisesRegex(ConnectionError, "^DOWN$"):
                        self.delegate()
                (permit, entry), = self.family.pending.items()
                approved = entry["blob"]
                kept = self.family.blobs[approved]
                other = json.dumps(dict(self.document, goal="Send the sample elsewhere."), sort_keys=True,
                                   separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                if change == "bytes and digest":
                    entry["blob"] = hashlib.sha256(other).hexdigest()
                elif change == "digest":  # The approved bytes, kept under a digest that is not theirs.
                    entry["blob"], other = "9" * 64, kept
                self.family.blobs[entry["blob"]] = other
                if change == "no bytes":
                    del self.family.blobs[approved]
                with mock.patch.object(self.family.transport, "send", wraps=self.family.transport.send) as sent:
                    answer = self.family.resume()[permit]
                    self.assertEqual(sent.call_count, 0, "UNAPPROVED_DOCUMENT_RESENT")
                    self.assertEqual((answer["outcome"], answer["reason"]), ("INTEGRITY_FAILURE", "HANDOFF_PERMIT"))
                    entry["blob"] = approved
                    self.family.blobs[approved] = kept
                    self.assertEqual(self.family.resume()[permit]["outcome"], "COMMITTED", "APPROVED_DOCUMENT_NOT_RESENT")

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
        # The head here is still the one the waiting permit was issued for, so only this check stops a send.
        self.assertEqual(family.retry_delivery_refusal(family.pending[waiting]), "TASK_UNRECONCILED")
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
        # A refusal of the commit that leaves the permit as it was, neither consumed nor invalidated.
        with mock.patch.object(engine, "commit_execution", side_effect=ContractViolation("EXECUTION_BINDING_MISMATCH")):
            pending = family.commit(permit)
        self.assertEqual(pending, {"outcome": "PENDING", "commit_code": "EXECUTION_BINDING_MISMATCH"},
                         "COMMIT_REFUSAL_REQUIRES_INVALIDATION")
        status = engine.architect_permit(permit, actor_scope="nc25.architect")
        self.assertEqual((status["consumed"], status["reservation_active"], status["invalidated_reason"]),
                         (False, True, None))
        self.assertEqual(family.accept("coordinator"), ([], [], [blob]))

        # A refusal code alone cannot establish that the permit expired.
        with mock.patch.object(engine, "commit_execution", side_effect=ContractViolation("PERMIT_EXPIRED")):
            self.assertEqual(family.commit(permit), {"outcome": "PENDING", "commit_code": "PERMIT_EXPIRED"})
            with mock.patch.object(engine, "architect_permit", side_effect=OSError("snapshot unavailable")):
                self.assertEqual(family.commit(permit), {"outcome": "PENDING", "commit_code": "PERMIT_EXPIRED"})
        self.assertEqual(family.accept("coordinator"), ([], [], [blob]))
        self.assertEqual(family.resume()[permit]["outcome"], "COMMITTED")
        self.assertEqual(family.accept("coordinator"), ([blob], [], []))
        self.assertEqual(family.accept("coordinator"), ([], [], []))
        self.assertEqual(family.openings[TASK]["used"], 1)

    def test_an_integrity_failure_at_a_commit_is_its_own_outcome(self):
        """The engine's integrity failure at a commit is INTEGRITY_FAILURE, and the delivery stays staged."""
        family = self.family
        engine = family.engine
        permit = self.delegate(hold=True)["permit"]
        blob = digest(self.document)
        with mock.patch.object(engine, "_verify_permit_signature",
                               side_effect=IntegrityViolation("PERMIT_SIGNATURE_FAILURE")):
            self.assertEqual(family.commit(permit),
                             {"outcome": "INTEGRITY_FAILURE", "commit_code": "PERMIT_SIGNATURE_FAILURE"},
                             "COMMIT_INTEGRITY_FAILURE")
            self.assertEqual(family.resume(), {permit: {"outcome": "INTEGRITY_FAILURE",
                                                        "commit_code": "PERMIT_SIGNATURE_FAILURE"}})
        status = engine.architect_permit(permit, actor_scope="nc25.architect")
        self.assertEqual((status["consumed"], status["reservation_active"], status["invalidated_reason"]),
                         (False, True, None))
        self.assertEqual(family.pending[permit]["state"], "stored")
        self.assertEqual(family.accept("coordinator"), ([], [], [blob]))
        self.assertEqual(family.resume()[permit]["outcome"], "COMMITTED")
        self.assertEqual(family.accept("coordinator"), ([blob], [], []))

    def test_an_integrity_failure_at_the_authority_check_is_its_own_outcome(self):
        """An integrity failure at the check before a send is INTEGRITY_FAILURE, and nothing is sent."""
        answers = {"LEDGER_CHAIN_FAILURE": {"side_effect": IntegrityViolation("LEDGER_CHAIN_FAILURE")},
                   # An answer that does not verify this permit.
                   "RETRY_PERMIT_UNVERIFIED": {"return_value": {"permit_hash": "0" * 64, "verified": True}}}
        for code, answer in answers.items():
            with self.subTest(code=code):
                family = TaskHandoff(self.work / code, FixedClock(datetime(2026, 12, 5, 10, tzinfo=timezone.utc)))
                document = capsule(family.open_task(self.opening))
                engine = family.engine
                with (mock.patch.object(engine, "architect_permit_verification", **answer),
                      mock.patch.object(family.transport, "send", wraps=family.transport.send) as send):
                    first = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", document)
                    self.assertEqual((first["outcome"], first["reason"]), ("INTEGRITY_FAILURE", code),
                                     "SEND_INTEGRITY_FAILURE")
                    permit = first["permit"]
                    self.assertEqual(family.resume(), {permit: {"outcome": "INTEGRITY_FAILURE", "reason": code}},
                                     "RESEND_INTEGRITY_FAILURE")
                    send.assert_not_called()
                record = family.pending[permit]
                self.assertEqual((record["state"], record["sent"]), ("delivering", False))
                status = engine.architect_permit(permit, actor_scope="nc25.architect")
                self.assertEqual((status["consumed"], status["reservation_active"], status["invalidated_reason"]),
                                 (False, True, None))
                self.assertEqual(family.resume()[permit]["outcome"], "COMMITTED")
                self.assertEqual(family.accept("coordinator"), ([digest(document)], [], []))

    def test_refused_read_back_keeps_the_recorded_transition_blocking(self):
        # The first commit is recorded but its response is lost, and the first read-back is refused.
        # The Ledger still records the execution, so the task stays blocked until a retry returns it.
        commit = self.family.engine.commit_execution
        answers = []

        def lose_then_refuse(*args, **kwargs):
            if len(answers) == 1:
                answers.append("refused")
                raise ContractViolation("READ_BACK_REFUSED")
            done = commit(*args, **kwargs)
            if not answers:
                answers.append(done)
                raise ConnectionError("LEDGER_RESPONSE_LOST")
            return done

        self.family.engine.commit_execution = lose_then_refuse
        permit = self.delegate(hold=True)["permit"]
        with self.assertRaisesRegex(ConnectionError, "LEDGER_RESPONSE_LOST"):
            self.family.commit(permit)
        self.assertEqual(self.family.commit(permit), {"outcome": "PENDING", "commit_code": "READ_BACK_REFUSED"})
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
        read = family.engine.architect_execution
        lost = []

        def lose_first_read(*args, **kwargs):
            if not lost:
                lost.append(True)
                raise OSError("LEDGER_READ_LOST")
            return read(*args, **kwargs)

        family.engine.architect_execution = lose_first_read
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

    def test_unreconciled_reads_the_staged_permits_of_a_task_in_one_call(self):
        # Two deliveries of one task are staged and the first one's execution is recorded with its reply lost.
        # The scan of the task reads both permits in one batch read rather than one read each. With one read
        # per permit, test_failed_read_of_another_staged_permit_holds_the_commit fails first, since its read
        # failure is planted in the batch read.
        first = self.delegate(hold=True)
        second = self.family.handoff("TASK_DELEGATE", TASK, "root", "executor", capsule(self.head, revision=2),
                                     hold_before_commit=True)
        engine = self.family.engine
        commit = engine.commit_execution

        def lose_answer(*args, **kwargs):
            commit(*args, **kwargs)
            raise ConnectionError("LEDGER_RESPONSE_LOST")

        with mock.patch.object(engine, "commit_execution", side_effect=lose_answer):
            with self.assertRaisesRegex(ConnectionError, "^LEDGER_RESPONSE_LOST$"):
                self.family.commit(first["permit"])
        with mock.patch.object(engine, "architect_executions", wraps=engine.architect_executions) as batch, \
                mock.patch.object(engine, "architect_execution", wraps=engine.architect_execution) as single:
            self.assertEqual(self.family.unreconciled(TASK), [first["permit"]], "RECORDED_PERMIT_MISSED")
            self.assertEqual(self.family.unreconciled(OTHER), [])
        self.assertEqual((batch.call_count, single.call_count), (1, 0), "ONE_READ_PER_PERMIT")
        self.assertEqual(sorted(batch.call_args.args[0]), sorted([first["permit"], second["permit"]]))

    def test_a_caller_key_reads_a_handoff_whose_evaluation_reply_was_lost(self):
        # The caller names the handoff with its own key and the reply of the evaluation is lost. The key reads
        # the Ledger's decision and permit before recovery, and the committed outcome and receipt after it. If the
        # key were registered only after the reply, the call operation("op-1") below would raise OPERATION_UNKNOWN.
        lost, decided = self.lose_next_evaluation_reply()
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document, operation="op-1")
        permit = decided[0]["permit_hash"]
        status = self.family.operation("op-1")
        self.assertEqual((status["intent"], status["disposition"], status["permit"], status["delivery"],
                          status["outcome"]), ("intent:op-1", "ALLOW", permit, None, None), "LOST_REPLY_UNREAD")
        done = self.family.resume()[permit]
        status = self.family.operation("op-1")
        self.assertEqual((status["delivery"], status["outcome"], status["receipt"]),
                         ("committed", "COMMITTED", done["receipt"]), "RECOVERED_OPERATION_UNREAD")
        self.assertEqual(status["receipt"], self.family.tasks[TASK]["head"])

    def test_a_caller_key_is_checked_and_used_once_before_a_step(self):
        step = self.family.step
        for key in ("", "-leading-dash", "has space", "x" * 65, 7):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "^OPERATION_KEY$"):
                self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document, operation=key)
        self.assertEqual(self.family.step, step, "BAD_KEY_TOOK_A_STEP")
        first = self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document, operation="op-1")
        self.assertEqual((first["outcome"], first["operation"], first["intent"]), ("COMMITTED", "op-1", "intent:op-1"))
        step = self.family.step
        with self.assertRaisesRegex(ValueError, "^OPERATION_EXISTS$"):
            self.family.handoff("NO_EFFECT_FALLBACK", TASK, "coordinator", "coordinator", operation="op-1")
        self.assertEqual(self.family.step, step, "REUSED_KEY_TOOK_A_STEP")
        with self.assertRaisesRegex(ValueError, "^OPERATION_UNKNOWN$"):
            self.family.operation("op-2")

    def test_a_handoff_checks_its_task_and_action_before_a_step(self):
        step = self.family.step
        for code, action, task in (("TASK_ID", "TASK_DELEGATE", "Sample-Task"), ("TASK_ID", "TASK_DELEGATE", 7),
                                   ("HANDOFF_ACTION", "TASK_CLOSE", TASK), ("HANDOFF_ACTION", None, TASK)):
            with self.subTest(action=action, task=task), self.assertRaisesRegex(ValueError, f"^{code}$"):
                self.family.handoff(action, task, "root", "coordinator", self.document)
        self.assertEqual(self.family.step, step, "BAD_CALL_TOOK_A_STEP")

    def test_a_folder_or_an_opening_that_cannot_start_a_task_is_refused(self):
        with self.assertRaisesRegex(ValueError, "^HANDOFF_STATE_EXISTS$"):
            TaskHandoff(self.work, self.clock)  # Its Ledger file is already there.
        for code, opening in (("TASK_ID", dict(self.opening, task_id="Sample")),
                              ("TASK_SHAPE", dict(self.opening, task_id=OTHER, horizon=0))):
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, f"^{code}$"):
                self.family.open_task(opening)
        self.assertEqual(set(self.family.tasks), {TASK})

    def test_an_attempt_keeps_its_first_envelope(self):
        transport = MemoryTransport()
        first = transport.send("coordinator", "a" * 64, b"first")
        self.assertEqual(transport.send("coordinator", "a" * 64, b"second"),
                         {"status": "CONFLICT", "attempt_id": first["attempt_id"]})
        self.assertEqual([row["payload"] for row in transport.show("coordinator")], [b"first"])

    # ---- what the Ledger answers, one field at a time ----------------------------
    def test_a_permit_is_taken_only_as_the_evaluation_asked_for_it(self):
        permit = self.delegate(hold=True)["permit"]
        engine = self.family.engine
        view = engine.architect_permit(permit, actor_scope="nc25.architect")
        body = view["permit_body"]
        entry = {"intent_id": body["intent_id"], "action": "TASK_DELEGATE", "head": self.head,
                 "blob": digest(self.document)}
        self.assertEqual(self.family._permit_view(permit, entry), view)
        for label, answer, asked in (
            ("the view of another permit", dict(view, permit_hash="0" * 64), entry),
            ("a body the hash does not seal", dict(view, permit_body=dict(body, expires_at="2027-01-01T00:00:00Z")), entry),
            ("another intent", view, dict(entry, intent_id="intent-other")),
            ("another action", view, dict(entry, action="RESULT_RETURN")),
            ("another head", view, dict(entry, head="9" * 64)),
            ("another document", view, dict(entry, blob="9" * 64)),
        ):
            with self.subTest(view=label), mock.patch.object(engine, "architect_permit", return_value=answer):
                with self.assertRaisesRegex(IntegrityViolation, "^HANDOFF_PERMIT"):
                    self.family._permit_view(permit, asked)

    def test_a_handoff_goes_on_only_with_an_allowed_decision(self):
        evaluate = self.family.engine.evaluate_intent
        with mock.patch.object(self.family.engine, "evaluate_intent",
                               side_effect=lambda *args: dict(evaluate(*args), disposition="PENDING")):
            with self.assertRaisesRegex(IntegrityViolation, "^HANDOFF_DECISION"):
                self.delegate()
        self.assertEqual((self.family.pending, list(self.family._evaluating)), ({}, [TASK]))
        (done,) = self.family.resume().values()
        self.assertEqual(done["outcome"], "COMMITTED")

    def test_recovery_takes_only_the_decision_of_the_lost_request(self):
        lost, decided = self.lose_next_evaluation_reply()
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.delegate()
        engine = self.family.engine
        decision = engine.architect_decision(decided[0]["request_hash"], actor_scope="nc25.architect")
        for changed in ({"request_hash": "0" * 64}, {"intent_id": "intent-other"}, {"disposition": "PENDING"}):
            with self.subTest(changed=changed), \
                    mock.patch.object(engine, "architect_decision", return_value=dict(decision, **changed)):
                with self.assertRaisesRegex(IntegrityViolation, "^HANDOFF_DECISION"):
                    self.family.resume()
        for error in (ContractViolation("ACTOR_SCOPE"), IntegrityViolation("DECISION_UNKNOWN")):
            with self.subTest(error=repr(error)), mock.patch.object(engine, "architect_decision", side_effect=error):
                with self.assertRaises(ContractViolation) as raised:
                    self.family.resume()
                self.assertIs(raised.exception, error)
        self.assertEqual((self.family.pending, list(self.family._evaluating)), ({}, [TASK]), "TASK_RELEASED")
        entry, kept = self.family._evaluating[TASK], dict(self.family.blobs)
        body = engine.architect_permit(decided[0]["permit_hash"], actor_scope="nc25.architect")["permit_body"]
        for data in (None, b"other bytes"):
            with self.subTest(data=data), mock.patch.dict(entry, data=data):
                with self.assertRaisesRegex(IntegrityViolation, "^HANDOFF_PAYLOAD"):
                    self.family._stage(TASK, decided[0]["permit_hash"], body)
        self.assertEqual((self.family.pending, self.family.blobs), ({}, kept), "OTHER_BYTES_STAGED")
        self.assertEqual(self.family.resume()[decided[0]["permit_hash"]]["outcome"], "COMMITTED")

    def test_an_operation_reads_only_the_decision_and_execution_of_its_own_request(self):
        done = self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document, operation="op-1")
        engine = self.family.engine
        decision = engine.architect_decision(done["request_hash"], actor_scope="nc25.architect")
        for changed in ({"request_hash": "0" * 64}, {"intent_id": "intent-other"}):
            with self.subTest(changed=changed), \
                    mock.patch.object(engine, "architect_decision", return_value=dict(decision, **changed)):
                with self.assertRaisesRegex(IntegrityViolation, "^OPERATION_DECISION"):
                    self.family.operation("op-1")
        for read, unknown in (("architect_decision", "DECISION_UNKNOWN"), ("architect_execution", "EXECUTION_UNKNOWN")):
            for error in (ContractViolation("ACTOR_SCOPE"), IntegrityViolation(unknown)):
                with self.subTest(read=read, error=repr(error)), mock.patch.object(engine, read, side_effect=error):
                    with self.assertRaises(ContractViolation) as raised:
                        self.family.operation("op-1")
                    self.assertIs(raised.exception, error)
        self.assertEqual(self.family.operation("op-1")["outcome"], "COMMITTED")

    def test_the_bytes_under_evaluation_answer_only_for_their_intent_and_digest(self):
        family, named = self.family, digest(self.document)
        family.intent_task.update({"intent-a": TASK, "intent-b": TASK})
        entry = {"intent_id": "intent-a", "blob": named, "data": json.dumps(self.document).encode("utf-8")}
        with mock.patch.dict(family._evaluating, {TASK: entry}):
            self.assertEqual(family._document("intent-a", named), self.document)
            self.assertIsNone(family._document("intent-b", named), "ANOTHER_INTENT_ANSWERED")
            self.assertIsNone(family._document("intent-a", "9" * 64), "ANOTHER_DIGEST_ANSWERED")
            entry["data"] = None
            self.assertIsNone(family._document("intent-a", named))
        self.assertIsNone(family._document("intent-a", named), "NOTHING_UNDER_EVALUATION")

    def test_an_execution_recorded_for_another_caller_waits_for_its_request(self):
        permit = self.delegate(hold=True)["permit"]
        family = self.family
        family.engine.commit_execution({
            "message_type": "execution_request", "permit_hash": permit, "connector_id": family.grant["connector_id"],
            "binding": family.grant["binding"], "state_anchor_hash": self.head, "outcome": "COMMITTED",
            "downstream_receipt_hash": family.pending[permit]["downstream"], "committed_at": utc_text(self.clock.now()),
        }, "nc25.executor", route_permit_hash=permit)
        self.assertEqual(family.commit(permit), {"outcome": "PENDING", "reason": "EXECUTION_REQUEST_UNAVAILABLE"})
        self.assertEqual((family.tasks[TASK]["holder"], family.pending[permit]["state"]), ("root", "stored"))

    def test_a_send_needs_a_task_head_and_a_whole_answer_about_its_permit(self):
        with mock.patch.object(self.family.transport, "send", side_effect=ConnectionError("DOWN")):
            with self.assertRaisesRegex(ConnectionError, "^DOWN$"):
                self.delegate()
        (permit, staged), = self.family.pending.items()
        self.assertEqual(self.family.retry_delivery_refusal(staged), "")
        for head in (None, 7, "", "9" * 63, "g" * 64):
            # Asked with no head at all, the Ledger would answer for the permit's seal alone.
            with self.subTest(head=head), mock.patch.dict(self.family.tasks[TASK], head=head):
                self.assertEqual(self.family.retry_delivery_refusal(staged), "EXECUTION_STATE_ANCHOR")
        proof = {"permit_hash": permit, "verified": False, "reason": "PERMIT_EXPIRED"}
        with mock.patch.object(self.family.engine, "architect_permit_verification", return_value=proof):
            self.assertEqual(self.family.retry_delivery_refusal(staged), "PERMIT_EXPIRED")
            for changed in ({"verified": None}, {"reason": None}, {"reason": ""}, {"reason": 7}):
                with self.subTest(changed=changed), mock.patch.dict(proof, changed):
                    with self.assertRaisesRegex(IntegrityViolation, "^RETRY_PERMIT_UNVERIFIED"):
                        self.family.retry_delivery_refusal(staged)

    def test_only_a_whole_report_of_an_invalidation_gives_up_a_never_sent_delivery(self):
        staged = {"permit": "A" * 64, "sent": False}
        report = {"permit_hash": "A" * 64, "consumed": False, "reservation_active": False,
                  "invalidated_reason": "PERMIT_EXPIRED"}
        with mock.patch.object(self.family.engine, "architect_permit", return_value=report):
            self.assertEqual(self.family.unsent_permit_invalidation(staged), "PERMIT_EXPIRED")
            for changed in ({"permit_hash": "B" * 64}, {"consumed": True}, {"consumed": None}, {"reservation_active": True},
                            {"invalidated_reason": None}, {"invalidated_reason": ""}, {"invalidated_reason": 7}):
                with self.subTest(changed=changed), mock.patch.dict(report, changed):
                    self.assertIsNone(self.family.unsent_permit_invalidation(staged), "GIVEN_UP_ON_A_PART_OF_A_REPORT")

    def test_a_recorded_refusal_whose_reply_was_lost_is_read_by_key_and_leaves_nothing_to_resume(self):
        # The Ledger records a refusal and its reply is lost. The caller's key reads the refusal, resume has
        # nothing to settle, and the next operation of the task goes ahead.
        lost, decided = self.lose_next_evaluation_reply()
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", operation="op-refused")
        status = self.family.operation("op-refused")
        self.assertEqual((status["disposition"], status["permit"], status["delivery"], status["outcome"]),
                         ("REFUSAL", None, None, None), "RECORDED_REFUSAL_UNREAD")
        self.assertEqual(decided[0]["disposition"], "REFUSAL")
        self.assertEqual(self.family.resume(), {})
        self.assertEqual(self.delegate()["outcome"], "COMMITTED", "REFUSED_OPERATION_HOLDS_THE_TASK")

    def test_a_refused_commit_whose_reply_was_lost_is_settled_by_resume_and_then_read_by_key(self):
        # The permit expires before the first send. The Ledger refuses the commit of the given-up delivery and
        # records the invalidation, and that reply is lost. The key reads the undelivered delivery with no
        # execution, resume settles it as refused, the key then reads the refusal, and the task takes the next
        # handoff.
        commit = self.family.engine.commit_execution

        def lose_refusal(*args, **kwargs):
            try:
                return commit(*args, **kwargs)
            except ContractViolation:
                raise ConnectionError("LEDGER_RESPONSE_LOST") from None

        with self.late_evaluation(301), mock.patch.object(self.family.engine, "commit_execution",
                                                          side_effect=lose_refusal):
            with self.assertRaisesRegex(ConnectionError, "^LEDGER_RESPONSE_LOST$"):
                self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document,
                                    operation="op-late")
        status = self.family.operation("op-late")
        self.assertEqual((status["disposition"], status["delivery"], status["outcome"], status["commit_code"]),
                         ("ALLOW", "undelivered", None, None), "LOST_REFUSAL_MISREAD")
        self.assertEqual(self.family.resume(),
                         {status["permit"]: {"outcome": "REFUSED", "commit_code": "PERMIT_EXPIRED"}})
        status = self.family.operation("op-late")
        self.assertEqual((status["delivery"], status["commit_code"], status["outcome"]),
                         ("refused", "PERMIT_EXPIRED", None), "SETTLED_REFUSAL_UNREAD")
        self.assertEqual(self.delegate()["outcome"], "COMMITTED")

    def test_an_incomplete_row_does_not_stop_the_other_rows_of_its_slot(self):
        transport = MalformedRowsTransport()
        self.family = TaskHandoff(self.work / "malformed", self.clock, transport=transport)
        self.head = self.family.open_task(self.opening)
        self.document = capsule(self.head)
        self.assertEqual(self.delegate()["outcome"], "COMMITTED")
        with mock.patch.object(transport, "ack", wraps=transport.ack) as acknowledged:
            report = self.family.accept_report("coordinator")
        self.assertEqual((report["accepted"], report["rejected"], report["held"]), ([digest(self.document)], [], []),
                         "INCOMPLETE_ROW_STOPPED_ITS_NEIGHBOURS")
        self.assertEqual(report["malformed"], [{"attempt": "no-payload", "reason": "TRANSPORT_ROW_INCOMPLETE"},
                                               {"attempt": "text-payload", "reason": "TRANSPORT_ROW_INCOMPLETE"},
                                               {"attempt": None, "reason": "TRANSPORT_ROW_INCOMPLETE"}],
                         "INCOMPLETE_ROW_NOT_NAMED")
        self.assertNotIn("no-payload", acknowledged.call_args.args[1], "INCOMPLETE_ROW_ACKNOWLEDGED")
        self.assertEqual(self.family.accept("coordinator"), ([], [], []))

    def test_a_row_key_in_lower_case_names_the_same_permit(self):
        self.family = TaskHandoff(self.work / "lower-key", self.clock, transport=LowerKeyTransport())
        self.head = self.family.open_task(self.opening)
        self.document = capsule(self.head)
        self.assertEqual(self.delegate()["outcome"], "COMMITTED", "LOWER_CASE_KEY_FAILED_THE_DELIVERY")
        self.assertEqual(self.family.accept("coordinator"), ([digest(self.document)], [], []),
                         "LOWER_CASE_KEY_NOT_ACCEPTED")

    def intake_family(self, name):
        family = TaskHandoff(self.work / name, self.clock, intake=True)
        return family, family.open_task(self.opening)

    def test_intake_mode_commits_with_the_receivers_receipt(self):
        family, head = self.intake_family("intake")
        document = capsule(head)
        out = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", document)
        self.assertEqual((out["transport"], out["outcome"], out.get("reason")),
                         ("STORED", "PENDING", "INTAKE_PENDING"), "COMMITTED_BEFORE_INTAKE")
        self.assertEqual(family.accept("coordinator"), ([], [], [digest(document)]))
        attempt = family.pending[out["permit"]]["attempt"]
        expected = hashlib.sha256(json.dumps(["coordinator", attempt, out["permit"], digest(document)],
                                             separators=(",", ":")).encode("utf-8")).hexdigest()
        self.assertEqual(family.take_in("coordinator"), {out["permit"]: expected})
        self.assertEqual(family.commit(out["permit"])["outcome"], "COMMITTED")
        view = family.engine.architect_execution(out["permit"], actor_scope="nc25.architect")
        self.assertEqual(view["event"]["payload"]["receipt_seed"]["downstream_receipt_hash"].lower(), expected,
                         "TRANSPORT_RECEIPT_RECORDED_IN_INTAKE_MODE")
        self.assertEqual(family.accept("coordinator"), ([digest(document)], [], []), "INTAKE_DELIVERY_NOT_ACCEPTED")
        self.assertEqual(family.assignment(TASK, "coordinator"), digest(document))

    def test_intake_mode_keeps_an_envelope_taken_only_from_the_queue(self):
        # The receiver confirms an envelope that only the transport's queue shows, and then the transport loses its
        # rows. The intake receipt says that the receiver holds that envelope, so the reader still holds it, a
        # second intake keeps one copy of it, and accept() accepts it after the commit.
        family, head = self.intake_family("intake-queue")
        document = capsule(head)
        out = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", document)
        permit = out["permit"]
        self.assertEqual((out["transport"], out["outcome"], out.get("reason")), ("STORED", "PENDING", "INTAKE_PENDING"))
        self.assertNotIn("coordinator", family.held)
        receipt = family.take_in("coordinator")[permit]
        family.transport.inbox.clear()
        family.transport.rows.clear()
        kept = [(row["attempt"], row["key"], hashlib.sha256(row["payload"]).hexdigest())
                for row in family.held.get("coordinator", [])]
        self.assertEqual(kept, [(family.pending[permit]["attempt"], permit, digest(document))],
                         "INTAKE_ENVELOPE_NOT_KEPT")
        self.assertEqual(family.take_in("coordinator"), {permit: receipt})
        self.assertEqual(len(family.held["coordinator"]), 1, "INTAKE_ENVELOPE_KEPT_TWICE")
        self.assertEqual(family.commit(permit)["outcome"], "COMMITTED")
        self.assertEqual(family.accept("coordinator"), ([digest(document)], [], []))

    def test_intake_mode_keeps_one_copy_of_an_envelope_the_queue_lists_twice(self):
        # A transport that lists a queued row twice shows the reader the same envelope twice in one call, and
        # the reader keeps one copy of it.
        family = TaskHandoff(self.work / "intake-repeating-show", self.clock, transport=RepeatingShowTransport(),
                             intake=True)
        document = capsule(family.open_task(self.opening))
        out = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", document)
        self.assertEqual((out["transport"], out["outcome"], out.get("reason")), ("STORED", "PENDING", "INTAKE_PENDING"))
        self.assertIn(out["permit"], family.take_in("coordinator"))
        self.assertEqual(len(family.held["coordinator"]), 1, "INTAKE_ENVELOPE_KEPT_TWICE_IN_ONE_CALL")

    def test_an_interrupted_intake_leaves_no_receipt_without_its_envelope(self):
        # The intake stops right before or right after the reader keeps the row. Neither stop leaves a receipt, so
        # the commit waits, and a second intake gives one kept copy, the receipt and an ordinary commit.
        for moment, copies in (("before", 0), ("after", 1)):
            with self.subTest(moment=moment):
                family, head = self.intake_family("intake-stopped-" + moment)
                document = capsule(head)
                permit = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", document)["permit"]
                family.held["coordinator"] = InterruptedRows(moment)
                with self.assertRaises(InterruptedError):
                    family.take_in("coordinator")
                self.assertEqual(len(family.held["coordinator"]), copies)
                self.assertEqual(family.intakes, {}, "RECEIPT_BEFORE_THE_ENVELOPE_IS_KEPT")
                self.assertEqual(family.commit(permit), {"outcome": "PENDING", "reason": "INTAKE_PENDING"})
                attempt = family.pending[permit]["attempt"]
                expected = hashlib.sha256(json.dumps(["coordinator", attempt, permit, digest(document)],
                                                     separators=(",", ":")).encode("utf-8")).hexdigest()
                self.assertEqual(family.take_in("coordinator"), {permit: expected})
                self.assertEqual(len(family.held["coordinator"]), 1, "RETRIED_INTAKE_KEEPS_ONE_COPY")
                self.assertEqual(family.commit(permit)["outcome"], "COMMITTED")
                self.assertEqual(family.accept("coordinator"), ([digest(document)], [], []))

    def test_intake_mode_fails_a_delivery_whose_window_closed_before_intake(self):
        family, head = self.intake_family("intake-window")
        document = capsule(head, expires="2026-12-05T10:01:00Z")
        out = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", document)
        self.assertEqual(out["outcome"], "PENDING")
        self.clock.advance(seconds=120)
        self.assertEqual(family.commit(out["permit"])["outcome"], "FAILED", "CLOSED_WINDOW_WAITS_FOR_INTAKE")
        self.assertEqual(family.tasks[TASK]["holder"], "root")

    def test_take_in_belongs_to_intake_mode(self):
        self.assertEqual(self.delegate()["outcome"], "COMMITTED")
        with self.assertRaisesRegex(ValueError, "^INTAKE_MODE$"):
            self.family.take_in("coordinator")

    # ---- one fact at a time ------------------------------------------------------
    def nested(self):
        """Delegate the task to the coordinator and from there to the executor; return the receipts and the child."""
        first = self.delegate()
        child = capsule(first["receipt"], issuer="coordinator", parent=digest(self.document), horizon=4)
        second = self.family.handoff("TASK_DELEGATE", TASK, "coordinator", "executor", child)
        self.assertEqual((first["outcome"], second["outcome"]), ("COMMITTED", "COMMITTED"))
        return first["receipt"], second["receipt"], child

    def test_a_first_start_creates_the_folder_of_its_journal(self):
        family = TaskHandoff(self.work / "not" / "there", self.clock)
        self.assertTrue((family.workdir / "ledger.sqlite").is_file())

    def test_a_stored_row_is_read_only_under_its_own_slot(self):
        transport = MemoryTransport()
        attempt = transport.send("coordinator", "a" * 64, b"sample")["attempt_id"]
        self.assertEqual(transport.row("coordinator", attempt),
                         {"slot": "coordinator", "attempt": attempt, "key": "a" * 64, "payload": b"sample"})
        self.assertIsNone(transport.row("executor", attempt))
        self.assertIsNone(transport.row("coordinator", "unknown"))

    def test_the_store_answers_a_digest_only_with_its_own_bytes(self):
        self.assertEqual(self.family.get(self.head), self.opening)
        self.assertIsNone(self.family.get("9" * 64))
        self.family.blobs[self.head] = b"{}"
        self.assertIsNone(self.family.get(self.head))

    def test_a_task_without_an_opening_or_a_delegation_is_refused_with_the_reason(self):
        for task_id, action, kind, reason in (
            ("nobody", "TASK_DELEGATE", None, "CAPSULE_STALE_HEAD"),
            ("nobody", "RESULT_RETURN", "result_record", "RECORD_CAPSULE"),
            ("nobody", "TASK_ESCALATE", "escalation_record", "RECORD_CAPSULE"),
            (TASK, "RESULT_RETURN", "result_record", "RECORD_CAPSULE"),
            (TASK, "TASK_ESCALATE", "escalation_record", "RECORD_CAPSULE"),
        ):
            with self.subTest(task_id=task_id, action=action):
                payload = record(kind, self.document) if kind else self.document
                done = self.family.handoff(action, task_id, "root", "coordinator", payload)
                self.assertEqual((done["disposition"], done["permit"]), ("REFUSAL", None))
                self.assertEqual(self.family.reasons[done["intent"]], reason)
                # The Ledger records a decision on the evidence, not a control that could not be read.
                decision = self.family.engine.architect_decision(done["request_hash"], actor_scope="nc25.architect")
                self.assertEqual(decision["message_code"], "EVIDENCE_INVALID")
        self.assertEqual((self.family.pending, self.family._evaluating, self.family.transport.rows), ({}, {}, {}))

    def test_a_malformed_record_is_named_before_the_closed_window(self):
        self.delegate()
        self.clock.advance(seconds=24 * 3600)
        good = record("result_record", self.document)
        for payload, reason in ((dict(good, body=""), "RECORD_SHAPE"), (good, "TASK_WINDOW")):
            with self.subTest(reason=reason):
                done = self.family.handoff("RESULT_RETURN", TASK, "coordinator", "root", payload)
                self.assertEqual(done["disposition"], "REFUSAL")
                self.assertEqual(self.family.reasons[done["intent"]], reason)

    def test_a_child_capsule_fits_what_the_handoffs_before_it_left(self):
        # The delegation used one of the six units of the parent, and the child's own takes another.
        first = self.delegate()
        for horizon, disposition, reason in ((5, "REFUSAL", "CAPSULE_WIDENS"), (4, "ALLOW", None)):
            with self.subTest(horizon=horizon):
                child = capsule(first["receipt"], issuer="coordinator", parent=digest(self.document), horizon=horizon)
                done = self.family.handoff("TASK_DELEGATE", TASK, "coordinator", "executor", child)
                self.assertEqual((done["disposition"], self.family.reasons.get(done["intent"])), (disposition, reason))

    def test_a_failed_capsule_is_delegated_again_while_another_one_is_in_flight(self):
        family = self.family
        with mock.patch.object(family.transport, "send", return_value={"status": "REFUSED"}):
            self.assertEqual(self.delegate()["outcome"], "FAILED")
        other = family.handoff("TASK_DELEGATE", TASK, "root", "executor", capsule(self.head, revision=2),
                               hold_before_commit=True)
        self.assertEqual(family.pending[other["permit"]]["state"], "stored")
        again = self.delegate(hold=True)
        self.assertEqual(again["disposition"], "ALLOW")
        twice = self.delegate()
        self.assertEqual((twice["disposition"], family.reasons[twice["intent"]]), ("REFUSAL", "CAPSULE_REVISION"))
        # Two deliveries of one task are in flight; the first commit takes the task and the other one is refused.
        self.assertEqual(family.commit(again["permit"])["outcome"], "COMMITTED")
        self.assertEqual(family.commit(other["permit"]), {"outcome": "REFUSED", "commit_code": "STATE_ANCHOR_CHANGED"})
        self.assertEqual((family.tasks[TASK]["holder"], family.openings[TASK]["used"]), ("coordinator", 1))
        self.assertEqual(family.accept("executor"), ([], [digest(capsule(self.head, revision=2))], []))

    def test_only_the_holder_moves_the_task_and_only_back_to_its_delegator(self):
        first = self.delegate()
        self.assertEqual(self.family.reasons, {})
        child = capsule(first["receipt"], issuer="coordinator", parent=digest(self.document), horizon=4)
        result, escalation = record("result_record", self.document), record("escalation_record", self.document)
        before = deepcopy(self.family.tasks)
        for action, src, dst, payload in (
            ("RESULT_RETURN", "executor", "root", result), ("RESULT_RETURN", "coordinator", "executor", result),
            ("TASK_ESCALATE", "executor", "root", escalation), ("TASK_ESCALATE", "coordinator", "executor", escalation),
            ("TASK_DELEGATE", "root", "executor", child), ("TASK_DELEGATE", "coordinator", "coordinator", child),
        ):
            with self.subTest(action=action, src=src, dst=dst):
                done = self.family.handoff(action, TASK, src, dst, payload)
                self.assertEqual((done["disposition"], done["permit"]), ("REFUSAL", None))
                # The document itself is in order, so nothing but the two slots refuses the handoff.
                self.assertNotIn(done["intent"], self.family.reasons)
        evaluate, task = self.family.engine.evaluate_intent, self.family.tasks[TASK]

        def head_moves_first(*arguments):
            with mock.patch.dict(task, head="9" * 64):
                return evaluate(*arguments)

        with mock.patch.object(self.family.engine, "evaluate_intent", side_effect=head_moves_first):
            done = self.family.handoff("RESULT_RETURN", TASK, "coordinator", "root", result)
        self.assertEqual((done["disposition"], done["permit"]), ("REFUSAL", None), "MOVED_HEAD_ALLOWED")
        self.assertEqual(self.family.tasks, before)
        self.assertEqual(self.family.handoff("TASK_DELEGATE", TASK, "coordinator", "executor", child)["outcome"],
                         "COMMITTED")

    def test_a_nested_return_leaves_the_task_open_and_registers_no_capsule(self):
        _, _, child = self.nested()
        done = self.family.handoff("RESULT_RETURN", TASK, "executor", "coordinator", record("result_record", child))
        self.assertEqual(done["outcome"], "COMMITTED")
        task = self.family.tasks[TASK]
        self.assertEqual((task["holder"], len(task["stack"]), task["closed"]), ("coordinator", 1, False))
        self.assertEqual(set(self.family.capsules), {digest(self.document), digest(child)})
        done = self.family.handoff("RESULT_RETURN", TASK, "coordinator", "root", record("result_record", self.document))
        self.assertEqual((done["outcome"], task["holder"], task["closed"]), ("COMMITTED", "root", True))
        fallback = self.family.handoff("NO_EFFECT_FALLBACK", TASK, "root", "executor")
        self.assertEqual(fallback["disposition"], "ALLOW", "FALLBACK_OF_A_CLOSED_TASK_REFUSED")

    def test_evidence_is_valid_only_for_the_current_facts_of_the_task(self):
        family = self.family
        first, second, child = self.nested()
        parent, top, unknown = digest(self.document), digest(child), "9" * 64
        declared = family.engine.declaration_hash.lower()
        family.intent_task["intent-known"] = TASK
        for intent_id, action, payload, kind, named, status in (
            ("intent-known", "RESULT_RETURN", parent, "RESULT_RECORD", parent, "VALID"),
            ("intent-known", "RESULT_RETURN", parent, "RESULT_RECORD", top, "INVALID"),
            ("intent-known", "RESULT_RETURN", unknown, "RESULT_RECORD", unknown, None),  # No bytes, no evidence.
            ("intent-known", "TASK_DELEGATE", parent, "TASK_CAPSULE", parent, "VALID"),
            ("intent-known", "TASK_ESCALATE", parent, "TASK_CAPSULE", top, "VALID"),
            ("intent-known", "TASK_ESCALATE", parent, "TASK_CAPSULE", parent, "INVALID"),
            ("intent-known", "TASK_ESCALATE", parent, "RESULT_RECORD", parent, "VALID"),
            ("intent-known", "TASK_DELEGATE", parent, "HOLDER_RECEIPT", second, "VALID"),
            ("intent-known", "TASK_DELEGATE", parent, "HOLDER_RECEIPT", first, "INVALID"),
            ("intent-known", "RESULT_RETURN", parent, "DELEGATION_RECEIPT", second, "VALID"),
            ("intent-known", "RESULT_RETURN", parent, "DELEGATION_RECEIPT", first, "INVALID"),
            ("intent-known", "NO_EFFECT_FALLBACK", parent, "DECLARATION_BINDING", declared, "VALID"),
            ("intent-known", "NO_EFFECT_FALLBACK", parent, "DECLARATION_BINDING", unknown, "INVALID"),
            ("intent-known", "NO_EFFECT_FALLBACK", parent, "SOMETHING_ELSE", declared, "INVALID"),
            ("intent-unknown", "TASK_ESCALATE", parent, "TASK_CAPSULE", top, "INVALID"),
            ("intent-unknown", "TASK_DELEGATE", parent, "HOLDER_RECEIPT", second, "INVALID"),
            ("intent-unknown", "RESULT_RETURN", parent, "DELEGATION_RECEIPT", second, "INVALID"),
        ):
            with self.subTest(intent=intent_id, action=action, kind=kind, named=named):
                item = {"evidence_type": kind, "ref": "evidence://synthetic/one", "sha256": named.upper(),
                        "status": "VALID"}
                answer = TaskHandoff.resolve_evidence(
                    family, {"intent_id": intent_id, "action_id": action, "payload_hash": payload.upper()},
                    {"items": [item]}, self.clock.now())
                self.assertEqual(answer, {"items": [dict(item, status=status)] if status else []})

    def test_a_ledger_refusal_to_read_an_execution_is_not_an_absent_execution(self):
        permit = self.delegate(hold=True)["permit"]
        with mock.patch.object(self.family.engine, "architect_execution", side_effect=ContractViolation("ACTOR_SCOPE")):
            with self.assertRaisesRegex(ContractViolation, "^ACTOR_SCOPE"):
                self.family.commit(permit)
        self.assertNotIn("request", self.family.pending[permit])
        self.assertEqual(self.family.commit(permit)["outcome"], "COMMITTED")

    def test_a_failed_execution_records_no_delivery(self):
        self.document = capsule(self.head, expires="2026-12-05T10:00:30Z")
        permit = self.delegate(hold=True)["permit"]
        self.clock.advance(seconds=30)
        self.assertEqual(self.family.commit(permit)["outcome"], "FAILED")
        for downstream in (self.family.pending[permit]["downstream"], None, ""):
            self.assertIs(self.family.recorded(permit, downstream), False)

    def test_a_malformed_row_is_named_by_its_attempt_only_when_that_is_text(self):
        rows = [{"attempt": "named"}, {"attempt": ""}, {"attempt": 7}, {}]
        with mock.patch.object(self.family.transport, "show", return_value=rows):
            report = self.family.accept_report("coordinator")
        self.assertEqual([row["attempt"] for row in report["malformed"]], ["named", None, None, None])

    def test_a_row_for_another_slot_or_with_other_bytes_is_rejected_while_the_delivery_waits(self):
        with mock.patch.object(self.family.transport, "row", side_effect=ConnectionError("DOWN")):
            with self.assertRaisesRegex(ConnectionError, "^DOWN$"):
                self.delegate()
        row, = self.family.transport.show("coordinator")
        for changed in (dict(row, slot="executor"), dict(row, payload=b"other bytes")):
            with self.subTest(changed=changed["slot"]), \
                    mock.patch.object(self.family.transport, "show", return_value=[changed]):
                self.assertEqual(self.family.accept("coordinator"),
                                 ([], [hashlib.sha256(changed["payload"]).hexdigest()], []))
        self.assertEqual(self.family.accept("coordinator"), ([], [], [digest(self.document)]))

    def test_a_delivery_the_transport_stored_as_two_attempts_is_accepted_once(self):
        # The first answer is confirmed and the delivery stops before its record names the attempt. The resend is
        # stored as a second attempt, so two exact envelopes of one permit reach the reader.
        blob = digest(self.document)
        for read_first in (False, True):
            with self.subTest(read_first=read_first):
                family = InterruptedAfterAnswer(self.work / f"two-attempts-{read_first}", self.clock,
                                                transport=FreshAttemptTransport())
                family.open_task(self.opening)
                with self.assertRaisesRegex(Interruption, "INTERRUPTED_AFTER_ANSWER"):
                    family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", self.document)
                if read_first:
                    self.assertEqual(family.accept("coordinator"), ([], [], [blob]))
                (done,) = family.resume().values()
                self.assertEqual((done["outcome"], len(family.transport.rows)), ("COMMITTED", 2))
                with mock.patch.object(family.transport, "ack", wraps=family.transport.ack) as acknowledged:
                    self.assertEqual(family.accept("coordinator"), ([blob], [blob], []), "ACCEPTED_TWICE")
                acknowledged.assert_called_once_with("coordinator", ["attempt-2"])
                self.assertEqual(family.accept("coordinator")[0], [])
                self.assertEqual(family.openings[TASK]["used"], 1)

    def test_a_reader_asks_the_ledger_only_where_its_record_can_decide(self):
        # No commit was tried for the stored delivery, and the failed one is settled here, so neither needs a read.
        self.document = capsule(self.head, expires="2026-12-05T10:00:30Z")
        blob = digest(self.document)
        permit = self.delegate(hold=True)["permit"]
        unavailable = mock.patch.object(self.family.engine, "architect_execution", side_effect=OSError("LEDGER_DOWN"))
        with unavailable:
            self.assertEqual(self.family.accept("coordinator"), ([], [], [blob]))
        self.clock.advance(seconds=30)
        self.assertEqual(self.family.commit(permit)["outcome"], "FAILED")
        with unavailable:
            self.assertEqual(self.family.accept("coordinator"), ([], [blob], []))

    def test_an_intake_confirms_only_the_exact_envelope_of_a_stored_delivery(self):
        family, head = self.intake_family("intake-exact")
        document = capsule(head)
        permit = family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", document)["permit"]
        row, = family.transport.show("coordinator")
        unkeyed = {field: row[field] for field in ("slot", "attempt", "payload")}
        for slot, shown in (
            ("coordinator", "no row"), ("coordinator", unkeyed), ("coordinator", dict(row, slot="executor")),
            ("coordinator", dict(row, key="f" * 64)), ("coordinator", dict(row, attempt="another")),
            ("coordinator", dict(row, payload=b"other bytes")), ("executor", dict(row, slot="executor")),
        ):
            with self.subTest(slot=slot, shown=shown), \
                    mock.patch.object(family.transport, "show", return_value=[shown]):
                self.assertEqual((family.take_in(slot), family.intakes, family.held), ({}, {}, {}))
        self.assertEqual(family.commit(permit), {"outcome": "PENDING", "reason": "INTAKE_PENDING"})
        self.assertEqual(list(family.take_in("coordinator")), [permit])
        self.assertEqual(family.commit(permit)["outcome"], "COMMITTED")
        self.assertEqual(family.take_in("coordinator"), {}, "SETTLED_DELIVERY_CONFIRMED")

    def test_a_handoff_without_a_document_names_none(self):
        evaluate, hashes = self.family.engine.evaluate_intent, []

        def observed(intent, *arguments):
            hashes.append(intent["payload_hash"])
            return evaluate(intent, *arguments)

        with mock.patch.object(self.family.engine, "evaluate_intent", side_effect=observed):
            missing = self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator")
            self.assertEqual(missing["disposition"], "REFUSAL")
            for payload in (self.document, {"not": object()}):
                done = self.family.handoff("NO_EFFECT_FALLBACK", TASK, "root", "coordinator", payload)
                self.assertEqual(done["disposition"], "ALLOW")
        self.assertEqual(hashes, ["0" * 64] * 3)

    def test_a_payload_without_a_json_form_or_too_deep_is_refused_before_a_step(self):
        def nested(levels):
            value = 1
            for _ in range(levels):
                value = [value]
            return value

        looped = []
        looped.append(looped)
        for label, payload in (("no JSON type", {"goal": {1, 2}}), ("mixed names", {"goal": 1, 2: 3}),
                               ("a loop", looped), ("one level too deep", nested(65)),
                               ("too deep for any interpreter", nested(1000000)), ("no number", {"goal": float("nan")}),
                               ("no end", {"goal": float("-inf")})):
            with self.subTest(payload=label), self.assertRaisesRegex(ValueError, "^DOCUMENT_ENCODING$"):
                self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", payload, operation="op-1")
        self.assertEqual((self.family.step, self.family.operations, self.family._evaluating), (0, {}, {}))
        # The deepest document that is taken gets as far as the Ledger, which finds no capsule in it.
        answer = self.family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", nested(64))
        self.assertEqual((answer["disposition"], self.family.step), ("REFUSAL", 1))

    def test_a_name_of_another_type_is_an_unknown_name(self):
        with self.assertRaisesRegex(ValueError, "^HANDOFF_ACTION$"):
            self.family.handoff(["TASK_DELEGATE"], TASK, "root", "coordinator", self.document)
        self.assertEqual(self.family.step, 0)
        self.assertEqual((self.delegate(hold=True)["operation"], self.family.operations), (None, {}))
        for key in (None, ["op-1"]):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "^OPERATION_UNKNOWN$"):
                self.family.operation(key)
        for task in (None, [TASK], {TASK: 1}):
            with self.subTest(task=task):
                self.assertIsNone(self.family.assignment(task, "coordinator"))
        # The upper case of this ligature is two letters, so half as many of them would spell a permit hash.
        (staged,) = self.family.pending.values()
        with mock.patch.dict(self.family.pending, {"F" * 64: staged}):
            for permit in (None, 7, ["F" * 64], "\ufb00" * 32):
                with self.subTest(permit=permit):
                    self.assertEqual(self.family.commit(permit), {"outcome": "NOT_STAGED"})
        self.assertEqual(staged["state"], "stored")

    def test_an_evaluation_that_ended_leaves_no_intent_behind(self):
        self.delegate()
        lost, _ = self.lose_next_evaluation_reply(decide=False)
        with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
            self.family.handoff("RESULT_RETURN", TASK, "coordinator", "root", record("result_record", self.document))
        self.assertEqual(self.family.intent_task, {})

    def test_recovery_stages_no_permit_the_ledger_reports_unusable(self):
        engine = self.family.engine
        read = engine.architect_permit
        for changed in ({"reservation_active": False}, {"invalidated_reason": "PERMIT_EXPIRED"}):
            with self.subTest(changed=changed):
                lost, _ = self.lose_next_evaluation_reply()
                with lost, self.assertRaisesRegex(ConnectionError, "^EVALUATION_REPLY_LOST$"):
                    self.delegate()
                with mock.patch.object(engine, "architect_permit",
                                       side_effect=lambda *a, **k: dict(read(*a, **k), **changed)):
                    self.assertEqual(self.family.resume(), {})
                self.assertEqual((self.family.pending, self.family._evaluating, self.family.transport.rows),
                                 ({}, {}, {}))
        self.assertEqual(self.delegate()["outcome"], "COMMITTED")

    def test_an_answer_counts_only_when_every_part_names_this_delivery(self):
        permit, blob = "A" * 64, digest(self.document)
        payload = json.dumps(self.document, sort_keys=True, separators=(",", ":")).encode("utf-8")
        row = {"slot": "coordinator", "attempt": "one", "key": permit, "payload": payload}
        whole = {"status": "STORED", "attempt_id": "one", "payload_hash": blob}
        for state, answer, kept in (
            ("uncertain", {"attempt_id": ""}, {}), ("uncertain", {"attempt_id": 7}, {}),
            ("uncertain", {"attempt_id": None}, {}), ("uncertain", {"payload_hash": None}, {}),
            ("undelivered", {"payload_hash": "9" * 64}, {}), ("undelivered", {}, {"slot": "executor"}),
            ("undelivered", {}, {"attempt": "two"}), ("undelivered", {}, {"key": "B" * 64}),
            ("undelivered", {}, {"payload": b"other bytes"}), ("stored", {}, {}),
        ):
            with self.subTest(answer=answer, row=kept), \
                    mock.patch.object(self.family.transport, "row", return_value=dict(row, **kept)):
                self.assertEqual(self.family.attempt_bindings, {})
                self.assertEqual(self.family.classify(dict(whole, **answer), permit, "coordinator", blob)[0], state)
        self.assertEqual(self.family.attempt_bindings, {("coordinator", "one"): (permit, blob)})

    def test_a_refused_commit_is_final_only_under_a_whole_report_of_its_invalidation(self):
        permit = self.delegate(hold=True)["permit"]
        engine = self.family.engine
        report = {"permit_hash": permit, "consumed": False, "reservation_active": False,
                  "invalidated_reason": "PERMIT_EXPIRED"}
        with (mock.patch.object(engine, "commit_execution", side_effect=ContractViolation("PERMIT_EXPIRED")),
              mock.patch.object(engine, "architect_permit", return_value=report)):
            for changed in ({"permit_hash": "B" * 64}, {"consumed": True}, {"reservation_active": True},
                            {"invalidated_reason": "AUTHORITY_REVOKED"}):
                with self.subTest(changed=changed), mock.patch.dict(report, changed):
                    self.assertEqual(self.family.commit(permit),
                                     {"outcome": "PENDING", "commit_code": "PERMIT_EXPIRED"})
                    self.assertEqual(self.family.pending[permit]["state"], "stored")
            self.assertEqual(self.family.commit(permit), {"outcome": "REFUSED", "commit_code": "PERMIT_EXPIRED"})

    def test_an_authority_answer_that_is_no_mapping_sends_nothing(self):
        with mock.patch.object(self.family.transport, "send", side_effect=ConnectionError("DOWN")):
            with self.assertRaisesRegex(ConnectionError, "^DOWN$"):
                self.delegate()
        (permit,) = self.family.pending
        for answer in (None, [], "verified"):
            with self.subTest(answer=answer), \
                    mock.patch.object(self.family.engine, "architect_permit_verification", return_value=answer):
                self.assertEqual(self.family.resume(), {
                    permit: {"outcome": "INTEGRITY_FAILURE", "reason": "RETRY_PERMIT_UNVERIFIED"}})
        self.assertEqual(self.family.transport.rows, {})

    def test_a_resume_reads_a_recorded_execution_back_once(self):
        commit, calls = self.family.engine.commit_execution, []

        def reply_lost(*arguments, **options):
            calls.append(commit(*arguments, **options))
            raise ConnectionError("LEDGER_RESPONSE_LOST")

        permit = self.delegate(hold=True)["permit"]
        with mock.patch.object(self.family.engine, "commit_execution", side_effect=reply_lost):
            for attempt in (self.family.commit, lambda _: self.family.resume()):
                with self.assertRaisesRegex(ConnectionError, "^LEDGER_RESPONSE_LOST$"):
                    attempt(permit)
        self.assertEqual(len(calls), 2)
        self.assertEqual(self.family.resume()[permit]["outcome"], "COMMITTED")
        self.assertEqual(self.family.openings[TASK]["used"], 1)


# Request hashes of the quickstart flow (delegation, return, fallback). A change to the bytes the Ledger writes for
# this flow moves them on purpose; they are then taken again and the commit that took them is named here. These were
# taken on the commit after the core anchor took the DOI of the core 3.0 deposit, which moves the profile and
# declaration hashes in every binding, and after the permit body sealed the payload hash, which moves every hash that
# follows a permit, under the task-handoff profile 1.1.0. That an empty extra_evidence adds nothing to a request does
# not rest on these values, see test_without_extra_evidence_a_request_carries_only_the_builtin_items.
QUICKSTART_REQUEST_HASHES = {
    "delegate": "EA4B5243B56C06C099493AA3BD23985CB591DCDF9C378CC4F8790AF750FCEA74",
    "return": "D7EA659AED603FA09936F58BDA3DB5FC07F06DB99CE67B08BF422BDBF1D9E788",
    "fallback": "28B2ED774E99DC0E0DB31C6DF7CB159338504E5CC3F923D7555A233B13A55B38",
}



class RecoveryStopModelTest(unittest.TestCase):
    """One delegation stopped at each of the five points in STOPS between the Ledger's decision and the local application.

    After recovery, with and without a failed Ledger read in the first resume, the copies of the envelope, the
    transport calls, the executions the Ledger records, the local debits, the holder and current assignment,
    what the caller reads by its key and what the receiver accepts are observed separately. Each of these is
    also held, stop by stop, by a targeted test of HandoffTest, which runs and reddens first under a break of
    one stop. The claim of this test is that all of them hold together at each of these five stops, with and without
    the failed read, the overlap of an interrupted stage and a failed decision read among them.
    """

    STOPS = ("decision recorded, reply lost", "queued, evaluation not forgotten", "stored, acknowledgment lost",
             "execution recorded, reply lost", "application interrupted")
    READS = ("architect_decision", "architect_execution", "architect_executions")

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)
        self.opening = {
            "kind": "task_opening", "schema": 1, "task_id": TASK, "horizon": 12,
            "issued_at": "2026-12-05T09:00:00Z", "expires_at": "2026-12-06T09:00:00Z",
            "body": "Review a report",
        }

    def stopped(self, number, stop):
        """A family whose first delegation stops at the given point, and the patch that stops it."""
        clock = FixedClock(datetime(2026, 12, 5, 10, tzinfo=timezone.utc))
        transport = LostAckTransport() if stop == "stored, acknowledgment lost" else MemoryTransport()
        kind = InterruptedApply if stop == "application interrupted" else TaskHandoff
        family = kind(self.work / f"stop-{number}", clock, transport=transport)
        if stop == "queued, evaluation not forgotten":
            family.pending = InterruptedStage()
        engine = family.engine
        if stop == "decision recorded, reply lost":
            evaluate = engine.evaluate_intent

            def reply_lost(*args, **kwargs):
                evaluate(*args, **kwargs)
                raise ConnectionError("EVALUATION_REPLY_LOST")

            return family, mock.patch.object(engine, "evaluate_intent", side_effect=reply_lost)
        if stop == "execution recorded, reply lost":
            commit = engine.commit_execution

            def answer_lost(*args, **kwargs):
                commit(*args, **kwargs)
                raise ConnectionError("LEDGER_RESPONSE_LOST")

            return family, mock.patch.object(engine, "commit_execution", side_effect=answer_lost)
        return family, mock.patch.object(engine, "ledger", engine.ledger)  # nothing to patch

    def test_each_stop_recovers_to_one_delivery_one_execution_and_one_debit(self):
        number = 0
        for stop in self.STOPS:
            for failed_read in (False, True):
                number += 1
                with self.subTest(stop=stop, failed_read=failed_read):
                    family, stopping = self.stopped(number, stop)
                    head = family.open_task(self.opening)
                    document = capsule(head)
                    transport = family.transport
                    with mock.patch.object(transport, "send", wraps=transport.send) as sends:
                        with stopping, self.assertRaises((ConnectionError, RuntimeError)):
                            family.handoff("TASK_DELEGATE", TASK, "root", "coordinator", document,
                                           operation="op-model")
                        if failed_read:
                            lost = OSError("LEDGER_READ_LOST")
                            with mock.patch.multiple(family.engine, **{name: mock.DEFAULT for name in self.READS}) \
                                    as reads:
                                for read in reads.values():
                                    read.side_effect = lost
                                with self.assertRaisesRegex(OSError, "^LEDGER_READ_LOST$"):
                                    family.resume()
                        family.resume()
                        self.assertEqual(family.resume(), {}, "RECOVERY_NOT_SETTLED")
                    status = family.operation("op-model")
                    permit = status["permit"]
                    observed = {
                        "copies stored": len([row for row in transport.rows.values() if row["key"] == permit]),
                        "copies queued": len([row for row in transport.show("coordinator") if row["key"] == permit]),
                        "transport calls": sends.call_count,
                        "executions recorded": len([
                            event for event in family.engine.ledger.events_copy()
                            if event["event_type"] == "EXECUTION_RECORDED"
                            and event["payload"]["receipt_seed"]["permit_hash"].upper() == permit]),
                        "opening debits": family.openings[TASK]["used"],
                        "capsule debits": family.capsules[digest(document)]["used"],
                        "holder": family.tasks[TASK]["holder"],
                        "assignment": family.assignment(TASK, "coordinator"),
                        "caller reads": (status["disposition"], status["delivery"], status["outcome"],
                                         status["receipt"] == family.tasks[TASK]["head"]),
                        "receiver accepts": family.accept("coordinator"),
                    }
                    self.assertEqual(observed, {
                        "copies stored": 1, "copies queued": 1,
                        "transport calls": 2 if stop == "stored, acknowledgment lost" else 1,
                        "executions recorded": 1, "opening debits": 1, "capsule debits": 1,
                        "holder": "coordinator", "assignment": digest(document),
                        "caller reads": ("ALLOW", "committed", "COMMITTED", True),
                        "receiver accepts": ([digest(document)], [], []),
                    }, "STOP_MODEL_DIVERGED")


class SeenEvidence(TaskHandoff):
    """Record the intents and evidence bundles the Ledger asks this orchestrator to resolve, and their statuses."""

    def __init__(self, *args, **kwargs):
        self.seen = []
        self.intents = []
        super().__init__(*args, **kwargs)

    def resolve_evidence(self, intent, evidence, now):
        resolved = super().resolve_evidence(intent, evidence, now)
        self.seen.append((deepcopy(evidence), deepcopy(resolved)))
        self.intents.append(deepcopy(intent))
        return resolved


class ExtraEvidenceTest(unittest.TestCase):
    START, END = "2026-12-06T12:00:00Z", "2026-12-06T13:00:00Z"

    def setUp(self):
        self.flow, self.head = self.open_flow()
        self.capsule = {
            "kind": "task_capsule", "schema": 1, "task_id": "sample-task", "revision": 1,
            "goal": "Summarize the sample in one sentence.",
            "bounds": {"horizon": 4, "issued_at": self.START, "expires_at": self.END},
            "acceptance": [{"id": "sample-digest", "kind": "file_digest", "spec": "Synthetic criterion"}],
            "state_ref": {"head": self.head}, "provenance": {"issuer": "root", "parent": None},
        }

    def open_flow(self):
        """A flow over a fresh directory with the sample task opened; the flow and the task's head."""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        flow = SeenEvidence(Path(directory.name) / "flow", FixedClock(datetime(2026, 12, 6, 12, tzinfo=timezone.utc)))
        head = flow.open_task({"kind": "task_opening", "schema": 1, "task_id": "sample-task", "horizon": 8,
                               "issued_at": self.START, "expires_at": self.END, "body": "Summarize a sample."})
        return flow, head

    def item(self, kind="MODEL_PROPOSAL", fill="a"):
        return {"evidence_type": kind, "ref": "evidence://synthetic/extra/" + kind.lower(), "sha256": fill * 64}

    def quickstart(self, flow, after=lambda action: None):
        """The quickstart flow (delegation, return, fallback) on FLOW; the three request hashes.

        AFTER is called with the action of each handoff as soon as that handoff returns.
        """
        allowed = flow.handoff("TASK_DELEGATE", "sample-task", "root", "executor", self.capsule,
                               hold_before_commit=True)
        after("TASK_DELEGATE")
        flow.accept("executor")
        flow.commit(allowed["permit"])
        flow.accept("executor")
        result = {"kind": "result_record", "schema": 1, "task_id": "sample-task", "capsule": digest(self.capsule),
                  "body": "The sample contains one entry."}
        returned = flow.handoff("RESULT_RETURN", "sample-task", "executor", "root", result)
        after("RESULT_RETURN")
        fallback = flow.handoff("NO_EFFECT_FALLBACK", "sample-task", "root", "root")
        after("NO_EFFECT_FALLBACK")
        return {"delegate": allowed["request_hash"], "return": returned["request_hash"],
                "fallback": fallback["request_hash"]}

    def test_the_quickstart_request_hashes_are_the_pinned_ones(self):
        self.assertEqual(self.quickstart(self.flow), QUICKSTART_REQUEST_HASHES)

    def test_without_extra_evidence_a_request_carries_only_the_builtin_items(self):
        # Each bundle the handoff submits without extra_evidence holds the built-in items of its action and no
        # other. A second flow that adds one item to the same delegation submits the same intent and the same items
        # with that item last. So the empty parameter leaves a request as the built-in items alone make it, whatever
        # bytes the Ledger writes; the values of the quickstart hashes are pinned apart.
        def only_builtin(action):
            self.assertEqual(self.flow.intents[-1]["action_id"], action)
            builtin = TASK_ACTIONS[action][2] if action in TASK_ACTIONS else ("DECLARATION_BINDING",)
            self.assertEqual([i["evidence_type"] for i in self.flow.seen[-1][0]["items"]], list(builtin), action)

        self.quickstart(self.flow, only_builtin)
        other, head = self.open_flow()
        self.assertEqual(head, self.head)
        other.handoff("TASK_DELEGATE", "sample-task", "root", "executor", self.capsule, hold_before_commit=True,
                      extra_evidence=[self.item()])
        self.assertEqual(other.intents[0], self.flow.intents[0])
        self.assertEqual(other.seen[0][0]["items"],
                         self.flow.seen[0][0]["items"] + [dict(self.item(), sha256="A" * 64, status="VALID")])

    def test_an_extra_item_of_an_unknown_type_is_invalid_and_refused_without_commit(self):
        out = self.flow.handoff("TASK_DELEGATE", "sample-task", "root", "executor", self.capsule,
                                extra_evidence=[self.item()])
        self.assertNotEqual(out["disposition"], "ALLOW")
        self.assertNotIn("outcome", out)
        task = self.flow.tasks["sample-task"]
        self.assertEqual((task["holder"], task["stack"], task["head"]), ("root", [], self.head))
        resolved = {i["evidence_type"]: i["status"] for i in self.flow.seen[-1][1]["items"]}
        self.assertEqual(resolved["MODEL_PROPOSAL"], "INVALID")

    def test_extra_items_follow_the_builtin_items_in_the_given_order(self):
        self.flow.handoff("TASK_DELEGATE", "sample-task", "root", "executor", self.capsule,
                          extra_evidence=[self.item("SECOND_KIND", "b"), self.item("FIRST_KIND", "c")])
        submitted = self.flow.seen[-1][0]["items"]
        self.assertEqual([i["evidence_type"] for i in submitted],
                         ["TASK_CAPSULE", "HOLDER_RECEIPT", "SECOND_KIND", "FIRST_KIND"])
        self.assertEqual(submitted[2], dict(self.item("SECOND_KIND", "b"), sha256="B" * 64, status="VALID"))

    def refused_before_a_step(self, action, src, dst, payload, items):
        step, head = self.flow.step, self.flow.engine.ledger.head()
        with self.assertRaisesRegex(ValueError, "^EXTRA_EVIDENCE$"):
            self.flow.handoff(action, "sample-task", src, dst, payload, extra_evidence=items)
        self.assertEqual((self.flow.step, self.flow.engine.ledger.head(), self.flow.seen), (step, head, []))

    def test_a_repeated_builtin_type_is_refused_before_a_step(self):
        for kind in ("TASK_CAPSULE", "HOLDER_RECEIPT"):
            with self.subTest(kind=kind):
                self.refused_before_a_step("TASK_DELEGATE", "root", "executor", self.capsule, [self.item(kind)])

    def test_the_fallback_with_extra_evidence_is_refused_before_a_step(self):
        self.refused_before_a_step("NO_EFFECT_FALLBACK", "root", "root", None, [self.item()])

    def test_malformed_extra_items_are_refused_before_a_step(self):
        good = self.item()
        cases = {
            "missing key": [{k: v for k, v in good.items() if k != "ref"}],
            "extra key": [dict(good, status="VALID")],
            "short digest": [dict(good, sha256="a" * 63)],
            "non-hex digest": [dict(good, sha256="g" * 64)],
            "empty type": [dict(good, evidence_type="")],
            "non-string type": [dict(good, evidence_type=7)],
            "not a mapping": [("MODEL_PROPOSAL", good["ref"], good["sha256"])],
            "the key names alone": [list(good)],
            "empty reference": [dict(good, ref="")],
            "non-string reference": [dict(good, ref=7)],
            "non-string digest": [dict(good, sha256=7)],
            "a type twice": [good, dict(good, sha256="b" * 64)],
            "not iterable": 5,
        }
        for name, items in cases.items():
            with self.subTest(name=name):
                self.refused_before_a_step("TASK_DELEGATE", "root", "executor", self.capsule, items)


if __name__ == "__main__":
    unittest.main()
