"""Delegate a capsule, hold it until commit and return a synthetic result."""
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

import capsule as C
from handoff import TaskHandoff, ledger


def run():
    clock = ledger.FixedClock(datetime(2026, 12, 6, 12, tzinfo=timezone.utc))
    start, end = "2026-12-06T12:00:00Z", "2026-12-06T13:00:00Z"
    task = "sample-task"
    opening = {"kind": "task_opening", "schema": C.SCHEMA, "task_id": task,
               "horizon": 8, "issued_at": start, "expires_at": end, "body": "Summarize a sample."}
    with TemporaryDirectory() as scratch:
        flow = TaskHandoff(Path(scratch) / "handoff", clock)
        head = flow.open_task(opening)
        capsule = {
            "kind": "task_capsule", "schema": C.SCHEMA, "task_id": task,
            "revision": 1, "goal": "Summarize the sample in one sentence.",
            "bounds": {"horizon": 4, "issued_at": start, "expires_at": end},
            "acceptance": [{"id": "sample-digest", "kind": "file_digest", "spec": "Synthetic criterion"}],
            "state_ref": {"head": head}, "provenance": {"issuer": "root", "parent": None},
        }
        allowed = flow.handoff("TASK_DELEGATE", task, "root", "executor", capsule, hold_before_commit=True)
        if allowed["disposition"] != "ALLOW":
            raise RuntimeError("DELEGATION_NOT_ALLOWED")
        if flow.accept("executor") != ([], [], [C.digest(capsule)]):
            raise RuntimeError("DELEGATION_WAS_NOT_HELD")
        committed = flow.commit(allowed["permit"])
        if committed["outcome"] != "COMMITTED":
            raise RuntimeError("DELEGATION_NOT_COMMITTED")
        if flow.accept("executor") != ([C.digest(capsule)], [], []):
            raise RuntimeError("DELEGATION_NOT_ACCEPTED")
        result = {"kind": "result_record", "schema": C.SCHEMA, "task_id": task,
                  "capsule": C.digest(capsule), "body": "The sample contains one entry."}
        returned = flow.handoff("RESULT_RETURN", task, "executor", "root", result)
        # A return refusal that handoff() returns at evaluation carries no outcome; one at the checks before
        # the send or at commit carries REFUSED, FAILED or PENDING; each reaches its marker. An exception from
        # the handoff propagates.
        if returned.get("outcome") != "COMMITTED":
            raise RuntimeError("RETURN_NOT_COMMITTED")
        if flow.accept("root") != ([C.digest(result)], [], []):
            raise RuntimeError("RESULT_NOT_ACCEPTED")
        if not flow.tasks[task]["closed"]:
            raise RuntimeError("TASK_NOT_CLOSED")
        if not flow.engine.ledger.verify():
            raise RuntimeError("LEDGER_CHAIN_UNVERIFIED")
        return "TASK_HANDOFF=COMMITTED RESULT_RETURN=COMMITTED LEDGER_CHAIN=verified"


if __name__ == "__main__":
    print(run())
