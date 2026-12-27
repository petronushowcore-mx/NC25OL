"""Exercise selection, runner readiness, and continuation through a four-node Lineage tree."""

import argparse
from contextlib import closing
import json
from pathlib import Path
import shutil
import sqlite3
import tempfile

from lineage import Lineage, Rejected, canonical, fingerprint, sha256


STEPS = ("root", "root/B", "root/B/Swarm", "root/B/Swarm/Leaf")
LEAF = STEPS[-1]
FIRST = ("model-alpha", "fixture-1")
SECOND = ("model-beta", "fixture-2")
RESULT = b"completed useful step"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def refuse(operation, expected):
    try:
        operation()
    except Rejected as error:
        require(str(error) == expected, f"EXPECTED_{expected}: observed {error}")
        return str(error)
    raise ValueError(f"EXPECTED_{expected}: operation succeeded")


def fixture_delivery(binding):
    digest = fingerprint(binding)
    transport_id = fingerprint(["delivery", digest])
    return ({"id": transport_id, "status": "STORED", "binding_sha256": digest},
            {"id": fingerprint(["permission", digest]), "status": "COMMITTED",
             "transport_id": transport_id, "binding_sha256": digest})


def fixture_ready(binding):
    selection = binding["activation"]
    digest = fingerprint(binding)
    return {"id": fingerprint(["fixture-runner", digest]), "status": "READY", "binding_sha256": digest,
            "actor": binding["actor"], "model": selection["model"], "model_version": selection["model_version"]}


def run_case(run, delivery):
    database = run / "lineage.sqlite"
    proof_carrier = run / "leaf-readiness.json"
    calls = []

    def prove(binding):
        calls.append(binding["attempt_id"])
        return delivery(binding)

    def ready_step(lineage, step, issuer):
        attempt = lineage.select_activation(step, issuer)
        lineage.deliver_activation(attempt, prove)
        lineage.confirm_readiness(attempt, fixture_ready)
        lineage.enable_activation(attempt)
        return attempt

    controls = {}
    with Lineage(database) as lineage:
        lineage.root("upper", "Choose", b"", ("A", "B"), 3)
        lineage.delegate("root", "upper", "A", "worker-a", "Independent", b"A")
        lineage.delegate("root", "upper", "B", "coordinator", "Coordinate", b"", ("Swarm",), depth=2)
        lineage.delegate("root/B", "coordinator", "Swarm", "swarm", "Distribute", b"", ("Leaf",), depth=1)
        lineage.delegate("root/B/Swarm", "swarm", "Leaf", "leaf", "Work", RESULT)
        a = lineage.dispatch("root/A", "upper", prove)
        a_result = lineage.save_result(a, "worker-a", b"A")
        lineage.accept(a, "upper", a_result)
        independent = lineage.branch("root/A")
        controls["parent_not_enabled"] = refuse(
            lambda: lineage.select_activation("root/B", "upper"), "ACTIVATION_PARENT_NOT_ENABLED",
        )
        for step, issuer in zip(STEPS[:-1], ("upper", "upper", "coordinator")):
            ready_step(lineage, step, issuer)
        controls["wrong_issuer"] = refuse(
            lambda: lineage.select_activation(LEAF, "upper", model=FIRST[0], model_version=FIRST[1]),
            "ISSUER_MISMATCH",
        )
        first = lineage.select_activation(LEAF, "swarm", model=FIRST[0], model_version=FIRST[1])
        with Lineage(database, task_id="other-task") as other:
            require(other.root("upper", "Other independent task", b"", (), 0) == "other-task", "SECOND_ROOT_MISSING")
            controls["cross_task_delivery"] = refuse(lambda: other.deliver_activation(first, prove), "STEP_OUTSIDE_TASK")
        controls["ordinary_dispatch_refused_for_activation"] = refuse(
            lambda: lineage.dispatch(LEAF, "swarm", prove), "ACTIVATION_DELIVERY_REQUIRED",
        )
        require(lineage.db.execute("SELECT delivery_started FROM activation WHERE attempt = ?", (first,)).fetchone()[0] == 0
                and first not in calls, "REFUSED_CALL_CLAIMED_DELIVERY")
        lineage.deliver_activation(first, prove)
        controls["ordinary_accept_refused_before_enablement"] = refuse(
            lambda: lineage.accept(first, "swarm"), "ACTIVATION_NOT_ENABLED",
        )
        expected = lineage.readiness_binding(first)
        controls["delivery_is_not_readiness"] = refuse(
            lambda: lineage.enable_activation(first), "ACTIVATION_READINESS_REQUIRED",
        )
        controls["wrong_ready_model"] = refuse(
            lambda: lineage.confirm_readiness(first, lambda binding: {**fixture_ready(binding), "model": SECOND[0]}),
            "READINESS_BINDING_MISMATCH",
        )
        controls["wrong_ready_binding"] = refuse(
            lambda: lineage.confirm_readiness(first, lambda binding: {**fixture_ready(binding), "binding_sha256": "0" * 64}),
            "READINESS_BINDING_MISMATCH",
        )
        controls["lost_readiness"] = refuse(
            lambda: lineage.confirm_readiness(first, lambda _: None), "READINESS_UNOBSERVED",
        )
        require(lineage.branch(LEAF)["waiting"], "MISSING_READINESS_CLOSED_BRANCH")
        proof_carrier.write_text(canonical(fixture_ready(expected)), encoding="utf-8")

    with Lineage(database) as lineage:
        require(lineage.readiness_binding(first) == expected, "READY_BINDING_LOST_ACROSS_REOPEN")
        recovered = lineage.confirm_readiness(first, lambda _: json.loads(proof_carrier.read_text(encoding="utf-8")))
        require(lineage.confirm_readiness(first, lambda _: None) == recovered, "READINESS_REPLAY_CHANGED")
        enabled = lineage.enable_activation(first)
        require(lineage.enable_activation(first) == enabled, "ENABLEMENT_REPLAY_CHANGED")
        lineage.deliver_activation(first, prove)
        chain = lineage.activation(first)["path"]
        require([node["binding"]["step_id"] for node in chain] == list(STEPS), "ENABLEMENT_PATH_MISMATCH")
        historical = lineage.dispatch_grants(first)
        require(historical[-1] == chain[-1]["grant"]
                and [grant["step_id"] for grant in historical] == list(STEPS), "HISTORICAL_GRANTS_MISMATCH")
        require(all(node["enabled_id"] and node["readiness_id"] for node in chain), "ENABLEMENT_CHAIN_UNVERIFIED")
        for parent, child in zip(chain, chain[1:]):
            link = child["binding"]["activation"]
            require(link["parent_attempt"] == parent["binding"]["attempt_id"]
                    and link["parent_enablement"] == parent["enabled_id"]
                    and child["grant"]["issuer"] == parent["grant"]["actor"], "ENABLEMENT_PARENT_MISMATCH")

        second = lineage.select_activation(LEAF, "swarm", actor="new-leaf", model=SECOND[0],
                                           model_version=SECOND[1], after_attempt=first)
        lineage.deliver_activation(second, prove)
        lineage.confirm_readiness(second, fixture_ready)
        before = lineage.accept(first, "swarm")
        require(before == {"status": "UNKNOWN", "reason": "RESULT_UNOBSERVED"}, "PREVIOUS_OUTCOME_NOT_UNKNOWN")
        controls["unknown_predecessor"] = refuse(lambda: lineage.enable_activation(second), "PREVIOUS_OUTCOME_UNRESOLVED")
        controls["ready_does_not_enable_writes"] = refuse(
            lambda: lineage.save_result(second, "new-leaf", RESULT), "ACTIVATION_NOT_ENABLED",
        )
        require(lineage.branch(LEAF)["active_attempt"]["id"] == first, "PENDING_SWITCH_SUPERSEDED_LIVE_ATTEMPT")
        old_result = lineage.save_result(first, "leaf", b"discardable failed fixture result")
        controls["previous_result_refused"] = refuse(
            lambda: lineage.accept(first, "swarm", old_result), "RESULT_CRITERION_MISMATCH",
        )
        controls["ordinary_retry_refused_for_activation"] = refuse(
            lambda: lineage.retry(LEAF, "swarm", prove, after_attempt=first, actor="new-leaf"),
            "ACTIVATION_SELECTION_REQUIRED",
        )
        switched = lineage.enable_activation(second)
        require(lineage.enable_activation(second) == switched, "SWITCH_REPLAY_CHANGED")
        require(lineage.select_activation(LEAF, "swarm", actor="new-leaf", model=SECOND[0],
                                          model_version=SECOND[1], after_attempt=first) == second, "CHOICE_REPLAY_CHANGED")
        selected = lineage.activation(second)
        require(selected["grant"]["previous_grant_id"] == chain[-1]["grant"]["id"]
                and selected["binding"]["activation"]["anchor"] == chain[-1]["ledger"]["id"],
                "SWITCH_LOST_GRANT_OR_CHECKPOINT")
        require(lineage.trace_result(old_result)["criterion_verdict"]["passed"] is False, "OLD_RESULT_LOST")
        controls["old_attempt_no_longer_active"] = refuse(
            lambda: lineage.save_result(first, "leaf", b"late result"), "ATTEMPT_SUPERSEDED",
        )
        artifact = lineage.save_result(second, "new-leaf", RESULT)
        accepted = lineage.accept(second, "swarm", artifact)
        replay = lineage.accept(second, "swarm", artifact)
        require(accepted["status"] == "ACCEPTED" and replay["status"] == "ALREADY_ACCEPTED"
                and accepted["id"] == replay["id"], "RESULT_ACCEPTANCE_NOT_ONCE")
        require(lineage.branch("root/A") == independent, "INDEPENDENT_BRANCH_CHANGED")
        require(lineage.branch("root/B/Swarm")["waiting"], "PARENT_CLOSED_WITHOUT_OWN_RESULT")
        require(len(calls) == len(set(calls)) == 6, "DUPLICATE_OR_MISSING_DELIVERY")
        history = lineage.branch(LEAF)["history"]
        enabled_ids = [record["ref"] for record in history if record["kind"] == "activation_enabled"]
        require(enabled_ids == [enabled, switched], "ENABLEMENT_COUNT_MISMATCH")

    with Lineage(database, task_id="other-task") as other:
        require([branch["id"] for branch in other.follow(())] == ["other-task"], "SECOND_ROOT_NOT_SCOPED")
        controls["cross_task_attempt"] = refuse(lambda: other.dispatch_grants(second), "STEP_OUTSIDE_TASK")
        controls["cross_task_activation"] = refuse(lambda: other.activation(second), "STEP_OUTSIDE_TASK")

    return {"status": "PASS", "run_directory": str(run), "controls": controls,
            "forward": [node["binding"]["step_id"] for node in chain],
            "reverse": [node["binding"]["step_id"] for node in reversed(chain)],
            "selected": selected, "previous_result": old_result, "acceptance": accepted, "deliveries": calls,
            "first_enablement": enabled, "second_enablement": switched}


def terminal_controls(run):
    callbacks = []

    def unexpected(binding):
        callbacks.append(binding)
        raise AssertionError("CLOSED_BRANCH_CALLBACK")

    with Lineage(run / "terminal.sqlite") as lineage:
        root = lineage.root("upper", "Choose", b"", ("Delivery", "Ready"), 1)
        parent = lineage.select_activation(root, "upper")
        lineage.deliver_activation(parent, fixture_delivery)
        lineage.confirm_readiness(parent, fixture_ready)
        lineage.enable_activation(parent)
        outcomes = {}
        for name in ("Delivery", "Ready"):
            step = lineage.delegate(root, "upper", name, "worker", "Work", RESULT)
            old_attempt = lineage.dispatch(step, "upper", fixture_delivery)
            selected = lineage.select_activation(step, "upper", actor="new-worker", after_attempt=old_attempt)
            if name == "Ready":
                lineage.deliver_activation(selected, fixture_delivery)
            artifact = lineage.save_result(old_attempt, "worker", RESULT)
            require(lineage.accept(old_attempt, "upper", artifact)["status"] == "ACCEPTED", "CLOSE_CONTROL_SETUP")
            outcomes[name.lower() + "_enable"] = refuse(lambda: lineage.enable_activation(selected), "STEP_CLOSED")
            outcomes[name.lower() + "_retry"] = refuse(
                lambda: lineage.retry(step, "upper", unexpected, after_attempt=old_attempt), "STEP_CLOSED",
            )
            if name == "Delivery":
                outcomes["closed_delivery"] = refuse(lambda: lineage.deliver_activation(selected, unexpected), "STEP_CLOSED")
                started = lineage.db.execute("SELECT delivery_started FROM activation WHERE attempt = ?", (selected,))
                require(started.fetchone()[0] == 0, "CLOSED_BRANCH_CLAIMED_DELIVERY")
            else:
                require(lineage.deliver_activation(selected, unexpected) == selected, "CONFIRMED_DELIVERY_REPLAY_FAILED")
                outcomes["closed_readiness"] = refuse(lambda: lineage.confirm_readiness(selected, unexpected), "STEP_CLOSED")
        require(not callbacks, "CLOSED_BRANCH_EXTERNAL_EFFECT")
        return outcomes


def legacy_controls(run):
    database = run / "legacy.sqlite"
    with Lineage(database) as lineage:
        step = lineage.root("legacy-owner", "Existing work", RESULT, (), 0)
        attempt = lineage.dispatch(step, "legacy-owner", fixture_delivery)
        artifact = lineage.save_result(attempt, "legacy-owner", RESULT)
    with closing(sqlite3.connect(database)) as old:
        # Original layout has one attempt per step, with its grant stored in step.
        old.executescript("""
            CREATE TABLE attempt_v0 (
                id TEXT PRIMARY KEY, step TEXT NOT NULL UNIQUE REFERENCES step(id),
                binding TEXT NOT NULL, transport TEXT NOT NULL, ledger TEXT NOT NULL
            );
            INSERT INTO attempt_v0 SELECT id, step, binding, transport, ledger FROM attempt;
            DROP TABLE attempt;
            ALTER TABLE attempt_v0 RENAME TO attempt;
            DELETE FROM attempt_grants;
            CREATE UNIQUE INDEX one_root ON step ((1)) WHERE parent IS NULL;
        """)
    damaged = run / "legacy-orphan.sqlite"
    shutil.copyfile(database, damaged)
    with closing(sqlite3.connect(damaged)) as old, old:
        old.execute("UPDATE attempt SET step = 'missing' WHERE id = ?", (attempt,))
    bad = refuse(lambda: Lineage(damaged).db.close(), "ATTEMPT_MIGRATION_FOREIGN_KEY")
    with closing(sqlite3.connect(damaged)) as old:
        require(old.execute("SELECT step FROM attempt WHERE id = ?", (attempt,)).fetchone() == ("missing",),
                "FAILED_MIGRATION_DROPPED_LEGACY_ATTEMPT")
        require("ordinal" not in {row[1] for row in old.execute("PRAGMA table_info(attempt)")},
                "FAILED_MIGRATION_CHANGED_LEGACY_TABLE")
    with Lineage(database, task_id="new-task") as other:
        other.root("new-owner", "New work", b"", (), 0)
        wrong = refuse(lambda: other.save_result(attempt, "legacy-owner", RESULT), "STEP_OUTSIDE_TASK")
        wrong_accept = refuse(lambda: other.accept(attempt, "legacy-owner", artifact), "STEP_OUTSIDE_TASK")
    with Lineage(database) as lineage:
        require(lineage.dispatch_grants(attempt)[-1]["step_id"] == step, "LEGACY_GRANT_LOST")
        require(lineage.trace_result(artifact)["manifest"]["binding"]["attempt_id"] == attempt, "LEGACY_RESULT_LOST")
        require(lineage.accept(attempt, "legacy-owner", artifact)["status"] == "ACCEPTED", "LEGACY_ACCEPTANCE_FAILED")
        require(not lineage.db.execute("PRAGMA foreign_key_check").fetchall(), "LEGACY_FOREIGN_KEYS_BROKEN")
    return {"orphan_rolls_back": bad, "cross_task_write": wrong, "cross_task_accept": wrong_accept,
            "original_attempt": attempt, "original_artifact": artifact}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-dir", type=Path, default=Path(tempfile.gettempdir()))
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    run = Path(tempfile.mkdtemp(prefix="lineage-switch-", dir=args.work_dir.resolve()))
    report = run_case(run, fixture_delivery)
    report["terminal_controls"] = terminal_controls(run)
    report["legacy_controls"] = legacy_controls(run)
    report["delivery_mode"], report["readiness_mode"] = "fixture-coura-and-ledger", "deterministic-runner-receipt-fixture"
    here = Path(__file__).resolve().parent
    dependencies = (here / Path(__file__).name, here / "lineage.py")
    report["source_sha256"] = {file.name: sha256(file.read_bytes()) for file in dependencies}
    report_bytes = (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if args.report:
        with args.report.open("xb") as file:
            file.write(report_bytes)
    print("LINEAGE_SWITCH_SHA256 " + sha256(report_bytes))
    print("PASS four-node readiness chain | one transition per choice | unknown predecessor blocks | A independent")


if __name__ == "__main__":
    main()
