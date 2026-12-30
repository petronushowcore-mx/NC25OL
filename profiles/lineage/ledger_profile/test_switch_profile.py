"""Verify activation and replacement through the working Ledger SDK and Coura."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
import tempfile
from unittest.mock import patch

from lineage_profile import ASSIGN, RETURN, LedgerProfile, digest
from test_profile import Lineage, binding, denied, local_witness, require
from lineage import sha256


ROOT, A, B, SWARM, LEAF, NEW = "chief", "worker-a", "coordinator", "swarm", "leaf", "replacement"
ACTORS = (ROOT, A, B, SWARM, LEAF, NEW)
STEPS = ("root", "root/B", "root/B/Swarm", "root/B/Swarm/Leaf")
BODY = b"accepted native result"


class FixedClock:
    def now(self):
        return datetime(2026, 12, 15, 12, tzinfo=timezone.utc)


def connect(deps, directory, app, key, witness, *, read_grants=None, activation_evidence=None):
    profile = LedgerProfile(
        deps, directory, read_grants=read_grants or app.dispatch_grants, read_activation=app.activation,
        read_authority=app.transport_authority, key_loader=lambda: key, root_actor=ROOT, participants=ACTORS,
        valid_from="2026-12-01T00:00:00Z", valid_until="2027-01-01T00:00:00Z", clock=FixedClock(),
        state_witness=witness, runtime_mode="working", activation_evidence=activation_evidence,
    )
    if read_grants is None:
        app.bind_return_reader(profile.resolve_return, profile.envelopes_held)
    return profile


def readiness(request):
    choice = request["activation"]
    return {"id": digest(["runner-readiness-fixture", request]), "status": "READY",
            "binding_sha256": digest(request), "actor": request["actor"],
            "model": choice["model"], "model_version": choice["model_version"]}


def activate(app, profile, step, issuer, **choice):
    attempt = app.select_activation(step, issuer, **choice)
    app.deliver_activation(attempt, profile.prover)
    request = app.readiness_binding(attempt)
    app.confirm_readiness(attempt, readiness)
    transition = app.enable_activation(attempt)
    require(app.enable_activation(attempt) == transition, "ENABLEMENT_NOT_IDEMPOTENT")
    return request


def check_chain(app, profile, leaf):
    ordered = app.activation(leaf["attempt_id"])["path"]
    require([node["binding"]["step_id"] for node in ordered] == list(STEPS), "ACTIVATION_CHAIN_PATH")
    parent, facts = None, []
    for node in ordered:
        request = node["binding"]
        assignment = profile.read(request, ASSIGN, request["actor"])
        payload = assignment["payload"]
        historical = app.dispatch_grants(request["attempt_id"])
        require(payload["binding"] == request and payload["recipient"] == request["actor"]
                and payload["grant_chain"] == [grant["id"] for grant in historical]
                and historical[-1] == node["grant"], "NATIVE_HISTORICAL_GRANT_CHAIN")
        expected_parent = None
        if parent is not None:
            expected_parent = {"attempt_id": parent["binding"]["attempt_id"], "grant_id": parent["grant"]["id"],
                               "enablement_id": parent["enabled_id"], "transition_id": parent["ledger"]["id"]}
            require(node["grant"]["parent_grant_id"] == historical[-2]["id"], "INITIAL_PARENT_GRANT_LINK")
        require(node["enabled_id"] and node["readiness_id"] and payload["activation_parent"] == expected_parent
                and assignment["receipt"]["receipt_hash"].lower() == node["ledger"]["id"],
                "NATIVE_ACTIVE_PARENT_LINK")
        facts.append({"step": request["step_id"], "grant": node["grant"]["id"], "parent": expected_parent,
                      "courier_attempt": assignment["transport"]["attempt_id"], "ledger_receipt": node["ledger"]["id"],
                      "ledger_event": assignment["event"]["event_hash"], "readiness": node["readiness_id"],
                      "enablement": node["enabled_id"]})
        parent = node
    return facts


def scenario(deps, work):
    database, native, key = work / "lineage.sqlite", work / "native", secrets.token_bytes(32)
    with ExitStack() as resources:
        witness = local_witness(work, resources)
        with Lineage(database) as app:
            profile = connect(deps, native, app, key, witness,
                              activation_evidence="evidence://lineage/test-switch-approval")
            root = app.root(ROOT, "coordinate", b"", ("A", "B"), 3)
            independent = app.delegate(root, ROOT, "A", A, "independent", b"a")
            branch = app.delegate(root, ROOT, "B", B, "coordinate swarm", b"", ("Swarm",), depth=2)
            swarm = app.delegate(branch, B, "Swarm", SWARM, "route worker", b"", ("Leaf",), depth=1)
            app.delegate(swarm, SWARM, "Leaf", LEAF, "produce useful result", BODY)
            for step, issuer in zip(STEPS[:-1], (ROOT, ROOT, B)):
                activate(app, profile, step, issuer)
            aid = app.dispatch(independent, ROOT, profile.prover)
            independent_request = binding(app, aid)
            result = app.save_result(aid, A, b"a", return_proof=profile.return_result(independent_request, A, b"a"))
            require(app.accept(aid, ROOT, result)["status"] == "ACCEPTED", "INDEPENDENT_ROOT_BRANCH")
            a_before = app.branch(independent)
            # Delivery permits preparation only. A silent worker can be replaced without a result.
            silent = app.select_activation(STEPS[-1], SWARM, actor=NEW, model="silent", model_version="1")
            app.deliver_activation(silent, profile.prover)
            stale = app.readiness_binding(silent)
            receipt = profile.reconcile(stale)
            app.withdraw_activation(silent, SWARM)
            denied("TRANSPORT_AUTHORITY_STALE", lambda: profile.return_result(stale, NEW, BODY))
            require(receipt is not None and profile.reconcile(stale) == receipt, "WITHDRAWAL_LOST_DELIVERY")

        with Lineage(database) as app:
            profile = connect(deps, native, app, key, witness)
            denied("ACTIVATION_WITHDRAWN", lambda: app.confirm_readiness(silent, readiness))
            old = activate(app, profile, STEPS[-1], SWARM, actor=LEAF, model="alpha", model_version="test-1",
                           after_attempt=silent)
            require(old["activation"]["replaces_withdrawn"] == silent and app.activation(silent)["withdrawn"]
                    and profile.reconcile(stale) == receipt and app.branch(independent) == a_before,
                    "WITHDRAWAL_REPLACEMENT_MISMATCH")
            original_chain = check_chain(app, profile, old)
            old_attempt = old["attempt_id"]
            wrong = profile.return_result(old, LEAF, b"wrong")
            artifact = app.save_result(old_attempt, LEAF, b"wrong", return_proof=wrong)
            denied("RESULT_CRITERION_MISMATCH", lambda: app.accept(old_attempt, SWARM, artifact))

        with Lineage(database) as app:
            profile = connect(deps, native, app, key, witness)
            require(profile.resolve_return(old) == wrong and check_chain(app, profile, old) == original_chain,
                    "REOPEN_LOST_NATIVE_PROOF")
            new_attempt = app.select_activation(
                STEPS[-1], SWARM, actor=NEW, model="beta", model_version="test-2", after_attempt=old_attempt,
            )
            requested = app.activation(new_attempt)["binding"]
            foreign = connect(deps, native, app, key, witness, read_grants=lambda _: app.dispatch_grants(aid))
            denied("ATTEMPT_GRANT_MISMATCH", lambda: foreign.prover(requested))
            legitimate = app.dispatch_grants(new_attempt)
            foreign_parent = app.dispatch_grants(aid)[-1]
            wrong_edge = connect(deps, native, app, key, witness,
                                 read_grants=lambda _: legitimate[:-2] + [foreign_parent, legitimate[-1]])
            denied("DELEGATION_SCOPE_MISMATCH", lambda: wrong_edge.prover(requested))
            require(profile.reconcile(requested) is None, "FOREIGN_GRANT_PRODUCED_EFFECT")
            app.deliver_activation(new_attempt, profile.prover)
            replacement = app.readiness_binding(new_attempt)
            require(replacement == requested and profile.reconcile(replacement) is not None, "REPLACEMENT_DELIVERY_UNOBSERVED")
            denied("READINESS_BINDING_MISMATCH", lambda: app.confirm_readiness(new_attempt, lambda _: readiness(old)))
            require(app.activation(new_attempt)["readiness_id"] is None
                    and app.branch(STEPS[-1])["active_attempt"]["id"] == old_attempt, "WRONG_READY_CHANGED_BRANCH")

        with Lineage(database) as app:
            profile = connect(deps, native, app, key, witness)
            require(app.readiness_binding(new_attempt) == replacement, "REOPEN_CHANGED_SELECTED_BINDING")
            observed = app.confirm_readiness(new_attempt, readiness)
            enabled = app.enable_activation(new_attempt)
            require(app.enable_activation(new_attempt) == enabled and app.activation(new_attempt)["readiness_id"] == observed,
                    "REPLACEMENT_ENABLEMENT_NOT_IDEMPOTENT")
            replacement_chain = check_chain(app, profile, replacement)
            require(replacement_chain[:-1] == original_chain[:-1]
                    and replacement_chain[-1]["courier_attempt"] != original_chain[-1]["courier_attempt"]
                    and replacement_chain[-1]["ledger_receipt"] != original_chain[-1]["ledger_receipt"],
                    "REPLACEMENT_CHANGED_PARENT_OR_REPLAYED_DELIVERY")
            require(app.dispatch_grants(new_attempt)[-1]["previous_grant_id"] == old["grant_id"],
                    "REPLACEMENT_GRANT_NOT_LINKED")
            proof = profile.return_result(replacement, NEW, BODY)
            require(profile.resolve_return(replacement) == proof
                    and profile.read(replacement, RETURN, SWARM)["payload"]["recipient"] == SWARM,
                    "RETURN_NOT_BOUND_TO_COORDINATOR")
            artifact = app.save_result(new_attempt, NEW, BODY, return_proof=proof)
            first = app.accept(new_attempt, SWARM, artifact)
            replay = app.accept(new_attempt, SWARM, artifact)
            trace = app.trace_result(artifact)
            require(first["status"] == "ACCEPTED" and replay["status"] == "ALREADY_ACCEPTED"
                    and first["id"] == replay["id"] and trace["return_proof"] == proof
                    and [node["id"] for node in trace["path"]] == list(reversed(STEPS)), "ACCEPTANCE_AND_REVERSE_PATH")
            require(app.branch(independent) == a_before and app.branch(swarm)["waiting"], "BRANCH_CONTINUITY")

        with Lineage(database) as app:
            profile = connect(deps, native, app, key, witness)
            require(app.trace_result(artifact)["return_proof"] == proof
                    and profile.resolve_return(replacement) == proof
                    and app.accept(new_attempt, SWARM, artifact) == {"status": "ALREADY_ACCEPTED", "id": first["id"]},
                    "REOPEN_LOST_ACCEPTANCE_OR_RETURN")

    return {"status": "PASS", "runtime_mode": "working", "readiness_mode": "runner-receipt-fixture",
            "witness_mode": "signed-sdk-loopback", "original": original_chain, "replacement": replacement_chain,
            "withdrawn_before_readiness": silent,
            "controls": ["RESULT_CRITERION_MISMATCH", "ATTEMPT_GRANT_MISMATCH", "DELEGATION_SCOPE_MISMATCH",
                         "READINESS_BINDING_MISMATCH"],
            "acceptance": first}


def root_for_another(deps, work):
    """The owner of a root selects another actor for it, and the Ledger records that owner as the issuer."""
    with ExitStack() as resources, Lineage(work / "lineage.sqlite") as app:
        profile = connect(deps, work / "native", app, secrets.token_bytes(32), local_witness(work, resources),
                          activation_evidence="evidence://lineage/test-root-approval")
        root = app.root(ROOT, "produce useful result", BODY, (), 0)
        unsent = app.select_activation(root, ROOT)
        app.withdraw_activation(unsent, ROOT)
        denied("TRANSPORT_AUTHORITY_STALE", lambda: profile.prover(app.activation(unsent)["binding"]))
        request = activate(app, profile, root, ROOT, actor=A, model="alpha", model_version="test-1",
                           after_attempt=unsent)
        assignment = profile.read(request, ASSIGN, A)
        require(request["actor"] == A and assignment["payload"]["recipient"] == A
                and app.dispatch_grants(request["attempt_id"])[-1]["issuer"] == ROOT, "ROOT_FOR_ANOTHER_ACTOR")
        proof = profile.return_result(request, A, BODY)
        artifact = app.save_result(request["attempt_id"], A, BODY, return_proof=proof)
        require(app.accept(request["attempt_id"], ROOT, artifact)["status"] == "ACCEPTED", "ROOT_RESULT_ACCEPTED_BY_OWNER")
        return {"actor": A, "issuer": ROOT, "ledger_receipt": assignment["receipt"]["receipt_hash"],
                "withdrawn_before_delivery": unsent}


def return_to_worker(deps, work):
    """A rejected plain assignment, a withdrawn ready selection and the same worker on a fresh grant."""
    with ExitStack() as resources, Lineage(work / "lineage.sqlite") as app:
        profile = connect(deps, work / "native", app, secrets.token_bytes(32), local_witness(work, resources),
                          activation_evidence="evidence://lineage/test-return-approval")
        root = app.root(ROOT, "coordinate", b"", ("Leaf",), 1)
        leaf = app.delegate(root, ROOT, "Leaf", LEAF, "produce useful result", BODY)
        activate(app, profile, root, ROOT)
        first = app.dispatch(leaf, ROOT, profile.prover)
        wrong = profile.return_result(binding(app, first), LEAF, b"wrong")
        rejected = app.save_result(first, LEAF, b"wrong", return_proof=wrong)
        denied("RESULT_CRITERION_MISMATCH", lambda: app.accept(first, ROOT, rejected))
        pending = app.select_activation(leaf, ROOT, actor=NEW, after_attempt=first)
        app.deliver_activation(pending, profile.prover)
        receipt = app.confirm_readiness(pending, readiness)
        stale = app.readiness_binding(pending)
        app.withdraw_activation(pending, ROOT)
        denied("ACTIVATION_WITHDRAWN", lambda: app.enable_activation(pending))
        denied("TRANSPORT_AUTHORITY_STALE", lambda: profile.return_result(stale, NEW, BODY))
        request = activate(app, profile, leaf, ROOT, actor=LEAF, after_attempt=pending)
        new = request["attempt_id"]
        require(request["activation"]["model"] is None and request["activation"]["model_version"] is None
                and request["activation"]["previous_attempt"] == first
                and request["activation"]["replaces_withdrawn"] == pending
                and app.activation(pending)["readiness_id"] == receipt
                and app.activation(pending)["enabled_id"] is None, "RESELECT_WITHOUT_MODEL")
        proof = profile.return_result(request, LEAF, BODY)
        result = app.save_result(new, LEAF, BODY, return_proof=proof)
        require(app.accept(new, ROOT, result)["status"] == "ACCEPTED", "RESELECT_ACCEPTED")
        return {"first": first, "withdrawn_after_readiness": pending, "replacement": new, "actor": LEAF,
                "model": request["activation"]["model"], "result": result}


def silent_executors(deps, work):
    """A lost assignment and an enabled executor that never answered, each followed by another one through the Ledger."""
    with ExitStack() as resources, Lineage(work / "lineage.sqlite") as app:
        profile = connect(deps, work / "native", app, secrets.token_bytes(32), local_witness(work, resources),
                          activation_evidence="evidence://lineage/test-silent-approval")
        given = []

        def lost(assignment):
            given.append(assignment)
            raise OSError("the process ended before the Ledger was asked")

        root = app.root(ROOT, "coordinate", b"", ("A", "Leaf"), 1)
        plain = app.delegate(root, ROOT, "A", A, "independent", b"a")
        leaf = app.delegate(root, ROOT, "Leaf", LEAF, "produce useful result", BODY)
        denied("DISPATCH_OUTCOME_UNKNOWN", lambda: app.dispatch(plain, ROOT, lost))
        first = given[0]["attempt_id"]
        app.abandon_attempt(first, ROOT)
        denied("TRANSPORT_AUTHORITY_STALE", lambda: profile.prover(given[0]))
        # The Ledger has never seen the grant of the lost assignment, neither for a retry nor for a choice after it.
        second = app.retry(plain, ROOT, profile.prover, after_attempt=first, actor=NEW)
        assignment = profile.read(binding(app, second), ASSIGN, NEW)
        require(app.dispatch_grants(second)[-1]["replaces_unconfirmed"] == first
                and assignment["grant_chain"] == app.dispatch_grants(second)
                and profile.reconcile(given[0]) is None, "RETRY_AFTER_LOST_ASSIGNMENT")
        # This executor is given up as well, and its return reaches the Ledger alone. The next one waits until it is judged.
        app.abandon_attempt(second, ROOT)
        profile.return_result(binding(app, second), NEW, b"late and wrong")
        denied("RETURN_UNREAD", lambda: app.retry(plain, ROOT, profile.prover, after_attempt=second))
        with Lineage(work / "lineage.sqlite") as peer:  # another process, which nobody gave a reader
            denied("RETURN_READER_REQUIRED", lambda: peer.retry(plain, ROOT, profile.prover, after_attempt=second))
        require(app.recover_return(second)["status"] == "RESULT_STORED", "LATE_RETURN")
        denied("RETRY_REJECTION_REQUIRED", lambda: app.retry(plain, ROOT, profile.prover, after_attempt=second))
        denied("RESULT_CRITERION_MISMATCH", lambda: app.accept(second, ROOT))
        third = app.retry(plain, ROOT, profile.prover, after_attempt=second)
        # The connector ends when the return is stored and not yet reported. That one has come back too.
        app.abandon_attempt(third, ROOT)
        with patch.object(profile.engine, "commit_execution", side_effect=OSError("the process ended before its report")):
            try:
                profile.return_result(binding(app, third), NEW, b"stored and wrong")
            except OSError:
                pass
        denied("RETURN_UNREAD", lambda: app.retry(plain, ROOT, profile.prover, after_attempt=third))
        require(app.recover_return(third)["status"] == "RESULT_STORED", "RETURN_OF_A_STOPPED_CONNECTOR")
        activate(app, profile, root, ROOT)
        denied("DISPATCH_OUTCOME_UNKNOWN", lambda: app.dispatch(leaf, ROOT, lost))
        app.abandon_attempt(given[1]["attempt_id"], ROOT)
        running = activate(app, profile, leaf, ROOT, actor=LEAF, model="alpha", model_version="test-1",
                           after_attempt=given[1]["attempt_id"])
        waiting = app.select_activation(leaf, ROOT, actor=LEAF, model="beta", model_version="test-2",
                                        after_attempt=running["attempt_id"])
        app.deliver_activation(waiting, profile.prover)
        app.confirm_readiness(waiting, readiness)
        denied("PREVIOUS_OUTCOME_UNRESOLVED", lambda: app.enable_activation(waiting))
        app.abandon_attempt(running["attempt_id"], ROOT)
        app.enable_activation(waiting)
        denied("TRANSPORT_AUTHORITY_STALE", lambda: profile.return_result(running, LEAF, BODY))
        request = app.readiness_binding(waiting)
        proof = profile.return_result(request, LEAF, BODY)
        result = app.save_result(waiting, LEAF, BODY, return_proof=proof)
        require(app.accept(waiting, ROOT, result)["status"] == "ACCEPTED", "SUCCESSOR_OF_A_SILENT_EXECUTOR")
        return {"lost": first, "after_the_lost_assignment": second, "after_the_late_return": third, "silent": running["attempt_id"],
                "after_the_silent_executor": waiting, "result": result}


def lost_root(deps, work):
    """The owner of a root gives it to another actor after an assignment that nobody confirmed."""
    with ExitStack() as resources, Lineage(work / "lineage.sqlite") as app:
        profile = connect(deps, work / "native", app, secrets.token_bytes(32), local_witness(work, resources),
                          activation_evidence="evidence://lineage/test-lost-root-approval")
        root = app.root(ROOT, "produce useful result", BODY, (), 0)
        denied("DISPATCH_OUTCOME_UNKNOWN", lambda: app.dispatch(root, ROOT, lambda _assignment: None))
        first = app.branch(root)["active_attempt"]["id"]
        app.abandon_attempt(first, ROOT)
        second = app.retry(root, ROOT, profile.prover, after_attempt=first, actor=A)
        request = binding(app, second)
        proof = profile.return_result(request, A, BODY)
        artifact = app.save_result(second, A, BODY, return_proof=proof)
        require(app.accept(second, ROOT, artifact)["status"] == "ACCEPTED", "ROOT_AFTER_LOST_ASSIGNMENT")
        return {"lost": first, "actor": A, "attempt": second}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="native-switch-", dir=args.work) as tmp:
        report = scenario(args.deps, Path(tmp))
    with tempfile.TemporaryDirectory(prefix="native-root-", dir=args.work) as tmp:
        report["root_for_another_actor"] = root_for_another(args.deps, Path(tmp))
    with tempfile.TemporaryDirectory(prefix="native-return-", dir=args.work) as tmp:
        report["return_to_worker"] = return_to_worker(args.deps, Path(tmp))
    with tempfile.TemporaryDirectory(prefix="native-silent-", dir=args.work) as tmp:
        report["silent_executors"] = silent_executors(args.deps, Path(tmp))
    with tempfile.TemporaryDirectory(prefix="native-lost-", dir=args.work) as tmp:
        report["lost_root"] = lost_root(args.deps, Path(tmp))
    data = (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode()
    if args.report:
        with args.report.open("xb") as file:
            file.write(data)
    print("LINEAGE_PROFILE_SWITCH_SHA256 " + sha256(data))
    print("ok NATIVE_ACTIVATION_CHAIN_AND_REOPEN")
    print("ok FOREIGN_GRANT_AND_READINESS_REFUSED")
    print("ok NATIVE_SWITCH_AFTER_REFUSAL_ONCE")
    print("ok INDEPENDENT_BRANCH_PRESERVED")
    print("ok ROOT_SELECTED_FOR_ANOTHER_ACTOR")
    print("ok SILENT_EXECUTORS_FOLLOWED")
    print("teeth: 6/6")


if __name__ == "__main__":
    main()
