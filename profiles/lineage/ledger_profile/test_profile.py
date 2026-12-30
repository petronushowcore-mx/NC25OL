"""Reproduce the Lineage profile on the real pinned SDK and Coura connector."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
import sys
import tempfile
import threading

from lineage_profile import ASSIGN, RETURN, LedgerProfile, ProfileRefused, digest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from lineage import Lineage, Rejected


ROOT, A, B, B1, B2 = "chief", "worker-a", "coordinator-b", "worker-b1", "worker-b2"
REPLACEMENT = "replacement-b2"
ACTORS = (ROOT, A, B, B1, B2, REPLACEMENT)
VALID_FROM = "2026-12-01T00:00:00Z"
VALID_UNTIL = "2027-01-01T00:00:00Z"


class FixtureClock:
    def now(self):
        return datetime(2026, 12, 15, 11, tzinfo=timezone.utc)


FIXTURE_CLOCK = FixtureClock()


def local_witness(work, resources):
    """Keep the loopback signed witness and its keys separate from the protected Ledger."""
    client = None

    def load(witness, ledger, connector, protected_path, signing_key):
        nonlocal client
        if client is None:
            trusted = ledger.Ed25519DetachedSigner.generate("fixture-witness")
            service = witness.WitnessStore(work / "witness.sqlite", trusted)
            requester = ledger.Ed25519DetachedSigner.generate("fixture-connector")
            service.enrol(connector, requester.key_id, requester.public_key_bytes())
            server = witness.witness_server(("127.0.0.1", 0), service)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            resources.callback(thread.join)
            resources.callback(server.server_close)
            resources.callback(server.shutdown)
            verifier = ledger.Ed25519DetachedSigner.from_public_bytes(trusted.key_id, trusted.public_key_bytes())
            client = witness.WitnessClient(f"http://127.0.0.1:{server.server_address[1]}", connector,
                                           requester, verifier, loopback_development=True)
            witness.ProtectedStateStore.create(protected_path, signing_key, client)
        return client

    return load


def require(condition, marker):
    if not condition:
        raise AssertionError(marker)


def denied(expected, action):
    try:
        action()
    except (ProfileRefused, Rejected) as error:
        require(str(error) == expected, f"{expected}: {error}")
    else:
        raise AssertionError(expected)


def bridge_for(deps, work, app, load_key, witness, mode):
    return LedgerProfile(deps, work, read_grants=app.dispatch_grants, read_activation=app.activation,
                         read_authority=app.transport_authority, key_loader=load_key,
                         root_actor=ROOT, participants=ACTORS, runtime_mode=mode, state_witness=witness,
                         valid_from=VALID_FROM, valid_until=VALID_UNTIL, clock=FIXTURE_CLOCK,
                         activation_evidence="evidence://lineage/fixture-approval")


def binding(app, attempt):
    grants = app.dispatch_grants(attempt)
    grant = grants[-1]
    return {"root_id": grant["root_id"], "step_id": grant["step_id"], "grant_id": grant["id"],
            "attempt_id": attempt, "actor": grant["actor"]}


def round_trip(deps, work, resources, mode, reference):
    key_path = work / "trusted-site-key.bin"
    key_path.write_bytes(secrets.token_bytes(32))
    load_key = key_path.read_bytes
    witness = local_witness(work, resources) if mode == "working" else None
    with Lineage(work / "lineage.sqlite") as app:
        bridge = bridge_for(deps, work / "native", app, load_key, witness, mode)
        app.bind_return_reader(bridge.resolve_return, bridge.envelopes_held)
        root = app.root(ROOT, "complete root", b"root", ("A", "B"), 2)
        a = app.delegate(root, ROOT, "A", A, "independent A", b"a")
        b = app.delegate(root, ROOT, "B", B, "coordinate B", b"b", ("B1", "B2"), 1)
        b1 = app.delegate(b, B, "B1", B1, "leaf B1", b"b1")
        b2 = app.delegate(b, B, "B2", B2, "leaf B2", b"b2")
        ids = {step: app.dispatch(step, issuer, bridge.prover)
               for step, issuer in ((a, ROOT), (b, ROOT), (b1, B), (b2, B))}
        old = binding(app, ids[b2])
        a_binding = binding(app, ids[a])
        assignment = bridge.read(old, ASSIGN, B2)
        require(assignment["payload"]["recipient"] == B2
                and len(assignment["grant_chain"]) == 3
                and [item["id"] for item in assignment["grant_chain"]] == assignment["payload"]["grant_chain"],
                "GRANT_TREE_AND_REAL_RECIPIENT")
        if reference is not None:
            prepared, _ = bridge._phase(a_binding, ASSIGN)
            document = {"profile": bridge.engine.profile, "declaration": bridge.engine.declaration,
                        "grant": prepared["authority"], "intent": prepared["intent"],
                        "evidence": prepared["evidence"]}
            with reference.open("xb") as stream:
                stream.write(json.dumps(document, indent=2, ensure_ascii=False).encode("utf-8") + b"\n")
        denied("DETAIL_RECIPIENT_MISMATCH", lambda: bridge.read(old, ASSIGN, A))
        denied("RETURN_AUTHOR_MISMATCH", lambda: bridge.return_result(old, A, b"wrong"))
        signed = assignment["event"]["event_hash"]

        # A distinct effect happens in the common journal before the B2 return.
        a_proof = bridge.return_result(a_binding, A, b"a")
        a_artifact = app.save_result(ids[a], A, b"a", return_proof=a_proof)
        require(app.accept(ids[a], ROOT, a_artifact)["status"] == "ACCEPTED", "A_INDEPENDENT")
        rejected = bridge.return_result(old, B2, b"wrong")
        require(rejected["detail"]["event"]["event_index"] > assignment["event"]["event_index"]
                and rejected["detail"]["event"]["previous_event_hash"] != signed
                and rejected["dispatch_transition_id"] == assignment["receipt"]["receipt_hash"].lower(),
                "RETURN_MATCHES_ASSIGNMENT_AFTER_SIBLING_EVENTS")
        first_artifact = app.save_result(ids[b2], B2, b"wrong", return_proof=rejected)
        denied("RESULT_CRITERION_MISMATCH", lambda: app.accept(ids[b2], B, first_artifact))

        newer = app.retry(b2, B, bridge.prover, after_attempt=ids[b2], actor=REPLACEMENT)
        second = binding(app, newer)
        later = bridge.return_result(second, REPLACEMENT, b"b2")
        require(later["detail"]["transport"]["attempt_id"] != rejected["detail"]["transport"]["attempt_id"]
                and later["binding_sha256"] == digest(second), "TWO_DISTINCT_RETURN_ATTEMPTS")
        denied("RETURN_PROOF_MISMATCH",
               lambda: app.save_result(newer, REPLACEMENT, b"b2", return_proof=rejected))
        # The worker's response disappears. Reopen both view and index before accepting.
        with Lineage(work / "lineage.sqlite") as recovered_app:
            reopened = bridge_for(deps, work / "native", recovered_app, load_key, witness, mode)
            recovered_app.bind_return_reader(reopened.resolve_return, reopened.envelopes_held)
            recovered = recovered_app.recover_return(newer)
            require(recovered["status"] == "RESULT_STORED", "NATIVE_RETURN_RECOVERED")
            second_artifact = recovered["artifact_id"]
            require(recovered_app.accept(newer, B, second_artifact)["status"] == "ACCEPTED", "B2_ACCEPTED")
            require(recovered_app.accept(newer, B, second_artifact)["status"] == "ALREADY_ACCEPTED",
                    "B2_ALREADY_ACCEPTED")
        require(reopened.resolve_return(old) == rejected and reopened.resolve_return(second) == later
                and reopened.reconcile(second) == bridge.reconcile(second), "REOPEN_TWO_RETURNS")
        require(reopened.read(old, RETURN, B)["payload"]["recipient"] == B, "PARENT_SCOPED_RETURN")

        b1_binding = binding(app, ids[b1])
        b1_proof = bridge.return_result(b1_binding, B1, b"b1")
        artifact = app.save_result(ids[b1], B1, b"b1", return_proof=b1_proof)
        require(app.accept(ids[b1], B, artifact)["status"] == "ACCEPTED", "B1_ACCEPTED")
        b_binding = binding(app, ids[b])
        b_proof = bridge.return_result(b_binding, B, b"b")
        artifact = app.save_result(ids[b], B, b"b", return_proof=b_proof)
        require(app.accept(ids[b], ROOT, artifact)["status"] == "ACCEPTED", "B_CLOSED")

        wrong_key = secrets.token_bytes(32)
        try:
            bridge_for(deps, work / "native", app, lambda: wrong_key, witness, mode)
        except bridge.sdk.IntegrityViolation as error:
            expected = "PROTECTED_STATE_INTEGRITY" if mode == "working" else "STATE_MAC_FAILURE"
            require(error.code == expected, f"TRUST_CHANNEL_WRONG_KEY: {error}")
        else:
            raise AssertionError("TRUST_CHANNEL_WRONG_KEY")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--demonstration", action="store_true")
    parser.add_argument("--reference", type=Path)
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    mode = "demonstration" if args.demonstration else "working"
    with tempfile.TemporaryDirectory(prefix="native-profile-", dir=args.work) as work, ExitStack() as resources:
        round_trip(args.deps, Path(work), resources, mode, args.reference)
    print("ok NATIVE_GRANT_TREE_AND_SCOPED_ADDRESS")
    print("ok SHARED_JOURNAL_EXACT_RETURN")
    print("ok RETRY_AND_RESTART_BY_ATTEMPT")
    print("ok TRUST_SOURCE_CROSS_KEY_REFUSED")
    print("teeth: 4/4")


if __name__ == "__main__":
    main()
