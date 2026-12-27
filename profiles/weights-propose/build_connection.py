"""Build reference-connection.json: the task-handoff connection with a model proposal required for every handoff.

The profile, declaration and grant are derived from profiles/task-handoff/reference-connection.json. The only
material change is MODEL_PROPOSAL among the required evidence of TASK_DELEGATE, RESULT_RETURN and TASK_ESCALATE;
identifiers, the witness and the dates are this profile's own. The intent and evidence bundle shipped beside them
are the first handoff of a short run of the G0-s1 model, exported for schema checks.

    python -B build_connection.py [--check]

--check rebuilds in memory and exits 1 when the file differs.
"""
import argparse
import copy
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE), str(ROOT / "sdk" / "python")]
import nc25_universal_ledger as ledger  # noqa: E402

BASE = ROOT / "profiles" / "task-handoff" / "reference-connection.json"
TARGET = HERE / "reference-connection.json"
# This is the SHA-256 of PAPER.md in the release of the work, which the witness below names.
PAPER_SHA256 = "0AC1BE465ED5D445EEDD97C02F62D44F784AFC194C9CD72BFC93F363F2C90C4C"
CREATED = "2026-12-19T00:00:00Z"
UNTIL = "2027-12-01T00:00:00Z"
SAMPLE_TIME = datetime(2026, 12, 20, 12, tzinfo=timezone.utc)


def connection():
    base = json.loads(BASE.read_text(encoding="utf-8"))
    profile, declaration, grant = (copy.deepcopy(base[k]) for k in ("profile", "declaration", "grant"))
    profile.update(profile_id="weights.propose.reference.v1", profile_version="1.1.0", created_at=CREATED)
    profile["domain"] = {
        "domain_name": "Weights-propose task handoff profile",
        "description": "Delegation, return and escalation chosen by a trained proposer from the Ledger's menu; "
                       "every handoff carries the proposal record as evidence and is decided by the Ledger.",
    }
    for requirement in profile["evidence_requirements"]:
        if requirement["applies_to_action_ids"] != ["NO_EFFECT_FALLBACK"]:
            requirement["required_evidence_types"] = requirement["required_evidence_types"] + ["MODEL_PROPOSAL"]
    witness = profile["mapping_witness"]
    witness.update(
        witness_id="weights-propose-witness-v1",
        method="The orchestrator builds the menu of (action, recipient) pairs from the declaration, the grant and its "
               "task registry; a trained proposer chooses one item; the evidence resolver checks the proposal record "
               "against the pinned weights and its own menu; the task-handoff controls decide the handoff.",
        evidence_refs=[{"evidence_type": "WEIGHTS_PROPOSE_PAPER", "ref": "evidence://weights-propose/PAPER.md",
                        "sha256": PAPER_SHA256}],
    )
    witness["witness_hash"] = ledger.mapping_witness_hash(profile)
    declaration.update(declaration_id="weights.propose.reference.connection", declaration_version="1.1.0",
                       created_at=CREATED, effective_from=CREATED, expires_at=UNTIL)
    declaration["profile_binding"].update(profile_id=profile["profile_id"], profile_version=profile["profile_version"])
    declaration["connector"] = {"connector_id": "weights-propose-orchestrator"}
    declaration["governance"].update(approval_owner_id="weights-propose-approval-owner",
                                     authority_issuer_id="weights-propose-authority-issuer",
                                     revision_authority_ids=["weights-propose-revision-board"])
    declaration["mapping_witness_binding"] = {"witness_id": witness["witness_id"],
                                              "witness_hash": witness["witness_hash"]}
    grant.update(grant_id="weights-propose-grant-001", subject_id="weights-propose-orchestrator-workload",
                 connector_id="weights-propose-orchestrator", valid_from=CREATED, valid_until=UNTIL,
                 issued_by="weights-propose-authority-issuer",
                 approval_evidence_ref="evidence://synthetic/weights-propose/grant")
    profile, declaration, grant, _ = ledger.bind_fixture(profile, declaration, grant, {"binding": {}})
    ledger.validate_profile(profile)
    return profile, declaration, grant


def sample(path):
    """The intent and evidence bundle of the first Ledger handoff the G0-s1 model proposes on a sample task."""
    import weights_propose as W

    class Recording(W.ModelHandoff):
        CONNECTION = path
        seen = []

        def resolve_evidence(self, intent, evidence, now):
            Recording.seen.append((copy.deepcopy(intent), copy.deepcopy(evidence)))
            return super().resolve_evidence(intent, evidence, now)

    proposer = W.ModelProposer()
    with TemporaryDirectory() as scratch:
        flow = Recording(Path(scratch) / "flow", ledger.FixedClock(SAMPLE_TIME))
        flow.open_task({"kind": "task_opening", "schema": 1, "task_id": "sample-task", "horizon": 8,
                        "issued_at": "2026-12-20T11:00:00Z", "expires_at": "2026-12-20T13:00:00Z",
                        "body": "Index the sample parts."})
        view = {"part": "mech", "goal": "index", "parts_left": 2, "last": "opened"}
        for _ in range(4):
            out = flow.decide("sample-task", view, proposer)
            if Recording.seen:
                break
            view = dict(view, last="worked")
        if not Recording.seen or out.get("result") != "COMMITTED":
            raise SystemExit("SAMPLE_NO_COMMITTED_HANDOFF %s" % out)
    return Recording.seen[0]


def build():
    profile, declaration, grant = connection()
    with TemporaryDirectory() as scratch:
        path = Path(scratch) / "connection.json"
        path.write_bytes(json.dumps({"profile": profile, "declaration": declaration, "grant": grant}).encode("utf-8"))
        intent, evidence = sample(path)
    bundle = {"profile": profile, "declaration": declaration, "grant": grant, "intent": intent, "evidence": evidence}
    return (json.dumps(bundle, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    data = build()
    if args.check:
        if not TARGET.is_file() or TARGET.read_bytes() != data:
            raise SystemExit("REFERENCE_CONNECTION_STALE")
        print("REFERENCE_CONNECTION=current")
        return
    TARGET.write_bytes(data)
    print("REFERENCE_CONNECTION=written %d bytes" % len(data))


if __name__ == "__main__":
    main()
