"""Build reference-connection.json, the outgoing-wire connection of examples/wire_transfer.

The profile and the declaration are derived from profiles/banking/bank-profile.json and
examples/synthetic-connection-declaration.json, and neither of those files is changed. This profile has one effectful
action, the release of one approved outgoing wire, whose amount is a money_minor_units claim. The core anchor is the
engine's own, so one run of this script brings the file to a changed anchor. The two grants are equal except for
grant_id. The instruction, the intent and the evidence bundle are templates for one wire.

    python -B build_connection.py [--check]

--check rebuilds in memory and exits 1 when the file differs.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python"))
import nc25_universal_ledger as ledger  # noqa: E402

BANK = ROOT / "profiles" / "banking" / "bank-profile.json"
TARGET = HERE / "reference-connection.json"
CREATED = "2026-12-20T00:00:00Z"
UNTIL = "2027-12-20T00:00:00Z"
RECEIVED = "2026-12-21T10:00:00Z"
ACTION, EFFECT, RAIL = "WIRE_TRANSFER_RELEASE", "OUTGOING_WIRE_MUTATION", "simulated-payment-rail"
CONNECTOR, REQUESTER = "wire-transfer-gateway", "wire-transfer-requester"
EVIDENCE_TYPES = ["ACCOUNT_STATUS", "KYC_STATUS", "PAYMENT_INSTRUCTION", "SANCTIONS_STATUS"]
SCOPE = {"product": "outgoing-wire", "region": "GB", "currency": "GBP"}


def build_profile():
    profile = json.loads(BANK.read_text(encoding="utf-8"))
    fallback = {"action": profile["action_alphabet"][-1], "effect": profile["effect_classes"][-1],
                "evidence": profile["evidence_requirements"][-1]}
    profile.update(profile_id="wire.transfer.reference.v1", profile_version="1.0.0", created_at=CREATED,
                   core_anchor=dict(ledger.CORE_ANCHOR))
    profile["domain"] = {
        "domain_name": "Outgoing wire transfer reference profile",
        "description": "A reference mapping for releasing one approved outgoing wire to a payment rail. A real bank "
                       "must narrow and approve the declaration with its own identifiers, limits and evidence.",
    }
    profile["action_alphabet"] = [
        {"action_id": ACTION, "description": "Release one approved outgoing wire to the declared payment rail.",
         "effect_class_id": EFFECT, "structural_cost": 100, "required_resource_ids": ["money_minor_units"]},
        fallback["action"]]
    profile["effect_classes"] = [
        {"effect_class_id": EFFECT, "description": "An outgoing transfer the declared payment rail has released.",
         "mutates_external_state": True},
        fallback["effect"]]
    profile["resource_catalog"] = [r for r in profile["resource_catalog"] if r["resource_id"] == "money_minor_units"]
    profile["evidence_requirements"] = [
        {"requirement_id": "WIRE_TRANSFER_EVIDENCE", "applies_to_action_ids": [ACTION],
         "required_evidence_types": EVIDENCE_TYPES},
        dict(fallback["evidence"], requirement_id="WIRE_FALLBACK_EVIDENCE")]
    witness = profile["mapping_witness"] = {
        "witness_id": "wire-transfer-reference-witness-v1",
        "method": "The payment-post action of the banking reference profile is narrowed to one outgoing wire. Its "
                  "controls and its amount resource are kept, and the payment instruction joins the evidence.",
        "evidence_refs": [{"evidence_type": "REFERENCE_PROFILE_DESIGN", "ref": "profiles/banking/bank-profile.json",
                           "sha256": hashlib.sha256(BANK.read_bytes()).hexdigest().upper()}],
        "covered_action_ids": [ACTION, "NO_EFFECT_FALLBACK"],
        "covered_effect_class_ids": [EFFECT, "NO_EFFECT"],
    }
    witness["witness_hash"] = ledger.mapping_witness_hash(profile)
    return profile


def build_declaration(profile):
    declaration = json.loads((ROOT / "examples" / "synthetic-connection-declaration.json").read_text(encoding="utf-8"))
    declaration.update(declaration_id="wire.transfer.reference.connection", declaration_version="1.0.0",
                       created_at=CREATED, effective_from=CREATED, expires_at=UNTIL,
                       core_anchor=dict(ledger.CORE_ANCHOR), connector={"connector_id": CONNECTOR})
    declaration["profile_binding"].update(profile_id=profile["profile_id"], profile_version=profile["profile_version"])
    declaration["instance_scope"] = {
        "action_ids": [ACTION, "NO_EFFECT_FALLBACK"], "effect_class_ids": [EFFECT, "NO_EFFECT"],
        "target_system_ids": [RAIL, "local-fallback"],
        "action_target_bindings": {ACTION: [RAIL], "NO_EFFECT_FALLBACK": ["local-fallback"]},
        "scope_constraints": {key: [value] for key, value in SCOPE.items()}}
    declaration["resource_limits"] = [
        r for r in declaration["resource_limits"] if r["resource_id"] == "money_minor_units"]
    declaration["governance"].update(approval_owner_id="wire-transfer-approval-owner",
                                     authority_issuer_id="wire-transfer-authority-issuer",
                                     revision_authority_ids=["wire-transfer-revision-board"])
    witness = profile["mapping_witness"]
    declaration["mapping_witness_binding"] = {k: witness[k] for k in ("witness_id", "witness_hash")}
    return declaration


def build():
    profile = build_profile()
    declaration = build_declaration(profile)
    grant = {"message_type": "authority_grant", "grant_id": "wire-grant-G1", "subject_id": REQUESTER,
             "connector_id": CONNECTOR, "binding": {}, "permitted_action_ids": [ACTION],
             "target_system_ids": [RAIL], "valid_from": CREATED, "valid_until": "2027-12-01T00:00:00Z",
             "issued_by": declaration["governance"]["authority_issuer_id"],
             "approval_evidence_ref": "evidence://synthetic/wire-transfer/grant"}
    instruction = {"instruction_id": "E2E-WIRE-T1", "account": "DEBTOR-ACCOUNT-1", "account_version": 1,
                   "amount_minor": 12500, "currency": SCOPE["currency"], "beneficiary": "SYNTHETIC-BENEFICIARY-1"}
    intent = {"message_type": "intent", "intent_id": "wire-intent-T1", "idempotency_key": "wire-key-T1",
              "connector_id": CONNECTOR, "requester_id": REQUESTER, "authority_grant_id": "wire-grant-G1",
              "binding": {}, "action_id": ACTION, "target_system_id": RAIL, "scope": SCOPE,
              "resource_claims": {"money_minor_units": instruction["amount_minor"]}, "received_at": RECEIVED,
              "payload_hash": ledger.sha256_hex(instruction),
              "history_summary_hash": ledger.sha256_hex({"released_wires": []}),
              "state_anchor_hash": ledger.sha256_hex(
                  {key: instruction[key] for key in ("account", "account_version")}),
              "prerequisite_results": {key: True for key in profile["controls"]["required_prerequisite_ids"]},
              "hard_block_flags": {key: False for key in profile["controls"]["hard_block_flag_ids"]},
              "manual_review_flags": {key: False for key in profile["controls"]["manual_review_flag_ids"]},
              "ambiguity_flags": []}
    items = [{"evidence_type": kind, "ref": "evidence://synthetic/wire-transfer/" + kind.lower().replace("_", "-"),
              "sha256": intent["payload_hash"] if kind == "PAYMENT_INSTRUCTION"
              else ledger.sha256_hex({"evidence_type": kind, "synthetic": True}), "status": "VALID"}
             for kind in EVIDENCE_TYPES]
    evidence = {"message_type": "evidence_bundle", "intent_id": intent["intent_id"], "collected_at": RECEIVED,
                "items": items}
    profile, declaration, grant, intent = ledger.bind_fixture(profile, declaration, grant, intent)
    ledger.validate_profile(profile)
    ledger.validate_declaration(declaration, profile)
    second = dict(copy.deepcopy(grant), grant_id="wire-grant-G2")
    bundle = {"profile": profile, "declaration": declaration, "grants": [grant, second],
              "instruction": instruction, "intent": intent, "evidence": evidence}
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
