from __future__ import annotations

from contextlib import closing

import base64
import copy
import hashlib
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python"))

from nc25_universal_ledger import (  # noqa: E402
    CORE_ANCHOR,
    EARLIER_CORE_ANCHORS,
    ROLE_ARCHITECT,
    ROLE_EXECUTOR,
    ROLE_GOVERNANCE,
    ROLE_OPERATOR,
    AppendOnlyLedger,
    ContractViolation,
    DeclarationLineage,
    Ed25519DetachedSigner,
    FixedClock,
    HmacDetachedSigner,
    IntegrityViolation,
    SQLiteStateStore,
    UniversalConnectionLedger,
    bind_fixture,
    build_observer_export,
    canonical_json,
    columns_detail,
    load_json,
    mapping_witness_hash,
    parse_utc,
    refuse_unreadable_database,
    sha256_hex,
    submitted_request_hash,
    utc_text,
    validate_declaration,
    validate_profile,
)
from test_universal_connection import CallsBack  # noqa: E402


class SemanticContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.profile = load_json(
            ROOT / "profiles" / "banking" / "bank-profile.json"
        )
        self.declaration = load_json(
            ROOT / "examples" / "synthetic-connection-declaration.json"
        )
        self.grant = load_json(
            ROOT / "examples" / "synthetic-authority-grant.json"
        )
        self.intent = load_json(
            ROOT / "examples" / "synthetic-intent-allow.json"
        )
        self.evidence = load_json(
            ROOT / "examples" / "synthetic-evidence-bundle.json"
        )

    def test_duplicate_action_is_rejected(self) -> None:
        changed = copy.deepcopy(self.profile)
        changed["action_alphabet"].append(
            copy.deepcopy(changed["action_alphabet"][0])
        )
        with self.assertRaisesRegex(ContractViolation, "^DUPLICATE_ACTION_ID(:|$)"):
            validate_profile(changed)

    def test_unknown_effect_mapping_is_rejected(self) -> None:
        changed = copy.deepcopy(self.profile)
        changed["action_alphabet"][0]["effect_class_id"] = "UNKNOWN_EFFECT"
        with self.assertRaisesRegex(ContractViolation, "^UNKNOWN_EFFECT_CLASS(:|$)"):
            validate_profile(changed)

    def test_fallback_must_be_zero_effect(self) -> None:
        changed = copy.deepcopy(self.profile)
        for effect in changed["effect_classes"]:
            if effect["effect_class_id"] == "NO_EFFECT":
                effect["mutates_external_state"] = True
        with self.assertRaisesRegex(
            ContractViolation,
            "^SAFE_FALLBACK_NOT_ZERO_EFFECT(:|$)",
        ):
            validate_profile(changed)

    def test_witness_hash_is_verified(self) -> None:
        changed = copy.deepcopy(self.profile)
        changed["mapping_witness"]["method"] += " Tampered."
        with self.assertRaisesRegex(IntegrityViolation, "^WITNESS_HASH_MISMATCH(:|$)"):
            validate_profile(changed)

    def test_witness_is_bound_to_its_profile(self) -> None:
        # Transfer by similarity in its most literal form: a profile for another
        # domain that reuses the action and effect identifiers and carries the
        # banking witness unchanged. Before 01.09.04 the witness hash covered the
        # witness alone and this profile validated.
        for field, value in (
            ("profile_id", "insurance.claims.v1"),
            ("domain", {**self.profile["domain"], "domain_name": "Insurance claims payout"}),
        ):
            with self.subTest(field=field):
                changed = copy.deepcopy(self.profile)
                changed[field] = value
                with self.assertRaisesRegex(IntegrityViolation, "^WITNESS_HASH_MISMATCH(:|$)"):
                    validate_profile(changed)

    def test_effectful_action_cannot_be_free(self) -> None:
        changed = copy.deepcopy(self.profile)
        for action in changed["action_alphabet"]:
            if action["action_id"] == "BANK_PAYMENT_POST":
                action["structural_cost"] = 0
        with self.assertRaisesRegex(
            ContractViolation, "^EFFECTFUL_ACTION_ZERO_COST(:|$)"
        ):
            validate_profile(changed)

    def test_lineage_registry_configuration_is_refused_by_name(self) -> None:
        for code, call in (
            ("LINEAGE_KEY_REQUIRED", lambda: DeclarationLineage(b"")),
            ("LINEAGE_KEY_REQUIRED", lambda: DeclarationLineage("text-key")),
            ("LINEAGE_PATH", lambda: DeclarationLineage(b"k", ":memory:")),
            ("LINEAGE_PATH", lambda: DeclarationLineage(b"k", True)),
        ):
            with self.subTest(code=code):
                with self.assertRaises(ContractViolation) as caught:
                    call()
                self.assertEqual(caught.exception.code, code)

    def test_lineage_registry_persists_and_refuses_altered_records(self) -> None:
        genesis_hash = "A" * 64
        with tempfile.TemporaryDirectory(prefix="nc25-lineage-") as folder:
            path = Path(folder) / "lineage.sqlite"
            first = DeclarationLineage(b"synthetic-lineage-key", path)
            self.assertEqual(first.admit("synthetic-connector", genesis_hash, 0, 2, None, 500), 500)
            self.assertEqual(first.close("synthetic-connector", genesis_hash, "B" * 64, 300), 300)
            reopened = DeclarationLineage(b"synthetic-lineage-key", path)
            record = reopened.record("synthetic-connector")
            self.assertEqual(
                (record["state"], record["successor_declaration_hash"], record["carried_capacity"]),
                ("CLOSED", "B" * 64, 300),
            )
            self.assertEqual(reopened.admit("synthetic-connector", "B" * 64, 1, 2, genesis_hash, 900), 300)
            with closing(sqlite3.connect(path)) as connection:
                connection.execute(
                    "UPDATE declaration_lineage SET record_json = replace(record_json, '300', '900')"
                )
                connection.commit()
            with self.assertRaises(IntegrityViolation) as caught:
                reopened.record("synthetic-connector")
            self.assertEqual(caught.exception.code, "LINEAGE_MAC_FAILURE")
            text, mac = reopened._seal({"connector_id": "synthetic-connector", "state": "OPEN"})
            with closing(sqlite3.connect(path)) as connection:
                connection.execute(
                    "UPDATE declaration_lineage SET record_json = ?, record_mac = ?", (text, mac)
                )
                connection.commit()
            with self.assertRaises(IntegrityViolation) as caught:
                reopened.record("synthetic-connector")
            self.assertEqual(caught.exception.code, "LINEAGE_SHAPE")

    def test_a_file_that_is_not_the_registry_is_refused_by_name(self) -> None:
        def text(path):
            path.write_bytes(b"not a database at all, but long enough to be read as a header" * 40)

        def another_table(path):
            with closing(sqlite3.connect(path)) as connection:
                connection.execute("CREATE TABLE declaration_lineage (connector_id TEXT PRIMARY KEY, other TEXT)")

        def a_broken_page(path):
            DeclarationLineage(b"synthetic-lineage-key", path).admit("synthetic-connector", "A" * 64, 0, 2, None, 5)
            with closing(sqlite3.connect(path)) as connection:
                size, page = (
                    connection.execute(f"PRAGMA {name}").fetchone()[0] for name in ("page_size", "page_count"))
            data = bytearray(path.read_bytes())
            data[(page - 1) * size:] = b"\xff" * size
            path.write_bytes(data)

        def bytes_that_are_no_text(path):
            DeclarationLineage(b"synthetic-lineage-key", path).admit("synthetic-connector", "A" * 64, 0, 2, None, 5)
            with closing(sqlite3.connect(path)) as connection, connection:
                connection.execute("UPDATE declaration_lineage SET record_json = CAST(x'ff' AS TEXT)")

        for label, make, code, detail in (
            ("a text", text, "LINEAGE_SHAPE", "not a database"),
            ("another table of the name", another_table, "LINEAGE_SHAPE", "unreadable: SQLITE_ERROR"),
            ("a broken page", a_broken_page, "LINEAGE_SHAPE", "malformed database"),
            ("bytes that are no text", bytes_that_are_no_text, "LINEAGE_MAC_FAILURE", "synthetic-connector"),
        ):
            with self.subTest(file=label), tempfile.TemporaryDirectory(prefix="nc25-lineage-") as folder:
                path = Path(folder) / "lineage.sqlite"
                make(path)
                with self.assertRaises(IntegrityViolation) as caught:
                    DeclarationLineage(b"synthetic-lineage-key", path).record("synthetic-connector")
                self.assertEqual((caught.exception.code, caught.exception.detail), (code, detail))

    def test_the_registry_waits_for_its_lock_as_the_state_store_does(self) -> None:
        real, waits = sqlite3.connect, []

        def connect(*args, **options):
            waits.append(options.get("timeout"))
            return real(*args, **{**options, "timeout": 0})

        with tempfile.TemporaryDirectory(prefix="nc25-lineage-") as folder:
            path = Path(folder) / "lineage.sqlite"
            with patch("nc25_universal_ledger.sqlite3.connect", side_effect=connect):
                registry = DeclarationLineage(b"synthetic-lineage-key", path)
                registry.admit("synthetic-connector", "A" * 64, 0, 2, None, 5)
                with closing(real(path, isolation_level=None)) as other:
                    other.execute("BEGIN IMMEDIATE")
                    # A lock that outlasts the wait says nothing about the file and keeps the driver's type.
                    with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                        registry.close("synthetic-connector", "A" * 64, "B" * 64, 5)
                self.assertEqual(registry.record("synthetic-connector")["state"], "OPEN")
            self.assertEqual(set(waits), {30})

    def test_a_carried_usage_whose_sum_the_chain_cannot_write_is_refused_before_the_record(self) -> None:
        # Each amount can be printed and their sum cannot. The event of the close names the sum, so a
        # close recorded first would leave a closed head whose event is refused every time.
        amount = 9 * 10 ** (sys.get_int_max_str_digits() - 1)
        usage = {"money_minor_units": [
            {"at": "2026-08-01T10:00:00Z", "amount": amount}, {"at": "2026-08-01T10:00:02Z", "amount": amount}]}
        registry = DeclarationLineage(b"synthetic-lineage-key")
        registry.admit("synthetic-connector", "A" * 64, 0, 2, None, 5)
        before = registry.record("synthetic-connector")
        with self.assertRaises(ContractViolation) as caught:
            registry.close_with_carry("synthetic-connector", "A" * 64, "B" * 64, 5, 0, usage)
        self.assertEqual(caught.exception.code, "CANONICAL_JSON_INVALID")
        self.assertEqual(registry.record("synthetic-connector"), before)
        usage["money_minor_units"].pop()
        self.assertEqual(
            registry.close_with_carry("synthetic-connector", "A" * 64, "B" * 64, 5, 0, usage)["carried_usage"], usage)

    def test_witness_must_cover_every_action(self) -> None:
        changed = copy.deepcopy(self.profile)
        changed["mapping_witness"]["covered_action_ids"].pop()
        with self.assertRaisesRegex(
            ContractViolation,
            "^WITNESS_ACTION_COVERAGE(:|$)",
        ):
            validate_profile(changed)

    def test_failure_posture_cannot_allow(self) -> None:
        changed = copy.deepcopy(self.profile)
        changed["failure_posture"]["ambiguity"] = "ALLOW"
        with self.assertRaisesRegex(
            ContractViolation,
            "^FIXED_FAILURE_POSTURE(:|$)",
        ):
            validate_profile(changed)

    def test_registry_must_remain_hash_only(self) -> None:
        changed = copy.deepcopy(self.profile)
        changed["registry_policy"]["mode"] = "FULL_EVIDENCE"
        with self.assertRaisesRegex(
            ContractViolation,
            "^REGISTRY_NOT_HASH_ONLY(:|$)",
        ):
            validate_profile(changed)

    def test_declaration_cannot_expand_profile_actions(self) -> None:
        changed = copy.deepcopy(self.declaration)
        changed["instance_scope"]["action_ids"].append("UNDECLARED_ACTION")
        with self.assertRaisesRegex(ContractViolation, "^SCOPE_UNKNOWN_ACTION(:|$)"):
            validate_declaration(changed, self.profile)

    def test_target_cannot_be_off_limits(self) -> None:
        changed = copy.deepcopy(self.declaration)
        changed["interfaces"]["off_limits_system_ids"].append(
            "bank-sandbox-ledger"
        )
        with self.assertRaisesRegex(
            ContractViolation,
            "^TARGET_OFF_LIMITS_OVERLAP(:|$)",
        ):
            validate_declaration(changed, self.profile)

    def test_resource_limits_cover_selected_actions(self) -> None:
        changed = copy.deepcopy(self.declaration)
        changed["resource_limits"] = [
            item
            for item in changed["resource_limits"]
            if item["resource_id"] != "money_minor_units"
        ]
        with self.assertRaisesRegex(
            ContractViolation,
            "^RESOURCE_LIMIT_COVERAGE(:|$)",
        ):
            validate_declaration(changed, self.profile)

    def test_profile_hash_binding_is_verified(self) -> None:
        changed = copy.deepcopy(self.declaration)
        changed["profile_binding"]["profile_hash"] = "0" * 64
        with self.assertRaisesRegex(IntegrityViolation, "^PROFILE_HASH_MISMATCH(:|$)"):
            validate_declaration(changed, self.profile)

    def test_removed_interface_service_id_is_refused(self) -> None:
        changed = copy.deepcopy(self.declaration)
        changed["interfaces"]["executor_service_id"] = "synthetic-executor"
        with self.assertRaisesRegex(ContractViolation, "^INTERFACES(:|$)"):
            validate_declaration(changed, self.profile)

    def test_operator_cannot_submit_gate_data(self) -> None:
        profile, declaration, grant, intent = bind_fixture(
            self.profile,
            self.declaration,
            self.grant,
            self.intent,
        )
        engine = UniversalConnectionLedger(
            profile,
            declaration,
            signing_key=b"synthetic-reference-signing-key",
            clock=FixedClock(
                datetime(2026, 8, 1, 10, 0, tzinfo=timezone.utc)
            ),
            runtime_mode="demonstration")
        engine.activate(
            "synthetic-approval-owner",
            "evidence://synthetic/declaration-activation",
            actor_scope="nc25.governance",
        )
        engine.issue_grant(grant, actor_scope="nc25.governance")
        intent["scope"]["gate_margin"] = "0.01"
        with self.assertRaisesRegex(
            ContractViolation,
            "^OPERATOR_GATE_DATA_FORBIDDEN(:|$)",
        ):
            engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")

    def test_core_anchor_mirrors_are_synchronized(self) -> None:
        manifest = load_json(ROOT / "SOURCE-MANIFEST.json")
        manifest_core = next(
            item
            for item in manifest["inputs"]
            if item["role"] == "immutable_nc25_core"
        )
        expected = dict(CORE_ANCHOR)
        self.assertEqual(
            {key: manifest_core[key] for key in expected},
            expected,
        )

        for schema_name in (
            "profile.schema.json",
            "connection-declaration.schema.json",
        ):
            schema = load_json(ROOT / "core" / "schemas" / schema_name)
            properties = schema["$defs"]["core_anchor"]["properties"]
            self.assertEqual(
                {key: properties[key]["const"] for key in expected},
                expected,
            )

        registry = load_json(
            ROOT / "core" / "schemas" / "registry-record.schema.json"
        )
        registry_properties = registry["properties"]["core_anchor"]["properties"]
        registry_expected = {
            key: expected[key] for key in ("core_version", "sha256")
        }
        self.assertEqual(
            {key: registry_properties[key].get("const") for key in registry_expected},
            registry_expected,
        )
        # A registry record names the DOI its declaration names. That is the current one, or the
        # one of an earlier release in a state that release activated.
        self.assertEqual(
            registry_properties["doi"].get("enum"),
            [anchor["doi"] for anchor in (CORE_ANCHOR, *EARLIER_CORE_ANCHORS)],
            "REGISTRY_SCHEMA_LISTS_EVERY_DOI_A_STATE_MAY_NAME",
        )
        for anchor in EARLIER_CORE_ANCHORS:
            self.assertEqual(
                {**anchor, "doi": expected["doi"]}, expected, "EARLIER_ANCHOR_NAMES_THE_SAME_FILE"
            )

        crosswalk = load_json(ROOT / "core" / "nc25-core-crosswalk.json")
        self.assertEqual(crosswalk["source_file"], expected["file_name"])
        self.assertEqual(crosswalk["source_sha256"], expected["sha256"])

    def test_every_profile_is_named_where_the_package_lists_its_profiles(self) -> None:
        folders = sorted({path.parent.name for path in (ROOT / "profiles").glob("*/*.json")})
        self.assertIn("banking", folders)
        provenance = load_json(ROOT / "SOURCE-MANIFEST.json")["profile_provenance"].lower()
        builder = "tools/build_universal_specification.py"
        for listed_in, text, entry in (
            ("SOURCE-MANIFEST.json", provenance, "{}"),
            ("README.md", (ROOT / "README.md").read_text(encoding="utf-8"), "profiles/{}/"),
            (builder, (ROOT / builder).read_text(encoding="utf-8"), "profiles/{}/"),
        ):
            with self.subTest(listed_in=listed_in):
                missing = [folder for folder in folders if entry.format(folder) not in text]
                self.assertEqual(missing, [], f"PROFILE_NOT_NAMED[{listed_in}]")

    def test_control_maps_must_be_complete(self) -> None:
        profile, declaration, grant, intent = bind_fixture(
            self.profile,
            self.declaration,
            self.grant,
            self.intent,
        )
        engine = UniversalConnectionLedger(
            profile,
            declaration,
            signing_key=b"synthetic-reference-signing-key",
            clock=FixedClock(
                datetime(2026, 8, 1, 10, 0, tzinfo=timezone.utc)
            ),
            runtime_mode="demonstration")
        engine.activate(
            "synthetic-approval-owner",
            "evidence://synthetic/declaration-activation",
            actor_scope="nc25.governance",
        )
        engine.issue_grant(grant, actor_scope="nc25.governance")
        intent["prerequisite_results"].pop("KYC_VERIFIED")
        with self.assertRaisesRegex(
            ContractViolation,
            "^PREREQUISITE_RESULTS(:|$)",
        ):
            engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")


    # ---- the documents a caller hands in ----

    def _refusal(self, call, *args, **options):
        """The code a call is refused with, or None when it is accepted. Any other error leaves as it is."""
        try:
            call(*args, **options)
        except ContractViolation as refused:
            return refused.code
        return None

    def _changed(self, document, path, value):
        """A copy of the document with the member at this path replaced."""
        changed = copy.deepcopy(document)
        *parents, last = path
        member = changed
        for step in parents:
            member = member[step]
        member[last] = value
        return changed

    def _check_closed_objects(self, document, members, validate):
        """Each named member is an object with exactly its fields, and any other form gets the code of the member."""
        for path, code in members:
            member = document
            for step in path:
                member = member[step]
            forms = {
                "a list of its field names": list(member),
                "text": "synthetic",
                "a number": 5,
                "null": None,
                "one field more": {**member, "synthetic_extra": "synthetic"},
                "a field name that is no text": {**member, 5: "synthetic"},
            }
            for name in member:
                forms[f"no {name}"] = {key: value for key, value in member.items() if key != name}
            for form, value in forms.items():
                with self.subTest(member=path, form=form):
                    changed = self._changed(document, path, value) if path else value
                    self.assertEqual(self._refusal(validate, changed), code)

    def _check_values(self, document, rows, validate):
        for path, value, code in rows:
            with self.subTest(member=path, value=value):
                self.assertEqual(self._refusal(validate, self._changed(document, path, value)), code)

    def test_every_object_of_a_profile_has_exactly_its_fields(self) -> None:
        self.assertIsNone(self._refusal(validate_profile, self.profile))
        self._check_closed_objects(
            self.profile,
            (
                ((), "PROFILE_FIELDS"),
                (("core_anchor",), "CORE_ANCHOR_MISMATCH"),
                (("domain",), "PROFILE_DOMAIN"),
                (("effect_classes", 1), "PROFILE_EFFECT"),
                (("resource_catalog", 1), "PROFILE_RESOURCE"),
                (("action_alphabet", 1), "PROFILE_ACTION"),
                (("controls",), "PROFILE_CONTROLS"),
                (("evidence_requirements", 1), "EVIDENCE_REQUIREMENT"),
                (("mapping_witness",), "MAPPING_WITNESS"),
                (("mapping_witness", "evidence_refs", 0), "WITNESS_EVIDENCE"),
                (("roles",), "PROFILE_ROLES"),
                (("failure_posture",), "FAILURE_POSTURE"),
                (("change_control",), "CHANGE_CONTROL"),
                (("registry_policy",), "REGISTRY_POLICY"),
            ),
            validate_profile,
        )

    def test_a_profile_value_of_another_form_is_refused_by_its_own_code(self) -> None:
        # An object in the place of a list has names to walk over, so its form is asked before its members.
        def as_object(names):
            return dict.fromkeys(names, True)

        profile = self.profile
        reference = ("mapping_witness", "evidence_refs", 0)
        self._check_values(
            profile,
            (
                (("effect_classes",), {"NO_EFFECT": profile["effect_classes"][0]}, "PROFILE_EFFECTS"),
                (("effect_classes",), [], "PROFILE_EFFECTS"),
                (("effect_classes", 0, "description"), 5, "PROFILE_EFFECT_DESCRIPTION"),
                (("effect_classes", 0, "description"), "", "PROFILE_EFFECT_DESCRIPTION"),
                (("resource_catalog", 0, "unit"), 5, "RESOURCE_UNIT"),
                (("resource_catalog", 0, "unit"), "", "RESOURCE_UNIT"),
                (("action_alphabet",), {"NO_EFFECT_FALLBACK": profile["action_alphabet"][2]}, "PROFILE_ACTIONS"),
                (("action_alphabet",), [], "PROFILE_ACTIONS"),
                (("action_alphabet", 0, "description"), 5, "ACTION_DESCRIPTION"),
                (("action_alphabet", 0, "description"), "", "ACTION_DESCRIPTION"),
                (("evidence_requirements",), {"R": profile["evidence_requirements"][0]}, "EVIDENCE_REQUIREMENTS"),
                (("evidence_requirements",), [], "EVIDENCE_REQUIREMENTS"),
                (("mapping_witness", "method"), 5, "WITNESS_METHOD"),
                (("mapping_witness", "method"), ["synthetic"] * 20, "WITNESS_METHOD"),
                (("mapping_witness", "method"), "By hand.", "WITNESS_METHOD"),
                (("mapping_witness", "evidence_refs"), {"R": "synthetic"}, "WITNESS_EVIDENCE"),
                (("mapping_witness", "evidence_refs"), 5, "WITNESS_EVIDENCE"),
                (("mapping_witness", "evidence_refs"), [], "WITNESS_EVIDENCE"),
                ((*reference, "evidence_type"), "not an identifier", "WITNESS_EVIDENCE"),
                ((*reference, "sha256"), "A" * 63, "WITNESS_EVIDENCE"),
                (
                    ("roles", "forbidden_operator_fields"),
                    as_object(profile["roles"]["forbidden_operator_fields"]),
                    "FORBIDDEN_OPERATOR_FIELDS",
                ),
                (("roles", "forbidden_operator_fields"), [], "FORBIDDEN_OPERATOR_FIELDS"),
                (
                    ("roles", "forbidden_operator_fields"),
                    [*profile["roles"]["forbidden_operator_fields"], 5],
                    "FORBIDDEN_OPERATOR_FIELDS",
                ),
                (("change_control", "material_fields_require_new_version"), False, "LIVE_GATE_OVERRIDE"),
                (
                    ("registry_policy", "forbidden_fields"),
                    as_object(profile["registry_policy"]["forbidden_fields"]),
                    "REGISTRY_FORBIDDEN_COVERAGE",
                ),
            ),
            validate_profile,
        )

    def test_a_fallback_that_costs_or_claims_anything_is_refused(self) -> None:
        self.assertEqual(self.profile["action_alphabet"][2]["action_id"], "NO_EFFECT_FALLBACK")
        self._check_values(
            self.profile,
            (
                (("action_alphabet", 2, "structural_cost"), 1, "SAFE_FALLBACK_NOT_ZERO_EFFECT"),
                (("action_alphabet", 2, "required_resource_ids"), ["query_units"], "SAFE_FALLBACK_NOT_ZERO_EFFECT"),
            ),
            validate_profile,
        )

    def test_an_action_without_an_external_effect_neither_fills_nor_draws_the_escrow(self) -> None:
        self.assertEqual(self.profile["action_alphabet"][1]["action_id"], "BANK_PAYMENT_STATUS_READ")
        self._check_values(
            self.profile,
            (
                (("action_alphabet", 1, "structural_escrow"), 10, "ESCROW_ACTION_NOT_EFFECTFUL"),
                (("action_alphabet", 1, "draws_on_escrow"), True, "ESCROW_ACTION_NOT_EFFECTFUL"),
            ),
            validate_profile,
        )
        # The same pair of actions is accepted when both have an external effect.
        paired = self._changed(self.profile, ("action_alphabet", 0, "structural_escrow"), 10)
        paired["action_alphabet"][1].update(effect_class_id="BANK_LEDGER_MUTATION", draws_on_escrow=True)
        self.assertIsNone(self._refusal(validate_profile, paired))

    def test_every_object_of_a_declaration_has_exactly_its_fields(self) -> None:
        def validate(declaration):
            validate_declaration(declaration, self.profile)

        self.assertIsNone(self._refusal(validate, self.declaration))
        self._check_closed_objects(
            self.declaration,
            (
                ((), "DECLARATION_FIELDS"),
                (("core_anchor",), "CORE_ANCHOR_MISMATCH"),
                (("profile_binding",), "PROFILE_BINDING"),
                (("connector",), "CONNECTOR"),
                (("instance_scope",), "INSTANCE_SCOPE"),
                (("structural_budget",), "STRUCTURAL_BUDGET"),
                (("revision",), "DECLARATION_REVISION"),
                (("resource_limits", 1), "RESOURCE_LIMIT"),
                (("governance",), "GOVERNANCE"),
                (("interfaces",), "INTERFACES"),
                (("mapping_witness_binding",), "WITNESS_BINDING"),
            ),
            validate,
        )

    def test_a_declaration_value_of_another_form_is_refused_by_its_own_code(self) -> None:
        region = ("instance_scope", "scope_constraints", "region")
        limit = ("resource_limits", 0)
        window = self.declaration["resource_limits"][0]["max_committed_per_window"]
        successor = {"revision_index": 1, "revision_budget": 3}
        self._check_values(
            self.declaration,
            (
                (region, "GB", "SCOPE_CONSTRAINT_VALUES"),
                (region, {"GB": True}, "SCOPE_CONSTRAINT_VALUES"),
                (region, [], "SCOPE_CONSTRAINT_VALUES"),
                (region, ["GB", 5], "SCOPE_CONSTRAINT_VALUES"),
                (region, ["GB", ""], "SCOPE_CONSTRAINT_VALUES"),
                (("revision",), {**successor, "predecessor_declaration_hash": None}, "REVISION_PREDECESSOR"),
                (("revision",), {**successor, "predecessor_declaration_hash": "A" * 63}, "REVISION_PREDECESSOR"),
                ((*limit, "resource_id"), ["money_minor_units"], "RESOURCE_LIMIT_ID"),
                ((*limit, "max_per_intent"), window + 1, "RESOURCE_LIMIT_ORDER"),
                ((*limit, "window_seconds"), 0, "RESOURCE_LIMIT_ORDER"),
            ),
            lambda declaration: validate_declaration(declaration, self.profile),
        )
        # A limit for one intent may take the whole window.
        whole = self._changed(self.declaration, (*limit, "max_per_intent"), window)
        self.assertIsNone(self._refusal(validate_declaration, whole, self.profile))

    def test_a_scope_dimension_that_reads_as_a_credential_is_refused(self) -> None:
        for name, code in (
            ("api_key", "SECRET_FIELD_FORBIDDEN"),
            ("clientSecret", "SECRET_FIELD_FORBIDDEN"),
            ("ssh-key", "SECRET_FIELD_FORBIDDEN"),
            ("trade_secret", None),
            ("topSecret", None),
            ("is_secret", None),
            ("uses_api_key", None),
            # The letters around the first separator read as another word, and the prefix decides before that.
            ("is_sh_key", None),
            ("hash", None),
        ):
            with self.subTest(name=name):
                changed = self._changed(
                    self.declaration, ("instance_scope", "scope_constraints", name), ["synthetic"]
                )
                self.assertEqual(self._refusal(validate_declaration, changed, self.profile), code)

    def test_a_field_name_without_a_latin_letter_or_digit_is_no_credential(self) -> None:
        # The Kelvin sign is no Latin letter, and its lower case is one.
        ledger = AppendOnlyLedger(
            b"synthetic-reference-signing-key", FixedClock(datetime(2026, 8, 1, 10, 0, tzinfo=timezone.utc))
        )
        for name in ("", "--", "\u212a"):
            with self.subTest(name=name):
                ledger.append("SYNTHETIC_EVENT", "nc25.governance", "synthetic-subject", {name: "synthetic"})
        self.assertEqual(len(ledger.events_copy()), 3)
        self.assertTrue(ledger.verify())

    def test_the_request_identity_folds_the_case_of_hashes_alone(self) -> None:
        digest = "ab" * 32
        upper = submitted_request_hash({"payload_hash": digest.upper()}, {})
        self.assertEqual(submitted_request_hash({"payload_hash": digest}, {}), upper)
        self.assertNotEqual(
            submitted_request_hash({"payload_hash": "not-a-hash"}, {}),
            submitted_request_hash({"payload_hash": "NOT-A-HASH"}, {}),
        )
        self.assertNotEqual(
            submitted_request_hash({"requester_id": digest}, {}),
            submitted_request_hash({"requester_id": digest.upper()}, {}),
        )

    def test_a_grant_without_evidence_of_its_approval_is_refused_and_not_recorded(self) -> None:
        engine, _intent = self._engine()
        grant = {**engine.grants["synthetic-grant-001"], "grant_id": "synthetic-grant-002"}
        before = engine.ledger.events_copy()
        for value in (5, ["evidence://synthetic/grant-002"], None, ""):
            with self.subTest(value=value):
                refused = self._refusal(
                    engine.issue_grant, {**grant, "approval_evidence_ref": value}, actor_scope="nc25.governance"
                )
                self.assertEqual(refused, "AUTHORITY_EVIDENCE_REQUIRED")
                self.assertNotIn("synthetic-grant-002", engine.grants)
                self.assertEqual(engine.ledger.events_copy(), before)
        engine.issue_grant(grant, actor_scope="nc25.governance")
        self.assertIn("synthetic-grant-002", engine.grants)

    def test_a_malformed_request_is_refused_before_its_key_is_consumed(self) -> None:
        engine, intent = self._engine()
        before = engine.ledger.events_copy()

        def evaluate(changed_intent, evidence):
            return engine.evaluate_intent(changed_intent, evidence, actor_scope="nc25.operator")

        def evaluate_intent(changed):
            evaluate(changed, self.evidence)

        def evaluate_evidence(changed):
            evaluate(intent, changed)

        self._check_closed_objects(intent, ((("binding",), "INTENT_BINDING"),), evaluate_intent)
        self._check_values(
            intent,
            (
                (("scope", "region"), 5, "INTENT_SCOPE"),
                (("scope", "region"), "", "INTENT_SCOPE"),
                (("received_at",), "text", "INVALID_TIMESTAMP"),
                (("prerequisite_results",), list(intent["prerequisite_results"]), "PREREQUISITE_RESULTS"),
                (("prerequisite_results",), 5, "PREREQUISITE_RESULTS"),
            ),
            evaluate_intent,
        )
        self._check_closed_objects(self.evidence, ((("items", 0), "EVIDENCE_ITEM"),), evaluate_evidence)
        self._check_values(
            self.evidence,
            (
                (("items", 0, "ref"), 5, "EVIDENCE_REFERENCE"),
                (("items", 0, "ref"), "", "EVIDENCE_REFERENCE"),
                (("items", 0, "status"), "valid", "EVIDENCE_STATUS"),
                (("items", 0, "status"), 5, "EVIDENCE_STATUS"),
                (("collected_at",), "text", "INVALID_TIMESTAMP"),
            ),
            evaluate_evidence,
        )
        self.assertEqual(engine.ledger.events_copy(), before)
        self.assertEqual(evaluate(intent, self.evidence)["disposition"], "ALLOW")

    def test_a_malformed_execution_report_leaves_the_permit_to_be_consumed(self) -> None:
        engine, intent = self._engine()
        permit_hash = self._allowed(engine, intent)["permit_hash"]
        report = {
            "message_type": "execution_request",
            "permit_hash": permit_hash,
            "connector_id": intent["connector_id"],
            "binding": intent["binding"],
            "state_anchor_hash": intent["state_anchor_hash"],
            "outcome": "COMMITTED",
            "downstream_receipt_hash": "9" * 64,
            "committed_at": "2026-08-01T10:00:00Z",
        }
        before = engine.ledger.events_copy()

        def commit(request):
            return engine.commit_execution(request, actor_scope="nc25.executor", route_permit_hash=permit_hash)

        for change, code in (
            ({"outcome": "DONE", "downstream_receipt_hash": None}, "EXECUTION_OUTCOME"),
            ({"outcome": ["COMMITTED"]}, "EXECUTION_OUTCOME"),
            ({"binding": {**intent["binding"], "api_key": "synthetic"}}, "SECRET_FIELD_FORBIDDEN"),
        ):
            with self.subTest(change=change):
                self.assertEqual(self._refusal(commit, {**report, **change}), code)
                self.assertEqual(engine.ledger.events_copy(), before)
        # The form of a report is asked before its permit is looked up.
        unknown = {**report, "permit_hash": "A" * 64, "committed_at": "text"}
        self._refused("INVALID_TIMESTAMP", lambda: engine.commit_execution(
            unknown, actor_scope="nc25.executor", route_permit_hash="A" * 64))
        self.assertEqual(commit(report)["outcome"], "COMMITTED")

    def test_a_lineage_argument_of_another_type_is_refused_and_nothing_is_recorded(self) -> None:
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        for predecessor, event_key_id in ((5, None), (None, 5), (None, ["synthetic-key"])):
            with self.subTest(predecessor=predecessor, event_key_id=event_key_id):
                refused = self._refusal(
                    lineage.admit, "synthetic-connector", "A" * 64, 0, 2, predecessor, 500, event_key_id=event_key_id
                )
                self.assertEqual(refused, "LINEAGE_SHAPE")
                self.assertIsNone(lineage.record("synthetic-connector"))
        self.assertEqual(lineage.admit("synthetic-connector", "A" * 64, 0, 2, None, 500), 500)

    def test_a_signature_that_is_no_text_does_not_verify(self) -> None:
        for signer in (
            HmacDetachedSigner(b"synthetic-key", "synthetic-hmac"), Ed25519DetachedSigner.generate("synthetic-ed25519")
        ):
            envelope = dict(signer.sign(b"synthetic"))
            self.assertIs(signer.verify(b"synthetic", envelope), True)
            text = envelope["signature"]
            for signature in (text.encode("ascii"), bytearray(text.encode("ascii")), [text], 5, None, "*", "\u00e9"):
                with self.subTest(algorithm=signer.ALGORITHM, signature=signature):
                    self.assertIs(signer.verify(b"synthetic", {**envelope, "signature": signature}), False)
            for envelope_of_another_shape in (None, 5, "ab", ["ab"], [1, 2]):
                with self.subTest(algorithm=signer.ALGORITHM, envelope=envelope_of_another_shape):
                    self.assertIs(signer.verify(b"synthetic", envelope_of_another_shape), False)
            self.assertIs(signer.verify(b"\xff", envelope), False)

    def test_a_refusal_without_a_detail_reads_as_its_code(self) -> None:
        self.assertEqual((str(ContractViolation("CODE")), str(ContractViolation("CODE", "why"))), ("CODE", "CODE: why"))

    def test_a_time_that_cannot_be_read_is_refused_by_name(self) -> None:
        for value, code in (
            ("2026-08-01T10:00:00", "TIMEZONE_REQUIRED"), ("text", "INVALID_TIMESTAMP"), ("", "INVALID_TIMESTAMP"),
            (b"2026-08-01T10:00:00Z", "INVALID_TIMESTAMP"), (5, "INVALID_TIMESTAMP"), (None, "INVALID_TIMESTAMP"),
            ([], "INVALID_TIMESTAMP"),
        ):
            with self.subTest(value=value):
                self._refused(code, lambda: parse_utc(value))

    def test_a_mapping_that_cannot_be_read_has_no_canonical_form(self) -> None:
        class Broken(dict):
            def items(self):
                raise error("from the object itself")

        for error in (TypeError, ValueError, RecursionError):
            with self.subTest(error=error.__name__):
                self._refused("CANONICAL_JSON_INVALID", lambda: canonical_json(Broken()), error.__name__)

    def test_a_name_is_read_whole_and_a_list_to_its_end(self) -> None:
        import nc25_universal_ledger as ledger

        # A name that only begins like a credential says something about it and is none.
        for name, secret in (
            ("token", True), ("tokenhash", True), ("tokenrate", False), ("apikeyv2", True), ("password12", True),
            ("tokenhash2", True), ("rate2", False),
        ):
            with self.subTest(name=name):
                self.assertEqual(
                    self._refusal(ledger._deep_secret_scan, {name: 1}), "SECRET_FIELD_FORBIDDEN" if secret else None)
        value = {"items": [{"ref": 1}, {"ref": 1}, {"deeper": [{}, {"threshold": 1}]}]}
        self.assertEqual(ledger._find_forbidden_key(value, {"threshold"}), "$.items[2].deeper[1].threshold")

    def test_an_escrow_without_its_other_half_is_named(self) -> None:
        import nc25_universal_ledger as ledger

        actions = {"HOLDS": {"structural_escrow": 5, "structural_cost": 1},
                   "DRAWS": {"draws_on_escrow": True, "structural_cost": 5}}
        for alone in actions:
            with self.subTest(alone=alone):
                self._refused("ESCROW_UNPAIRED", lambda: ledger._check_escrow_pairing(actions, {alone}), alone)
        self.assertIsNone(ledger._check_escrow_pairing(actions, set(actions)))

    def test_what_the_earlier_identity_rule_folded_is_a_hash_below_a_map_of_data(self) -> None:
        import nc25_universal_ledger as ledger

        for label, value, folded in (
            ("below the map", {"scope": {"payload_hash": "a" * 64}}, True),
            ("deeper below it", {"scope": {"region": {"payload_hash": "a" * 64}}}, True),
            ("in a list below it", {"scope": {"payload_hash": ["text", "a" * 64]}}, True),
            ("a text that is no hash", {"scope": {"payload_hash": "text"}}, False),
            ("under another name", {"scope": {"region": "a" * 64}}, False),
            ("beside the map", {"scope": {"region": "GB"}, "payload_hash": "a" * 64}, False),
        ):
            with self.subTest(hash=label):
                self.assertIs(ledger._earlier_rule_folds_data(value), folded)

    # ---- what was stored --------------------------------------------------------
    KEY = b"synthetic-reference-signing-key"

    def _stored_ledger(self) -> SimpleNamespace:
        """An engine over a file store with every record a restore reads, and the means to change that store.

        The state holds a committed permit, a permit whose report was refused after its grant was
        revoked, a refusal before the gate and a refusal at the gate. `save` signs whatever it is
        given with the key of the engine, so only the checks behind the signature can refuse it.
        """
        folder = tempfile.TemporaryDirectory(prefix="nc25-stored-")
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "state.sqlite"
        clock = FixedClock(datetime(2026, 8, 1, 10, 0, tzinfo=timezone.utc))
        profile, declaration, grant, intent = bind_fixture(self.profile, self.declaration, self.grant, self.intent)

        def reopen():
            return UniversalConnectionLedger(
                profile, declaration, signing_key=self.KEY, clock=clock, state_path=path, runtime_mode="demonstration")

        engine = reopen()
        engine.activate(
            "synthetic-approval-owner", "evidence://synthetic/declaration-activation", actor_scope=ROLE_GOVERNANCE)
        engine.issue_grant(grant, actor_scope=ROLE_GOVERNANCE)

        def evaluate(suffix, change=lambda changed: None):
            changed = {**copy.deepcopy(intent), "intent_id": f"intent-{suffix}", "idempotency_key": f"key-{suffix}"}
            change(changed)
            evidence = {**copy.deepcopy(self.evidence), "intent_id": changed["intent_id"]}
            return engine.evaluate_intent(changed, evidence, actor_scope=ROLE_OPERATOR)

        def report(result):
            return engine.commit_execution(
                {
                    "message_type": "execution_request", "permit_hash": result["permit_hash"],
                    "connector_id": intent["connector_id"], "binding": intent["binding"],
                    "state_anchor_hash": intent["state_anchor_hash"], "outcome": "COMMITTED",
                    "downstream_receipt_hash": "9" * 64, "committed_at": "2026-08-01T10:00:00Z",
                },
                actor_scope=ROLE_EXECUTOR, route_permit_hash=result["permit_hash"])

        allowed, withdrawn = evaluate("allowed"), evaluate("withdrawn")
        blocked = evaluate("blocked", lambda changed: changed["hard_block_flags"].update(ACCOUNT_FROZEN=True))
        gate = evaluate("gate", lambda changed: changed["resource_claims"].update(money_minor_units=50001))
        report(allowed)
        engine.revoke_grant(
            {
                "message_type": "authority_revocation", "grant_id": grant["grant_id"],
                "declaration_hash": engine.declaration_hash, "revoked_at": "2026-08-01T10:00:00Z",
                "revoked_by": "synthetic-authority-issuer", "reason_code": "SYNTHETIC_REVOCATION",
                "evidence_ref": "evidence://synthetic/revocation",
            },
            actor_scope=ROLE_GOVERNANCE)
        with self.assertRaisesRegex(ContractViolation, "^AUTHORITY_REVOKED(:|$)"):
            report(withdrawn)
        store = SQLiteStateStore(path)

        def save(state):
            with closing(store.begin_immediate()) as connection:
                store.save(connection, engine.declaration_hash, engine.profile_hash, self.KEY, state)
                connection.commit()

        def rows():
            with closing(sqlite3.connect(path)) as connection:
                return connection.execute("SELECT * FROM ledger_state").fetchall()

        return SimpleNamespace(
            engine=engine, path=path, reopen=reopen, save=save, rows=rows, state=engine._snapshot_state(),
            grant_id=grant["grant_id"], allowed=allowed, withdrawn=withdrawn, blocked=blocked, gate=gate)

    @staticmethod
    def _with(document, *path_and_value):
        """A copy of the document in which the value at this path is another one."""
        *path, last, value = path_and_value
        changed = copy.deepcopy(document)
        holder = changed
        for part in path:
            holder = holder[part]
        holder[last] = value
        return changed

    def _refused_on_restore(self, stored, rows) -> None:
        """Each row is (label, state, code, detail). A restart refuses the state and leaves the store as it is."""
        stored.save(stored.state)
        self.assertEqual(stored.reopen()._snapshot_state(), stored.state, "HONEST_STATE_RESTORES")
        for label, state, code, detail in rows:
            with self.subTest(stored=label):
                stored.save(state)
                before = stored.rows()
                with self.assertRaises(IntegrityViolation) as caught:
                    stored.reopen()
                self.assertEqual((caught.exception.code, caught.exception.detail), (code, detail))
                behind = caught.exception.__cause__
                if isinstance(behind, ContractViolation) and behind.detail and detail.endswith(behind.detail):
                    self.assertIn(behind.code, ("STATE_SHAPE", code))
                self.assertEqual(stored.rows(), before, "REFUSED_RESTORE_WRITES_NOTHING")

    def test_a_stored_decision_is_held_to_the_form_the_engine_writes(self) -> None:
        stored = self._stored_ledger()
        decisions = stored.state["decisions"]

        def changed(result, **fields):
            return self._with(stored.state, "decisions", result["request_hash"],
                              {**decisions[result["request_hash"]], **fields})

        allowed, blocked, gate = stored.allowed, stored.blocked, stored.gate
        limit = {"code": "RESOURCE_PER_INTENT_LIMIT", "resource_id": "money_minor_units"}
        structural = {"code": "STRUCTURAL_BUDGET_EXHAUSTED", "resource_id": None}
        claim_set = {"code": "RESOURCE_CLAIM_SET", "resource_id": None}
        self.assertEqual(decisions[gate["request_hash"]]["failed_checks"], [limit])
        self.assertEqual(decisions[blocked["request_hash"]]["gate_engaged"], False)
        at_the_structural_gate = {
            "message_code": structural["code"], "structural_gate": False, "effect_gate": True}
        renamed = copy.deepcopy(stored.state)
        renamed["decisions"]["not a hash"] = renamed["decisions"].pop(blocked["request_hash"])
        table = [
            ("under a name that is no hash", renamed, "not a hash"),
            ("disposition no text", changed(blocked, disposition=[]), "[]"),
            ("unknown disposition", changed(blocked, disposition="ANOTHER"), "gates"),
            ("intent_id", changed(blocked, intent_id="not an identifier"), "not an identifier"),
            ("request_hash", changed(blocked, request_hash="not a hash"), "not a hash"),
            ("message_code", changed(blocked, message_code="not an identifier"), "not an identifier"),
            ("recorded_at", changed(blocked, recorded_at="not a time"), "recorded_at"),
            ("permit_hash", changed(allowed, permit_hash="not a hash"), "not a hash"),
            ("a gate bit without the gate", changed(blocked, gate_bit=0), "gates"),
            ("a refusal with an open gate bit", changed(gate, gate_bit=1), "gates"),
            ("a refusal without its gate bit", changed(gate, gate_bit=None), "gates"),
            ("structural_gate no boolean", changed(blocked, structural_gate="no"), "gates"),
            ("effect_gate no boolean", changed(blocked, effect_gate=0), "gates"),
            ("failed_checks no list", changed(gate, failed_checks=7), "failed_checks"),
            ("failed_checks empty", changed(gate, failed_checks=[]), "failed_checks"),
            ("failed_checks before the gate", changed(blocked, failed_checks=[limit]), "failed_checks_scope"),
            ("failed_checks of a review", changed(gate, disposition="MANUAL_REVIEW"), "failed_checks_scope"),
            ("the code of a later check", changed(
                gate, failed_checks=[limit, {**limit, "code": "not an identifier"}]), "not an identifier"),
            ("the resource of a check", changed(
                gate, failed_checks=[{**limit, "resource_id": "not an identifier"}]), "not an identifier"),
            ("a structural failure that names a resource", changed(
                gate, **at_the_structural_gate, failed_checks=[{**structural, "resource_id": "money_minor_units"}]),
             "failed_checks_gates"),
            ("a structural gate that failed and is not listed", changed(gate, structural_gate=False),
             "failed_checks_gates"),
            ("a structural failure out of its place", changed(
                gate, failed_checks=[limit, {**structural, "resource_id": "money_minor_units"}]),
             "failed_checks_gates"),
            ("a claim set beside another failure", changed(
                gate, failed_checks=[limit, {**limit, "code": "RESOURCE_CLAIM_SET"}]), "failed_checks_gates"),
        ]
        table += [
            (f"an ALLOW with {field} {value!r}", changed(allowed, **{field: value}), "gates")
            for field, value in (
                ("message_code", "ANOTHER_CODE"), ("gate_engaged", False), ("gate_bit", 0), ("gate_bit", True),
                ("structural_gate", False), ("effect_gate", None))
        ]
        self._refused_on_restore(
            stored, [(label, state, "STATE_SHAPE", f"decision: {detail}") for label, state, detail in table])
        # A refusal by the structural gate alone and one for the claim set name no resource, and they restore.
        for honest in (
            changed(gate, **at_the_structural_gate, failed_checks=[structural]),
            changed(gate, message_code=claim_set["code"], failed_checks=[claim_set]),
        ):
            stored.save(honest)
            self.assertEqual(stored.reopen()._snapshot_state(), honest)

    def test_a_stored_permit_is_held_to_the_form_the_engine_writes(self) -> None:
        stored = self._stored_ledger()
        permit_hash = stored.allowed["permit_hash"]
        permit = stored.state["permits"][permit_hash]

        def changed(**fields):
            return self._with(stored.state, "permits", permit_hash, {**permit, **fields})

        def body(**fields):
            # The body is stored under its own hash again, so the hash does not refuse it.
            state = copy.deepcopy(stored.state)
            record = state["permits"].pop(permit_hash)
            record["body"].update(fields)
            record["permit_hash"] = sha256_hex(record["body"])
            state["permits"][record["permit_hash"]] = record
            return state

        misnamed = self._with(stored.state, "permits", permit_hash, "permit_hash", "not a hash")
        misnamed["permits"]["not a hash"] = misnamed["permits"].pop(permit_hash)
        rows = [
            ("a permit that is no record", self._with(stored.state, "permits", permit_hash, 7),
             "STATE_PERMIT_FIELDS", "object required"),
            ("under a name that is no hash", misnamed, "STATE_SHAPE", "not a hash"),
            ("a body that is no record", changed(body=7), "STATE_SHAPE", "object required"),
            ("consumed", changed(consumed=1), "STATE_SHAPE", "permit flags"),
            ("reservation_active", changed(reservation_active=0), "STATE_SHAPE", "permit flags"),
            ("a consumed permit that holds a reservation", changed(reservation_active=True),
             "STATE_SHAPE", "permit flags"),
            ("a signature that lists its fields", changed(signature=sorted(permit["signature"])),
             "STATE_PERMIT_SIGNATURE", ""),
            ("a signature that is no text", changed(signature={**permit["signature"], "signature": 7}),
             "STATE_PERMIT_SIGNATURE", ""),
        ]
        rows += [
            (f"{field} {value!r}", body(**{field: value}), "STATE_SHAPE", f"permit body: {detail}")
            for field, value, detail in (
                *((field, "not an identifier", "not an identifier") for field in (
                    "permit_id", "intent_id", "authority_grant_id", "connector_id", "action_id",
                    "effect_class_id", "target_system_id", "reservation_id")),
                ("request_hash", "not a hash", "not a hash"),
                ("state_anchor_hash", "not a hash", "not a hash"),
                # Equal to the cost of the action, and no integer.
                ("structural_cost", float(permit["body"]["structural_cost"]), "100.0"),
                ("resource_claims", 7, "resource_claims"),
                ("resource_claims", {"not an identifier": 1}, "not an identifier"),
                ("issued_at", "not a time", "issued_at"),
                ("expires_at", "not a time", "expires_at"),
                ("ttl_seconds", True, "ttl_seconds"),
                ("ttl_seconds", 300.0, "ttl_seconds"),
                ("ttl_seconds", 0, "ttl_seconds"),
                ("ttl_seconds", 901, "ttl_seconds"),
                ("gate_engaged", False, "gates"),
                ("gate_bit", 0, "gates"),
                ("gate_bit", True, "gates"),
                ("structural_gate", False, "gates"),
                ("effect_gate", False, "gates"),
            )
        ]
        self._refused_on_restore(stored, rows)

    def test_a_stored_result_and_a_stored_receipt_are_held_to_the_form_the_engine_writes(self) -> None:
        stored = self._stored_ledger()
        permit_hash = stored.allowed["permit_hash"]
        rows = []
        for name, key in (("idempotency", "key-allowed"), ("execution_replays", permit_hash)):
            submitted, record = stored.state[name][key]
            rows += [
                (f"{name} {label}", self._with(stored.state, name, key, pair), f"STATE_{name.upper()}_PAIR", "")
                for label, pair in (
                    ("no pair", 7), ("an empty pair", []), ("three members", [submitted, record, record]),
                    ("a hash that is no text", [7, record]), ("a hash that is none", ["not a hash", record]),
                    ("a record that is none", [submitted, 7]))
            ]

        def result(key, **fields):
            submitted, record = stored.state["idempotency"][key]
            return self._with(stored.state, "idempotency", key, [submitted, {**record, **fields}])

        misnamed = copy.deepcopy(stored.state)
        misnamed["idempotency"]["not an identifier"] = misnamed["idempotency"].pop("key-allowed")
        rows += [
            (label, state, "STATE_IDEMPOTENCY_PAIR", f"result: {detail}")
            for label, state, detail in (
                ("under a key that is no identifier", misnamed, "not an identifier"),
                ("intent_id", result("key-allowed", intent_id="not an identifier"), "not an identifier"),
                ("request_hash", result("key-allowed", request_hash="not a hash"), "not a hash"),
                ("disposition", result("key-allowed", disposition=[]), "[]"),
                ("message_code", result("key-allowed", message_code="ANOTHER_CODE"), "channel"),
                ("permit_hash", result("key-allowed", permit_hash="not a hash"), "not a hash"),
                ("expires_at", result("key-allowed", expires_at="not a time"), "expires_at"),
                ("a refusal with a permit", result("key-blocked", permit_hash=permit_hash), "permit"),
                ("a refusal that expires", result("key-blocked", expires_at="2026-08-01T10:05:00Z"), "permit"),
            )
        ]

        def receipt(key=permit_hash, **fields):
            # Sealed again by its own hash, which would otherwise refuse the change.
            state = copy.deepcopy(stored.state)
            submitted, record = state["execution_replays"].pop(permit_hash)
            record.update(fields)
            if "receipt_hash" not in fields:
                record["receipt_hash"] = sha256_hex(
                    {field: value for field, value in record.items() if field != "receipt_hash"})
            state["execution_replays"][key] = [submitted, record]
            return state

        rows += [
            (label, state, "STATE_EXECUTION_REPLAYS_PAIR", f"receipt: {detail}")
            for label, state, detail in (
                ("receipt_id", receipt(receipt_id="not an identifier"), "not an identifier"),
                ("permit_hash", receipt("not a hash", permit_hash="not a hash"), "not a hash"),
                ("intent_id", receipt(intent_id="not an identifier"), "not an identifier"),
                ("outcome no text", receipt(outcome=[]), "[]"),
                ("structural_debit", receipt(structural_debit=-1), "-1"),
                ("recorded_at", receipt(recorded_at="not a time"), "recorded_at"),
                ("ledger_event_hash", receipt(ledger_event_hash="not a hash"), "not a hash"),
                ("receipt_hash", receipt(receipt_hash="not a hash"), "hash"),
                ("under another permit", receipt(stored.withdrawn["permit_hash"]), "hash"),
            )
        ]
        self._refused_on_restore(stored, rows)

    def test_a_stored_event_is_held_to_its_form_behind_the_chain(self) -> None:
        stored = self._stored_ledger()
        kinds = {event["event_type"]: index for index, event in enumerate(stored.state["ledger_events"])}
        execution = kinds["EXECUTION_RECORDED"]
        report = kinds["EXECUTION_REPORT_REFUSED"]
        signer = HmacDetachedSigner(self.KEY, "ledger-hmac")

        def sealed(state):
            previous = "0" * 64
            for event in state["ledger_events"]:
                event["previous_event_hash"] = previous
                previous = event["event_hash"] = sha256_hex(
                    {name: item for name, item in event.items() if name not in {"event_hash", "signature"}})
                event["signature"] = dict(signer.sign(previous.encode("ascii")))
            return state

        self.assertEqual(sealed(copy.deepcopy(stored.state)), stored.state)
        payload = stored.state["ledger_events"][execution]["payload"]
        self._refused_on_restore(stored, [
            (label, sealed(self._with(stored.state, *change)), "STATE_SHAPE", f"event: {detail}")
            for label, change, detail in (
                # Equal to its place in the chain, and no integer.
                ("event_index", ("ledger_events", 1, "event_index", True), "True"),
                ("event_time", ("ledger_events", 0, "event_time", "not a time"), "event_time"),
                ("event_type", ("ledger_events", 0, "event_type", "not an identifier"), "not an identifier"),
                ("subject_ref", ("ledger_events", 0, "subject_ref", "not an identifier"), "not an identifier"),
                ("payload", ("ledger_events", 0, "payload", 7), "object required"),
                ("a payload with another field", ("ledger_events", execution, "payload", {**payload, "more": 1}),
                 "unknown fields: ['more']"),
                ("execution_request_hash",
                 ("ledger_events", execution, "payload", "execution_request_hash", "not a hash"), "not a hash"),
                ("receipt_seed", ("ledger_events", execution, "payload", "receipt_seed", 7), "object required"),
                ("downstream_receipt_hash",
                 ("ledger_events", execution, "payload", "receipt_seed", "downstream_receipt_hash", "not a hash"),
                 "not a hash"),
                ("a refused report of a consumed permit",
                 ("permits", stored.withdrawn["permit_hash"], "consumed", True), "refused report permit"),
                ("the request hash of a refused report",
                 ("ledger_events", report, "payload", "execution_request_hash", "not a hash"), "not a hash"),
            )
        ])

    def test_the_other_stored_records_are_held_to_the_form_the_engine_writes(self) -> None:
        stored = self._stored_ledger()
        state, instant = stored.state, "2026-08-01T10:00:00Z"
        unnamed = {"committed_at": instant, "debits": {"not an identifier": 1}}
        self._refused_on_restore(stored, (
            ("a grant that is no record", self._with(state, "grants", stored.grant_id, 7),
             "STATE_SHAPE", "grant: AUTHORITY_GRANT_FIELDS"),
            ("revoked_permit_keys", self._with(state, "revoked_permit_keys", 7), "STATE_REVOKED_PERMIT_KEYS", ""),
            ("a commitment that is no record", self._with(state, "committed_resources", [7]),
             "STATE_COMMITTED_RESOURCE_FIELDS", "object required"),
            ("a commitment of no resource", self._with(state, "committed_resources", [unnamed]),
             "STATE_SHAPE", "not an identifier"),
            ("a carried usage that is no record", self._with(state, "carried_resources", [7]),
             "STATE_SHAPE", "object required"),
            ("a carried usage of no resource", self._with(state, "carried_resources", [unnamed]),
             "STATE_SHAPE", "not an identifier"),
            ("earlier_identity_keys", self._with(state, "earlier_identity_keys", 7),
             "STATE_SHAPE", "earlier_identity_keys"),
            ("an earlier key the state does not record", self._with(state, "earlier_identity_keys", ["key-unknown"]),
             "STATE_SHAPE", "earlier_identity_keys"),
        ))

    def test_a_stored_column_that_is_no_ascii_text_fails_the_check_of_that_column(self) -> None:
        stored = self._stored_ledger()

        columns = ("declaration_hash", "profile_hash", "state_json", "state_hash", "state_mac")
        honest = dict(zip(columns, stored.rows()[0]))

        def put(column, value, form="?"):
            with closing(sqlite3.connect(stored.path)) as connection, connection:
                connection.execute(f"UPDATE ledger_state SET {column} = {form}", (value,))

        for column, code in (
            ("state_json", "STATE_HASH_FAILURE"),
            ("state_hash", "STATE_HASH_FAILURE"),
            ("state_mac", "STATE_MAC_FAILURE"),
        ):
            for label, *value in (
                ("outside ASCII", "\u00e9" * 64), ("bytes", b"\x00" * 64),
                ("text the driver cannot decode", b"\xff\xfe", "CAST(? AS TEXT)"),
            ):
                with self.subTest(column=column, value=label):
                    put(column, *value)
                    with self.assertRaisesRegex(IntegrityViolation, f"^{code}(:|$)"):
                        stored.reopen()
                    put(column, honest[column])
        stored.reopen()

    def test_a_running_engine_refuses_a_stored_state_that_lost_or_broke_what_it_has_seen(self) -> None:
        stored = self._stored_ledger()
        engine, permit_hash = stored.engine, stored.withdrawn["permit_hash"]
        retired = engine._permit_signer.key_id
        engine.rotate_permit_signer(HmacDetachedSigner(b"next", "next-key"), actor_scope=ROLE_GOVERNANCE)
        engine.revoke_permit_key(retired, actor_scope=ROLE_GOVERNANCE)
        with self.assertRaisesRegex(ContractViolation, "^PERMIT_KEY_NOT_REGISTERED(:|$)"):
            engine.revoke_permit_key(retired, actor_scope=ROLE_GOVERNANCE)  # it is no key of this engine any more
        state = engine._snapshot_state()
        self.assertIsNotNone(state["permits"][permit_hash]["invalidated_reason"])
        forgotten = copy.deepcopy(state)
        del forgotten["permits"][permit_hash]
        last = len(state["ledger_events"]) - 1
        for label, changed, code in (
            ("an invalidated permit is gone", forgotten, "STATE_ROLLBACK"),
            ("another reason of an invalidated permit",
             self._with(state, "permits", permit_hash, "invalidated_reason", "ANOTHER_REASON"), "STATE_ROLLBACK"),
            ("another last event", self._with(state, "ledger_events", last, "event_hash", "0" * 64), "STATE_ROLLBACK"),
            ("the last event is no record", self._with(state, "ledger_events", last, 7), "STATE_ROLLBACK"),
            # What the comparison cannot read is named by the check of its form.
            ("a revoked key that is no text", self._with(state, "revoked_permit_keys", [7]),
             "STATE_REVOKED_PERMIT_KEYS"),
            ("an invalidated permit is no record", self._with(state, "permits", permit_hash, 7),
             "STATE_PERMIT_FIELDS"),
            ("permits that are a list", self._with(state, "permits", []), "STATE_PERMITS"),
        ):
            with self.subTest(stored=label):
                stored.save(changed)
                before = stored.rows()
                with self.assertRaises(IntegrityViolation) as caught:
                    engine.ledger_head(actor_scope=ROLE_ARCHITECT)
                self.assertEqual(caught.exception.code, code)
                self.assertEqual((engine._snapshot_state(), stored.rows()), (state, before))
        stored.save(state)
        self.assertEqual(engine.ledger_head(actor_scope=ROLE_ARCHITECT), engine.ledger.head())
        # A state that is no object is not a lost one, and the check of its form names it.
        engine._refuse_state_rollback([])
        with self.assertRaisesRegex(IntegrityViolation, "^STATE_FIELDS(:|$)"):
            engine._restore_state([])

    @staticmethod
    def _connections(made=None, *, factory=sqlite3.Connection, **changed):
        """Every connection the engine opens, kept in `made`, of this class and with these options."""
        real = sqlite3.connect

        def connect(path, **options):
            connection = real(path, factory=factory, **{**options, **changed})
            if made is not None:
                made.append(connection)
            return connection

        return patch("nc25_universal_ledger.sqlite3.connect", side_effect=connect)

    def _all_closed(self, made, count) -> None:
        self.assertEqual(len(made), count)
        for connection in made:
            with self.assertRaisesRegex(sqlite3.ProgrammingError, "closed"):
                connection.execute("SELECT 1")

    def test_a_store_is_created_with_the_folders_above_it(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nc25-folders-") as folder:
            for name, make in (
                ("state", SQLiteStateStore), ("registry", lambda path: DeclarationLineage(self.KEY, path)),
            ):
                with self.subTest(store=name):
                    path = Path(folder) / name / "not there" / "yet.sqlite"
                    make(path)
                    self.assertTrue(path.is_file())

    def test_a_call_lets_go_of_the_state_file_whatever_it_ends_in(self) -> None:
        # A connection left open keeps the file from being replaced on some systems.
        stored, made = self._stored_ledger(), []
        with self._connections(made):
            stored.engine.ledger_head(actor_scope=ROLE_ARCHITECT)
            with self.assertRaisesRegex(ContractViolation, "^PERMIT_KEY_NOT_REGISTERED(:|$)"):
                stored.engine.revoke_permit_key("unknown", actor_scope=ROLE_GOVERNANCE)
        self._all_closed(made, 2)
        made = []
        with closing(sqlite3.connect(stored.path, isolation_level=None)) as other:
            other.execute("BEGIN IMMEDIATE")
            with self._connections(made, timeout=0), self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                stored.engine.revoke_permit_key("unknown", actor_scope=ROLE_GOVERNANCE)
        self._all_closed(made, 1)

    def test_a_call_holds_the_state_file_from_its_read_to_its_write(self) -> None:
        # Else two processes could each decide on a state that the other is about to change.
        real, seen = sqlite3.connect, []
        with tempfile.TemporaryDirectory(prefix="nc25-held-") as folder:
            path = Path(folder) / "state.sqlite"

            def another_writer():
                with closing(real(path, isolation_level=None, timeout=0)) as other:
                    try:
                        other.execute("BEGIN IMMEDIATE")
                    except sqlite3.OperationalError as refused:
                        return str(refused)
                    return "admitted"

            def resolver(_intent, submitted, _at):
                seen.append(another_writer())
                return submitted

            engine, intent = self._engine(state_path=path, evidence_resolver=resolver)
            self._allowed(engine, intent)
            self.assertEqual((seen, another_writer()), (["database is locked"], "admitted"))

    def test_a_state_file_is_used_alike_on_every_build_of_the_library(self) -> None:
        class Lax(sqlite3.Connection):
            """A build whose own settings promise less."""

            def __init__(self, *arguments, **options):
                super().__init__(*arguments, **options)
                for setting in ("synchronous=OFF", "trusted_schema=ON"):
                    self.execute("PRAGMA " + setting)

        stored = self._stored_ledger()
        with self._connections(factory=Lax), closing(SQLiteStateStore(stored.path)._connect()) as connection:
            kept = [connection.execute("PRAGMA " + name).fetchone()[0] for name in ("synchronous", "trusted_schema")]
            self.assertEqual(kept, [2, 0])

    def test_a_state_file_that_is_not_one_is_named_when_it_is_opened_and_when_it_is_used(self) -> None:
        def another_file(path):
            path.write_bytes(b"no database at all " * 40)

        def a_damaged_schema(path):
            raw = bytearray(path.read_bytes())
            raw[100:512] = b"\xff" * 412
            path.write_bytes(bytes(raw))

        def statements(*texts):
            def run(path):
                with closing(sqlite3.connect(path)) as connection:
                    for text in texts:
                        connection.execute(text)
            return run

        columns = "declaration_hash TEXT, profile_hash TEXT, state_json TEXT, state_hash TEXT, state_mac TEXT"
        for label, change, detail in (
            ("another file", another_file, "not a database"),
            ("a damaged schema", a_damaged_schema, "malformed database"),
            ("a column less", statements("ALTER TABLE ledger_state DROP COLUMN state_mac"), "missing state_mac"),
            ("a column more", statements("ALTER TABLE ledger_state ADD COLUMN note TEXT"), "undeclared note"),
            ("one of each", statements(
                "ALTER TABLE ledger_state DROP COLUMN state_mac", "ALTER TABLE ledger_state ADD COLUMN note TEXT"),
             "missing state_mac; undeclared note"),
            ("no key", statements("DROP TABLE ledger_state", f"CREATE TABLE ledger_state ({columns})"),
             "primary key absent"),
            ("another key", statements(
                "DROP TABLE ledger_state",
                f"CREATE TABLE ledger_state ({columns}, PRIMARY KEY (profile_hash, declaration_hash))"),
             "primary key declaration_hash, profile_hash"),
        ):
            stored = self._stored_ledger()
            change(stored.path)
            for when, call in (
                ("used", lambda: stored.engine.ledger_head(actor_scope=ROLE_ARCHITECT)),
                ("opened", lambda: SQLiteStateStore(stored.path)),
            ):
                with self.subTest(file=label, when=when):
                    made = []
                    with self._connections(made), self.assertRaises(IntegrityViolation) as caught:
                        call()
                    self.assertEqual((caught.exception.code, caught.exception.detail), ("STATE_COLUMNS", detail))
                    self._all_closed(made, len(made) or 1)

    def test_a_file_whose_index_bears_the_name_of_a_table_is_refused_by_what_the_create_answers(self) -> None:
        for store, name, code in (
            (SQLiteStateStore, "ledger_state", "STATE_COLUMNS"),
            (lambda path: DeclarationLineage(self.KEY, path), "declaration_lineage", "LINEAGE_SHAPE"),
        ):
            with self.subTest(table=name), tempfile.TemporaryDirectory(prefix="nc25-index-") as folder:
                path = Path(folder) / "other.sqlite"
                with closing(sqlite3.connect(path)) as connection:
                    connection.execute("CREATE TABLE other (value TEXT)")
                    connection.execute(f"CREATE INDEX {name} ON other (value)")
                with self.assertRaises(IntegrityViolation) as caught:
                    store(path)
                self.assertEqual((caught.exception.code, caught.exception.detail), (code, "unreadable: SQLITE_ERROR"))

    def test_a_table_of_a_module_this_build_lacks_is_named(self) -> None:
        # Only the schema's own row can say so from a build without the module.
        stored = self._stored_ledger()
        with closing(sqlite3.connect(stored.path)) as connection, connection:
            connection.execute("PRAGMA writable_schema=ON")
            connection.execute(
                "UPDATE sqlite_master SET rootpage = 0, "
                "sql = 'CREATE VIRTUAL TABLE ledger_state USING no_such_module(x)' WHERE name = 'ledger_state'")
        for when, call in (
            ("used", lambda: stored.engine.ledger_head(actor_scope=ROLE_ARCHITECT)),
            ("opened", lambda: SQLiteStateStore(stored.path)),
        ):
            with self.subTest(when=when):
                made = []
                with self._connections(made), self.assertRaises(IntegrityViolation) as caught:
                    call()
                self.assertEqual((caught.exception.code, caught.exception.detail),
                                 ("STATE_COLUMNS", "unreadable: SQLITE_ERROR"))
                self._all_closed(made, len(made) or 1)

    def test_a_row_whose_page_is_damaged_is_named(self) -> None:
        stored = self._stored_ledger()
        with closing(sqlite3.connect(stored.path)) as connection:
            size, pages = (connection.execute(f"PRAGMA {name}").fetchone()[0] for name in ("page_size", "page_count"))
        # Read into one file first, so the last page is one the row runs over.
        self.assertGreater(pages, 3)
        data = bytearray(stored.path.read_bytes())
        data[size:] = b"\xff" * (len(data) - size)
        stored.path.write_bytes(data)
        for when, call in (
            ("read", lambda: stored.engine.ledger_head(actor_scope=ROLE_ARCHITECT)),
            ("changed", lambda: stored.engine.revoke_permit_key("unknown", actor_scope=ROLE_GOVERNANCE)),
        ):
            with self.subTest(when=when), self.assertRaises(IntegrityViolation) as caught:
                call()
            self.assertEqual((caught.exception.code, caught.exception.detail), ("STATE_COLUMNS", "malformed database"))

    def test_a_write_the_stored_table_refuses_is_named(self) -> None:
        stored = self._stored_ledger()
        with closing(sqlite3.connect(stored.path)) as connection:
            connection.execute("CREATE UNIQUE INDEX one_profile ON ledger_state (profile_hash)")
        store = SQLiteStateStore(stored.path)
        with closing(store.begin_immediate()) as connection, self.assertRaises(IntegrityViolation) as caught:
            store.save(connection, "A" * 64, stored.engine.profile_hash, self.KEY, {})
        self.assertEqual((caught.exception.code, caught.exception.detail),
                         ("STATE_COLUMNS", "constraint not declared by this store"))

    def test_a_signed_text_that_is_no_document_is_refused_by_name(self) -> None:
        import nc25_universal_ledger as ledger

        def signed(text):
            digest = hashlib.sha256(text.encode("ascii")).hexdigest().upper()
            return text, digest, ledger.hmac_hex(self.KEY, digest)

        stored, connector = self._stored_ledger(), "synthetic-connector"
        registry = DeclarationLineage(self.KEY)
        for label, text in (("cut off", '{"status": '), ("deeper than any parser", "[" * 100_000)):
            with self.subTest(text=label):
                with closing(sqlite3.connect(stored.path)) as connection, connection:
                    connection.execute(
                        "UPDATE ledger_state SET state_json = ?, state_hash = ?, state_mac = ?", signed(text))
                with self.assertRaises(IntegrityViolation) as caught:
                    stored.reopen()
                self.assertEqual((caught.exception.code, caught.exception.detail), ("STATE_SHAPE", "state_json"))
                registry._memory[connector] = signed(text)[::2]
                with self.assertRaises(IntegrityViolation) as caught:
                    registry.record(connector)
                self.assertEqual((caught.exception.code, caught.exception.detail), ("LINEAGE_SHAPE", connector))

    def test_a_registry_that_was_left_in_the_middle_keeps_what_it_held(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nc25-lineage-") as folder:
            registry = DeclarationLineage(self.KEY, Path(folder) / "lineage.sqlite")
            registry.admit("synthetic-connector", "A" * 64, 0, 2, None, 5)
            before, made = registry.record("synthetic-connector"), []
            with self._connections(made), self.assertRaisesRegex(RuntimeError, "in between"):
                with registry._transaction() as (read, write):
                    write({**read("synthetic-connector"), "effective_capacity": 4})
                    raise RuntimeError("in between")
            self._all_closed(made, 1)
            self.assertEqual(registry.record("synthetic-connector"), before)

    def test_a_registry_record_with_a_status_the_engine_does_not_have_is_refused(self) -> None:
        engine = self._stored_ledger().engine
        record = engine.registry_record(
            engine.declaration["connector"]["connector_id"], actor_scope=ROLE_ARCHITECT)
        engine._assert_registry_projection(record)
        for field, value, code in (
            ("status", "CLOSED", "REGISTRY_STATUS"), ("status", [], "REGISTRY_STATUS"),
            ("activated_at", 7, "REGISTRY_ACTIVATED_AT"), ("activated_at", "text", "INVALID_TIMESTAMP"),
        ):
            with self.subTest(field=field, value=value):
                with self.assertRaisesRegex(IntegrityViolation, "^REGISTRY_PROJECTION_INVALID(:|$)") as caught:
                    engine._assert_registry_projection({**record, field: value})
                self.assertEqual(caught.exception.__cause__.code, code)

    def test_a_stored_chain_that_does_not_hold_is_a_verdict_and_not_an_error(self) -> None:
        clock = FixedClock(datetime(2026, 8, 1, 10, 0, tzinfo=timezone.utc))

        class Trusting(HmacDetachedSigner):
            """A signer that reads the signature and leaves the form of the envelope to the chain."""

            def verify(self, message, signature):
                return super().verify(message, {
                    name: signature[name] for name in ("version", "algorithm", "key_id", "signature")})

        def chain():
            ledger = AppendOnlyLedger(self.KEY, clock, Trusting(self.KEY, "ledger-hmac"))
            ledger.append("FIRST_EVENT", ROLE_GOVERNANCE, "subject-one", {})
            return ledger

        honest = chain()
        self.assertTrue(honest.verify())
        envelope = honest._events[0]["signature"]
        for label, field, value in (
            ("a hash that is no text", "event_hash", 7),
            ("a hash outside ASCII", "event_hash", "\u00e9" * 64),
            ("the hash of another event", "event_hash", "0" * 64),
            ("a signature that lists its fields", "signature", sorted(envelope)),
            ("a signature without its algorithm", "signature",
             {name: item for name, item in envelope.items() if name != "algorithm"}),
            ("a signature with another field", "signature", {**envelope, "more": "1"}),
        ):
            with self.subTest(event=label):
                ledger = chain()
                ledger._events[0][field] = value
                self.assertIs(ledger.verify(), False)

    def test_an_event_that_cannot_be_appended_leaves_the_chain_as_it_was(self) -> None:
        clock = FixedClock(datetime(2026, 8, 1, 10, 0, tzinfo=timezone.utc))
        ledger = AppendOnlyLedger(self.KEY, clock)
        ledger.append("FIRST_EVENT", ROLE_GOVERNANCE, "subject-one", {})
        head = ledger.head()
        with self.assertRaisesRegex(ContractViolation, "^SECRET_FIELD_FORBIDDEN(:|$)"):
            ledger.append("SECOND_EVENT", ROLE_GOVERNANCE, "subject-one", {"password": "synthetic"})
        self.assertEqual(ledger.head(), head)
        # After a rotation this configuration cannot follow it holds no key for the next event.
        for label, payload in (
            ("a rotation that names no key", {}),
            ("a rotation to a key it lacks", {"algorithm": "HMAC-SHA256", "key_id": "next-key"}),
        ):
            with self.subTest(event=label):
                ledger = AppendOnlyLedger(self.KEY, clock)
                ledger.append("EVENT_SIGNER_ROTATED", ROLE_GOVERNANCE, "subject-one", payload)
                head = ledger.head()
                with self.assertRaisesRegex(IntegrityViolation, "^EVENT_SIGNER_REQUIRED(:|$)"):
                    ledger.append("SECOND_EVENT", ROLE_GOVERNANCE, "subject-one", {})
                self.assertEqual(ledger.head(), head)
        with self.assertRaisesRegex(IntegrityViolation, "^EVENT_SIGNER_REQUIRED(:|$)"):
            ledger.verify()

    def test_every_key_of_an_event_signer_history_declares_its_own_identity(self) -> None:
        class Anonymous:
            def sign(self, message):
                raise AssertionError("not called")

            def verify(self, message, signature):
                raise AssertionError("not called")

        clock, first = FixedClock(datetime(2026, 8, 1, tzinfo=timezone.utc)), HmacDetachedSigner(b"first", "first-key")
        for label, second in (
            ("no identity", Anonymous()), ("the same key", HmacDetachedSigner(b"other", "first-key"))
        ):
            with self.subTest(second=label):
                with self.assertRaisesRegex(ContractViolation, "^EVENT_SIGNER_HISTORY(:|$)"):
                    AppendOnlyLedger(self.KEY, clock, event_signers=(first, second))

    def test_a_store_path_that_is_no_path_is_refused_by_name(self) -> None:
        for code, store in (
            ("STATE_PATH", SQLiteStateStore), ("LINEAGE_PATH", lambda path: DeclarationLineage(b"k", path))
        ):
            for path in (True, 7, b"state.sqlite"):
                with self.subTest(code=code, path=path):
                    with self.assertRaisesRegex(ContractViolation, f"^{code}(:|$)"):
                        store(path)
            with self.subTest(code=code, path="a directory"), tempfile.TemporaryDirectory() as directory:
                with self.assertRaisesRegex(ContractViolation, f"^{code}: a directory$"):
                    store(directory)

    def test_what_a_stored_file_lacks_is_said_only_where_something_is_known(self) -> None:
        self.assertEqual(columns_detail(("one", "two"), ()), "table absent")
        self.assertEqual(columns_detail((), ()), "")
        for code, detail in (
            (sqlite3.SQLITE_ERROR, "unreadable: SQLITE_ERROR"), (None, None), ("1", None), (True, None)
        ):
            with self.subTest(code=code):
                error = sqlite3.DatabaseError("synthetic")
                error.sqlite_errorcode = code
                self.assertEqual(refuse_unreadable_database(error), detail)

    def test_a_stored_lineage_record_is_held_to_its_form(self) -> None:
        connector, instant = "synthetic-connector", "2026-08-01T10:00:00Z"
        registry = DeclarationLineage(b"synthetic-lineage-key")
        registry.admit(connector, "A" * 64, 0, 2, None, 100)
        opened, honest = registry.record(connector), registry._memory[connector]
        closed = {
            **opened, "state": "CLOSED", "successor_declaration_hash": "B" * 64, "carried_capacity": 5,
            "carried_escrow": 0, "carried_usage": {"units": [{"at": instant, "amount": 1}]}}
        registry._memory[connector] = registry._seal(closed)
        self.assertEqual(registry.record(connector), closed)
        rows = [("no object", 7), ("a list of its fields", sorted(opened))]
        rows += [
            (f"{record['state']} {field} {value!r}", {**record, field: value})
            for record, field, value in (
                (opened, "retired_event_key_ids", 7),
                (opened, "head_declaration_hash", "not a hash"),
                (opened, "revision_index", -1),
                (opened, "revision_budget", 2.5),
                (opened, "effective_capacity", -1),
                (opened, "effective_escrow", -1),
                (opened, "effective_usage", 7),
                (opened, "successor_declaration_hash", "B" * 64),
                (opened, "carried_capacity", 0),
                (opened, "carried_escrow", 0),
                (opened, "carried_usage", {}),
                (closed, "state", "ANOTHER"),
                (closed, "successor_declaration_hash", "not a hash"),
                (closed, "carried_capacity", -1),
                (closed, "carried_escrow", -1),
                (closed, "carried_usage", 7),
                (closed, "carried_usage", {"not an identifier": [{"at": instant, "amount": 1}]}),
                (closed, "carried_usage", {"units": 7}),
                (opened, "retired_event_key_ids", ["b", "a"]),
                (opened, "revision_index", 3),
                (closed, "carried_usage", {"units": [{"at": "text", "amount": 1}]}),
                (closed, "carried_usage", {"units": [{"at": instant, "amount": True}]}),
                (closed, "carried_usage", {"units": [{"at": instant, "amount": 0}]}),
                (closed, "carried_usage", {"units": [{"at": instant, "amount": 1.5}]}),
            )
        ]
        for label, record in rows:
            with self.subTest(record=label):
                stored = registry._memory[connector] = registry._seal(record)
                with self.assertRaises(IntegrityViolation) as caught:
                    registry.record(connector)
                self.assertEqual((caught.exception.code, caught.exception.detail), ("LINEAGE_SHAPE", connector))
                self.assertEqual(caught.exception.__cause__.code, "LINEAGE_SHAPE")
                self.assertEqual(registry._memory[connector], stored)
        registry._memory[connector] = honest
        self.assertEqual(registry.record(connector), opened)

    def test_a_registry_call_the_stored_head_does_not_admit_moves_nothing(self) -> None:
        connector = "synthetic-connector"
        registry = DeclarationLineage(b"synthetic-lineage-key")
        registry.admit(connector, "A" * 64, 0, 2, None, 100)
        registry.require_open_head(connector, "A" * 64)

        def refused(code, call):
            before = dict(registry._memory)
            with self.assertRaises(ContractViolation) as caught:
                call()
            self.assertEqual((caught.exception.code, registry._memory), (code, before))

        refused("REVISION_LINEAGE_UNKNOWN", lambda: registry.record("not an identifier"))
        refused("DECLARATION_SUPERSEDED", lambda: registry.require_open_head(connector, "B" * 64))
        refused("REVISION_PREDECESSOR_NOT_CLOSED",
                lambda: registry.admit(connector, "B" * 64, 1, 2, "A" * 64, 100))
        refused("REVISION_PREDECESSOR_NOT_HEAD", lambda: registry.admit(connector, "B" * 64, 1, 2, None, 100))
        # The head repeats its activation under its own index alone.
        refused("REVISION_PREDECESSOR_NOT_CLOSED",
                lambda: registry.admit(connector, "A" * 64, 1, 2, "A" * 64, 100))
        self.assertEqual(registry.admit(connector, "A" * 64, 0, 2, None, 100), 100)
        self.assertEqual(registry.retired_event_key_ids("another-connector"), frozenset())
        registry.close(connector, "A" * 64, "B" * 64, 100)
        refused("REVISION_LINEAGE_EXISTS", lambda: registry.admit(connector, "A" * 64, 0, 2, None, 100))
        refused("REVISION_PREDECESSOR_NOT_CLOSED",
                lambda: registry.admit(connector, "C" * 64, 1, 2, "A" * 64, 100))
        refused("DECLARATION_SUPERSEDED", lambda: registry.require_open_head(connector, "A" * 64))
        # A repeated close answers what the first one recorded, and only to a well-formed request.
        refused("LINEAGE_SHAPE",
                lambda: registry.close_with_carry(connector, "A" * 64, "B" * 64, 100, 0, {"units": []}))
        self.assertEqual(registry.admit(connector, "B" * 64, 1, 2, "A" * 64, 100), 100)

    # ---- the calls of the engine ----
    def _engine(self, profile=None, declaration=None, grant=None, **options):
        """An active engine that holds the grant, with an intent of its own binding."""
        profile, declaration, grant, intent = bind_fixture(
            profile or self.profile, declaration or self.declaration, grant or self.grant, self.intent
        )
        engine = UniversalConnectionLedger(
            profile,
            declaration,
            signing_key=b"synthetic-reference-signing-key",
            clock=FixedClock(datetime(2026, 8, 1, 10, 0, tzinfo=timezone.utc)),
            runtime_mode="demonstration",
            **options,
        )
        engine.activate(
            "synthetic-approval-owner",
            "evidence://synthetic/declaration-activation",
            actor_scope="nc25.governance",
        )
        engine.issue_grant(grant, actor_scope="nc25.governance")
        return engine, intent

    def _refused(self, code, call, detail=None, kind=ContractViolation) -> None:
        with self.assertRaises(kind) as caught:
            call()
        self.assertEqual(caught.exception.code, code)
        if detail is not None:
            self.assertEqual(caught.exception.detail, detail)

    def _allowed(self, engine, intent):
        evidence = {**self.evidence, "intent_id": intent["intent_id"]}
        result = engine.evaluate_intent(intent, evidence, actor_scope="nc25.operator")
        self.assertEqual(result["disposition"], "ALLOW")
        return result

    def _decision_refused(self, engine, intent, code) -> None:
        """The evaluation refuses, the architect reads the code, and the refusal is all that was recorded."""
        count = engine.ledger.head()["event_count"]
        result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        decision = engine.architect_decision(result["request_hash"], actor_scope="nc25.architect")
        self.assertEqual(
            (result["disposition"], result["permit_hash"], decision["message_code"]), ("REFUSAL", None, code)
        )
        self.assertEqual(engine.permits, {})
        self.assertEqual(
            [event["event_type"] for event in engine.ledger.events_copy()[count:]], ["INTENT_NON_EXECUTABLE"]
        )

    @staticmethod
    def _report(intent, permit_hash):
        return {
            "message_type": "execution_request", "permit_hash": permit_hash, "connector_id": intent["connector_id"],
            "binding": intent["binding"], "state_anchor_hash": intent["state_anchor_hash"], "outcome": "COMMITTED",
            "downstream_receipt_hash": "9" * 64, "committed_at": "2026-08-01T10:00:00Z",
        }

    @staticmethod
    def _successor(engine, profile=None):
        """The next revision of the engine's declaration, bound to `profile` when one is given."""
        successor = copy.deepcopy(engine.declaration)
        successor["declaration_version"] = "9.0.0"
        successor["revision"]["revision_index"] += 1
        successor["revision"]["predecessor_declaration_hash"] = engine.declaration_hash
        if profile is not None:
            successor["profile_binding"]["profile_hash"] = sha256_hex(profile)
        return successor

    def test_every_way_to_an_ed25519_signer_names_the_missing_library(self) -> None:
        for label, call in (
            ("the constructor", lambda: Ed25519DetachedSigner("synthetic-key", None, object())),
            ("a private key", lambda: Ed25519DetachedSigner.from_private_bytes("synthetic-key", b"k" * 32)),
            ("a public key", lambda: Ed25519DetachedSigner.from_public_bytes("synthetic-key", b"k" * 32)),
        ):
            with self.subTest(way=label), patch.multiple(
                "nc25_universal_ledger",
                _ED25519_AVAILABLE=False, Ed25519PrivateKey=None, Ed25519PublicKey=None,
            ):
                self._refused("ED25519_UNAVAILABLE", call)

    def test_an_ed25519_envelope_of_another_length_does_not_verify(self) -> None:
        signer = Ed25519DetachedSigner.generate("synthetic-key")
        envelope = dict(signer.sign(b"message"))
        self.assertTrue(signer.verify(b"message", envelope))
        whole = base64.b64decode(envelope["signature"])
        for changed in (b"", whole[:-1], whole + b"\x00", whole * 2):
            with self.subTest(length=len(changed)):
                text = base64.b64encode(changed).decode("ascii")
                self.assertIs(signer.verify(b"message", {**envelope, "signature": text}), False)

    def test_every_key_of_an_event_signer_history_declares_an_algorithm_and_a_key_id(self) -> None:
        clock = FixedClock(datetime(2026, 8, 1, 10, 0, tzinfo=timezone.utc))
        first = HmacDetachedSigner(b"first-key", "first")
        self.assertEqual(
            AppendOnlyLedger(
                b"chain-key", clock, event_signers=[first, HmacDetachedSigner(b"second-key", "second")]
            ).head()["event_count"],
            0,
        )
        for field, value in (("ALGORITHM", ""), ("ALGORITHM", 5), ("key_id", ""), ("key_id", 5)):
            with self.subTest(field=field, value=value):
                second = HmacDetachedSigner(b"second-key", "second")
                setattr(second, field, value)
                self._refused(
                    "EVENT_SIGNER_HISTORY",
                    lambda: AppendOnlyLedger(b"chain-key", clock, event_signers=[first, second]),
                )

    def test_a_signed_rotation_event_without_a_rotation_payload_is_a_chain_that_does_not_verify(self) -> None:
        clock = FixedClock(datetime(2026, 8, 1, 10, 0, tzinfo=timezone.utc))
        signer = HmacDetachedSigner(b"first-key", "first")
        rotation = {"algorithm": "HMAC-SHA256", "key_id": "second"}

        def chain(payload):
            ledger = AppendOnlyLedger(b"chain-key", clock, event_signer=signer)
            ledger.append("EVENT_SIGNER_ROTATED", "nc25.governance", "subject", rotation)
            event = ledger._events[0]
            event["payload"] = payload
            event["event_hash"] = sha256_hex(
                {key: value for key, value in event.items() if key not in ("event_hash", "signature")}
            )
            event["signature"] = dict(signer.sign(event["event_hash"].encode("ascii")))
            return ledger

        # A rotation to a key this configuration lacks is the other answer, that nothing here can verify it.
        self._refused("EVENT_SIGNER_REQUIRED", chain(rotation).verify, kind=IntegrityViolation)
        for payload in (
            None,
            ["algorithm", "key_id"],
            {**rotation, "note": "text"},
            {**rotation, "algorithm": ""},
            {**rotation, "algorithm": 5},
            {**rotation, "key_id": ""},
            {**rotation, "key_id": 5},
        ):
            with self.subTest(payload=payload):
                self.assertIs(chain(payload).verify(), False)

    def test_working_mode_needs_a_state_file_and_takes_no_lineage_of_the_caller(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nc25-calls-") as folder:
            path = Path(folder) / "state.sqlite"
            for label, options in (
                ("no state file", {}),
                ("a lineage", {"state_path": path, "lineage": DeclarationLineage(b"synthetic-lineage-key")}),
            ):
                with self.subTest(given=label):
                    self._refused("PROTECTED_STATE_REQUIRED", lambda: UniversalConnectionLedger(
                        self.profile, self.declaration, signing_key=b"synthetic-reference-signing-key", **options
                    ))
                    self.assertEqual(list(Path(folder).iterdir()), [])

    def test_a_permit_signer_that_cannot_serve_is_not_rotated_in(self) -> None:
        engine, _intent = self._engine()
        nameless = HmacDetachedSigner(b"second-key", "second")
        nameless.key_id = ""
        current, registered = engine._permit_signer, dict(engine._permit_verifiers)
        for code, signer in (("PERMIT_SIGNER_INVALID", object()), ("SIGNATURE_KEY_ID", nameless)):
            with self.subTest(code=code):
                self._refused(code, lambda: engine.rotate_permit_signer(signer, actor_scope="nc25.governance"))
                self.assertIs(engine._permit_signer, current)
                self.assertEqual(engine._permit_verifiers, registered)

    def test_an_event_key_whose_probe_is_not_its_own_envelope_is_not_rotated_in(self) -> None:
        class Altered:
            """Signs under its own key, changes the envelope and accepts what it changed."""

            ALGORITHM, key_id = "HMAC-SHA256", "second"

            def __init__(self, change):
                self.inner, self.change = HmacDetachedSigner(b"second-key", "second"), change

            def sign(self, message):
                return self.change(dict(self.inner.sign(message)))

            def verify(self, message, signature):
                return signature == self.sign(message)

        for label, change, code in (
            ("its own envelope", lambda envelope: envelope, None),
            ("a field more", lambda envelope: {**envelope, "note": "text"}, "EVENT_SIGNER_POSSESSION"),
            ("a field less", lambda envelope: {"key_id": "second"}, "EVENT_SIGNER_POSSESSION"),
            ("another key id", lambda envelope: {**envelope, "key_id": "third"}, "EVENT_SIGNER_POSSESSION"),
            ("another algorithm", lambda envelope: {**envelope, "algorithm": "other"}, "EVENT_SIGNER_POSSESSION"),
        ):
            with self.subTest(probe=label):
                engine, _intent = self._engine(
                    event_signers=[HmacDetachedSigner(b"first-key", "first"), Altered(change)]
                )
                before = engine.ledger.head()
                if code is None:
                    engine.rotate_event_signer(actor_scope="nc25.governance")
                    self.assertEqual(engine.ledger.head()["event_count"], before["event_count"] + 1)
                else:
                    self._refused(code, lambda: engine.rotate_event_signer(actor_scope="nc25.governance"))
                    self.assertEqual(engine.ledger.head(), before)
                self.assertTrue(engine.ledger.verify())

    def test_a_permit_whose_signature_is_no_envelope_is_refused_by_name(self) -> None:
        engine, intent = self._engine()
        permit_hash = self._allowed(engine, intent)["permit_hash"]
        record = engine.permits[permit_hash]
        signature = record.signature
        for envelope in (None, sorted(signature), {**signature, "note": "text"}, {**signature, "key_id": 5}):
            with self.subTest(envelope=envelope):
                record.signature = envelope
                self._refused(
                    "PERMIT_SIGNATURE_ENVELOPE",
                    lambda: engine.architect_permit_verification(permit_hash, actor_scope="nc25.architect"),
                    kind=IntegrityViolation,
                )

    def test_a_stored_resolver_record_of_another_shape_is_told_from_another_wiring(self) -> None:
        engine, _intent = self._engine()
        absent = {"wired": False, "configuration_id": None}
        named = {"wired": True, "configuration_id": "synthetic-resolver"}
        for label, record, code in (
            ("another wiring", {"evidence_resolver": named, "control_resolver": absent},
             "STATE_RESOLVER_CONFIGURATION_MISMATCH"),
            ("a place less", {"evidence_resolver": absent}, "STATE_SHAPE"),
            ("a place more", {"evidence_resolver": absent, "control_resolver": absent, "other": absent},
             "STATE_SHAPE"),
            ("a field less", {"evidence_resolver": absent, "control_resolver": {"wired": False}}, "STATE_SHAPE"),
            ("a field more", {"evidence_resolver": absent, "control_resolver": {**absent, "note": 1}},
             "STATE_SHAPE"),
            ("a number for a name", {"evidence_resolver": absent, "control_resolver": {**named, "configuration_id": 5}},
             "STATE_SHAPE"),
            ("a name that is no identifier",
             {"evidence_resolver": absent, "control_resolver": {**named, "configuration_id": "two words"}},
             "STATE_SHAPE"),
        ):
            with self.subTest(record=label):
                before = engine._snapshot_state()
                state = {**copy.deepcopy(before), "resolver_configuration": record}
                self._refused(code, lambda: engine._restore_state(state), kind=IntegrityViolation)
                self.assertEqual(engine._snapshot_state(), before)

    def test_an_activation_names_its_evidence(self) -> None:
        profile, declaration, _grant, _intent = bind_fixture(
            self.profile, self.declaration, self.grant, self.intent
        )
        engine = UniversalConnectionLedger(
            profile, declaration, signing_key=b"synthetic-reference-signing-key",
            clock=FixedClock(datetime(2026, 8, 1, 10, 0, tzinfo=timezone.utc)), runtime_mode="demonstration",
        )
        for reference in ("", None):
            with self.subTest(reference=reference):
                self._refused("ACTIVATION_EVIDENCE_REQUIRED", lambda: engine.activate(
                    "synthetic-approval-owner", reference, actor_scope="nc25.governance"
                ))
                self.assertEqual((engine.status, engine.ledger.head()["event_count"]), ("DRAFT", 0))

    def test_a_close_refuses_a_successor_whose_profile_does_not_hold(self) -> None:
        class Text(str):
            """A string of another class, which could answer a comparison differently."""

        lineage = DeclarationLineage(b"synthetic-lineage-key")
        engine, _intent = self._engine(lineage=lineage)
        connector_id = engine.declaration["connector"]["connector_id"]
        unsafe = copy.deepcopy(engine.profile)
        unsafe["failure_posture"]["ambiguity"] = "ALLOW"
        foreign_text = copy.deepcopy(engine.profile)
        foreign_text["domain"]["domain_name"] = Text(foreign_text["domain"]["domain_name"])
        unbound = {**self._successor(engine), "profile_binding": []}
        missing = {key: value for key, value in self._successor(engine).items() if key != "profile_binding"}
        before = (lineage.record(connector_id), engine.ledger.head())
        for label, code, successor, profile in (
            ("a profile that is not valid", "FIXED_FAILURE_POSTURE", self._successor(engine, unsafe), unsafe),
            ("a profile with other text", "PROFILE_FIELDS", self._successor(engine), foreign_text),
            ("a binding that is no object", "PROFILE_BINDING", unbound, None),
            ("no binding", "PROFILE_BINDING", missing, None),
        ):
            with self.subTest(successor=label):
                self._refused(code, lambda: engine.close_for_revision(
                    sha256_hex(successor), actor_scope="nc25.governance",
                    successor_declaration=successor, successor_profile=profile,
                ))
                self.assertEqual((lineage.record(connector_id), engine.ledger.head()), before)
                self.assertEqual(engine.status, "ACTIVE")

    def test_a_declaration_without_a_discharge_hands_its_escrow_to_a_successor_that_has_one(self) -> None:
        # The registry was closed directly, so the declaration holds an escrow that none of its
        # actions draws on, and it has no cost to compare with the successor's.
        profile = copy.deepcopy(self.profile)
        post = next(item for item in profile["action_alphabet"] if item["action_id"] == "BANK_PAYMENT_POST")
        profile["action_alphabet"].append({**post, "action_id": "BANK_PAYMENT_RETURN", "draws_on_escrow": True})
        post["structural_escrow"] = post["structural_cost"]
        for requirement in profile["evidence_requirements"]:
            if "BANK_PAYMENT_POST" in requirement["applies_to_action_ids"]:
                requirement["applies_to_action_ids"].append("BANK_PAYMENT_RETURN")
        witness = profile["mapping_witness"]
        witness["covered_action_ids"].append("BANK_PAYMENT_RETURN")
        witness["witness_hash"] = mapping_witness_hash(profile)

        pairing = copy.deepcopy(self.declaration)
        pairing["mapping_witness_binding"]["witness_hash"] = witness["witness_hash"]
        reading = copy.deepcopy(pairing)
        reading["revision"].update(revision_index=1, predecessor_declaration_hash="A" * 64)
        reading["instance_scope"]["action_ids"].remove("BANK_PAYMENT_POST")
        del reading["instance_scope"]["action_target_bindings"]["BANK_PAYMENT_POST"]
        grant = {**self.grant, "permitted_action_ids": ["BANK_PAYMENT_STATUS_READ"]}

        connector_id = reading["connector"]["connector_id"]
        bound = bind_fixture(profile, reading, grant, self.intent)[1]
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        lineage.admit(connector_id, "A" * 64, 0, 3, None, 1000)
        lineage.close_with_escrow(connector_id, "A" * 64, sha256_hex(bound), 400, 100)
        engine, _intent = self._engine(profile, reading, grant, lineage=lineage)
        self.assertEqual((engine.structural_remaining, engine.structural_escrow), (400, 100))

        successor = self._successor(engine)
        scope = successor["instance_scope"] = copy.deepcopy(pairing["instance_scope"])
        scope["action_ids"].append("BANK_PAYMENT_RETURN")
        scope["action_target_bindings"]["BANK_PAYMENT_RETURN"] = ["bank-sandbox-ledger"]
        closed = engine.close_for_revision(
            sha256_hex(successor), actor_scope="nc25.governance", successor_declaration=successor
        )
        self.assertEqual((closed["carried_capacity"], closed["carried_escrow"]), (400, 100))
        self.assertEqual(engine.status, "SUPERSEDED")

    def test_a_grant_is_not_issued_after_the_registry_closed_the_declaration(self) -> None:
        # The close came from elsewhere, so this engine's own status still reads ACTIVE.
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        engine, _intent = self._engine(lineage=lineage)
        lineage.close(engine.declaration["connector"]["connector_id"], engine.declaration_hash, "B" * 64, 5)
        before, grants = engine.ledger.head(), copy.deepcopy(engine.grants)
        another = {**grants["synthetic-grant-001"], "grant_id": "synthetic-grant-002"}
        self.assertEqual(engine.status, "ACTIVE")
        self._refused("DECLARATION_SUPERSEDED", lambda: engine.issue_grant(another, actor_scope="nc25.governance"))
        self.assertEqual((engine.ledger.head(), engine.grants), (before, grants))

    def test_a_revocation_names_its_evidence(self) -> None:
        engine, _intent = self._engine()
        revocation = {
            "message_type": "authority_revocation",
            "grant_id": "synthetic-grant-001",
            "declaration_hash": engine.declaration_hash,
            "revoked_at": "2026-08-01T10:00:00Z",
            "revoked_by": "synthetic-authority-issuer",
            "reason_code": "SYNTHETIC_REASON",
            "evidence_ref": "evidence://synthetic/revocation",
        }
        before = engine.ledger.head()
        for reference in ("", 5, None):
            with self.subTest(reference=reference):
                self._refused("REVOCATION_EVIDENCE_REQUIRED", lambda: engine.revoke_grant(
                    {**revocation, "evidence_ref": reference}, actor_scope="nc25.governance"
                ))
                self.assertEqual((engine.ledger.head(), engine.revoked_grants), (before, set()))
        engine.revoke_grant(revocation, actor_scope="nc25.governance")
        self.assertEqual(engine.revoked_grants, {"synthetic-grant-001"})
        # The same document is no replay any more. It would hand out a grant that gives nothing.
        after, grant = engine.ledger.head(), copy.deepcopy(engine.grants["synthetic-grant-001"])
        self._refused(
            "AUTHORITY_REVOKED", lambda: engine.issue_grant(grant, actor_scope="nc25.governance"), "synthetic-grant-001"
        )
        self.assertEqual(engine.ledger.head(), after)

    def test_a_resolver_answer_of_another_shape_is_a_recorded_refusal(self) -> None:
        def controls(change):
            def resolver(intent, _at):
                fields = ("prerequisite_results", "hard_block_flags", "manual_review_flags", "ambiguity_flags")
                return change({field: intent[field] for field in fields})
            return {"control_resolver": resolver}

        def evidence(change):
            return {"evidence_resolver": lambda _intent, submitted, _at: change(submitted)}

        for label, options, code in (
            ("the controls as submitted", controls(lambda answer: answer), None),
            ("controls that are null", controls(lambda answer: None), "CONTROL_RESOLUTION_INVALID"),
            ("controls as a list of their names", controls(list), "CONTROL_RESOLUTION_INVALID"),
            ("controls with a field more", controls(lambda answer: {**answer, "note": "text"}),
             "CONTROL_RESOLUTION_INVALID"),
            ("flags that are null", controls(lambda answer: {**answer, "hard_block_flags": None}),
             "CONTROL_RESOLUTION_INVALID"),
            ("flags as a list of their names",
             controls(lambda answer: {**answer, "hard_block_flags": list(answer["hard_block_flags"])}),
             "CONTROL_RESOLUTION_INVALID"),
            ("flags with a name more", controls(
                lambda answer: {**answer, "hard_block_flags": {**answer["hard_block_flags"], "ANOTHER": False}}),
             "CONTROL_RESOLUTION_INVALID"),
            ("a flag that is no boolean", controls(
                lambda answer: {**answer, "hard_block_flags": dict.fromkeys(answer["hard_block_flags"], 0)}),
             "CONTROL_RESOLUTION_INVALID"),
            ("ambiguity as a map", controls(lambda answer: {**answer, "ambiguity_flags": {}}),
             "CONTROL_RESOLUTION_INVALID"),
            ("ambiguity as a text", controls(lambda answer: {**answer, "ambiguity_flags": ""}),
             "CONTROL_RESOLUTION_INVALID"),
            ("the evidence as submitted", evidence(lambda answer: answer), None),
            ("evidence that is null", evidence(lambda answer: None), "EVIDENCE_RESOLUTION_INVALID"),
            ("evidence as a list of pairs", evidence(lambda answer: list(answer.items())),
             "EVIDENCE_RESOLUTION_INVALID"),
            ("evidence with a number JSON does not have", evidence(lambda answer: {**answer, "note": float("nan")}),
             "EVIDENCE_RESOLUTION_INVALID"),
        ):
            with self.subTest(answer=label):
                engine, intent = self._engine(**options)
                if code is None:
                    self._allowed(engine, intent)
                    continue
                now = engine.clock.now()
                if "control_resolver" in options:
                    with self.assertRaises(ContractViolation) as caught:
                        engine._resolve_controls(intent, now)
                    behind = getattr(caught.exception.__cause__, "code", code)
                    self.assertEqual(caught.exception.code, code)
                    self.assertIn(behind, (code, "AMBIGUITY_FLAGS"))
                else:
                    self._refused(code, lambda: engine._resolve_evidence_bundle(intent, self.evidence, now))
                self._decision_refused(engine, intent, "AUTHORITATIVE_RESOLUTION_FAILED")

    def test_evidence_with_a_secret_field_is_refused_before_a_resolver_or_a_record(self) -> None:
        asked = []

        def resolver(_intent, submitted, _at):
            asked.append(submitted)
            return submitted

        in_an_item = copy.deepcopy(self.evidence)
        in_an_item["items"][0]["api_password"] = "synthetic"
        for label, options in (("no resolver", {}), ("a resolver", {"evidence_resolver": resolver})):
            for code, evidence in (
                ("EVIDENCE_BUNDLE_FIELDS", {**self.evidence, "api_password": "synthetic"}),
                ("EVIDENCE_ITEM", in_an_item),
            ):
                with self.subTest(engine=label, code=code):
                    engine, intent = self._engine(**options)
                    before = engine.ledger.head()
                    self._refused(
                        code, lambda: engine.evaluate_intent(intent, evidence, actor_scope="nc25.operator"))
                    self.assertEqual((engine.ledger.head(), engine.idempotency, asked), (before, {}, []))

    def test_an_intent_outside_the_issued_grant_or_the_declared_scope_is_refused(self) -> None:
        for code, granted, asked in (
            ("AUTHORITY_SUBJECT_MISMATCH", {}, {"requester_id": "another-workload"}),
            ("ACTION_OUT_OF_SCOPE", {"permitted_action_ids": ["BANK_PAYMENT_STATUS_READ"]}, {}),
            ("TARGET_OUT_OF_SCOPE", {"target_system_ids": ["bank-sandbox-query"]}, {}),
            ("ACTION_TARGET_MISMATCH", {}, {"target_system_id": "bank-sandbox-query"}),
            ("SCOPE_VALUE_OUT_OF_RANGE", {}, {"scope": {**self.intent["scope"], "region": "FR"}}),
        ):
            with self.subTest(code=code):
                engine, intent = self._engine(grant={**self.grant, **granted})
                self._decision_refused(engine, {**intent, **asked}, code)

    def test_a_held_grant_that_changed_gives_nothing_beyond_the_declaration(self) -> None:
        # Issue and restore hold a grant to its connector, its binding and the declared lists. The
        # evaluation holds it to them again, so a record changed in memory admits nothing more.
        binding = {"declaration_version": "9.9.9"}
        for code, held, asked in (
            ("AUTHORITY_SUBJECT_MISMATCH", {"connector_id": "another-connector"}, {}),
            ("AUTHORITY_SUBJECT_MISMATCH", {"binding": binding}, {}),
            ("ACTION_OUT_OF_SCOPE", {"permitted_action_ids": ["OTHER_ACTION"]}, {"action_id": "OTHER_ACTION"}),
            ("TARGET_OUT_OF_SCOPE", {"target_system_ids": ["other-system"]}, {"target_system_id": "other-system"}),
        ):
            with self.subTest(code=code, held=sorted(held)):
                engine, intent = self._engine()
                grant = engine.grants["synthetic-grant-001"]
                grant.update({**held, "binding": {**grant["binding"], **held.get("binding", {})}})
                self._decision_refused(engine, {**intent, **asked}, code)

    def test_an_action_whose_effect_class_is_not_declared_is_refused(self) -> None:
        engine, intent = self._engine()
        action = {**engine._actions["BANK_PAYMENT_POST"], "effect_class_id": "OTHER_EFFECT"}
        with patch.dict(engine._actions, BANK_PAYMENT_POST=action):
            self._decision_refused(engine, intent, "EFFECT_OUT_OF_SCOPE")

    def test_an_execution_report_that_is_no_object_is_refused_by_name(self) -> None:
        engine, intent = self._engine()
        permit_hash = self._allowed(engine, intent)["permit_hash"]
        before = engine._snapshot_state()
        for report in (None, 5, "text", [5], {5: "text"}):
            with self.subTest(report=report):
                self._refused("EXECUTION_FIELDS", lambda: engine.commit_execution(
                    report, actor_scope="nc25.executor", route_permit_hash=permit_hash
                ))
                self.assertEqual(engine._snapshot_state(), before)

    def test_a_permit_is_verified_under_its_hash_in_either_case(self) -> None:
        engine, intent = self._engine()
        permit_hash = self._allowed(engine, intent)["permit_hash"]

        def verified(name):
            return engine.architect_permit_verification(name, actor_scope="nc25.architect")

        for name in (permit_hash, permit_hash.lower()):
            self.assertEqual(verified(name), {"permit_hash": permit_hash, "verified": True})
        for name in ("text", permit_hash + "\n", None, 5):
            with self.subTest(name=name):
                self._refused("PERMIT_HASH", lambda: verified(name))
        self._refused("PERMIT_UNKNOWN", lambda: verified("A" * 64))

    def test_the_state_anchor_of_a_retry_is_read_in_either_case(self) -> None:
        engine, intent = self._engine()
        permit_hash = self._allowed(engine, {**intent, "state_anchor_hash": "ab" * 32})["permit_hash"]
        for anchor, expected in (
            ("AB" * 32, {"permit_hash": permit_hash, "verified": True}),
            ("ab" * 32, {"permit_hash": permit_hash, "verified": True}),
            ("cd" * 32, {"permit_hash": permit_hash, "verified": False, "reason": "STATE_ANCHOR_CHANGED"}),
            ("text", {"permit_hash": permit_hash, "verified": False, "reason": "STATE_ANCHOR_CHANGED"}),
        ):
            with self.subTest(anchor=anchor[:4]):
                self.assertEqual(engine.architect_permit_verification(
                    permit_hash, actor_scope="nc25.architect", state_anchor_hash=anchor
                ), expected)

    def test_the_check_before_a_send_names_what_ended_the_permit(self) -> None:
        def at(field, **delta):
            def move(engine, body):
                engine.clock = FixedClock(parse_utc(body[field]) + timedelta(**delta))
            return move

        def revoke(engine, body):
            engine.revoke_grant({
                "message_type": "authority_revocation", "grant_id": body["authority_grant_id"],
                "declaration_hash": engine.declaration_hash, "revoked_at": "2026-08-01T10:00:00Z",
                "revoked_by": "synthetic-authority-issuer", "reason_code": "SYNTHETIC_REASON",
                "evidence_ref": "evidence://synthetic/revocation",
            }, actor_scope="nc25.governance")

        short = {**self.grant, "valid_until": "2026-08-01T10:01:00Z"}  # the permit then ends with its grant
        for label, grant, change, reason in (
            ("just before its end", None, at("expires_at", microseconds=-1), None),
            ("at its end", None, at("expires_at"), "PERMIT_EXPIRED"),
            ("five seconds before its issue", None, at("issued_at", seconds=-5), None),
            ("earlier still", None, at("issued_at", seconds=-5, microseconds=-1), "EXECUTION_TIME_PRECEDES_PERMIT"),
            ("its grant revoked", None, revoke, "AUTHORITY_REVOKED"),
            ("its grant ended", short, at("expires_at"), "AUTHORITY_EXPIRED"),
        ):
            with self.subTest(permit=label):
                engine, intent = self._engine(grant=grant)
                permit_hash = self._allowed(engine, intent)["permit_hash"]
                change(engine, engine.architect_permit(permit_hash, actor_scope="nc25.architect")["permit_body"])
                answer = engine.architect_permit_verification(
                    permit_hash, actor_scope="nc25.architect", state_anchor_hash=intent["state_anchor_hash"])
                self.assertEqual((answer["verified"], answer.get("reason")), (reason is None, reason))

    def test_a_report_is_taken_until_the_instant_the_permit_ends(self) -> None:
        for label, early, code in (("just before", 1, None), ("at the end", 0, "PERMIT_EXPIRED")):
            with self.subTest(now=label):
                engine, intent = self._engine()
                permit_hash = self._allowed(engine, intent)["permit_hash"]
                body = engine.architect_permit(permit_hash, actor_scope="nc25.architect")["permit_body"]
                ends = parse_utc(body["expires_at"])
                engine.clock = FixedClock(ends - timedelta(microseconds=early))
                report = {**self._report(intent, permit_hash), "committed_at": utc_text(ends - timedelta(seconds=1))}

                def commit():
                    return engine.commit_execution(report, actor_scope="nc25.executor", route_permit_hash=permit_hash)

                if code is None:
                    self.assertEqual(commit()["outcome"], "COMMITTED")
                else:
                    self._refused(code, commit)
                    permit = engine.architect_permit(permit_hash, actor_scope="nc25.architect")
                    self.assertEqual((permit["reservation_active"], permit["invalidated_reason"]), (False, code))

    def test_a_retry_after_the_declaration_ended_is_refused_for_the_declaration(self) -> None:
        engine, intent = self._engine()
        permit_hash = self._allowed(engine, intent)["permit_hash"]
        engine.clock.advance(days=400)
        self._refused("DECLARATION_OUTSIDE_VALIDITY", lambda: engine.architect_permit_verification(
            permit_hash, actor_scope="nc25.architect", state_anchor_hash=intent["state_anchor_hash"]
        ))

    @staticmethod
    def _another(intent, name, **changed):
        return {**intent, "intent_id": f"intent-{name}", "idempotency_key": f"key-{name}", **changed}

    @staticmethod
    def _revocation(engine, grant_id):
        return {
            "message_type": "authority_revocation", "grant_id": grant_id, "declaration_hash": engine.declaration_hash,
            "revoked_at": "2026-08-01T10:00:00Z", "revoked_by": "synthetic-authority-issuer",
            "reason_code": "SYNTHETIC_REASON", "evidence_ref": "evidence://synthetic/revocation",
        }

    def _lifecycle(self, engine, permit_hash):
        permit = engine.architect_permit(permit_hash, actor_scope="nc25.architect")
        return permit["reservation_active"], permit["invalidated_reason"]

    def test_a_revocation_ends_its_own_permits_and_each_keeps_its_first_reason(self) -> None:
        engine, intent = self._engine()
        second = {**engine.grants["synthetic-grant-001"], "grant_id": "synthetic-grant-002"}
        engine.issue_grant(second, actor_scope="nc25.governance")
        kept = self._allowed(engine, intent)["permit_hash"]
        ended = self._allowed(
            engine, self._another(intent, "second", authority_grant_id="synthetic-grant-002"))["permit_hash"]
        engine.revoke_grant(self._revocation(engine, "synthetic-grant-002"), actor_scope="nc25.governance")
        self.assertEqual((self._lifecycle(engine, kept), self._lifecycle(engine, ended)),
                         ((True, None), (False, "AUTHORITY_REVOKED")))
        # The same for a key: what the next key signed stays.
        retired = engine._permit_signer.key_id
        engine.rotate_permit_signer(HmacDetachedSigner(b"next", "next-key"), actor_scope="nc25.governance")
        under_the_next = self._allowed(engine, self._another(intent, "third"))["permit_hash"]
        engine.revoke_permit_key(retired, actor_scope="nc25.governance")
        self.assertEqual((self._lifecycle(engine, kept), self._lifecycle(engine, under_the_next)),
                         ((False, "PERMIT_KEY_REVOKED"), (True, None)))
        # Time ends the one that is still live and renames none of the others.
        engine.clock.advance(seconds=600)
        self._allowed(engine, self._another(intent, "fourth"))
        self.assertEqual([self._lifecycle(engine, permit)[1] for permit in (kept, ended, under_the_next)],
                         ["PERMIT_KEY_REVOKED", "AUTHORITY_REVOKED", "PERMIT_EXPIRED"])

    def test_a_revoked_key_is_no_key_of_the_engine_any_more(self) -> None:
        engine, _intent = self._engine()
        retired = engine._permit_signer.key_id
        engine.rotate_permit_signer(HmacDetachedSigner(b"next", "next-key"), actor_scope="nc25.governance")
        engine.revoke_permit_key(retired, actor_scope="nc25.governance")
        self._refused("PERMIT_KEY_NOT_REGISTERED",
                      lambda: engine.revoke_permit_key(retired, actor_scope="nc25.governance"))
        # Nor of another process that kept it beside its new one and reads the state.
        stored = self._stored_ledger()
        first, other = stored.engine, stored.reopen()
        retired = first._permit_signer.key_id
        for engine in (first, other):
            engine.rotate_permit_signer(HmacDetachedSigner(b"next", "next-key"), actor_scope="nc25.governance")
        first.revoke_permit_key(retired, actor_scope="nc25.governance")
        self._refused("PERMIT_KEY_NOT_REGISTERED",
                      lambda: other.revoke_permit_key(retired, actor_scope="nc25.governance"))

    def test_a_permit_that_ended_frees_the_window_it_claimed(self) -> None:
        engine, intent = self._engine()

        def claims(name):
            changed = self._another(intent, name, resource_claims={"money_minor_units": 50000})
            result = engine.evaluate_intent(
                changed, {**self.evidence, "intent_id": changed["intent_id"]}, actor_scope="nc25.operator")
            return engine.architect_decision(result["request_hash"], actor_scope="nc25.architect")["message_code"]

        self.assertEqual({claims(f"live-{number}") for number in range(5)}, {"ALLOW_ISSUED"})
        self.assertEqual(claims("past-the-window"), "RESOURCE_WINDOW_LIMIT")
        engine.clock.advance(seconds=600)
        self.assertEqual(claims("once-they-expired"), "ALLOW_ISSUED")

    def test_a_failed_report_is_taken_whatever_the_window_holds(self) -> None:
        engine, intent = self._engine()
        permit_hash = self._allowed(engine, intent)["permit_hash"]
        engine.committed_resources.append((engine.clock.now(), {"money_minor_units": 10**9}))
        report = {**self._report(intent, permit_hash), "outcome": "FAILED", "downstream_receipt_hash": None}
        receipt = engine.commit_execution(report, actor_scope="nc25.executor", route_permit_hash=permit_hash)
        self.assertEqual((receipt["outcome"], receipt["resource_debits"]), ("FAILED", {"money_minor_units": 0}))

    def test_a_close_carries_no_usage_of_a_resource_without_a_limit(self) -> None:
        registry = DeclarationLineage(b"synthetic-lineage-key")
        engine, _intent = self._engine(lineage=registry)
        engine.committed_resources.append((engine.clock.now(), {"units_of_another_resource": 7, "query_units": 1}))
        engine.close_for_revision("B" * 64, actor_scope="nc25.governance")
        self.assertEqual(
            list(registry.record(engine.declaration["connector"]["connector_id"])["carried_usage"]), ["query_units"])

    def test_a_close_carries_the_claims_of_live_permits_alone(self) -> None:
        registry = DeclarationLineage(b"synthetic-lineage-key")
        engine, intent = self._engine(lineage=registry)
        second = {**engine.grants["synthetic-grant-001"], "grant_id": "synthetic-grant-002"}
        engine.issue_grant(second, actor_scope="nc25.governance")
        live = engine.architect_permit(self._allowed(engine, intent)["permit_hash"], actor_scope="nc25.architect")
        self._allowed(engine, self._another(intent, "second", authority_grant_id="synthetic-grant-002"))
        engine.revoke_grant(self._revocation(engine, "synthetic-grant-002"), actor_scope="nc25.governance")
        engine.close_for_revision("B" * 64, actor_scope="nc25.governance")
        self.assertEqual(
            registry.record(engine.declaration["connector"]["connector_id"])["carried_usage"],
            {"money_minor_units": [{"at": live["permit_body"]["expires_at"], "amount": 12500}]})

    def test_a_grant_a_stored_state_calls_revoked_ends_its_live_permit_at_the_next_question(self) -> None:
        with tempfile.TemporaryDirectory(prefix="nc25-revoked-") as folder:
            engine, intent = self._engine(state_path=Path(folder) / "state.sqlite")
            permit_hash = self._allowed(engine, intent)["permit_hash"]
            store = SQLiteStateStore(Path(folder) / "state.sqlite")
            state = {**engine._snapshot_state(), "revoked_grants": ["synthetic-grant-001"]}
            with closing(store.begin_immediate()) as connection:
                store.save(connection, engine.declaration_hash, engine.profile_hash, self.KEY, state)
                connection.commit()
            result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
            self.assertEqual((result["disposition"], result["permit_hash"]), ("REFUSAL", None))
            self.assertEqual(self._lifecycle(engine, permit_hash), (False, "AUTHORITY_REVOKED"))

    def test_each_claim_rule_admits_what_it_names(self) -> None:
        read = {"action_id": "BANK_PAYMENT_STATUS_READ", "target_system_id": "bank-sandbox-query"}
        for label, resource, rule, action, claims, code in (
            ("nothing where nothing is due", 0, "ZERO", {}, {"money_minor_units": 0}, None),
            ("something where nothing is due", 0, "ZERO", {}, {"money_minor_units": 1}, "RESOURCE_MUST_BE_ZERO"),
            ("nothing for an effect", 0, "POSITIVE_IF_EFFECTFUL", {}, {"money_minor_units": 0},
             "EFFECTFUL_RESOURCE_MUST_BE_POSITIVE"),
            ("nothing for a read", 1, "POSITIVE_IF_EFFECTFUL", read, {"query_units": 0}, None),
            ("nothing where something is due", 1, "POSITIVE", read, {"query_units": 0}, "RESOURCE_MUST_BE_POSITIVE"),
        ):
            with self.subTest(claim=label):
                engine, intent = self._engine(
                    profile=self._with(self.profile, "resource_catalog", resource, "claim_rule", rule))
                intent = {**intent, **action, "resource_claims": claims}
                evidence = copy.deepcopy(self.evidence)
                evidence["items"].append({**evidence["items"][0], "evidence_type": "ACCESS_AUTHORIZATION"})
                result = engine.evaluate_intent(intent, evidence, actor_scope="nc25.operator")
                decision = engine.architect_decision(result["request_hash"], actor_scope="nc25.architect")
                self.assertEqual((result["disposition"], decision["message_code"]),
                                 ("ALLOW", "ALLOW_ISSUED") if code is None else ("REFUSAL", code))

    def test_evidence_a_resolver_dates_ahead_or_nowhere_is_a_recorded_refusal(self) -> None:
        for collected_at, admitted in (
            ("2026-08-01T10:00:05Z", True), ("2026-08-01T10:00:05.000001Z", False), ("text", False),
        ):
            with self.subTest(collected_at=collected_at):
                engine, intent = self._engine(
                    evidence_resolver=lambda _intent, submitted, _at: {**submitted, "collected_at": collected_at})
                if admitted:
                    self._allowed(engine, intent)
                else:
                    self._decision_refused(engine, intent, "AUTHORITATIVE_RESOLUTION_FAILED")

    def test_a_failed_execution_uses_nothing_up_and_stands_in_no_projection(self) -> None:
        engine, intent = self._engine()
        permit_hash = self._allowed(engine, intent)["permit_hash"]

        def used():
            return engine.structural_remaining, engine.structural_escrow, list(engine.committed_resources)

        before = used()
        receipt = engine.commit_execution(
            {**self._report(intent, permit_hash), "outcome": "FAILED", "downstream_receipt_hash": None},
            actor_scope="nc25.executor", route_permit_hash=permit_hash)
        self.assertEqual((receipt["outcome"], receipt["structural_debit"], receipt["resource_debits"]),
                         ("FAILED", 0, {"money_minor_units": 0}))
        self.assertEqual((used(), self._lifecycle(engine, permit_hash)), (before, (False, None)))
        signer = Ed25519DetachedSigner.generate("synthetic-observer-key")
        export = build_observer_export(engine, signer, actor_scope="nc25.architect")
        self.assertEqual([event["record"]["message_code"] for event in export["events"]], ["EXECUTION_AUTHORIZED"])

    def test_an_event_signer_that_declares_nothing_of_itself_signs_a_chain(self) -> None:
        # The protocol asks for sign and verify alone, and only a signer that declares both names is compared.
        keyed = HmacDetachedSigner(b"synthetic-key", "synthetic-key")

        class Bare:
            def sign(self, message):
                return keyed.sign(message)

            def verify(self, message, signature):
                return keyed.verify(message, signature)

        class Named(Bare):
            key_id = "another-name"

        class Typed(Bare):
            ALGORITHM = "another-algorithm"

        for signer in (Bare(), Named(), Typed()):
            with self.subTest(signer=type(signer).__name__):
                engine, intent = self._engine(event_signer=signer, lineage=DeclarationLineage(b"synthetic-lineage-key"))
                self._allowed(engine, intent)
                self.assertTrue(engine.ledger.verify())

    def test_a_chain_under_another_algorithm_asks_for_its_signer(self) -> None:
        clock = FixedClock(datetime(2026, 8, 1, 10, 0, tzinfo=timezone.utc))
        chain = AppendOnlyLedger(self.KEY, clock, HmacDetachedSigner(b"synthetic-key", "one-name"))
        chain.append("SYNTHETIC", ROLE_GOVERNANCE, "subject", {})
        for label, signer in (("another algorithm", Ed25519DetachedSigner.generate("one-name")),
                              ("another name", HmacDetachedSigner(b"synthetic-key", "another-name"))):
            with self.subTest(configured=label):
                reader = AppendOnlyLedger(self.KEY, clock, signer)
                reader._restore_events(chain.events_copy())
                self._refused("EVENT_SIGNER_REQUIRED", reader.verify, kind=IntegrityViolation)

    def test_a_state_file_nobody_wrote_reads_as_a_draft_until_the_activation(self) -> None:
        profile, declaration, _grant, _intent = bind_fixture(self.profile, self.declaration, self.grant, self.intent)
        with tempfile.TemporaryDirectory(prefix="nc25-draft-") as folder:
            engine = UniversalConnectionLedger(
                profile, declaration, signing_key=self.KEY, state_path=Path(folder) / "state.sqlite",
                clock=FixedClock(datetime(2026, 8, 1, 10, 0, tzinfo=timezone.utc)), runtime_mode="demonstration")

            def shown():
                record = engine.registry_record(declaration["connector"]["connector_id"], actor_scope="nc25.architect")
                return record["status"], record["activated_at"], record["latest_receipt_root"]

            self.assertEqual(engine.ledger_head(actor_scope="nc25.architect")["event_count"], 0)
            self.assertEqual(shown(), ("DRAFT", None, None))
            engine.clock.advance(seconds=7)
            engine.activate(
                "synthetic-approval-owner", "evidence://synthetic/activation", actor_scope="nc25.governance")
            self.assertEqual(shown(), ("ACTIVE", "2026-08-01T10:00:07Z", None))
            # A first declaration takes no usage over, and its activation names none.
            self.assertNotIn("carried_window_usage", engine.ledger.events_copy()[0]["payload"])

    def test_an_engine_without_a_clock_reads_the_time_of_its_machine_in_utc(self) -> None:
        profile, declaration, _grant, _intent = bind_fixture(self.profile, self.declaration, self.grant, self.intent)
        engine = UniversalConnectionLedger(profile, declaration, signing_key=self.KEY, runtime_mode="demonstration")
        earlier = datetime.now(timezone.utc)
        read = engine.clock.now()
        self.assertTrue(earlier <= read <= datetime.now(timezone.utc))
        self.assertEqual(read.utcoffset(), timedelta(0))

    def test_an_observer_export_is_built_for_the_architect_alone(self) -> None:
        engine, _intent = self._engine()
        signer = Ed25519DetachedSigner.generate("synthetic-observer-key")
        self.assertEqual(
            build_observer_export(engine, signer, actor_scope="nc25.architect")["public_key"]["key_id"],
            "synthetic-observer-key",
        )
        for scope in (None, "nc25.operator", "nc25.governance"):
            with self.subTest(scope=scope):
                self._refused("ROLE_SCOPE_MISMATCH", lambda: build_observer_export(engine, signer, actor_scope=scope))

    def test_what_a_call_asks_can_read_the_engine_and_cannot_change_it(self) -> None:
        """The clock, the signers and the resolvers are asked in the middle of a call. One of them at a time calls the engine back."""

        def reads(engine):
            engine.ledger_head(actor_scope="nc25.architect")

        def changes(engine):
            self._refused("ENGINE_CALL_NESTED", lambda: engine.issue_grant({}, actor_scope="nc25.governance"))

        def left_by(path, part=None, act=None):
            """What an evaluation, its execution and a check of the permit leave behind."""
            calls = CallsBack()
            engine, intent = self._engine(state_path=path, **calls.options)
            calls.watch(engine.clock)
            calls.part, calls.act = part, lambda: act(engine)
            permit_hash = self._allowed(engine, intent)["permit_hash"]
            engine.architect_permit_verification(permit_hash, actor_scope="nc25.architect")
            engine.commit_execution(
                self._report(intent, permit_hash), actor_scope="nc25.executor", route_permit_hash=permit_hash)
            self.assertEqual(calls.questions > 0, part is not None)
            calls.part = None
            reads(engine)  # loads what is stored
            return engine._snapshot_state()

        plain = left_by(None)
        self.assertEqual([permit["consumed"] for permit in plain["permits"].values()], [True])
        with tempfile.TemporaryDirectory(prefix="nc25-nested-") as folder:
            for part in CallsBack.PARTS:
                for act in (reads, changes):
                    for path in (None, Path(folder) / f"{part}-{act.__name__}.sqlite"):
                        with self.subTest(part=part, act=act.__name__, stored=path is not None):
                            self.assertEqual(left_by(path, part, act), plain)


if __name__ == "__main__":
    unittest.main(verbosity=2)
