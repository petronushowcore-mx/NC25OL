"""Live-engine observer export and independent-reader causal checks."""

from __future__ import annotations

import base64
import copy
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python"))
# Frozen public literals: the exporter emits V2, and the reader still reads V1.
V1 = "nc25ol-observer-export/v1"
V2 = "nc25ol-observer-export/v2"

from nc25_universal_ledger import (  # noqa: E402
    ContractViolation,
    DeclarationLineage,
    Ed25519DetachedSigner,
    FixedClock,
    IntegrityViolation,
    ROLE_ARCHITECT,
    UniversalConnectionLedger,
    bind_fixture,
    build_observer_export,
    canonical_json,
    load_json,
    sha256_hex,
    utc_text,
)
from nc25ol_reader import (  # noqa: E402
    ReaderError,
    main,
    read_export,
    verify_export,
    verify_extension,
)


class ReaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        profile = load_json(ROOT / "profiles" / "banking" / "bank-profile.json")
        declaration = load_json(ROOT / "examples" / "synthetic-connection-declaration.json")
        grant = load_json(ROOT / "examples" / "synthetic-authority-grant.json")
        intent = load_json(ROOT / "examples" / "synthetic-intent-allow.json")
        evidence = load_json(ROOT / "examples" / "synthetic-evidence-bundle.json")
        cls.raw_profile = profile
        cls.raw_declaration = declaration
        cls.raw_grant = grant
        cls.raw_intent = intent
        cls.profile, cls.declaration, bound_grant, bound_intent = bind_fixture(
            profile, declaration, grant, intent
        )
        cls.evidence = evidence
        cls.signer = Ed25519DetachedSigner.generate("observer-export-test")
        cls.engine = UniversalConnectionLedger(
            cls.profile,
            cls.declaration,
            signing_key=b"synthetic-reference-signing-key",
            clock=FixedClock(datetime(2026, 8, 1, 10, 0, 0, tzinfo=timezone.utc)),
            runtime_mode="demonstration")
        cls.engine.activate(
            cls.declaration["governance"]["approval_owner_id"],
            "evidence://synthetic/declaration-activation",
            actor_scope="nc25.governance",
        )
        cls.engine.issue_grant(bound_grant, actor_scope="nc25.governance")
        result = cls.engine.evaluate_intent(
            bound_intent, evidence, actor_scope="nc25.operator"
        )
        request = {
            "message_type": "execution_request",
            "permit_hash": result["permit_hash"],
            "connector_id": bound_intent["connector_id"],
            "binding": bound_intent["binding"],
            "state_anchor_hash": bound_intent["state_anchor_hash"],
            "outcome": "COMMITTED",
            "downstream_receipt_hash": "9" * 64,
            "committed_at": "2026-08-01T10:00:00Z",
        }
        cls.engine.commit_execution(
            request, actor_scope="nc25.executor",
            route_permit_hash=result["permit_hash"],
        )
        denied_intent = copy.deepcopy(bound_intent)
        denied_intent["intent_id"] = "synthetic-intent-reader-denied"
        denied_intent["idempotency_key"] = "synthetic-idempotency-reader-denied"
        denied_intent["payload_hash"] = hashlib.sha256(b"reader-denied").hexdigest()
        denied_intent["hard_block_flags"][profile["controls"]["hard_block_flag_ids"][0]] = True
        denied_evidence = copy.deepcopy(evidence)
        denied_evidence["intent_id"] = denied_intent["intent_id"]
        refusal = cls.engine.evaluate_intent(
            denied_intent, denied_evidence, actor_scope="nc25.operator"
        )
        if refusal["message_code"] != "EXECUTION_DENIED":
            raise AssertionError("live engine did not produce the refusal fixture")
        cls.bundle = build_observer_export(
            cls.engine, cls.signer, actor_scope=ROLE_ARCHITECT
        )
        cls.pin = cls.bundle["public_key"]["fingerprint_sha256"]
        cls.bound_grant, cls.bound_intent = bound_grant, bound_intent
        cls.revoking_engine = cls.revoking_ledger()
        cls.revoked_bundle = build_observer_export(
            cls.revoking_engine, cls.signer, actor_scope=ROLE_ARCHITECT
        )

    @classmethod
    def later_intent(cls, name: str) -> tuple[dict, dict]:
        """Another intent under the fixture grant, with identifiers of its own."""
        intent = copy.deepcopy(cls.bound_intent)
        intent["intent_id"] = "synthetic-intent-reader-" + name
        intent["idempotency_key"] = "synthetic-idempotency-reader-" + name
        evidence = copy.deepcopy(cls.evidence)
        evidence["intent_id"] = intent["intent_id"]
        return intent, evidence

    @classmethod
    def allow_and_commit(
        cls, engine: UniversalConnectionLedger, intent: dict, evidence: dict
    ) -> None:
        result = engine.evaluate_intent(intent, evidence, actor_scope="nc25.operator")
        if result["disposition"] != "ALLOW":
            raise AssertionError("live engine did not authorize the fixture intent")
        engine.commit_execution(
            {
                "message_type": "execution_request",
                "permit_hash": result["permit_hash"],
                "connector_id": intent["connector_id"],
                "binding": intent["binding"],
                "state_anchor_hash": intent["state_anchor_hash"],
                "outcome": "COMMITTED",
                "downstream_receipt_hash": "9" * 64,
                "committed_at": utc_text(engine.clock.now()),
            },
            actor_scope="nc25.executor", route_permit_hash=result["permit_hash"],
        )

    @classmethod
    def revoke_fixture_grant(cls, engine: UniversalConnectionLedger) -> None:
        engine.revoke_grant(
            {
                "message_type": "authority_revocation",
                "grant_id": cls.bound_grant["grant_id"],
                "declaration_hash": engine.declaration_hash,
                "revoked_at": utc_text(engine.clock.now()),
                "revoked_by": cls.declaration["governance"]["authority_issuer_id"],
                "reason_code": "COMPROMISED",
                "evidence_ref": "evidence://synthetic/grant-revocation",
            },
            actor_scope="nc25.governance",
        )

    @classmethod
    def new_ledger(
        cls, clock: FixedClock, state_path: Path | None = None
    ) -> UniversalConnectionLedger:
        return UniversalConnectionLedger(
            cls.profile, cls.declaration,
            signing_key=b"synthetic-reference-signing-key",
            clock=clock, state_path=state_path,
            runtime_mode="demonstration")

    @classmethod
    def activate_with_grant(cls, engine: UniversalConnectionLedger) -> None:
        engine.activate(
            cls.declaration["governance"]["approval_owner_id"],
            "evidence://synthetic/declaration-activation",
            actor_scope="nc25.governance",
        )
        engine.issue_grant(cls.bound_grant, actor_scope="nc25.governance")

    @classmethod
    def revoking_ledger(cls) -> UniversalConnectionLedger:
        """Authorize and commit, revoke the grant, then refuse a later intent."""
        clock = FixedClock(datetime(2026, 8, 1, 10, 0, 0, tzinfo=timezone.utc))
        engine = cls.new_ledger(clock)
        cls.activate_with_grant(engine)
        cls.allow_and_commit(engine, *cls.later_intent("before-revocation"))
        clock.advance(seconds=5)
        cls.revoke_fixture_grant(engine)
        clock.advance(seconds=5)
        intent, evidence = cls.later_intent("after-revocation")
        refusal = engine.evaluate_intent(intent, evidence, actor_scope="nc25.operator")
        if refusal["message_code"] != "EXECUTION_DENIED":
            raise AssertionError("live engine did not refuse under the revoked grant")
        return engine

    def assert_refused(self, bundle: dict, expected: str) -> None:
        with self.assertRaises(ReaderError) as caught:
            verify_export(bundle, expected_fingerprint=self.pin)
        self.assertEqual((caught.exception.code, str(caught.exception)), (expected, expected))

    def test_live_engine_export_is_readable_without_engine_in_reader(self) -> None:
        result = verify_export(self.bundle, expected_fingerprint=self.pin)
        self.assertTrue(result["verified"])
        self.assertTrue(result["signature_valid"])
        self.assertEqual(result["format"], V2)
        self.assertEqual(result["authorized"], 1)
        self.assertEqual(result["executed"], 1)
        self.assertEqual(result["refused_by_code"], {"EXECUTION_DENIED": 1})
        # A v2 result always carries the governance counts, here without any.
        self.assertEqual(
            (result["revoked_grants"], result["superseded_declarations"]), (0, 0)
        )
        self.assertEqual(
            [event["record"]["message_code"] for event in self.bundle["events"]],
            ["EXECUTION_AUTHORIZED", "EXECUTION_COMMITTED", "EXECUTION_DENIED"],
        )
        for event in self.bundle["events"]:
            self.assertEqual(
                set(event["record"]),
                {"channel", "message_code", "event_time", "subject_ref"},
            )
            self.assertNotIn("payload", event["record"])

    def test_reader_process_never_loads_the_engine(self) -> None:
        # READING.md: the reader imports neither the engine nor its secrets. This
        # module imports the engine itself, so the claim is asked of a fresh
        # interpreter that loads only the reader and verifies the same export,
        # which also reaches any import made inside the reader's functions.
        probe = (
            "import json, sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import nc25ol_reader\n"
            "with open(sys.argv[2], encoding='utf-8') as handle:\n"
            "    bundle = json.load(handle)\n"
            "result = nc25ol_reader.verify_export(bundle, expected_fingerprint=sys.argv[3])\n"
            "loaded = sorted(name for name in sys.modules if name.startswith('nc25') and name != 'nc25ol_reader')\n"
            "print(json.dumps({'verified': result['verified'], 'loaded': loaded}))\n"
        )
        with tempfile.TemporaryDirectory() as td:
            export = Path(td) / "observer-export.json"
            export.write_text(json.dumps(self.bundle), encoding="utf-8")
            # -B as well: -I ignores PYTHONDONTWRITEBYTECODE, and without it the import
            # wrote sdk/python/__pycache__ into the package, which the package verifier
            # refuses as a build artefact.
            done = subprocess.run(
                [sys.executable, "-I", "-B", "-c", probe, str(ROOT / "sdk" / "python"), str(export), self.pin],
                capture_output=True, text=True, timeout=120,
            )
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        report = json.loads(done.stdout.strip().splitlines()[-1])
        self.assertTrue(report["verified"])
        self.assertEqual(report["loaded"], [], "the reader process loaded engine modules")

    def test_format_and_genesis_match_frozen_public_literals(self) -> None:
        self.assertEqual(self.bundle["format"], "nc25ol-observer-export/v2")
        self.assertEqual(self.revoked_bundle["format"], "nc25ol-observer-export/v2")
        self.assertEqual(self.bundle["events"][0]["previous_hash"], "0" * 64)

    def test_unpinned_signature_is_not_authenticated(self) -> None:
        result = verify_export(self.bundle)
        self.assertTrue(result["signature_valid"])
        self.assertFalse(result["verified"])

    def assert_projection_mismatch(
        self, altered: list[dict], engine: UniversalConnectionLedger | None = None
    ) -> None:
        engine = self.engine if engine is None else engine
        with patch.object(engine, "observer_projection", return_value=altered):
            with self.assertRaisesRegex(
                IntegrityViolation, "^OBSERVER_EXPORT_PROJECTION_MISMATCH"
            ):
                build_observer_export(
                    engine, self.signer, actor_scope=ROLE_ARCHITECT
                )

    def test_equal_length_projection_reorder_refused(self) -> None:
        original = self.engine.observer_projection(actor_scope=ROLE_ARCHITECT)
        reordered = copy.deepcopy(original)
        reordered[0], reordered[2] = reordered[2], reordered[0]
        self.assert_projection_mismatch(reordered)

    def test_equal_length_projection_substitution_refused(self) -> None:
        original = self.engine.observer_projection(actor_scope=ROLE_ARCHITECT)
        substituted = copy.deepcopy(original)
        substituted[1]["subject_ref"] = "substituted-public-subject"
        self.assert_projection_mismatch(substituted)

    def test_tampered_public_record_rejected_at_its_hash(self) -> None:
        broken = copy.deepcopy(self.bundle)
        broken["events"][0]["record"]["subject_ref"] = "changed-public-subject"
        self.assert_refused(broken, "EVENT_HASH_MISMATCH")

    def test_removed_event_rejected_at_count(self) -> None:
        broken = copy.deepcopy(self.bundle)
        broken["events"].pop()
        self.assert_refused(broken, "EVENT_COUNT_MISMATCH")

    def test_reordered_events_rejected_at_order(self) -> None:
        broken = copy.deepcopy(self.bundle)
        broken["events"][0], broken["events"][1] = (
            broken["events"][1], broken["events"][0]
        )
        self.assert_refused(broken, "EVENT_ORDER_INVALID")

    def test_foreign_valid_key_rejected_by_external_pin(self) -> None:
        foreign = Ed25519DetachedSigner.generate("another-export-key")
        broken = build_observer_export(
            self.engine, foreign, actor_scope=ROLE_ARCHITECT
        )
        self.assert_refused(broken, "KEY_UNEXPECTED")

    def test_cli_json_input_boundary_is_a_stable_refusal(self) -> None:
        reader = Path(os.environ.get(
            "NC25_READER_MUTANT", str(ROOT / "sdk" / "python" / "nc25ol_reader.py")
        ))
        half = copy.deepcopy(self.bundle)
        half["events"][0]["record"]["event_time"] = "\ud800"
        cases = (
            ("valid_export_control", json.dumps(self.bundle), 0, None),
            ("malformed_json", "{", 2, "JSON_INVALID"),
            ("duplicate_key", '{"x":1,"x":2}', 2, "JSON_DUPLICATE_KEY"),
            ("nonfinite_constant", "NaN", 2, "JSON_CONSTANT_INVALID"),
            ("large_integer", '{"n":' + "9" * 5000 + "}", 2, "JSON_INVALID"),
            ("deep_array", "[" * 2048 + "0" + "]" * 2048, 2, None),
            ("deeper_than_any_parser", "[" * 1_000_000, 2, "JSON_INVALID"),
            ("half_a_pair", json.dumps(half), 2, "CANONICAL_JSON_INVALID"),
            ("no_file", None, 2, "EXPORT_READ_FAILED"),
        )
        with tempfile.TemporaryDirectory(prefix="reader-json-input-") as folder:
            for name, text, expected_status, expected_code in cases:
                with self.subTest(case=name):
                    path = Path(folder) / (name + ".json")
                    if text is not None:
                        path.write_text(text, encoding="utf-8")
                    result = subprocess.run(
                        [sys.executable, "-B", str(reader), str(path),
                         "--expect-fingerprint", self.pin],
                        cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                        errors="replace", timeout=30, check=False,
                    )
                    self.assertEqual(result.returncode, expected_status, result.stderr)
                    self.assertEqual(result.stderr, "")
                    payload = json.loads(result.stdout)
                    self.assertEqual(payload["verified"], expected_status == 0)
                    if expected_status == 0:
                        self.assertTrue(payload["signature_valid"])
                    elif expected_code is not None:
                        self.assertEqual(payload["code"], expected_code)
                    else:
                        self.assertIn(
                            payload["code"], {"JSON_INVALID", "EXPORT_FIELDS_INVALID"}
                        )

    def test_cli_requires_external_fingerprint_pin(self) -> None:
        with patch.object(sys, "argv", ["nc25ol_reader", "export.json"]):
            with redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    main()
        self.assertEqual(caught.exception.code, 2)

    def test_signature_of_different_head_rejected(self) -> None:
        broken = copy.deepcopy(self.bundle)
        other_head = {
            "event_count": broken["head"]["event_count"],
            "head_hash": hashlib.sha256(b"different head").hexdigest().upper(),
        }
        broken["signature"] = dict(self.signer.sign(canonical_json({
            "format": broken["format"],
            "head": other_head,
            "public_key": broken["public_key"],
        })))
        self.assert_refused(broken, "HEAD_SIGNATURE_INVALID")

    def test_a_signature_has_one_spelling(self) -> None:
        # The last character of 64 bytes in base64 carries four bits a decoder drops, so 16 texts
        # decode to one signature. The Rust reader refuses the other 15, and so does this one.
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        text = self.bundle["signature"]["signature"]
        place = alphabet.index(text[-3])
        self.assertEqual(place % 16, 0, "FIXTURE")
        for offset in range(1, 16):
            with self.subTest(offset=offset):
                broken = copy.deepcopy(self.bundle)
                broken["signature"]["signature"] = text[:-3] + alphabet[place + offset] + "=="
                self.assertEqual(
                    base64.b64decode(broken["signature"]["signature"], validate=True), base64.b64decode(text), "FIXTURE")
                self.assert_refused(broken, "SIGNATURE_BYTES_INVALID")

    def test_each_field_of_an_export_is_held_to_its_form(self) -> None:
        # One field at a time. The code names the field, so no later check answers in its place.
        short = base64.b64encode(base64.b64decode(self.bundle["signature"]["signature"])[:63]).decode("ascii")
        lower = "a" * 64
        rows = (
            (("format",), "FORMAT_UNSUPPORTED", (None, 7, ["nc25ol-observer-export/v2"], "nc25ol-observer-export/v3")),
            (("events",), "EVENTS_INVALID", (None, {}, "[]")),
            (("head", "event_count"), "HEAD_COUNT_INVALID", (True, 3.0, "3", None, -1, 100_001)),
            (("head", "head_hash"), "HEAD_HASH_INVALID", (None, 7, lower, "A" * 63, "A" * 64 + "\n")),
            (("events", 0, "index"), "EVENT_INDEX_INVALID", (False, 0.0, "0", None, -1)),
            (("events", 0, "previous_hash"), "EVENT_PREVIOUS_HASH_INVALID", (None, 7, lower, "0" * 65)),
            (("events", 0, "event_hash"), "EVENT_HASH_INVALID", (None, 7, lower, "")),
            (("events", 0, "record", "channel"), "RECORD_DECISION_INVALID", (None, 7, "", "OTHER")),
            (("events", 0, "record", "message_code"), "RECORD_DECISION_INVALID", (None, ["EXECUTION_AUTHORIZED"], "", "OTHER")),
            (("events", 0, "record", "event_time"), "RECORD_TIME_INVALID", (None, 7, "")),
            (("events", 0, "record", "subject_ref"), "RECORD_SUBJECT_INVALID", (None, 7, "")),
            (("public_key", "algorithm"), "PUBLIC_KEY_ALGORITHM_INVALID", (None, "RSA")),
            (("public_key", "key_id"), "PUBLIC_KEY_ID_INVALID", (None, 7, "")),
            (("public_key", "raw_base64"), "PUBLIC_KEY_BYTES_INVALID", (None, 7, "*", "\u00e9", "AAAA")),
            (("public_key", "fingerprint_sha256"), "KEY_FINGERPRINT_INVALID", (None, 7, lower)),
            (("signature", "version"), "SIGNATURE_IDENTITY_INVALID", (None, 1, "2")),
            (("signature", "algorithm"), "SIGNATURE_IDENTITY_INVALID", (None, "RSA")),
            (("signature", "key_id"), "SIGNATURE_IDENTITY_INVALID", (None, "another-key")),
            (("signature", "signature"), "SIGNATURE_BYTES_INVALID", (None, 7, "*", "\u00e9", "", short)),
            # Half of a surrogate pair is JSON and has no UTF-8 form, so nothing can be hashed or signed.
            (("events", 0, "record", "event_time"), "CANONICAL_JSON_INVALID", ("\ud800",)),
            (("events", 0, "record", "subject_ref"), "CANONICAL_JSON_INVALID", ("\ud800",)),
        )
        for path, code, values in rows:
            for value in values:
                with self.subTest(field=".".join(map(str, path)), value=repr(value)[:40]):
                    broken = copy.deepcopy(self.bundle)
                    target = broken
                    for part in path[:-1]:
                        target = target[part]
                    target[path[-1]] = value
                    self.assert_refused(broken, code)

    def test_a_key_and_a_signature_given_as_bytes_are_refused_by_name(self) -> None:
        # Base64 decodes bytes as well as text, and the format has text.
        for name, field, code in (("public_key", "raw_base64", "PUBLIC_KEY_BYTES_INVALID"),
                                  ("signature", "signature", "SIGNATURE_BYTES_INVALID")):
            with self.subTest(field=field):
                broken = copy.deepcopy(self.bundle)
                broken[name][field] = broken[name][field].encode("ascii")
                self.assert_refused(broken, code)

    def test_a_key_id_nobody_can_write_is_no_false_signature(self) -> None:
        broken = copy.deepcopy(self.bundle)
        broken["public_key"]["key_id"] = broken["signature"]["key_id"] = "\ud800"
        self.assert_refused(broken, "CANONICAL_JSON_INVALID")

    def test_a_reader_without_the_signature_library_says_so(self) -> None:
        with patch.dict(sys.modules, {"cryptography.exceptions": None}):
            self.assert_refused(self.bundle, "CRYPTO_UNAVAILABLE")

    def test_each_object_of_an_export_has_its_fields_and_no_other(self) -> None:
        for path, code in (((), "EXPORT_FIELDS_INVALID"), (("head",), "HEAD_FIELDS_INVALID"), (("events", 1), "EVENT_FIELDS_INVALID"),
                           (("events", 1, "record"), "RECORD_FIELDS_INVALID"), (("public_key",), "PUBLIC_KEY_FIELDS_INVALID"),
                           (("signature",), "SIGNATURE_FIELDS_INVALID")):
            honest = self.bundle
            for part in path:
                honest = honest[part]
            for label, value in (("a field more", {**honest, "more": 1}), ("a field less", dict(list(honest.items())[1:])),
                                 ("the names alone", sorted(honest)), ("nothing", None)):
                with self.subTest(object=path, value=label):
                    broken = copy.deepcopy(self.bundle)
                    target = broken
                    for part in path[:-1]:
                        target = target[part]
                    if path:
                        target[path[-1]] = value
                    else:
                        broken = value
                    self.assert_refused(broken, code)

    def test_each_hash_of_an_export_is_bound_to_its_neighbour(self) -> None:
        for path, code in ((("events", 1, "previous_hash"), "EVENT_LINK_MISMATCH"), (("events", 1, "event_hash"), "EVENT_HASH_MISMATCH"),
                           (("head", "head_hash"), "HEAD_HASH_MISMATCH"), (("public_key", "fingerprint_sha256"), "KEY_FINGERPRINT_MISMATCH")):
            with self.subTest(field=path):
                broken = copy.deepcopy(self.bundle)
                target = broken
                for part in path[:-1]:
                    target = target[part]
                target[path[-1]] = "A" * 64
                self.assert_refused(broken, code)
        for pin in (7, b"A" * 64, "", "A" * 63, "G" * 64):
            with self.subTest(pin=pin), self.assertRaisesRegex(ReaderError, "^EXPECTED_FINGERPRINT_INVALID$"):
                verify_export(self.bundle, expected_fingerprint=pin)

    def test_the_reader_takes_an_export_up_to_its_limits(self) -> None:
        raw = json.dumps(self.bundle).encode("utf-8")
        with tempfile.TemporaryDirectory(prefix="reader-limits-") as folder:
            path = Path(folder) / "export.json"
            path.write_bytes(raw)
            for name, limit, code in (("MAX_EVENTS", 3, "HEAD_COUNT_INVALID"), ("MAX_EXPORT_BYTES", len(raw), "EXPORT_TOO_LARGE")):
                with self.subTest(limit=name):
                    with patch("nc25ol_reader." + name, limit):
                        self.assertEqual(read_export(path, expected_fingerprint=self.pin)["event_count"], 3)
                    with patch("nc25ol_reader." + name, limit - 1), self.assertRaisesRegex(ReaderError, f"^{code}$"):
                        read_export(path, expected_fingerprint=self.pin)

    def test_every_export_extends_an_empty_one(self) -> None:
        # The export of a ledger that has projected nothing yet holds no event and the genesis hash.
        empty = self.signed_export([])
        self.assertEqual(empty["head"], {"event_count": 0, "head_hash": "0" * 64})
        result = verify_extension(empty, self.bundle, expected_fingerprint=self.pin)
        self.assertEqual((result["extends_previous"], result["previous_event_count"]), (True, 0))

    def test_narrow_observer_profile_refuses_export(self) -> None:
        narrow = copy.deepcopy(self.raw_profile)
        narrow["roles"]["observer_projection_fields"] = ["channel", "event_time"]
        narrow, declaration, _, _ = bind_fixture(
            narrow, self.raw_declaration, self.raw_grant, self.raw_intent
        )
        engine = UniversalConnectionLedger(
            narrow, declaration, signing_key=b"synthetic-reference-signing-key"
        , runtime_mode="demonstration")
        with self.assertRaisesRegex(ContractViolation, "^OBSERVER_EXPORT_FIELDS"):
            build_observer_export(engine, self.signer, actor_scope=ROLE_ARCHITECT)



    def test_export_limits_match_published_literals(self) -> None:
        import nc25ol_reader as reader
        self.assertEqual((reader.MAX_EVENTS, reader.MAX_EXPORT_BYTES), (100000, 33554432))

    def assert_export_succeeds(self) -> dict:
        try:
            return build_observer_export(self.engine, self.signer, actor_scope=ROLE_ARCHITECT)
        except ContractViolation as exc:
            self.fail(f"in-bound export refused as {exc.code}")

    def test_exporter_event_limit_is_inclusive(self) -> None:
        self.assertEqual(self.bundle["head"]["event_count"], 3)
        with patch("nc25ol_reader.MAX_EVENTS", 3):
            self.assertEqual(self.assert_export_succeeds()["head"]["event_count"], 3)
        with patch("nc25ol_reader.MAX_EVENTS", 2):
            with self.assertRaisesRegex(ContractViolation, "^OBSERVER_EXPORT_EVENT_LIMIT(:|$)"):
                build_observer_export(self.engine, self.signer, actor_scope=ROLE_ARCHITECT)

    def test_exporter_canonical_byte_limit_is_inclusive(self) -> None:
        bound = len(canonical_json(self.bundle))
        with patch("nc25ol_reader.MAX_EXPORT_BYTES", bound):
            self.assertEqual(len(canonical_json(self.assert_export_succeeds())), bound)
        with patch("nc25ol_reader.MAX_EXPORT_BYTES", bound - 1):
            with self.assertRaisesRegex(ContractViolation, "^OBSERVER_EXPORT_BYTE_LIMIT(:|$)"):
                build_observer_export(self.engine, self.signer, actor_scope=ROLE_ARCHITECT)

    def signed_export(self, records: list[dict], export_format: str | None = None) -> dict:
        """Chain and sign public records with the test key, as the exporter does.

        The format defaults to the one the exporter emits; V1 builds an export
        the earlier exporter could have signed.
        """
        export_format = self.bundle["format"] if export_format is None else export_format
        events = []
        previous = "0" * 64
        for index, record in enumerate(records):
            body = {"index": index, "previous_hash": previous, "record": copy.deepcopy(record)}
            event_hash = hashlib.sha256(canonical_json(body)).hexdigest().upper()
            events.append({**body, "event_hash": event_hash})
            previous = event_hash
        head = {"event_count": len(events), "head_hash": previous}
        public_key = copy.deepcopy(self.bundle["public_key"])
        statement = {"format": export_format, "head": head, "public_key": public_key}
        return {
            "format": export_format,
            "events": events,
            "head": head,
            "public_key": public_key,
            "signature": dict(self.signer.sign(canonical_json(statement))),
        }

    def records(self, bundle: dict | None = None) -> list[dict]:
        bundle = self.bundle if bundle is None else bundle
        return [copy.deepcopy(event["record"]) for event in bundle["events"]]

    def test_signed_helper_reproduces_the_exporter(self) -> None:
        self.assertEqual(self.signed_export(self.records()), self.bundle)

    def test_signed_commit_without_earlier_authorization_refused(self) -> None:
        records = self.records()
        records[0]["subject_ref"] = "a-different-subject"
        self.assert_refused(
            self.signed_export(records), "RECORD_COMMIT_WITHOUT_AUTHORIZATION"
        )
        commit_first = [records[1], records[0], records[2]]
        commit_first[1]["subject_ref"] = commit_first[0]["subject_ref"]
        self.assert_refused(
            self.signed_export(commit_first), "RECORD_COMMIT_WITHOUT_AUTHORIZATION"
        )

    def test_later_honest_export_extends_retained_export(self) -> None:
        later = self.records() + [{
            "channel": "REFUSAL",
            "message_code": "HUMAN_REVIEW_REQUIRED",
            "event_time": "2026-08-01T10:00:05Z",
            "subject_ref": "synthetic-intent-reader-later",
        }]
        result = verify_extension(
            self.bundle, self.signed_export(later), expected_fingerprint=self.pin
        )
        self.assertTrue(result["extends_previous"])
        self.assertEqual(
            (result["previous_event_count"], result["event_count"]), (3, 4)
        )
        same = verify_extension(self.bundle, self.bundle, expected_fingerprint=self.pin)
        self.assertTrue(same["extends_previous"])

    def test_forked_later_export_refused(self) -> None:
        forked = self.records()
        forked[2]["subject_ref"] = "a-subject-after-a-rollback"
        forked.append(copy.deepcopy(forked[2]))
        later = self.signed_export(forked)
        self.assertTrue(verify_export(later, expected_fingerprint=self.pin)["verified"])
        with self.assertRaises(ReaderError) as caught:
            verify_extension(self.bundle, later, expected_fingerprint=self.pin)
        self.assertEqual(caught.exception.code, "EXTENSION_FORKS_PREVIOUS")

    def test_shorter_later_export_refused(self) -> None:
        shorter = self.signed_export(self.records()[:2])
        with self.assertRaises(ReaderError) as caught:
            verify_extension(self.bundle, shorter, expected_fingerprint=self.pin)
        self.assertEqual(caught.exception.code, "EXTENSION_SHORTER_THAN_PREVIOUS")

    def test_extension_requires_the_pinned_key_on_both_exports(self) -> None:
        foreign = Ed25519DetachedSigner.generate("another-export-key")
        other = build_observer_export(self.engine, foreign, actor_scope=ROLE_ARCHITECT)
        with self.assertRaises(ReaderError) as caught:
            verify_extension(other, self.bundle, expected_fingerprint=self.pin)
        self.assertEqual(caught.exception.code, "KEY_UNEXPECTED")
        with self.assertRaises(ReaderError) as caught:
            verify_extension(self.bundle, self.bundle, expected_fingerprint=None)
        self.assertEqual(caught.exception.code, "EXPECTED_FINGERPRINT_INVALID")

    def test_cli_previous_export_check(self) -> None:
        reader = Path(os.environ.get(
            "NC25_READER_MUTANT", str(ROOT / "sdk" / "python" / "nc25ol_reader.py")
        ))
        forked = self.records()
        forked[2]["subject_ref"] = "a-subject-after-a-rollback"
        with tempfile.TemporaryDirectory(prefix="reader-extension-") as folder:
            previous = Path(folder) / "previous.json"
            previous.write_bytes(canonical_json(self.bundle))
            fork = Path(folder) / "fork.json"
            fork.write_bytes(canonical_json(self.signed_export(forked)))
            for current, status, code in ((previous, 0, None), (fork, 2, "EXTENSION_FORKS_PREVIOUS")):
                with self.subTest(current=current.name):
                    done = subprocess.run(
                        [sys.executable, "-B", str(reader), str(current),
                         "--expect-fingerprint", self.pin, "--previous", str(previous)],
                        cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                        errors="replace", timeout=30, check=False,
                    )
                    self.assertEqual(done.returncode, status, done.stderr)
                    payload = json.loads(done.stdout)
                    if code is None:
                        self.assertTrue(payload["extends_previous"])
                    else:
                        self.assertEqual(payload["code"], code)

    def test_v1_export_still_verifies_under_v1_rules(self) -> None:
        # An export signed by the earlier v1 exporter stays readable. Without a
        # governance event the two formats chain the same records to the same
        # hashes; only the signed statement names another format.
        v1 = self.signed_export(self.records(), V1)
        self.assertEqual(
            [event["event_hash"] for event in v1["events"]],
            [event["event_hash"] for event in self.bundle["events"]],
        )
        result = verify_export(v1, expected_fingerprint=self.pin)
        self.assertTrue(result["verified"])
        self.assertEqual(result["format"], V1)
        self.assertEqual(
            (result["authorized"], result["executed"], result["refused_by_code"]),
            (1, 1, {"EXECUTION_DENIED": 1}),
        )
        # v1 projects no governance event, so its result claims no count of one.
        self.assertNotIn("revoked_grants", result)
        self.assertNotIn("superseded_declarations", result)
        # The format is signed: relabelling an export without the key fails at
        # the signature, and a label the reader does not know fails at once.
        relabelled = copy.deepcopy(self.bundle)
        relabelled["format"] = V1
        self.assert_refused(relabelled, "HEAD_SIGNATURE_INVALID")
        relabelled["format"] = "nc25ol-observer-export/v3"
        self.assert_refused(relabelled, "FORMAT_UNSUPPORTED")

    def test_live_revocation_is_projected_as_a_governance_record(self) -> None:
        records = self.records(self.revoked_bundle)
        grant_id = self.bound_grant["grant_id"]
        revocations = [
            event for event in self.revoking_engine.ledger.events_copy()
            if event["event_type"] == "AUTHORITY_REVOKED"
        ]
        self.assertEqual([event["subject_ref"] for event in revocations], [grant_id])
        # In chain order: after the commit it follows, before the refusal it causes.
        self.assertEqual(
            [(record["channel"], record["message_code"], record["subject_ref"])
             for record in records],
            [
                ("OUTPUT", "EXECUTION_AUTHORIZED", "synthetic-intent-reader-before-revocation"),
                ("OUTPUT", "EXECUTION_COMMITTED", "synthetic-intent-reader-before-revocation"),
                ("GOVERNANCE", "AUTHORITY_REVOKED", grant_id),
                ("REFUSAL", "EXECUTION_DENIED", "synthetic-intent-reader-after-revocation"),
            ],
        )
        self.assertEqual(records[2]["event_time"], revocations[0]["event_time"])
        result = verify_export(self.revoked_bundle, expected_fingerprint=self.pin)
        self.assertTrue(result["verified"])
        self.assertEqual((result["format"], result["event_count"]), (V2, 4))
        self.assertEqual(
            (result["revoked_grants"], result["superseded_declarations"]), (1, 0)
        )
        self.assertEqual(
            (result["authorized"], result["executed"], result["refused_by_code"]),
            (1, 1, {"EXECUTION_DENIED": 1}),
        )
        # The observer surface is unchanged: the revocation is an export record only.
        self.assertEqual(
            self.revoking_engine.observer_projection(actor_scope=ROLE_ARCHITECT),
            [
                {**record, "message_code": "EXECUTION_AUTHORIZED"}
                if record["message_code"] == "EXECUTION_COMMITTED" else record
                for record in records if record["channel"] != "GOVERNANCE"
            ],
        )

    def test_projection_guard_compares_only_rows_with_a_counterpart(self) -> None:
        # The governance row has no observer counterpart and is left out of the
        # comparison; the rows on both sides of it are still compared in order.
        original = self.revoking_engine.observer_projection(actor_scope=ROLE_ARCHITECT)
        self.assertEqual(len(original), 3)
        with patch.object(
            self.revoking_engine, "observer_projection",
            return_value=copy.deepcopy(original),
        ):
            self.assertEqual(
                build_observer_export(
                    self.revoking_engine, self.signer, actor_scope=ROLE_ARCHITECT
                ),
                self.revoked_bundle,
            )
        substituted = copy.deepcopy(original)
        substituted[2]["subject_ref"] = "substituted-public-subject"
        self.assert_projection_mismatch(substituted, self.revoking_engine)
        reordered = copy.deepcopy([original[0], original[2], original[1]])
        self.assert_projection_mismatch(reordered, self.revoking_engine)

    def test_v1_export_with_a_governance_record_refused(self) -> None:
        records = self.records(self.revoked_bundle)
        self.assertEqual(self.signed_export(records), self.revoked_bundle)
        self.assert_refused(self.signed_export(records, V1), "RECORD_DECISION_INVALID")

    def test_v2_unknown_governance_pair_refused(self) -> None:
        records = self.records(self.revoked_bundle)
        for channel, code in (
            ("GOVERNANCE", "AUTHORITY_GRANTED"),
            ("GOVERNANCE", "DECLARATION_ACTIVATED"),
            ("GOVERNANCE", "EXECUTION_DENIED"),
            ("GOVERNANCE", "EXECUTION_REPORT_REFUSED"),
            ("OUTPUT", "AUTHORITY_REVOKED"),
            ("REFUSAL", "DECLARATION_SUPERSEDED"),
        ):
            with self.subTest(channel=channel, code=code):
                changed = copy.deepcopy(records)
                changed[2].update(channel=channel, message_code=code)
                self.assert_refused(self.signed_export(changed), "RECORD_DECISION_INVALID")

    def test_v2_counts_each_governance_code(self) -> None:
        # Signed here so both governance codes sit in one export; a live
        # DECLARATION_SUPERSEDED export is in test_live_supersession_is_exported.
        records = self.records(self.revoked_bundle) + [{
            "channel": "GOVERNANCE",
            "message_code": "DECLARATION_SUPERSEDED",
            "event_time": self.revoked_bundle["events"][-1]["record"]["event_time"],
            "subject_ref": self.declaration["declaration_id"],
        }]
        result = verify_export(self.signed_export(records), expected_fingerprint=self.pin)
        self.assertEqual(result["event_count"], 5)
        self.assertEqual(
            (result["revoked_grants"], result["superseded_declarations"]), (1, 1)
        )
        self.assertEqual(
            (result["authorized"], result["executed"], result["refused_by_code"]),
            (1, 1, {"EXECUTION_DENIED": 1}),
        )

    def test_live_supersession_is_exported(self) -> None:
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        engine = UniversalConnectionLedger(
            self.profile,
            self.declaration,
            signing_key=b"synthetic-reference-signing-key",
            clock=FixedClock(datetime(2026, 8, 1, 10, 0, 0, tzinfo=timezone.utc)),
            lineage=lineage,
            runtime_mode="demonstration")
        engine.activate(
            self.declaration["governance"]["approval_owner_id"],
            "evidence://synthetic/declaration-activation",
            actor_scope="nc25.governance",
        )
        successor = copy.deepcopy(engine.declaration)
        successor["declaration_version"] = "9.0.0"
        successor["revision"] = {
            "revision_index": 1,
            "predecessor_declaration_hash": engine.declaration_hash,
            "revision_budget": engine.declaration["revision"]["revision_budget"],
        }
        closed = engine.close_for_revision(sha256_hex(successor), actor_scope="nc25.governance")
        export = build_observer_export(engine, self.signer, actor_scope=ROLE_ARCHITECT)
        records = self.records(export)
        self.assertEqual(
            [(record["channel"], record["message_code"], record["subject_ref"]) for record in records],
            [("GOVERNANCE", "DECLARATION_SUPERSEDED", self.declaration["declaration_id"])],
        )
        supersession = [
            event for event in engine.ledger.events_copy()
            if event["event_type"] == "DECLARATION_SUPERSEDED"
        ]
        self.assertEqual(records[0]["event_time"], supersession[0]["event_time"])
        self.assertEqual(supersession[0]["payload"]["carried_capacity"], closed["carried_capacity"])
        result = verify_export(export, expected_fingerprint=self.pin)
        self.assertTrue(result["verified"])
        self.assertEqual(
            (result["revoked_grants"], result["superseded_declarations"]), (0, 1)
        )

    def test_commit_invariant_ignores_governance_records(self) -> None:
        # A governance record names a grant or a declaration. Even under an
        # identifier equal to an intent's, it is neither a commit...
        authorized, committed, denied = self.records()
        governance = {
            "channel": "GOVERNANCE",
            "message_code": "AUTHORITY_REVOKED",
            "event_time": authorized["event_time"],
            "subject_ref": authorized["subject_ref"],
        }
        result = verify_export(
            self.signed_export([authorized, governance, committed, denied]),
            expected_fingerprint=self.pin,
        )
        self.assertEqual(
            (result["authorized"], result["executed"], result["revoked_grants"]),
            (1, 1, 1),
        )
        # ...nor an authorization.
        self.assert_refused(
            self.signed_export([governance, committed]),
            "RECORD_COMMIT_WITHOUT_AUTHORIZATION",
        )

    def test_extension_across_formats_refused(self) -> None:
        # Signed as v1, the same records chain to the same hashes as the v2
        # bundle, so only the format differs, and the reader still will not
        # compare: once a governance event exists the two formats chain
        # different record sequences.
        v1 = self.signed_export(self.records(), V1)
        self.assertEqual(
            verify_extension(v1, v1, expected_fingerprint=self.pin)["format"], V1
        )
        for previous, current in ((v1, self.bundle), (self.bundle, v1)):
            with self.subTest(previous=previous["format"], current=current["format"]):
                with self.assertRaises(ReaderError) as caught:
                    verify_extension(previous, current, expected_fingerprint=self.pin)
                self.assertEqual(caught.exception.code, "EXTENSION_FORMAT_MISMATCH")
        reader = Path(os.environ.get(
            "NC25_READER_MUTANT", str(ROOT / "sdk" / "python" / "nc25ol_reader.py")
        ))
        with tempfile.TemporaryDirectory(prefix="reader-extension-format-") as folder:
            previous_path = Path(folder) / "previous-v1.json"
            previous_path.write_bytes(canonical_json(v1))
            current_path = Path(folder) / "current-v2.json"
            current_path.write_bytes(canonical_json(self.bundle))
            done = subprocess.run(
                [sys.executable, "-B", str(reader), str(current_path),
                 "--expect-fingerprint", self.pin, "--previous", str(previous_path)],
                cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=30, check=False,
            )
        self.assertEqual(done.returncode, 2, done.stderr)
        self.assertEqual(json.loads(done.stdout)["code"], "EXTENSION_FORMAT_MISMATCH")

    def test_a_refused_execution_report_is_in_the_chain_and_in_no_export(self) -> None:
        # The engine records a refused execution report in its private chain, and neither format
        # projects it. The export after it is the export before it, the observer surface does not
        # change, and the chain head the registry publishes is the refused report's own event.
        clock = FixedClock(datetime(2026, 8, 1, 10, 0, 0, tzinfo=timezone.utc))
        engine = self.new_ledger(clock)
        self.activate_with_grant(engine)
        intent, evidence = self.later_intent("refused-report")
        result = engine.evaluate_intent(intent, evidence, actor_scope="nc25.operator")
        self.revoke_fixture_grant(engine)
        before = build_observer_export(engine, self.signer, actor_scope=ROLE_ARCHITECT)
        projection = engine.observer_projection(actor_scope=ROLE_ARCHITECT)
        with self.assertRaises(ContractViolation) as caught:
            engine.commit_execution(
                {
                    "message_type": "execution_request",
                    "permit_hash": result["permit_hash"],
                    "connector_id": intent["connector_id"],
                    "binding": intent["binding"],
                    "state_anchor_hash": intent["state_anchor_hash"],
                    "outcome": "COMMITTED",
                    "downstream_receipt_hash": "9" * 64,
                    "committed_at": utc_text(clock.now()),
                },
                actor_scope="nc25.executor", route_permit_hash=result["permit_hash"],
            )
        self.assertEqual(caught.exception.code, "AUTHORITY_REVOKED")
        last = engine.ledger.events_copy()[-1]
        self.assertEqual(last["event_type"], "EXECUTION_REPORT_REFUSED", "REFUSED_REPORT_IN_THE_PRIVATE_CHAIN")
        after = build_observer_export(engine, self.signer, actor_scope=ROLE_ARCHITECT)
        self.assertEqual(after, before, "REFUSED_REPORT_PROJECTED_BY_NO_FORMAT")
        self.assertEqual(
            engine.observer_projection(actor_scope=ROLE_ARCHITECT), projection,
            "REFUSED_REPORT_NOT_ON_THE_OBSERVER_SURFACE",
        )
        registry = engine.registry_record(
            self.declaration["connector"]["connector_id"], actor_scope=ROLE_ARCHITECT
        )
        self.assertEqual(registry["ledger_head_hash"], last["event_hash"], "REGISTRY_HEAD_IS_THE_REFUSED_REPORT")
        verified = verify_export(after, expected_fingerprint=self.pin)
        self.assertEqual(
            (verified["verified"], verified["authorized"], verified["executed"], verified["revoked_grants"]),
            (True, 1, 0, 1),
        )

    def test_cold_start_rollback_of_a_revocation_is_visible(self) -> None:
        # A genuine older state file restored before a cold start loses only the
        # grant revocation, and the revoked grant authorizes again; the engine
        # cannot tell (README, persisted state). An export retained after the
        # revocation now shows it, because v2 projects the revocation.
        clock = FixedClock(datetime(2026, 8, 1, 10, 0, 0, tzinfo=timezone.utc))
        with tempfile.TemporaryDirectory(prefix="reader-revocation-rollback-") as folder:
            state = Path(folder) / "state.sqlite"
            saved = Path(folder) / "saved"
            saved.mkdir()
            engine = self.new_ledger(clock, state)
            self.activate_with_grant(engine)
            self.allow_and_commit(engine, *self.later_intent("before-rollback"))
            del engine
            for path in Path(folder).glob("state.sqlite*"):
                shutil.copy2(path, saved / path.name)

            engine = self.new_ledger(clock, state)
            clock.advance(seconds=5)
            self.revoke_fixture_grant(engine)
            retained = build_observer_export(engine, self.signer, actor_scope=ROLE_ARCHITECT)
            intent, evidence = self.later_intent("refused-before-rollback")
            refused = engine.evaluate_intent(intent, evidence, actor_scope="nc25.operator")
            honest = build_observer_export(engine, self.signer, actor_scope=ROLE_ARCHITECT)
            del engine
            for path in Path(folder).glob("state.sqlite*"):
                path.unlink()
            for path in saved.iterdir():
                shutil.copy2(path, Path(folder) / path.name)

            engine = self.new_ledger(clock, state)
            clock.advance(seconds=5)
            restored = build_observer_export(engine, self.signer, actor_scope=ROLE_ARCHITECT)
            intent, evidence = self.later_intent("allowed-after-rollback")
            allowed = engine.evaluate_intent(intent, evidence, actor_scope="nc25.operator")
            rolled_back = build_observer_export(engine, self.signer, actor_scope=ROLE_ARCHITECT)
            del engine
        self.assertEqual(
            (refused["disposition"], allowed["disposition"]), ("REFUSAL", "ALLOW")
        )
        self.assertEqual(
            [record["message_code"] for record in self.records(retained)],
            ["EXECUTION_AUTHORIZED", "EXECUTION_COMMITTED", "AUTHORITY_REVOKED"],
        )
        self.assertTrue(
            verify_extension(retained, honest, expected_fingerprint=self.pin)["extends_previous"]
        )
        for later, code in (
            (restored, "EXTENSION_SHORTER_THAN_PREVIOUS"),
            (rolled_back, "EXTENSION_FORKS_PREVIOUS"),
        ):
            with self.subTest(code=code):
                self.assertTrue(verify_export(later, expected_fingerprint=self.pin)["verified"])
                with self.assertRaises(ReaderError) as caught:
                    verify_extension(retained, later, expected_fingerprint=self.pin)
                self.assertEqual(caught.exception.code, code)

        # The same two ledgers under the v1 projection, which has no governance
        # record: the rolled-back export extends the retained one. That was the gap.
        def as_v1(bundle: dict) -> dict:
            return self.signed_export(
                [record for record in self.records(bundle) if record["channel"] != "GOVERNANCE"],
                V1,
            )

        self.assertTrue(verify_extension(
            as_v1(retained), as_v1(rolled_back), expected_fingerprint=self.pin
        )["extends_previous"])

if __name__ == "__main__":
    unittest.main()
