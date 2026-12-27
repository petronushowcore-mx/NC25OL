"""The HTTP adapter checks each POST body against its packaged JSON Schema."""

from __future__ import annotations

import importlib.util
import copy
import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python"))
sys.path.insert(0, str(ROOT / "tests"))

import nc25_universal_adapter as wire  # noqa: E402
from test_contract_conformance import (  # noqa: E402
    _activate_body,
    _adapter_fixture,
    _exec_request,
    _http_call,
)

if os.environ.get("NC25_ADAPTER_MUTANT"):
    spec = importlib.util.spec_from_file_location(
        "adapter_schema_mutant", os.environ["NC25_ADAPTER_MUTANT"]
    )
    assert spec is not None and spec.loader is not None
    wire = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(wire)
    wire.SCHEMA_DIR = ROOT / "core" / "schemas"


# One minimal body per POST route, for the two tests that take the validator
# away and so refuse before any field path exists. Each route's own field-path
# refusal is asserted in test_schema_refusals_precede_engine_without_mutation.
CASES = (
    ("activate", "/v1/declarations:activate", "nc25.governance",
     {"profile": {}, "declaration": {}, "activated_by": "actor", "approval_evidence_ref": "ref"},
     "activate"),
    ("grant", "/v1/authority-grants", "nc25.governance",
     {"message_type": "authority_grant"}, "issue_grant"),
    ("revoke", "/v1/authority-revocations", "nc25.governance",
     {"message_type": "authority_revocation"}, "revoke_grant"),
    ("operator", "/v1/operator/intents:evaluate", "nc25.operator",
     {"intent": {"message_type": "intent"},
      "evidence_bundle": {"message_type": "evidence_bundle"}},
     "evaluate_intent"),
    ("consume", "/v1/executor/permits/" + "a" * 64 + ":consume", "nc25.executor",
     {"message_type": "execution_request"}, "commit_execution"),
)


class AdapterSchemaGateTests(unittest.TestCase):
    def test_schema_refusals_precede_engine_without_mutation(self) -> None:
        app, grant, intent, evidence = _adapter_fixture()
        app = wire.UniversalConnectionHttpAdapter(app._engine)

        def refused(route, path, body, scope, method, field, validator, idem=None):
            with self.subTest(route=route):
                before = app._engine._snapshot_state()
                with patch.object(app._engine, method,
                                  side_effect=AssertionError("mutating method reached")) as mutate, \
                     patch.object(app._engine, "_assert_integrity",
                                  side_effect=AssertionError("domain validator reached")) as validate:
                    status, response = _http_call(app, "POST", path, body, scope=scope, idem=idem)
                self.assertEqual((status, response["code"], response["message"]),
                                 (400, "BODY_SCHEMA", f"{field}: {validator}"))
                mutate.assert_not_called()
                validate.assert_not_called()
                self.assertEqual(app._engine._snapshot_state(), before)

        body = _activate_body(app)
        del body["approval_evidence_ref"]
        refused("activate", "/v1/declarations:activate", body, "nc25.governance", "activate",
                "$.approval_evidence_ref", "required")
        self.assertEqual(_http_call(app, "POST", "/v1/declarations:activate",
                                    _activate_body(app), scope="nc25.governance")[0], 201)

        bad_grant = copy.deepcopy(grant)
        bad_grant["message_type"] = "wrong"
        refused("grant", "/v1/authority-grants", bad_grant, "nc25.governance", "issue_grant",
                "$.message_type", "const")
        self.assertEqual(_http_call(app, "POST", "/v1/authority-grants", grant,
                                    scope="nc25.governance")[0], 201)

        revocation = {
            "message_type": "wrong", "grant_id": grant["grant_id"],
            "declaration_hash": app._engine.declaration_hash,
            "revoked_at": "2026-08-01T10:00:00Z", "revoked_by": grant["issued_by"],
            "reason_code": "SYNTHETIC_REVOCATION",
            "evidence_ref": "evidence://synthetic/revocation/wire",
        }
        refused("revoke", "/v1/authority-revocations", revocation, "nc25.governance",
                "revoke_grant", "$.message_type", "const")

        bad_intent = copy.deepcopy(intent)
        bad_intent["message_type"] = "wrong"
        refused("operator", "/v1/operator/intents:evaluate",
                {"intent": bad_intent, "evidence_bundle": evidence}, "nc25.operator",
                "evaluate_intent", "$.intent.message_type", "const",
                idem=intent["idempotency_key"])
        status, decision = _http_call(app, "POST", "/v1/operator/intents:evaluate",
                                      {"intent": intent, "evidence_bundle": evidence},
                                      scope="nc25.operator", idem=intent["idempotency_key"])
        self.assertEqual((status, decision["disposition"]), (200, "ALLOW"))
        bad_execution = _exec_request(intent, decision["permit_hash"])
        bad_execution["message_type"] = "wrong"
        refused("consume", f"/v1/executor/permits/{decision['permit_hash']}:consume",
                bad_execution, "nc25.executor", "commit_execution", "$.message_type", "const")

    def test_schema_precedes_domain_refusal_for_mixed_errors(self) -> None:
        app, grant, _intent, _evidence = _adapter_fixture()
        app = wire.UniversalConnectionHttpAdapter(app._engine)
        bad_grant = copy.deepcopy(grant)
        bad_grant["message_type"] = "wrong"
        status, reply = _http_call(app, "POST", "/v1/authority-grants", bad_grant,
                                   scope="nc25.governance")
        self.assertEqual((status, reply["code"], reply["message"]),
                         (400, "BODY_SCHEMA", "$.message_type: const"))
        # A schema-valid body still receives the engine's state refusal.
        status, reply = _http_call(app, "POST", "/v1/authority-grants", grant,
                                   scope="nc25.governance")
        self.assertEqual((status, reply["code"]), (400, "DECLARATION_NOT_ACTIVE"))
        bad_activation = _activate_body(app)
        bad_activation["profile"]["profile_id"] = "tampered-profile"
        status, reply = _http_call(app, "POST", "/v1/declarations:activate", bad_activation,
                                   scope="nc25.governance")
        self.assertEqual((status, reply["code"]), (409, "ACTIVATE_PROFILE_MISMATCH"))
        del bad_activation["activated_by"]
        status, reply = _http_call(app, "POST", "/v1/declarations:activate", bad_activation,
                                   scope="nc25.governance")
        self.assertEqual((status, reply["code"], reply["message"]),
                         (400, "BODY_SCHEMA", "$.activated_by: required"))
        self.assertEqual(_http_call(app, "POST", "/v1/declarations:activate",
                                    _activate_body(app), scope="nc25.governance")[0], 201)
        active_activation = _activate_body(app)
        del active_activation["approval_evidence_ref"]
        status, reply = _http_call(app, "POST", "/v1/declarations:activate", active_activation,
                                   scope="nc25.governance")
        self.assertEqual((status, reply["code"], reply["message"]),
                         (400, "BODY_SCHEMA", "$.approval_evidence_ref: required"))
        # The reference of an activation stands in a signed event like that of a grant, under the same bounds.
        for reference, expected in (("", (400, "BODY_SCHEMA", "$.approval_evidence_ref: minLength")),
                                    ("x" * 501, (400, "BODY_SCHEMA", "$.approval_evidence_ref: maxLength")),
                                    ("x" * 500, (409, "DECLARATION_ALREADY_ACTIVATED", None))):
            status, reply = _http_call(app, "POST", "/v1/declarations:activate",
                                       {**_activate_body(app), "approval_evidence_ref": reference},
                                       scope="nc25.governance")
            self.assertEqual((status, reply["code"]), expected[:2])
            if expected[2] is not None:
                self.assertEqual(reply["message"], expected[2])
        mixed = copy.deepcopy(grant)
        del mixed["grant_id"]
        mixed["unexpected_field"] = True
        status, reply = _http_call(app, "POST", "/v1/authority-grants", mixed,
                                   scope="nc25.governance")
        self.assertEqual((status, reply["code"], reply["message"]),
                         (400, "BODY_SCHEMA", "$.grant_id: required"))
        long_ref = copy.deepcopy(grant)
        long_ref["approval_evidence_ref"] = "x" * 501
        before = app._engine._snapshot_state()
        status, reply = _http_call(app, "POST", "/v1/authority-grants", long_ref,
                                   scope="nc25.governance")
        self.assertEqual((status, reply["code"], reply["message"]),
                         (400, "BODY_SCHEMA", "$.approval_evidence_ref: maxLength"))
        self.assertEqual(app._engine._snapshot_state(), before)
        bad_time = copy.deepcopy(grant)
        bad_time["valid_from"] = "not-a-time"
        status, reply = _http_call(app, "POST", "/v1/authority-grants", bad_time,
                                   scope="nc25.governance")
        self.assertEqual((status, reply["code"], reply["message"]),
                         (400, "BODY_SCHEMA", "$.valid_from: format"))

    def test_missing_validator_refuses_all_post_routes(self) -> None:
        with patch.dict(sys.modules, {"jsonschema": None}):
            for name, path, scope, body, method in CASES:
                with self.subTest(route=name):
                    engine = Mock()
                    app = wire.UniversalConnectionHttpAdapter(engine)
                    status, response = _http_call(
                        app, "POST", path, body, scope=scope, idem="synthetic-key"
                    )
                    self.assertEqual(
                        (status, response.get("code") if isinstance(response, dict) else None),
                        (503, "SCHEMA_VALIDATION_UNAVAILABLE"),
                    )
                    getattr(engine, method).assert_not_called()

    def test_missing_date_time_checker_refuses_all_post_routes(self) -> None:
        from jsonschema import FormatChecker

        with patch.dict(FormatChecker.checkers, {}, clear=True):
            for name, path, scope, body, method in CASES:
                with self.subTest(route=name):
                    engine = Mock()
                    app = wire.UniversalConnectionHttpAdapter(engine)
                    status, response = _http_call(
                        app, "POST", path, body, scope=scope, idem="synthetic-key"
                    )
                    self.assertEqual((status, response["code"]),
                                     (503, "SCHEMA_VALIDATION_UNAVAILABLE"))
                    getattr(engine, method).assert_not_called()

    def test_valid_post_bodies_pass_to_engine(self) -> None:
        app, grant, intent, evidence = _adapter_fixture()
        app = wire.UniversalConnectionHttpAdapter(app._engine)
        status, _ = _http_call(
            app, "POST", "/v1/declarations:activate", _activate_body(app),
            scope="nc25.governance",
        )
        self.assertEqual(status, 201)
        status, _ = _http_call(
            app, "POST", "/v1/authority-grants", grant, scope="nc25.governance"
        )
        self.assertEqual(status, 201)
        status, decision = _http_call(
            app, "POST", "/v1/operator/intents:evaluate",
            {"intent": intent, "evidence_bundle": evidence},
            scope="nc25.operator", idem=intent["idempotency_key"],
        )
        self.assertEqual((status, decision.get("disposition")), (200, "ALLOW"))
        permit_hash = decision["permit_hash"]
        status, _ = _http_call(
            app, "POST", f"/v1/executor/permits/{permit_hash}:consume",
            _exec_request(intent, permit_hash), scope="nc25.executor",
        )
        self.assertEqual(status, 200)
        status, _ = _http_call(
            app, "POST", "/v1/authority-revocations",
            {
                "message_type": "authority_revocation",
                "grant_id": grant["grant_id"],
                "declaration_hash": app._engine.declaration_hash,
                "revoked_at": "2026-08-01T10:00:00Z",
                "revoked_by": grant["issued_by"],
                "reason_code": "SYNTHETIC_REVOCATION",
                "evidence_ref": "evidence://synthetic/revocation/wire",
            }, scope="nc25.governance",
        )
        self.assertEqual(status, 204)

    def raw_post(self, app, payload: bytes, *, path="/v1/authority-grants", scope="nc25.governance", **environ):
        """The status, the code and the message a POST with these bytes and this environ is answered with."""
        seen: list[str] = []
        body = b"".join(app(
            {"REQUEST_METHOD": "POST", "PATH_INFO": path, wire.SCOPE_HEADER: scope, "CONTENT_LENGTH": str(len(payload)),
             "wsgi.input": io.BytesIO(payload), **environ},
            lambda status, headers: seen.append(status),
        ))
        answer = json.loads(body) if body else {}
        return int(seen[0].split()[0]), answer.get("code"), answer.get("message")

    def active(self):
        app, grant, _intent, _evidence = _adapter_fixture()
        app = wire.UniversalConnectionHttpAdapter(app._engine)
        self.assertEqual(_http_call(app, "POST", "/v1/declarations:activate", _activate_body(app),
                                    scope="nc25.governance")[0], 201)
        return app, grant

    def test_a_declared_length_is_ascii_digits_and_the_whole_body(self) -> None:
        app, grant = self.active()
        raw = json.dumps(grant).encode("utf-8")
        size, head = len(raw), app._engine.ledger.head()
        refused = (400, "BODY_LENGTH")
        for label, declared, expected in (
            ("a sign", f"+{size}", refused),
            ("below zero", f"-{size}", refused),
            ("an underscore", f"{size // 10}_{size % 10}", refused),
            ("a space before", f" {size}", refused),
            ("a space after", f"{size} ", refused),
            ("digits of another script", "".join(chr(0x0660 + int(digit)) for digit in str(size)), refused),
            ("a fraction", f"{size}.0", refused),
            ("words", "all of it", refused),
            ("a number and no text", size, refused),
            ("more than arrived", str(size + 1), refused),
            ("less than arrived", str(size - 1), (400, "BODY_JSON")),
            ("absent", None, (400, "BODY_SCHEMA")),
            ("empty", "", (400, "BODY_SCHEMA")),
            ("one byte past the limit", str(wire.MAX_BODY_BYTES + 1), (413, "BODY_TOO_LARGE")),
            ("past the interpreter's digits", "9" * 5000, (413, "BODY_TOO_LARGE")),
        ):
            with self.subTest(length=label):
                self.assertEqual(self.raw_post(app, raw, CONTENT_LENGTH=declared)[:2], expected)
        self.assertEqual(app._engine.ledger.head(), head)
        self.assertEqual(self.raw_post(app, raw, **{"wsgi.input": None})[:2], (400, "BODY_STREAM"))
        # Exactly the limit is read, and zeros before a length change nothing.
        padded = raw + b" " * (wire.MAX_BODY_BYTES - size)
        self.assertEqual(self.raw_post(app, padded, CONTENT_LENGTH="000" + str(len(padded)))[0], 201)

    def test_a_body_that_names_a_field_twice_is_refused(self) -> None:
        # Another reader of the same bytes may take the other value.
        app, grant = self.active()
        raw = json.dumps(grant)
        head = app._engine.ledger.head()
        name, value = json.dumps("grant_id"), json.dumps(grant["grant_id"])
        binding = json.dumps("scope") if "scope" in grant else json.dumps(next(
            key for key, item in grant.items() if isinstance(item, dict)))
        inner = raw.index("{", raw.index(binding))
        for label, body in (
            ("two values", raw.replace("{", "{" + name + ": \"another-grant\", ", 1)),
            ("one value twice", raw.replace("{", "{" + name + ": " + value + ", ", 1)),
            ("inside a field", raw[:inner] + "{\"x\": 1, \"x\": 1, " + raw[inner + 1:]),
        ):
            with self.subTest(body=label):
                self.assertEqual(self.raw_post(app, body.encode("utf-8")),
                                 (400, "BODY_JSON", "request body names a field twice"))
        self.assertEqual(app._engine.ledger.head(), head)
        self.assertEqual(self.raw_post(app, raw.encode("utf-8"))[0], 201)

    def test_a_body_that_is_no_object_is_refused(self) -> None:
        app, _grant = self.active()
        for body in (b"[]", b"null", b"1", b"\"text\"", b"true"):
            with self.subTest(body=body):
                self.assertEqual(self.raw_post(app, body)[:2], (400, "BODY_OBJECT"))

    def test_an_array_of_mixed_items_costs_what_its_size_costs(self) -> None:
        # One item of another type made the library compare all items pairwise, minutes for a body
        # within the size limit. The bound is a ratio to the same body without that item.
        app, grant = self.active()
        names = [f"NAME_{number}" for number in range(16000)]

        def activation(items):
            body = _activate_body(app)
            body["profile"]["roles"]["forbidden_operator_fields"] = items
            return body

        for path, body_of, place in (
            ("/v1/authority-grants", lambda items: dict(grant, permitted_action_ids=items), "$.permitted_action_ids"),
            ("/v1/declarations:activate", activation, "$.profile.roles.forbidden_operator_fields"),
        ):
            def seconds(items):
                body = json.dumps(body_of(items)).encode("utf-8")
                began = time.perf_counter()
                answer = self.raw_post(app, body, path=path)
                return time.perf_counter() - began, answer

            with self.subTest(path=path):
                plain, answer = seconds(names)
                self.assertNotEqual(answer[1], "BODY_SCHEMA")
                mixed, answer = seconds([*names, 1])
                self.assertEqual(answer, (400, "BODY_SCHEMA", f"{place}[16000]: type"))
                self.assertLess(mixed, 6 * plain + 0.5, "MIXED_ARRAY_COSTS_WHAT_ITS_SIZE_COSTS")

    def test_a_repeated_item_is_refused_in_every_part_of_a_body(self) -> None:
        app, grant = self.active()
        twice = dict(grant, permitted_action_ids=grant["permitted_action_ids"][:1] * 2)
        self.assertEqual(self.raw_post(app, json.dumps(twice).encode("utf-8")),
                         (400, "BODY_SCHEMA", "$.permitted_action_ids: uniqueItems"))
        # The two documents of an activation are schemas of their own files.
        for part, change, path in (
            ("profile", lambda item: item["roles"]["forbidden_operator_fields"].append(
                item["roles"]["forbidden_operator_fields"][0]), "$.profile.roles.forbidden_operator_fields"),
            ("declaration", lambda item: item["instance_scope"]["action_ids"].append(
                item["instance_scope"]["action_ids"][0]), "$.declaration.instance_scope.action_ids"),
        ):
            with self.subTest(part=part):
                body = _activate_body(app)
                change(body[part])
                self.assertEqual(
                    self.raw_post(app, json.dumps(body).encode("utf-8"), path="/v1/declarations:activate"),
                    (400, "BODY_SCHEMA", f"{path}: uniqueItems"))

    def test_every_array_of_unique_items_holds_texts(self) -> None:
        # The adapter compares only the texts of such an array. An array of objects under the keyword
        # would pass it unread, so none may appear in a schema of a body without a change there.
        found = []

        def walk(node, whole, place):
            if isinstance(node, dict):
                if "uniqueItems" in node:
                    self.assertIs(node["uniqueItems"], True, place)
                    items = node.get("items", {})
                    while "$ref" in items:
                        items = whole["$defs"][items["$ref"].rpartition("/")[2]]
                    found.append(place)
                    self.assertEqual(items.get("type", "string" if "enum" in items or "const" in items else None),
                                     "string", place)
                for key, item in node.items():
                    walk(item, whole, f"{place}.{key}")
            elif isinstance(node, list):
                for number, item in enumerate(node):
                    walk(item, whole, f"{place}[{number}]")

        for name in ("runtime-contracts", "profile", "connection-declaration"):
            whole = json.loads((wire.SCHEMA_DIR / f"{name}.schema.json").read_text(encoding="utf-8"))
            walk(whole, whole, name)
        self.assertGreater(len(found), 5, "no array of unique items was read")

    def test_a_scope_is_asked_for_before_anything_else(self) -> None:
        app, _grant = self.active()
        self.assertEqual(self.raw_post(app, b"{", scope="")[:2], (403, "SCOPE_REQUIRED"))
        self.assertEqual(self.raw_post(app, b"{", scope="nc25.operator")[:2], (403, "SCOPE_FORBIDDEN"))
        self.assertEqual(self.raw_post(app, b"{")[:2], (400, "BODY_JSON"))

    def test_a_path_with_a_space_reaches_its_route_and_a_control_character_does_not(self) -> None:
        app, _grant = self.active()
        for selector, expected in (("a connector", 400), ("a\x1fconnector", 404), ("a\x7fconnector", 404)):
            with self.subTest(selector=selector):
                status, _answer = _http_call(app, "GET", "/v1/registry/connectors/" + selector, scope="nc25.architect")
                self.assertEqual(status, expected)

    def test_a_detail_is_cut_only_past_its_limit(self) -> None:
        limit = wire.MAX_DETAIL_LENGTH
        self.assertEqual(wire._bounded("x" * limit), "x" * limit)
        self.assertEqual(wire._bounded("x" * (limit + 1)), "x" * limit + "...")

    def test_the_handlers_hold_the_form_of_a_body_the_schema_let_through(self) -> None:
        # The schema refuses each of these first. The handler refuses them too, so a schema that admits
        # more than it should lets no such body reach the engine.
        app, _grant = self.active()
        head = app._engine.ledger.head()
        activation, operator = "/v1/declarations:activate", "/v1/operator/intents:evaluate"
        whole = _activate_body(app)
        cases = (
            (activation, dict(whole, profile=[]), "ACTIVATE_BODY", "profile and declaration required"),
            (activation, dict(whole, declaration=None), "ACTIVATE_BODY", "profile and declaration required"),
            (activation, dict(whole, more=1), "ACTIVATE_BODY", "unknown fields: ['more']"),
            (activation, dict(whole, activated_by=None), "ACTIVATE_BODY", "activated_by required"),
            (operator, {"intent": [], "evidence_bundle": {}}, "OPERATOR_BODY", "intent and evidence_bundle required"),
            (operator, {"intent": {}, "evidence_bundle": None}, "OPERATOR_BODY", "intent and evidence_bundle required"),
            (operator, {"intent": {}, "evidence_bundle": {}, "more": 1}, "OPERATOR_BODY", "unknown fields: ['more']"),
        )
        with patch.object(wire, "_validate_request_schema"):
            for path, body, code, message in cases:
                with self.subTest(path=path, message=message):
                    scope = "nc25.governance" if path == activation else "nc25.operator"
                    self.assertEqual(self.raw_post(app, json.dumps(body).encode("utf-8"), path=path, scope=scope),
                                     (400, code, message))
        self.assertEqual(app._engine.ledger.head(), head)

    def answer(self, app, method, path, body=b"", *, scope="nc25.architect", **environ):
        """The status line, the headers and the bytes a request is answered with."""
        seen: list[tuple] = []
        payload = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        content = b"".join(app(
            {"REQUEST_METHOD": method, "PATH_INFO": path, wire.SCOPE_HEADER: scope, "CONTENT_LENGTH": str(len(payload)),
             "wsgi.input": io.BytesIO(payload), **environ},
            lambda status, headers: seen.append((status, headers)),
        ))
        self.assertEqual(len(seen), 1)
        return *seen[0], content

    def test_the_nesting_of_a_body_is_counted_outside_its_texts(self) -> None:
        app, _grant = self.active()
        nested, parsed = (400, "BODY_NESTING", "request body is nested too deeply"), (400, "BODY_OBJECT")
        for label, body, expected in (
            ("64 levels", "[" * 64 + "]" * 64, parsed),
            ("65 levels", "[" * 65 + "]" * 65, nested),
            ("65 levels of objects", '{"a":' * 65 + "1" + "}" * 65, nested),
            ("65 levels with other items before each", "[0," * 65 + "0" + "]" * 65, nested),
            ("many arrays beside each other", "[" + ",".join(["[]", "{}"] * 50) + "]", parsed),
            ("brackets in a text", '["' + "[" * 65 + '"]', parsed),
            ("brackets in a text after an escaped quote", '["' + '\\"' + "[" * 65 + '"]', parsed),
            ("levels after a text that ends in a backslash", '["' + "\\" * 2 + '",' + "[" * 64 + "]" * 65, nested),
            ("closing brackets in a text", '["' + "]" * 64 + '",' + "[" * 64 + "]" * 65, nested),
            ("levels no parser would reach the end of", "[" * 100000, nested),
        ):
            with self.subTest(body=label):
                self.assertEqual(self.raw_post(app, body.encode("utf-8"))[:len(expected)], expected)

    def test_a_schema_refusal_names_the_field_in_one_fixed_order(self) -> None:
        # A missing field first, then an unknown one, then any other, and of several others the first path. Of several
        # unknown fields of one object the one that stands first in the body is named.
        app, grant = self.active()
        short = {key: value for key, value in grant.items() if key != "grant_id"}
        for label, body, message in (
            ("a missing field", dict(short, more=1, message_type="wrong"), "$.grant_id: required"),
            ("an unknown field", dict(grant, more=1, issued_by=1), "$.more: additionalProperties"),
            ("two unknown fields", dict(grant, zeta=1, alpha=1), "$.zeta: additionalProperties"),
            ("the same two in the other order", dict(grant, alpha=1, zeta=1), "$.alpha: additionalProperties"),
            ("a name that is no word", dict(grant, **{"no word": 1}), '$["no word"]: additionalProperties'),
            ("a name with a line end", dict(grant, **{"more\n": 1}), '$["more\\n"]: additionalProperties'),
            ("the first path of two", dict(grant, message_type="wrong", issued_by=1), "$.issued_by: type"),
            ("a number in place of an array", dict(grant, permitted_action_ids=5), "$.permitted_action_ids: type"),
            ("an item of an array", dict(grant, permitted_action_ids=["AN_ACTION", 5]), "$.permitted_action_ids[1]: type"),
        ):
            with self.subTest(body=label):
                self.assertEqual(self.raw_post(app, json.dumps(body).encode("utf-8")), (400, "BODY_SCHEMA", message))

    def test_a_schema_that_cannot_be_used_refuses_the_request(self) -> None:
        app, grant = self.active()
        name = "runtime-contracts.schema.json"
        whole = json.loads((wire.SCHEMA_DIR / name).read_text(encoding="utf-8"))
        broken = copy.deepcopy(whole)
        broken["$defs"]["authority_grant"]["required"] = "grant_id"
        head = app._engine.ledger.head()
        with tempfile.TemporaryDirectory() as folder:
            shutil.copytree(wire.SCHEMA_DIR, folder, dirs_exist_ok=True)
            place = Path(folder) / name
            with patch.object(wire, "SCHEMA_DIR", Path(folder)):
                for label, content in (
                    ("no JSON", "{"),
                    ("no definitions", json.dumps({"$schema": whole["$schema"]})),
                    ("no schema of its dialect", json.dumps(broken)),
                    ("no file", None),
                ):
                    with self.subTest(schema=label):
                        if content is None:
                            place.unlink()
                        else:
                            place.write_text(content, encoding="utf-8")
                        self.assertEqual(self.raw_post(app, json.dumps(grant).encode("utf-8")),
                                         (503, "SCHEMA_VALIDATION_UNAVAILABLE", "request schema unavailable"))
        self.assertEqual(app._engine.ledger.head(), head)
        with self.assertRaises(wire.WireError) as refused:
            wire._validate_request_schema(grant, "a_route_without_a_schema")
        self.assertEqual((refused.exception.status, refused.exception.code), (503, "SCHEMA_VALIDATION_UNAVAILABLE"))

    def test_an_answer_names_its_status_its_form_and_its_length(self) -> None:
        app, grant = self.active()

        def held(answer, status):
            line, headers, content = answer
            self.assertEqual((line, headers), (status, [("Content-Type", "application/json"),
                                                        ("Content-Length", str(len(content)))]))
            return json.loads(content)

        governance = {"scope": "nc25.governance"}
        issued = held(self.answer(app, "POST", "/v1/authority-grants", grant, **governance), "201 Created")
        self.assertEqual(sorted(issued), ["grant_hash", "grant_id"])
        # The same grant again is the same answer without a second event.
        head = app._engine.ledger.head()
        self.assertEqual(held(self.answer(app, "POST", "/v1/authority-grants", grant, **governance), "200 OK"), issued)
        self.assertEqual(app._engine.ledger.head(), head)
        self.assertEqual(held(self.answer(app, "GET", "/v1/nowhere"), "404 Not Found"),
                         {"code": "NOT_FOUND", "message": "no such route"})
        revocation = {
            "message_type": "authority_revocation", "grant_id": grant["grant_id"],
            "declaration_hash": app._engine.declaration_hash, "revoked_at": "2026-08-01T10:00:00Z",
            "revoked_by": grant["issued_by"], "reason_code": "SYNTHETIC_REVOCATION",
            "evidence_ref": "evidence://synthetic/revocation/wire",
        }
        # A 204 has no content, and a server must not name a length for it.
        for _ in range(2):
            self.assertEqual(self.answer(app, "POST", "/v1/authority-revocations", revocation, **governance),
                             ("204 No Content", [], b""))

    def test_a_route_answers_its_own_method_alone(self) -> None:
        # Asked without a scope, so a route that were reached would answer 403 instead.
        app, _grant = self.active()
        for path, method in (
            ("/v1/declarations:activate", "GET"), ("/v1/authority-grants", "GET"),
            ("/v1/authority-revocations", "DELETE"), ("/v1/operator/intents:evaluate", "PUT"),
            ("/v1/executor/permits/" + "a" * 64 + ":consume", "GET"), ("/v1/architect/ledger/head", "POST"),
            ("/v1/architect/ledger/head", "HEAD"), ("/v1/architect/ledger/head", "get"),
            ("/v1/registry/connectors/a-connector", "POST"),
        ):
            with self.subTest(path=path, method=method):
                line, _headers, content = self.answer(app, method, path, scope="")
                self.assertEqual((line, json.loads(content)["code"]), ("404 Not Found", "NOT_FOUND"))

    def test_an_outcome_of_the_engine_has_its_own_status(self) -> None:
        app, grant, intent, evidence = _adapter_fixture()
        app = wire.UniversalConnectionHttpAdapter(app._engine)
        activation, grants = "/v1/declarations:activate", "/v1/authority-grants"
        evaluate, zeros = "/v1/operator/intents:evaluate", "0" * 64
        key = {"HTTP_IDEMPOTENCY_KEY": intent["idempotency_key"]}

        def asked(expected, method, path, body=b"", scope="nc25.architect", **environ):
            with self.subTest(path=path, expected=expected):
                line, _headers, content = self.answer(app, method, path, body, scope=scope, **environ)
                answer = json.loads(content)
                self.assertEqual((int(line.split()[0]), answer.get("code")), expected)
                return answer

        whole = _activate_body(app)
        other = copy.deepcopy(whole)
        other["declaration"]["declaration_id"] = "another-declaration"
        asked((409, "ACTIVATE_DECLARATION_MISMATCH"), "POST", activation, other, "nc25.governance")
        self.assertEqual(app._engine.status, "DRAFT")
        self.assertEqual(asked((201, None), "POST", activation, whole, "nc25.governance"), {
            "profile_hash": app._engine.profile_hash, "declaration_hash": app._engine.declaration_hash,
            "status": "ACTIVE"})
        asked((201, None), "POST", grants, grant, "nc25.governance")
        asked((409, "AUTHORITY_ID_CONFLICT"), "POST", grants, dict(grant, approval_evidence_ref="evidence://other"),
              "nc25.governance")
        operation = {"intent": intent, "evidence_bundle": evidence}
        head = app._engine.ledger.head()
        asked((400, "IDEMPOTENCY_KEY_REQUIRED"), "POST", evaluate, operation, "nc25.operator")
        asked((409, "IDEMPOTENCY_KEY_MISMATCH"), "POST", evaluate, operation, "nc25.operator",
              HTTP_IDEMPOTENCY_KEY=intent["idempotency_key"] + "-2")
        self.assertEqual(app._engine.ledger.head(), head)
        permit = asked((200, None), "POST", evaluate, operation, "nc25.operator", **key)["permit_hash"]
        renamed = {name: dict(part, intent_id="another-intent") for name, part in operation.items()}
        asked((409, "IDEMPOTENCY_CONFLICT"), "POST", evaluate, renamed, "nc25.operator", **key)
        asked((404, "EXECUTION_UNKNOWN"), "GET", f"/v1/architect/executions/{permit}")
        consume, report = f"/v1/executor/permits/{permit}:consume", _exec_request(intent, permit)
        asked((200, None), "POST", consume, report, "nc25.executor")
        asked((409, "EXECUTION_REPLAY_CONFLICT"), "POST", consume, dict(report, downstream_receipt_hash="8" * 64),
              "nc25.executor")
        asked((404, "PERMIT_UNKNOWN"), "GET", f"/v1/architect/permits/{zeros}")
        asked((404, "DECISION_UNKNOWN"), "GET", f"/v1/architect/decisions/{zeros}")
        asked((404, "CONNECTOR_NOT_FOUND"), "GET", "/v1/registry/connectors/another-connector")
        asked((404, "AUTHORITY_UNKNOWN"), "POST", "/v1/authority-revocations", {
            "message_type": "authority_revocation", "grant_id": "another-grant",
            "declaration_hash": app._engine.declaration_hash, "revoked_at": "2026-08-01T10:00:00Z",
            "revoked_by": grant["issued_by"], "reason_code": "SYNTHETIC_REVOCATION",
            "evidence_ref": "evidence://synthetic/revocation/wire"}, "nc25.governance")
        # A record that fails its own check is no refusal of the request.
        app._engine.ledger._events[0]["payload"]["activated_by"] = "tampered"
        asked((503, "LEDGER_CHAIN_FAILURE"), "GET", "/v1/architect/ledger/head")

    def test_a_path_that_is_no_text_is_an_internal_failure(self) -> None:
        app, _grant = self.active()
        for path in (None, b"/v1/architect/ledger/head", 5):
            with self.subTest(path=path):
                line, _headers, content = self.answer(app, "GET", path)
                self.assertEqual((line, json.loads(content)), (
                    "503 Service Unavailable", {"code": "INTERNAL_FAILURE", "message": "internal failure"}))


if __name__ == "__main__":
    unittest.main()
