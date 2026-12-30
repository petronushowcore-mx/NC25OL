"""Behavioral suite for the reference engine, run against every shipped profile.

The suite is written once against a `FixtureSet` of profile-independent handles
(action cost, resource id, declared control flags, governance actors) and is
instantiated for the banking, document-release, and OTCS registry profiles. A
test that would only pass on one domain's literals cannot exist here, so the
portability the README claims is exercised by every test, not by one happy path.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import inspect
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk" / "python"))

from nc25_universal_ledger import (  # noqa: E402
    CARRIED_USAGE_ENTRIES,
    CONTROL_AMBIGUITY_FIELD,
    CONTROL_BOOLEAN_FIELDS,
    ContractViolation,
    DeclarationLineage,
    FixedClock,
    HmacDetachedSigner,
    IntegrityViolation,
    ROLE_ARCHITECT,
    ROLE_EXECUTOR,
    ROLE_GOVERNANCE,
    ROLE_OPERATOR,
    STATE_VERSION,
    STATE_VERSION_BEFORE_RESOLVER_RECORD,
    UniversalConnectionLedger,
    _compacted_usage,
    _normalize_declared_hash_case,
    bind_fixture,
    load_json,
    parse_utc,
    sha256_hex,
    submitted_request_hash,
    utc_text,
)


class DeclaredResolver:
    """An evidence resolver that declares a configuration_id and returns the bundle it is given."""

    def __init__(self, configuration_id: object) -> None:
        self.configuration_id = configuration_id

    def __call__(self, intent, evidence, now):
        return evidence


class CallsBack:
    """The clock, the signers and the resolvers of an engine. The one named by `part` makes the call `act` at each question, except at
    those that `act` itself brings about."""

    PARTS = ("clock", "controls", "evidence", "event sign", "event verify", "permit sign", "permit verify")

    def __init__(self) -> None:
        self.part = self.act = None
        self.busy, self.questions, calls = False, 0, self

        class Signer(HmacDetachedSigner):
            def sign(self, message):
                calls.asked(self.key_id + " sign")
                return super().sign(message)

            def verify(self, message, signature):
                calls.asked(self.key_id + " verify")
                return super().verify(message, signature)

        self.options = {
            "event_signer": Signer(b"synthetic-event-key", "event"),
            "permit_signer": Signer(b"synthetic-permit-key", "permit"),
            "evidence_resolver": lambda _intent, evidence, _at: (self.asked("evidence"), evidence)[1],
            "control_resolver": lambda intent, _at: (self.asked("controls"), {
                field: intent[field] for field in (*CONTROL_BOOLEAN_FIELDS, CONTROL_AMBIGUITY_FIELD)})[1],
        }

    def watch(self, clock) -> None:
        now = clock.now
        clock.now = lambda: (self.asked("clock"), now())[1]

    def asked(self, part: str) -> None:
        if part == self.part and not self.busy:
            self.busy, self.questions = True, self.questions + 1
            try:
                self.act()
            finally:
                self.busy = False


class FixtureSet:
    """One fixture family plus the handles the suite needs from it."""

    def __init__(
        self,
        name: str,
        profile: dict,
        declaration: dict,
        grant: dict,
        intent: dict,
        evidence: dict,
    ) -> None:
        self.name = name
        self.profile = profile
        self.declaration = declaration
        self.grant = grant
        self.intent = intent
        self.evidence = evidence

        action = next(
            item
            for item in profile["action_alphabet"]
            if item["action_id"] == intent["action_id"]
        )
        self.action_cost = action["structural_cost"]
        self.resource_id = action["required_resource_ids"][0]
        self.claim = intent["resource_claims"][self.resource_id]
        self.capacity = declaration["structural_budget"]["capacity"]

        controls = profile["controls"]
        self.prerequisite_id = controls["required_prerequisite_ids"][0]
        self.hard_block_flag = controls["hard_block_flag_ids"][0]
        self.manual_review_flag = controls["manual_review_flag_ids"][0]

        governance = declaration["governance"]
        self.approval_owner = governance["approval_owner_id"]
        self.authority_issuer = governance["authority_issuer_id"]


def banking_fixtures() -> FixtureSet:
    return FixtureSet(
        "banking",
        load_json(ROOT / "profiles" / "banking" / "bank-profile.json"),
        load_json(ROOT / "examples" / "synthetic-connection-declaration.json"),
        load_json(ROOT / "examples" / "synthetic-authority-grant.json"),
        load_json(ROOT / "examples" / "synthetic-intent-allow.json"),
        load_json(ROOT / "examples" / "synthetic-evidence-bundle.json"),
    )


def document_release_fixtures() -> FixtureSet:
    bundle = load_json(
        ROOT / "profiles" / "document-release" / "reference-connection.json"
    )
    return FixtureSet(
        "document-release",
        bundle["profile"],
        bundle["declaration"],
        bundle["grant"],
        bundle["intent"],
        bundle["evidence"],
    )


def otcs_fixtures() -> FixtureSet:
    bundle = load_json(
        ROOT / "profiles" / "otcs" / "reference-connection.json"
    )
    return FixtureSet(
        "otcs-registry",
        bundle["profile"],
        bundle["declaration"],
        bundle["grant"],
        bundle["intent"],
        bundle["evidence"],
    )


def unique_intent(intent: dict, evidence: dict, suffix: str) -> tuple[dict, dict]:
    changed_intent = copy.deepcopy(intent)
    changed_evidence = copy.deepcopy(evidence)
    changed_intent["intent_id"] = f"synthetic-intent-{suffix}"
    changed_intent["idempotency_key"] = f"synthetic-idempotency-{suffix}"
    changed_intent["payload_hash"] = hashlib.sha256(suffix.encode()).hexdigest()
    changed_evidence["intent_id"] = changed_intent["intent_id"]
    return changed_intent, changed_evidence


# ---------------------------------------------------------------------------
# Public-surface invariants: shared enumeration, separately named claims.
#
# Three facts are asserted about the public surface, and they are three claims,
# not one: every operation demands an explicit role; the role check runs BEFORE
# the integrity halt; every operation halts on a broken chain. They share the
# enumeration below and nothing else — a single merged assertion would fail for
# three different reasons under one name, and would force one fixture on rows
# that need different ones.
#
# The role map is HARVESTED from the engine source, never typed here. A map a
# human fills in is answered with whatever string makes the suite green, which
# is by construction the string the method already accepts: that is a
# transcription of the code wearing the clothes of a decision. Harvesting makes
# the map an observation, and the observation is then cross-checked against the
# wire layer, which is an independent author of who owns an operation.
def harvested_surface_roles() -> dict:
    """Public engine method -> the role its state decorator demands.

    Read from the shipped engine source by AST. The role is declared on the
    decorator rather than in the body, because the check itself lives in the
    decorator: it must run before the locking wrapper opens the state store,
    or an unscoped caller reaches snapshot verification and learns integrity
    status. Fails loudly rather than skipping a method silently - a public
    method with no scope-bearing decorator is exactly the defect this file
    exists to catch.
    """
    source = (ROOT / "sdk" / "python" / "nc25_universal_ledger.py").read_text(
        encoding="utf-8"
    )
    tree = ast.parse(source)
    engine = next(
        node for node in tree.body
        if isinstance(node, ast.ClassDef) and node.name == "UniversalConnectionLedger"
    )
    roles = {}
    overloads = set()
    for item in engine.body:
        if not isinstance(item, ast.FunctionDef) or item.name.startswith("_"):
            continue
        # A typing overload declares a signature; only its concrete implementation
        # executes. Every overload group must still have a scoped implementation.
        if any(isinstance(d, ast.Name) and d.id == "overload" for d in item.decorator_list):
            overloads.add(item.name)
            continue
        found = None
        # decorator_list ONLY, never ast.walk: a `_state_locked(...)` mentioned
        # anywhere inside a body would otherwise be harvested as its role.
        for decorator in item.decorator_list:
            if (
                isinstance(decorator, ast.Call)
                and ast.unparse(decorator.func).split(".")[-1]
                in SCOPE_BEARING_DECORATORS
                and len(decorator.args) == 1
                and not decorator.keywords
                # A bare name, so a computed or aliased role cannot pass, and
                # a parenless `@_state_locked` is not an ast.Call at all and
                # so lands in the loud failure below rather than silently.
                and isinstance(decorator.args[0], ast.Name)
            ):
                found = decorator.args[0].id
                break
        if found is None:
            raise AssertionError(
                f"{item.name} is public and carries no scope-bearing state decorator"
            )
        roles[item.name] = ROLE_CONSTANTS[found]
    if overloads - roles.keys():
        raise AssertionError("overload has no scoped implementation: " + ", ".join(sorted(overloads - roles.keys())))
    return roles


SCOPE_BEARING_DECORATORS = frozenset({"_state_locked", "_state_read_locked"})


ROLE_CONSTANTS = {
    "ROLE_GOVERNANCE": ROLE_GOVERNANCE,
    "ROLE_OPERATOR": ROLE_OPERATOR,
    "ROLE_EXECUTOR": ROLE_EXECUTOR,
    "ROLE_ARCHITECT": ROLE_ARCHITECT,
}


# The wire layer's independent opinion of who owns an operation: the adapter
# mounts one route per operation and declares its scope there. Ten of the
# fifteen public methods are routed; the five that are not are named here with
# the reason, because "no second source" is a fact worth stating rather than a
# silence. Key custody is deliberately out of band (no route exists), the
# observer projection is documented as intentionally not a route, the
# permit verification is an in-process check the bridge makes, and the close
# for revision is a governance act on the lineage registry made out of band.
# These five are the sites most exposed to a gap, so the list is pinned by
# size as well as by content: an exemption list that can grow is an exemption
# field, which is the shape this package refuses. Their second
# source is not the adapter but the regressions that call them with a
# hard-coded correct role - test_permit_rotation_without_revocation_across_restore,
# test_signer_rotation_rolls_back_on_persist_failure,
# test_permit_key_revocation_survives_state_restore and
# test_signer_revocation_rolls_back_on_persist_failure for the custody pair,
# test_permit_verification_report_refuses_with_the_codes_the_commit_would for
# the permit verification, every observer_projection(actor_scope=ROLE_ARCHITECT)
# call site, and every close_for_revision(..., actor_scope=ROLE_GOVERNANCE) call
# site for the close.
UNROUTED_BY_DESIGN = {
    "rotate_permit_signer": "key custody is out of band; no route is mounted",
    "revoke_permit_key": "key custody is out of band; no route is mounted",
    "observer_projection": "documented as intentionally not a route",
    "architect_permit_verification": (
        "an in-process check the bridge makes before a downstream call; the wire "
        "contract exposes the permit view, not a verification verdict"
    ),
    "close_for_revision": (
        "a governance act on the lineage registry, made out of band like key "
        "custody; the wire contract mounts activation, not supersession"
    ),
    "rotate_event_signer": "key custody is out of band; no route is mounted",
    "architect_executions": (
        "an in-process read for a caller that reconciles several permits of one "
        "task at once; the wire contract exposes the single execution view"
    ),
}


def adapter_route_table() -> list:
    """The adapter's mounted routes, as (scope, handler) from its source."""
    source = (ROOT / "sdk" / "python" / "nc25_universal_adapter.py").read_text(
        encoding="utf-8"
    )
    adapter = next(
        node for node in ast.parse(source).body
        if isinstance(node, ast.ClassDef)
        and node.name == "UniversalConnectionHttpAdapter"
    )
    rows = []
    for node in ast.walk(adapter):
        if isinstance(node, ast.Tuple) and len(node.elts) == 5:
            handler = ast.unparse(node.elts[4])
            if handler.startswith("self._"):
                rows.append((ast.unparse(node.elts[3]), handler.split(".")[-1]))
    return rows


def adapter_route_row_count() -> int:
    return len(adapter_route_table())


def harvested_wire_roles() -> dict:
    """Engine method -> the scope the adapter mounts its route under.

    Both halves are read from the adapter source, never assumed: which handler
    a route carries, and which engine method that handler calls. Matching them
    by NAME would be a convention rather than a fact, and the convention is
    already broken once — the route handler `_consume_permit` calls
    `commit_execution`.
    """
    source = (ROOT / "sdk" / "python" / "nc25_universal_adapter.py").read_text(
        encoding="utf-8"
    )
    tree = ast.parse(source)
    adapter = next(
        node for node in tree.body
        if isinstance(node, ast.ClassDef)
        and node.name == "UniversalConnectionHttpAdapter"
    )

    calls: dict[str, set] = {}
    for item in adapter.body:
        if not isinstance(item, ast.FunctionDef):
            continue
        reached = set()
        for node in ast.walk(item):
            if isinstance(node, ast.Call):
                target = ast.unparse(node.func)
                if target.startswith("self._engine."):
                    reached.add(target.split(".")[-1])
        calls[item.name] = reached

    routes = {}
    for node in ast.walk(adapter):
        if not isinstance(node, ast.Tuple) or len(node.elts) != 5:
            continue
        scope_node, handler_node = node.elts[3], node.elts[4]
        handler = ast.unparse(handler_node)
        if not handler.startswith("self._"):
            continue
        reached = calls.get(handler.split(".")[-1], set())
        for engine_method in reached:
            routes[engine_method] = ROLE_CONSTANTS[ast.unparse(scope_node)]
    return routes


def public_surface_methods() -> dict:
    return {
        name: member
        for name, member in inspect.getmembers(
            UniversalConnectionLedger, predicate=inspect.isfunction
        )
        if not name.startswith("_")
    }


def dummy_arguments(signature: inspect.Signature) -> tuple[list, dict]:
    """Placeholders for every required argument except `actor_scope`.

    Opaque placeholders are the point: both invariants must refuse before any
    argument is inspected, so a method that validated an argument first would
    raise its own code and redden its row.
    """
    positional: list = []
    keyword: dict = {}
    for parameter_name, parameter in signature.parameters.items():
        if parameter_name in ("self", "actor_scope"):
            continue
        if parameter.default is not inspect.Parameter.empty:
            continue
        if parameter.kind is inspect.Parameter.KEYWORD_ONLY:
            keyword[parameter_name] = object()
        else:
            positional.append(object())
    return positional, keyword


class ConnectionSuite:
    """Profile-independent behavioral tests; subclasses pick the fixtures."""

    make_fixtures: staticmethod

    def setUp(self) -> None:
        self.fx = type(self).make_fixtures()
        self.profile = self.fx.profile
        self.declaration = self.fx.declaration
        self.grant = self.fx.grant
        self.intent = self.fx.intent
        self.evidence = self.fx.evidence
        self.clock = FixedClock(
            datetime(2026, 8, 1, 10, 0, 0, tzinfo=timezone.utc)
        )

    def engine(
        self,
        profile: dict | None = None,
        declaration: dict | None = None,
        grant: dict | None = None,
        intent: dict | None = None,
        event_signer=None,
        evidence_resolver=None,
        permit_signer=None,
        control_resolver=None,
        lineage=None,
        event_signers=None,
        adopt_resolver_configuration=False,
    ) -> tuple[UniversalConnectionLedger, dict, dict]:
        bound = bind_fixture(
            profile or self.profile,
            declaration or self.declaration,
            grant or self.grant,
            intent or self.intent,
        )
        bound_profile, bound_declaration, bound_grant, bound_intent = bound
        engine = UniversalConnectionLedger(
            bound_profile,
            bound_declaration,
            signing_key=b"synthetic-reference-signing-key",
            clock=self.clock,
            event_signer=event_signer,
            evidence_resolver=evidence_resolver,
            permit_signer=permit_signer,
            control_resolver=control_resolver,
            lineage=lineage,
            runtime_mode="demonstration",
            event_signers=event_signers,
            adopt_resolver_configuration=adopt_resolver_configuration)
        engine.activate(
            self.fx.approval_owner,
            "evidence://synthetic/declaration-activation",
            actor_scope="nc25.governance",
        )
        engine.issue_grant(bound_grant, actor_scope="nc25.governance")
        return engine, bound_intent, bound_grant

    def execution_request(
        self,
        engine: UniversalConnectionLedger,
        result: dict,
        intent: dict,
        outcome: str = "COMMITTED",
        state_anchor: str | None = None,
    ) -> dict:
        return {
            "message_type": "execution_request",
            "permit_hash": result["permit_hash"],
            "connector_id": intent["connector_id"],
            "binding": intent["binding"],
            "state_anchor_hash": state_anchor or intent["state_anchor_hash"],
            "outcome": outcome,
            # A downstream receipt exists only for COMMITTED; FAILED and
            # ABORTED carry an honest explicit null per the contract.
            "downstream_receipt_hash": (
                "9" * 64 if outcome == "COMMITTED" else None
            ),
            "committed_at": "2026-08-01T10:00:00Z",
        }

    def test_architect_execution_reads_the_recorded_execution(self) -> None:
        engine, intent, _ = self.engine()
        result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        # The public identity is the one the operator received, and a declared
        # hash field in the other case names the same request.
        lowered = copy.deepcopy(self.evidence)
        for item in lowered["items"]:
            item["sha256"] = item["sha256"].lower()
        self.assertNotEqual(lowered, self.evidence)
        self.assertEqual(submitted_request_hash(intent, self.evidence), result["request_hash"])
        self.assertEqual(submitted_request_hash(intent, lowered), result["request_hash"])
        with self.assertRaisesRegex(ContractViolation, r"^EXECUTION_UNKNOWN(:|$)"):
            engine.architect_execution(result["permit_hash"], actor_scope=ROLE_ARCHITECT)
        with self.assertRaisesRegex(ContractViolation, r"^PERMIT_UNKNOWN(:|$)"):
            engine.architect_execution("A" * 64, actor_scope=ROLE_ARCHITECT)
        with self.assertRaisesRegex(ContractViolation, r"^PERMIT_HASH(:|$)"):
            engine.architect_execution("not-a-digest", actor_scope=ROLE_ARCHITECT)
        request = self.execution_request(engine, result, intent)
        receipt = engine.commit_execution(
            request, actor_scope="nc25.executor", route_permit_hash=request["permit_hash"]
        )
        view = engine.architect_execution(result["permit_hash"].lower(), actor_scope=ROLE_ARCHITECT)
        self.assertEqual(set(view), {"request_hash", "receipt", "event"})
        self.assertEqual(view["receipt"], receipt)
        event = view["event"]
        self.assertEqual(event["event_type"], "EXECUTION_RECORDED")
        self.assertEqual(event["event_hash"], receipt["ledger_event_hash"])
        self.assertEqual(event["payload"]["execution_request_hash"], view["request_hash"])
        self.assertEqual(event["payload"]["receipt_seed"]["permit_hash"], receipt["permit_hash"])
        self.assertEqual(event["payload"]["receipt_seed"]["downstream_receipt_hash"], "9" * 64)
        # The view is a copy: changing it changes nothing the engine holds.
        view["receipt"]["outcome"] = "FAILED"
        view["event"]["payload"]["receipt_seed"]["outcome"] = "FAILED"
        again = engine.architect_execution(result["permit_hash"], actor_scope=ROLE_ARCHITECT)
        self.assertEqual(again["receipt"], receipt)
        self.assertEqual(again["event"]["payload"]["receipt_seed"]["outcome"], "COMMITTED")
        self.assertTrue(engine.ledger.verify())

    def test_architect_execution_refuses_a_receipt_without_its_event(self) -> None:
        engine, intent, _ = self.engine()
        result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        request = self.execution_request(engine, result, intent)
        engine.commit_execution(
            request, actor_scope="nc25.executor", route_permit_hash=request["permit_hash"]
        )
        permit = result["permit_hash"].upper()
        request_hash, receipt = engine.execution_replays[permit]
        # A receipt naming an event of another type, and one naming no event at all.
        for label, event_hash in (("another type", engine.ledger._events[0]["event_hash"]),
                                  ("no event", "0" * 64)):
            with self.subTest(receipt=label):
                engine.execution_replays[permit] = (request_hash, dict(receipt, ledger_event_hash=event_hash))
                with self.assertRaisesRegex(IntegrityViolation, r"^EXECUTION_EVENT_MISSING(:|$)"):
                    engine.architect_execution(permit, actor_scope=ROLE_ARCHITECT)

    def test_architect_executions_reads_several_permits_under_one_lock(self) -> None:
        engine, intent, _ = self.engine()
        first = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        other_intent = dict(copy.deepcopy(intent), intent_id="intent-batch-read", idempotency_key="idem-batch-read")
        other_evidence = dict(copy.deepcopy(self.evidence), intent_id="intent-batch-read")
        second = engine.evaluate_intent(other_intent, other_evidence, actor_scope="nc25.operator")
        self.assertEqual((first["disposition"], second["disposition"]), ("ALLOW", "ALLOW"))
        request = self.execution_request(engine, first, intent)
        receipt = engine.commit_execution(
            request, actor_scope="nc25.executor", route_permit_hash=request["permit_hash"]
        )
        recorded, waiting = first["permit_hash"].upper(), second["permit_hash"].upper()
        # Either case names the permit; the answer keys it in upper case, as the single read does.
        views = engine.architect_executions([recorded.lower(), waiting], actor_scope=ROLE_ARCHITECT)
        self.assertEqual(set(views), {recorded, waiting})
        self.assertEqual(views[recorded], engine.architect_execution(recorded, actor_scope=ROLE_ARCHITECT))
        self.assertEqual(views[recorded]["receipt"], receipt)
        self.assertIsNone(views[waiting], "an issued permit without an execution reads as recorded")
        self.assertEqual(engine.architect_executions((), actor_scope=ROLE_ARCHITECT), {})
        # The views are copies, so changing one changes nothing the engine holds.
        views[recorded]["receipt"]["outcome"] = "FAILED"
        self.assertEqual(engine.architect_execution(recorded, actor_scope=ROLE_ARCHITECT)["receipt"], receipt)
        with self.assertRaisesRegex(ContractViolation, r"^PERMIT_UNKNOWN(:|$)"):
            engine.architect_executions([recorded, "A" * 64], actor_scope=ROLE_ARCHITECT)
        for label, value in (("one string", recorded), ("a set", {recorded}), ("nothing", None),
                             ("a malformed hash", [recorded, "not-a-digest"])):
            with self.subTest(hashes=label), self.assertRaisesRegex(ContractViolation, r"^PERMIT_HASH(:|$)"):
                engine.architect_executions(value, actor_scope=ROLE_ARCHITECT)
        # A receipt naming no event refuses the whole call, as it refuses the single read.
        request_hash, kept = engine.execution_replays[recorded]
        engine.execution_replays[recorded] = (request_hash, dict(kept, ledger_event_hash="0" * 64))
        with self.assertRaisesRegex(IntegrityViolation, r"^EXECUTION_EVENT_MISSING(:|$)"):
            engine.architect_executions([waiting, recorded], actor_scope=ROLE_ARCHITECT)

    def persistent(self, path: Path, **options) -> tuple[UniversalConnectionLedger, dict]:
        bound_profile, bound_declaration, bound_grant, bound_intent = bind_fixture(
            self.profile, self.declaration, self.grant, self.intent
        )
        engine = UniversalConnectionLedger(
            bound_profile, bound_declaration, signing_key=b"synthetic-reference-signing-key",
            clock=self.clock, state_path=path, runtime_mode="demonstration", **options,
        )
        if engine.status == "DRAFT":
            engine.activate(
                self.fx.approval_owner, "evidence://synthetic/declaration-activation",
                actor_scope="nc25.governance",
            )
        if bound_grant["grant_id"] not in engine.grants:
            engine.issue_grant(bound_grant, actor_scope="nc25.governance")
        return engine, bound_intent

    def test_state_records_the_resolver_wiring_and_refuses_another(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "state.sqlite"
            first, _intent = self.persistent(path, evidence_resolver=DeclaredResolver("resolver-a"))
            self.assertEqual(first._snapshot_state()["resolver_configuration"], {
                "evidence_resolver": {"wired": True, "configuration_id": "resolver-a"},
                "control_resolver": {"wired": False, "configuration_id": None},
            })
            self.persistent(path, evidence_resolver=DeclaredResolver("resolver-a"))
            for label, resolvers in (
                ("no resolver", {}),
                ("another configuration", {"evidence_resolver": DeclaredResolver("resolver-b")}),
                ("a resolver that declares none", {"evidence_resolver": lambda intent, evidence, now: evidence}),
                ("the other place", {"control_resolver": DeclaredResolver("resolver-a")}),
            ):
                with self.subTest(wiring=label):
                    with self.assertRaisesRegex(
                        IntegrityViolation, r"^STATE_RESOLVER_CONFIGURATION_MISMATCH(:|$)"
                    ):
                        self.persistent(path, **resolvers)
        for label, value in (("empty", ""), ("not a string", 7)):
            with self.subTest(configuration_id=label):
                with self.assertRaisesRegex(ContractViolation, r"^RESOLVER_CONFIGURATION_ID(:|$)"):
                    self.engine(evidence_resolver=DeclaredResolver(value))

    def test_a_process_constructed_to_adopt_a_resolver_wiring_replaces_the_recorded_one(self) -> None:
        with self.assertRaisesRegex(ContractViolation, r"^ADOPT_RESOLVER_CONFIGURATION(:|$)"):
            UniversalConnectionLedger(
                self.profile, self.declaration, signing_key=b"synthetic-reference-signing-key",
                clock=self.clock, runtime_mode="demonstration", adopt_resolver_configuration=1,
            )
        mismatch = r"^STATE_RESOLVER_CONFIGURATION_MISMATCH(:|$)"
        new_wiring = {"evidence_resolver": DeclaredResolver("resolver-a")}
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "state.sqlite"
            old, intent = self.persistent(path)
            with self.assertRaisesRegex(IntegrityViolation, mismatch, msg="a wiring changed without adoption"):
                self.persistent(path, **new_wiring)
            adopter, _intent = self.persistent(path, adopt_resolver_configuration=True, **new_wiring)
            self.assertEqual(
                old.ledger_head(ROLE_ARCHITECT), adopter.ledger_head(ROLE_ARCHITECT),
                "before the adopting process writes, the old wiring still reads the state",
            )
            adopter.evaluate_intent(intent, self.evidence, actor_scope=ROLE_OPERATOR)
            with self.assertRaisesRegex(IntegrityViolation, mismatch, msg="the old wiring after adoption"):
                old.ledger_head(ROLE_ARCHITECT)
            self.persistent(path, **new_wiring)
            third, _intent = self.persistent(
                path, adopt_resolver_configuration=True,
                evidence_resolver=DeclaredResolver("resolver-b"),
            )
            third.rotate_permit_signer(
                HmacDetachedSigner(b"synthetic-second-permit-key", "permit-key-2"),
                actor_scope=ROLE_GOVERNANCE,
            )
            with self.assertRaisesRegex(IntegrityViolation, mismatch, msg="a third wiring after adoption"):
                adopter.ledger_head(ROLE_ARCHITECT)

    def test_an_adoption_ends_with_the_first_record_of_its_own(self) -> None:
        # The adoption admits the one wiring it replaces, until the state holds the adopter's own. A
        # process that then finds the replaced wiring again, or any other, is refused like every other.
        mismatch = r"^STATE_RESOLVER_CONFIGURATION_MISMATCH(:|$)"

        def written_by(path, key_id, wiring):
            engine, _intent = self.persistent(path, adopt_resolver_configuration=True, **wiring)
            engine.rotate_permit_signer(
                HmacDetachedSigner(b"synthetic-material-of-" + key_id.encode("ascii"), key_id),
                actor_scope=ROLE_GOVERNANCE)
            return engine

        first, second = ({"evidence_resolver": DeclaredResolver(name)} for name in ("resolver-a", "resolver-b"))
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "replaced.sqlite"
            self.persistent(path, **first)
            adopter = written_by(path, "permit-key-2", second)
            written_by(path, "permit-key-3", first)
            with self.assertRaisesRegex(IntegrityViolation, mismatch, msg="REPLACED_WIRING_IS_NOT_ADOPTED_AGAIN"):
                adopter.ledger_head(ROLE_ARCHITECT)
            path = Path(temporary) / "own.sqlite"
            self.persistent(path, **first)
            reader, _intent = self.persistent(path, adopt_resolver_configuration=True, **first)
            written_by(path, "permit-key-2", second)
            with self.assertRaisesRegex(IntegrityViolation, mismatch, msg="OWN_WIRING_FOUND_LEAVES_NOTHING_TO_ADOPT"):
                reader.ledger_head(ROLE_ARCHITECT)
            # A refused call stores the state as well, and with it the adopter's record.
            path = Path(temporary) / "refused.sqlite"
            self.persistent(path, **first)
            adopter, _intent = self.persistent(path, adopt_resolver_configuration=True, **second)
            with self.assertRaisesRegex(ContractViolation, r"^PERMIT_KEY_NOT_REGISTERED(:|$)"):
                adopter.revoke_permit_key("an-unknown-key", actor_scope=ROLE_GOVERNANCE)
            written_by(path, "permit-key-3", first)
            with self.assertRaisesRegex(IntegrityViolation, mismatch, msg="REFUSED_CALL_ENDS_THE_ADOPTION_TOO"):
                adopter.ledger_head(ROLE_ARCHITECT)
            # A write that fails leaves the replaced record in the store, so the adoption goes on.
            path = Path(temporary) / "failed.sqlite"
            self.persistent(path, **first)
            adopter, _intent = self.persistent(path, adopt_resolver_configuration=True, **second)
            signer = HmacDetachedSigner(b"synthetic-second-permit-key", "permit-key-2")
            with patch.object(adopter._state_store, "save", side_effect=RuntimeError("SYNTHETIC_PERSIST_FAILURE")):
                with self.assertRaisesRegex(RuntimeError, "^SYNTHETIC_PERSIST_FAILURE$"):
                    adopter.rotate_permit_signer(signer, actor_scope=ROLE_GOVERNANCE)
            try:
                adopter.rotate_permit_signer(signer, actor_scope=ROLE_GOVERNANCE)
            except IntegrityViolation as exc:
                self.fail(f"FAILED_WRITE_KEEPS_THE_ADOPTION refused with {exc}")
            self.persistent(path, **second)

    def test_a_refused_state_moves_no_adoption(self) -> None:
        # The one record a process adopts, and the end of its adoption, come from a state that loaded.
        def stored(engine, name=None, **changes):
            state = {**engine._snapshot_state(), **changes}
            if name is not None:
                state["resolver_configuration"] = {
                    "evidence_resolver": {"wired": True, "configuration_id": name},
                    "control_resolver": {"wired": False, "configuration_id": None},
                }
            return state

        wiring = {"adopt_resolver_configuration": True, "evidence_resolver": DeclaredResolver("resolver-b")}
        for label, name in (("another wiring", "resolver-a"), ("its own wiring", None)):
            with self.subTest(refused_state_holds=label):
                engine, _intent, _grant = self.engine(**wiring)
                with self.assertRaisesRegex(IntegrityViolation, r"^STATE_STATUS(:|$)"):
                    engine._restore_state(stored(engine, name, status="UNKNOWN"))
                try:
                    engine._restore_state(stored(engine, "resolver-c"))
                except IntegrityViolation as exc:
                    self.fail(f"REFUSED_STATE_MOVES_NO_ADOPTION[{label}] refused with {exc}")
                with self.assertRaisesRegex(
                    IntegrityViolation, r"^STATE_RESOLVER_CONFIGURATION_MISMATCH(:|$)", msg="ONE_RECORD_IS_ADOPTED"
                ):
                    engine._restore_state(stored(engine, "resolver-d"))

    def test_a_state_before_the_resolver_record_loads_and_gains_it(self) -> None:
        engine, _intent, _grant = self.engine()
        current = engine._snapshot_state()["resolver_configuration"]
        older = engine._snapshot_state()
        older["state_version"] = STATE_VERSION_BEFORE_RESOLVER_RECORD
        del older["resolver_configuration"]
        del older["structural_escrow"]
        del older["carried_resources"]
        engine._restore_state(older)
        written = engine._snapshot_state()
        self.assertEqual(
            (written["state_version"], written["resolver_configuration"], written["structural_escrow"],
             written["carried_resources"]),
            (STATE_VERSION, current, 0, []),
        )
        # Each state below lacks or carries exactly one field the row names.
        missing = engine._snapshot_state()
        del missing["resolver_configuration"]
        missing_escrow = engine._snapshot_state()
        del missing_escrow["structural_escrow"]
        missing_carry = engine._snapshot_state()
        del missing_carry["carried_resources"]
        stray = engine._snapshot_state()
        stray["state_version"] = STATE_VERSION_BEFORE_RESOLVER_RECORD
        del stray["structural_escrow"]
        del stray["carried_resources"]
        stray_escrow = engine._snapshot_state()
        stray_escrow["state_version"] = STATE_VERSION_BEFORE_RESOLVER_RECORD
        del stray_escrow["resolver_configuration"]
        del stray_escrow["carried_resources"]
        stray_carry = engine._snapshot_state()
        stray_carry["state_version"] = STATE_VERSION_BEFORE_RESOLVER_RECORD
        del stray_carry["resolver_configuration"]
        del stray_carry["structural_escrow"]
        # Each row names its field, so a check that stops asking for one field is not
        # covered by the other field the same version brings. A restore that succeeds
        # fails the first assertion and a refusal for another field the second, each
        # with the row's marker.
        for label, state, detail, marker in (
            ("this version without the record", missing,
             "missing fields: ['resolver_configuration']", "RECORD_REQUIRED_IN_THIS_VERSION"),
            ("this version without the escrow", missing_escrow,
             "missing fields: ['structural_escrow']", "ESCROW_REQUIRED_IN_THIS_VERSION"),
            ("the earlier version with it", stray,
             "unknown fields: ['resolver_configuration']", "NO_RECORD_IN_EARLIER_VERSION"),
            ("the earlier version with the escrow", stray_escrow,
             "unknown fields: ['structural_escrow']", "NO_ESCROW_IN_EARLIER_VERSION"),
            ("this version without the carried usage", missing_carry,
             "missing fields: ['carried_resources']", "CARRY_REQUIRED_IN_THIS_VERSION"),
            ("the earlier version with the carried usage", stray_carry,
             "unknown fields: ['carried_resources']", "NO_CARRY_IN_EARLIER_VERSION"),
        ):
            with self.subTest(state=label):
                with self.assertRaisesRegex(ContractViolation, r"^STATE_FIELDS(:|$)", msg=marker) as caught:
                    engine._restore_state(state)
                self.assertEqual(caught.exception.detail, detail, marker)

    def test_happy_path_is_minimal_and_exactly_once(self) -> None:
        engine, intent, _ = self.engine()
        result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        self.assertEqual(result["disposition"], "ALLOW")
        self.assertEqual(result["channel"], "OUTPUT")
        self.assertEqual(result["message_code"], "EXECUTION_AUTHORIZED")
        self.assertEqual(
            set(result),
            {
                "message_type",
                "intent_id",
                "request_hash",
                "disposition",
                "channel",
                "message_code",
                "permit_hash",
                "expires_at",
            },
        )
        architect = engine.architect_permit(
            result["permit_hash"],
            actor_scope=ROLE_ARCHITECT,
        )
        self.assertEqual(architect["permit_body"]["gate_bit"], 1)
        self.assertEqual(architect["permit_body"]["ttl_seconds"], 300)
        self.assertTrue(architect["permit_body"]["structural_gate"])
        self.assertTrue(architect["permit_body"]["effect_gate"])

        request = self.execution_request(engine, result, intent)
        receipt = engine.commit_execution(
            request,
            actor_scope="nc25.executor",
            route_permit_hash=request["permit_hash"],
        )
        self.assertEqual(receipt["outcome"], "COMMITTED")
        self.assertEqual(receipt["structural_debit"], self.fx.action_cost)
        self.assertEqual(
            engine.structural_remaining,
            self.fx.capacity - self.fx.action_cost,
        )
        event_count = len(engine.ledger._events)
        receipt_count = len(engine.receipt_hashes)
        replay = engine.commit_execution(
            request,
            actor_scope="nc25.executor",
            route_permit_hash=request["permit_hash"],
        )
        self.assertEqual(replay, receipt)
        self.assertEqual(len(engine.ledger._events), event_count)
        self.assertEqual(len(engine.receipt_hashes), receipt_count)
        self.assertEqual(
            engine.structural_remaining,
            self.fx.capacity - self.fx.action_cost,
        )

    def test_operator_replay_identity_is_case_normalized(self) -> None:
        # The wire rule accepts a SHA-256 in either case and the documentation
        # says the engine normalizes comparisons - one sentence covering both
        # replay surfaces. The executor surface normalized and the operator
        # surface did not, so a resubmission differing only in the hex case of
        # a hash was refused as a conflict instead of replayed. The twin of
        # test_exact_execution_replay_survives_declaration_expiry, on the other
        # surface, because a sentence with "every" in it needs every surface.
        engine, intent, _ = self.engine()
        # Letters-bearing hashes, so each case flip below is a real change (the
        # fixture defaults "1"*64, "2"*64 and "3"*64 have no case to flip).
        for field, pair in (("payload_hash", "AB"), ("history_summary_hash", "CD"), ("state_anchor_hash", "EF")):
            intent[field] = pair * 32
        first = engine.evaluate_intent(
            intent, self.evidence, actor_scope="nc25.operator"
        )
        flipped = copy.deepcopy(intent)
        for field in ("payload_hash", "history_summary_hash", "state_anchor_hash"):
            flipped[field] = flipped[field].lower()
            self.assertNotEqual(flipped[field], intent[field], f"the {field} flip changed nothing")
        flipped["binding"]["profile_hash"] = flipped["binding"]["profile_hash"].lower()
        flipped_evidence = copy.deepcopy(self.evidence)
        for item in flipped_evidence["items"]:
            item["sha256"] = item["sha256"].lower()
        replayed = engine.evaluate_intent(
            flipped, flipped_evidence, actor_scope="nc25.operator"
        )
        self.assertEqual(first, replayed)

    def test_idempotent_replay_and_conflict(self) -> None:
        engine, intent, _ = self.engine()
        first = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        second = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        self.assertEqual(first, second)
        engine.commit_execution(
            self.execution_request(engine, first, intent),
            actor_scope="nc25.executor",
            route_permit_hash=first["permit_hash"],
        )
        with self.assertRaisesRegex(
            ContractViolation,
            "^PERMIT_ALREADY_CONSUMED(:|$)",
        ):
            engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        changed = copy.deepcopy(intent)
        changed["resource_claims"][self.fx.resource_id] += 1
        with self.assertRaisesRegex(ContractViolation, "^IDEMPOTENCY_CONFLICT(:|$)"):
            engine.evaluate_intent(changed, self.evidence, actor_scope="nc25.operator")

        stale_engine, stale_intent, _ = self.engine()
        stale_result = stale_engine.evaluate_intent(stale_intent, self.evidence, actor_scope="nc25.operator")
        stale_record = stale_engine.permits[stale_result["permit_hash"]]
        self.clock.advance(seconds=301)
        with self.assertRaisesRegex(ContractViolation, "^PERMIT_EXPIRED(:|$)"):
            stale_engine.evaluate_intent(stale_intent, self.evidence, actor_scope="nc25.operator")
        self.assertFalse(stale_record.reservation_active)
        self.assertEqual(stale_record.invalidated_reason, "PERMIT_EXPIRED")

    def test_permit_ttl_is_protocol_bounded(self) -> None:
        class Claimed(int):
            """An int that answers every comparison as if it were inside the bounds."""

            def __ge__(self, other):
                return True

            __le__ = __ge__

        engine, _, _ = self.engine()
        for ttl in (901, 0, True, Claimed(5000)):
            with self.subTest(ttl=repr(ttl)), self.assertRaisesRegex(
                    ContractViolation, "^PERMIT_TTL(:|$)", msg=f"PERMIT_TTL_IS_BOUNDED[{int(ttl)}]"):
                UniversalConnectionLedger(
                    engine.profile,
                    engine.declaration,
                    signing_key=b"synthetic-reference-signing-key",
                    clock=self.clock,
                    permit_ttl_seconds=ttl,
                    runtime_mode="demonstration")

    def test_permit_expiry_is_the_earliest_of_its_three_bounds(self) -> None:
        # A permit expires at the earliest of its TTL, its grant's validity,
        # and the declaration's. On the shipped fixtures the TTL is always the
        # earliest, so the other two bounds are unreachable: dropping either
        # from the engine leaves every other test green. Each case below makes
        # a different bound the earliest, so each bound has a case that fails
        # without it.
        def issued_expiry(**overrides: dict) -> str:
            engine, intent, _ = self.engine(**overrides)
            result = engine.evaluate_intent(
                intent,
                self.evidence,
                actor_scope="nc25.operator",
            )
            self.assertEqual(result["disposition"], "ALLOW")
            return engine.permits[result["permit_hash"]].body["expires_at"]

        with self.subTest(bound="ttl"):
            # 10:00:00Z + the 300s default.
            self.assertEqual(issued_expiry(), "2026-08-01T10:05:00Z")

        grant = copy.deepcopy(self.grant)
        grant["valid_until"] = "2026-08-01T10:02:00Z"
        with self.subTest(bound="grant"):
            self.assertEqual(
                issued_expiry(grant=grant),
                "2026-08-01T10:02:00Z",
            )

        declaration = copy.deepcopy(self.declaration)
        declaration["expires_at"] = "2026-08-01T10:01:00Z"
        with self.subTest(bound="declaration"):
            self.assertEqual(
                issued_expiry(declaration=declaration),
                "2026-08-01T10:01:00Z",
            )

    def test_manual_review_and_ambiguity_are_not_executable(self) -> None:
        engine, intent, _ = self.engine()
        intent["manual_review_flags"][self.fx.manual_review_flag] = True
        result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        self.assertEqual(result["disposition"], "MANUAL_REVIEW")
        self.assertEqual(result["message_code"], "HUMAN_REVIEW_REQUIRED")
        self.assertIsNone(result["permit_hash"])
        decision = engine.architect_decision(result["request_hash"], actor_scope="nc25.architect")
        self.assertEqual(decision["message_code"], "MANUAL_REVIEW_REQUIRED")
        self.assertFalse(decision["gate_engaged"])
        self.assertIsNone(decision["gate_bit"])

    def test_hard_block_flag_refuses_before_gate(self) -> None:
        engine, intent, _ = self.engine()
        intent["hard_block_flags"][self.fx.hard_block_flag] = True
        result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        self.assertEqual(result["disposition"], "REFUSAL")
        self.assertEqual(result["message_code"], "EXECUTION_DENIED")
        self.assertIsNone(result["permit_hash"])
        decision = engine.architect_decision(result["request_hash"], actor_scope="nc25.architect")
        self.assertEqual(decision["message_code"], "HARD_BLOCK")
        self.assertFalse(decision["gate_engaged"])
        self.assertIsNone(decision["gate_bit"])

    def test_false_prerequisite_refuses_before_gate(self) -> None:
        engine, intent, _ = self.engine()
        intent["prerequisite_results"][self.fx.prerequisite_id] = False
        result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        self.assertEqual(result["disposition"], "REFUSAL")
        self.assertEqual(result["message_code"], "EXECUTION_DENIED")
        self.assertIsNone(result["permit_hash"])
        decision = engine.architect_decision(result["request_hash"], actor_scope="nc25.architect")
        self.assertEqual(decision["message_code"], "PREREQUISITE_FALSE")
        self.assertFalse(decision["gate_engaged"])
        self.assertIsNone(decision["gate_bit"])

    def test_missing_evidence_fails_before_gate(self) -> None:
        engine, intent, _ = self.engine()
        missing = copy.deepcopy(self.evidence)
        missing["items"] = missing["items"][:-1]
        result = engine.evaluate_intent(intent, missing, actor_scope="nc25.operator")
        self.assertEqual(result["message_code"], "EXECUTION_DENIED")
        self.assertNotEqual(result["disposition"], "ALLOW")
        decision = engine.architect_decision(result["request_hash"], actor_scope="nc25.architect")
        self.assertEqual(decision["message_code"], "EVIDENCE_MISSING")
        self.assertFalse(decision["gate_engaged"])

    def test_invalid_evidence_refuses_and_is_recorded(self) -> None:
        engine, intent, _ = self.engine()
        invalid = copy.deepcopy(self.evidence)
        invalid["items"][0]["status"] = "REVOKED"
        result = engine.evaluate_intent(intent, invalid, actor_scope="nc25.operator")
        self.assertEqual(result["disposition"], "REFUSAL")
        self.assertEqual(result["message_code"], "EXECUTION_DENIED")
        self.assertIsNone(result["permit_hash"])
        decision = engine.architect_decision(result["request_hash"], actor_scope="nc25.architect")
        self.assertEqual(decision["message_code"], "EVIDENCE_INVALID")
        self.assertFalse(decision["gate_engaged"])
        self.assertIn(result["request_hash"], engine.decisions)

    def test_active_reservation_prevents_overissue(self) -> None:
        declaration = copy.deepcopy(self.declaration)
        declaration["structural_budget"]["capacity"] = self.fx.action_cost
        engine, first_intent, grant = self.engine(declaration=declaration)
        first = engine.evaluate_intent(first_intent, self.evidence, actor_scope="nc25.operator")
        self.assertEqual(first["disposition"], "ALLOW")
        second_intent, second_evidence = unique_intent(
            first_intent,
            self.evidence,
            "reservation-002",
        )
        second = engine.evaluate_intent(second_intent, second_evidence, actor_scope="nc25.operator")
        self.assertEqual(second["message_code"], "EXECUTION_DENIED")
        decision = engine.architect_decision(second["request_hash"], actor_scope="nc25.architect")
        self.assertEqual(
            decision["message_code"],
            "STRUCTURAL_BUDGET_EXHAUSTED",
        )
        self.assertFalse(decision["structural_gate"])
        self.assertTrue(decision["effect_gate"])
        self.assertIn(grant["grant_id"], engine.grants)

    def test_reservation_requirement_is_honoured_per_resource(self) -> None:
        declaration = copy.deepcopy(self.declaration)
        for limit in declaration["resource_limits"]:
            if limit["resource_id"] == self.fx.resource_id:
                limit["max_per_intent"] = self.fx.claim
                limit["max_committed_per_window"] = 2 * self.fx.claim - 1

        # Reservation declared: an outstanding permit holds the window capacity,
        # so a second claim of the same size cannot be admitted.
        engine, first_intent, _ = self.engine(declaration=declaration)
        self.assertEqual(
            engine.evaluate_intent(first_intent, self.evidence, actor_scope="nc25.operator")["disposition"],
            "ALLOW",
        )
        second_intent, second_evidence = unique_intent(
            first_intent,
            self.evidence,
            "reservation-required-002",
        )
        second = engine.evaluate_intent(second_intent, second_evidence, actor_scope="nc25.operator")
        self.assertEqual(second["message_code"], "EXECUTION_DENIED")
        self.assertEqual(
            engine.architect_decision(second["request_hash"], actor_scope="nc25.architect")["message_code"],
            "RESOURCE_WINDOW_LIMIT",
        )

        # Reservation waived for that resource: an outstanding permit reserves
        # nothing, so only committed amounts count and the second claim passes.
        profile = copy.deepcopy(self.profile)
        for resource in profile["resource_catalog"]:
            if resource["resource_id"] == self.fx.resource_id:
                resource["reservation_required"] = False
        engine, first_intent, _ = self.engine(
            profile=profile,
            declaration=declaration,
        )
        first = engine.evaluate_intent(first_intent, self.evidence, actor_scope="nc25.operator")
        self.assertEqual(first["disposition"], "ALLOW")
        third_intent, third_evidence = unique_intent(
            first_intent,
            self.evidence,
            "reservation-waived-002",
        )
        third = engine.evaluate_intent(third_intent, third_evidence, actor_scope="nc25.operator")
        self.assertEqual(third["disposition"], "ALLOW")
        engine.commit_execution(
            self.execution_request(engine, first, first_intent),
            actor_scope="nc25.executor",
            route_permit_hash=first["permit_hash"],
        )
        third_record = engine.permits[third["permit_hash"]]
        with self.assertRaisesRegex(
            ContractViolation,
            "^RESOURCE_WINDOW_LIMIT(:|$)",
        ):
            engine.commit_execution(
                self.execution_request(engine, third, third_intent),
                actor_scope="nc25.executor",
                route_permit_hash=third["permit_hash"],
            )
        self.assertFalse(third_record.reservation_active)
        self.assertEqual(
            third_record.invalidated_reason,
            "RESOURCE_WINDOW_LIMIT",
        )

    def gate_declaration(self) -> dict:
        """The fixture's declaration with every window far above the claims the gate tests make."""
        declaration = copy.deepcopy(self.declaration)
        for limit in declaration["resource_limits"]:
            limit["max_committed_per_window"] = 10**9
        return declaration

    def test_a_gate_refusal_lists_every_failing_check_for_the_architect_only(self) -> None:
        # The structural gate and a per-intent limit fail together. The decision is named by the
        # structural gate and lists both checks in the gate's order, and its event holds the same
        # list. The operator result, an ALLOW and a refusal before the gate carry no list.
        declaration = self.gate_declaration()
        declaration["structural_budget"]["capacity"] = self.fx.action_cost
        for limit in declaration["resource_limits"]:
            if limit["resource_id"] == self.fx.resource_id:
                limit["max_per_intent"] = self.fx.claim
        engine, first_intent, _ = self.engine(declaration=declaration)
        first = engine.evaluate_intent(first_intent, self.evidence, actor_scope="nc25.operator")
        self.assertEqual(first["disposition"], "ALLOW")
        allowed = engine.architect_decision(first["request_hash"], actor_scope="nc25.architect")
        second_intent, second_evidence = unique_intent(first_intent, self.evidence, "failed-checks-002")
        second_intent["resource_claims"][self.fx.resource_id] = self.fx.claim + 1
        second = engine.evaluate_intent(second_intent, second_evidence, actor_scope="nc25.operator")
        decision = engine.architect_decision(second["request_hash"], actor_scope="nc25.architect")
        blocked_intent, blocked_evidence = unique_intent(first_intent, self.evidence, "failed-checks-003")
        blocked_intent["hard_block_flags"][self.fx.hard_block_flag] = True
        blocked = engine.evaluate_intent(blocked_intent, blocked_evidence, actor_scope="nc25.operator")
        before_gate = engine.architect_decision(blocked["request_hash"], actor_scope="nc25.architect")
        self.assertEqual(
            (decision["message_code"], decision.get("failed_checks")),
            ("STRUCTURAL_BUDGET_EXHAUSTED", [
                {"code": "STRUCTURAL_BUDGET_EXHAUSTED", "resource_id": None},
                {"code": "RESOURCE_PER_INTENT_LIMIT", "resource_id": self.fx.resource_id},
            ]),
            "GATE_REFUSAL_LISTS_BOTH_GATES",
        )
        self.assertEqual(
            {"operator": "failed_checks" in second, "allow": "failed_checks" in allowed,
             "before the gate": "failed_checks" in before_gate},
            {"operator": False, "allow": False, "before the gate": False},
            "LIST_ONLY_IN_A_GATE_REFUSAL",
        )
        payloads = [
            event["payload"] for event in engine.ledger.events_copy()
            if event["event_type"] == "INTENT_NON_EXECUTABLE"
            and event["payload"]["request_hash"] == second["request_hash"]
        ]
        self.assertEqual(payloads, [decision], "EVENT_HOLDS_THE_LIST")

    def test_the_window_of_an_oversized_claim_is_read_with_the_per_intent_limit(self) -> None:
        # A claim above its per-intent limit is refused by that limit, and its window is read with
        # the most the limit admits. With nothing committed, a claim one above the limit lists the
        # limit alone, though the claim itself exceeds the window. Once a lawful claim is
        # committed, the same claim lists the window as well.
        self.assertGreater(self.fx.claim, 0, "fixture precondition: a positive claim")
        declaration = self.gate_declaration()
        for limit in declaration["resource_limits"]:
            if limit["resource_id"] == self.fx.resource_id:
                limit["max_per_intent"] = self.fx.claim
                limit["max_committed_per_window"] = self.fx.claim
        engine, first_intent, _ = self.engine(declaration=declaration)
        alone_intent, alone_evidence = unique_intent(first_intent, self.evidence, "oversized-001")
        alone_intent["resource_claims"][self.fx.resource_id] = self.fx.claim + 1
        alone = engine.evaluate_intent(alone_intent, alone_evidence, actor_scope="nc25.operator")
        self.assertEqual(
            engine.architect_decision(alone["request_hash"], actor_scope="nc25.architect").get("failed_checks"),
            [{"code": "RESOURCE_PER_INTENT_LIMIT", "resource_id": self.fx.resource_id}],
            "OVERSIZED_CLAIM_READS_THE_WINDOW_AT_THE_LIMIT",
        )
        first = engine.evaluate_intent(first_intent, self.evidence, actor_scope="nc25.operator")
        self.assertEqual(first["disposition"], "ALLOW")
        engine.commit_execution(
            self.execution_request(engine, first, first_intent),
            actor_scope="nc25.executor",
            route_permit_hash=first["permit_hash"],
        )
        again_intent, again_evidence = unique_intent(first_intent, self.evidence, "oversized-002")
        again_intent["resource_claims"][self.fx.resource_id] = self.fx.claim + 1
        again = engine.evaluate_intent(again_intent, again_evidence, actor_scope="nc25.operator")
        self.assertEqual(
            engine.architect_decision(again["request_hash"], actor_scope="nc25.architect").get("failed_checks"),
            [{"code": "RESOURCE_PER_INTENT_LIMIT", "resource_id": self.fx.resource_id},
             {"code": "RESOURCE_WINDOW_LIMIT", "resource_id": self.fx.resource_id}],
            "OVERSIZED_CLAIM_LISTS_A_WINDOW_A_LAWFUL_CLAIM_MEETS",
        )

    def test_a_claim_set_or_a_claim_rule_failure_ends_the_reading(self) -> None:
        # A claim set that differs from the action's resources stops the reading at once. A claim
        # that breaks its resource's claim rule ends that resource's checks, so a forbidden amount
        # that also exceeds the per-intent limit is refused by the rule alone.
        engine, intent, _ = self.engine()
        action = engine._actions[intent["action_id"]]
        now = self.clock.now()
        claims = dict(intent["resource_claims"])
        claims["an-undeclared-resource"] = 1
        self.assertEqual(
            engine._effect_failures(action, claims, now),
            [{"code": "RESOURCE_CLAIM_SET", "resource_id": None}],
            "CLAIM_SET_STOPS_THE_READING",
        )
        engine._resources[self.fx.resource_id] = dict(
            engine._resources[self.fx.resource_id], claim_rule="ZERO"
        )
        claims = dict(intent["resource_claims"])
        claims[self.fx.resource_id] = engine._limits[self.fx.resource_id]["max_per_intent"] + 1
        self.assertEqual(
            [failure for failure in engine._effect_failures(action, claims, now)
             if failure["resource_id"] == self.fx.resource_id],
            [{"code": "RESOURCE_MUST_BE_ZERO", "resource_id": self.fx.resource_id}],
            "CLAIM_RULE_ENDS_THE_RESOURCE",
        )

    def test_restore_holds_the_failed_checks_to_the_form_the_gate_writes(self) -> None:
        # An ALLOW, a refusal at the gate and a refusal before the gate are written, and each row
        # changes one stored decision. Each row is refused by its own check, which the detail names.
        declaration = self.gate_declaration()
        for limit in declaration["resource_limits"]:
            if limit["resource_id"] == self.fx.resource_id:
                limit["max_per_intent"] = self.fx.claim
        engine, intent, _ = self.engine(declaration=declaration)
        allowed = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        gate_intent, gate_evidence = unique_intent(intent, self.evidence, "restore-gate")
        gate_intent["resource_claims"][self.fx.resource_id] = self.fx.claim + 1
        gate = engine.evaluate_intent(gate_intent, gate_evidence, actor_scope="nc25.operator")
        blocked_intent, blocked_evidence = unique_intent(intent, self.evidence, "restore-blocked")
        blocked_intent["hard_block_flags"][self.fx.hard_block_flag] = True
        blocked = engine.evaluate_intent(blocked_intent, blocked_evidence, actor_scope="nc25.operator")
        set_intent, set_evidence = unique_intent(intent, self.evidence, "restore-claim-set")
        set_intent["resource_claims"]["an-undeclared-resource"] = 1
        claim_set = engine.evaluate_intent(set_intent, set_evidence, actor_scope="nc25.operator")
        state = engine._snapshot_state()
        alone = [{"code": "RESOURCE_CLAIM_SET", "resource_id": None}]
        self.assertEqual(state["decisions"][claim_set["request_hash"]]["failed_checks"], alone, "FIXTURE")
        # The control is that the honest state restores, so a check refusing every list fails here.
        engine._restore_state(copy.deepcopy(state))
        listed = [{"code": "RESOURCE_PER_INTENT_LIMIT", "resource_id": self.fx.resource_id}]
        rows = (
            ("an empty list", gate["request_hash"], "failed_checks", [],
             "decision: failed_checks", "EMPTY_LIST_REFUSED"),
            ("a list on an ALLOW", allowed["request_hash"], "failed_checks", listed,
             "decision: unknown fields: ['failed_checks']", "NO_LIST_ON_AN_ALLOW"),
            ("a list before the gate", blocked["request_hash"], "failed_checks", listed,
             "decision: failed_checks_scope", "NO_LIST_BEFORE_THE_GATE"),
            ("another first code", gate["request_hash"], "failed_checks",
             [{"code": "RESOURCE_WINDOW_LIMIT", "resource_id": self.fx.resource_id}],
             "decision: failed_checks_first", "FIRST_CODE_IS_THE_MESSAGE_CODE"),
            ("a check with another field", gate["request_hash"], "failed_checks",
             [dict(listed[0], limit=1)], "decision: unknown fields: ['limit']", "CHECK_FIELDS_ARE_EXACT"),
            ("a list the gates contradict", gate["request_hash"], "effect_gate", True,
             "decision: failed_checks_gates", "LIST_MATCHES_THE_GATES"),
            ("a limit that names no resource", gate["request_hash"], "failed_checks",
             [dict(listed[0], resource_id=None)], "decision: failed_checks_gates", "LIMIT_NAMES_ITS_RESOURCE"),
            ("a claim set that names a resource", claim_set["request_hash"], "failed_checks",
             [dict(alone[0], resource_id=self.fx.resource_id)],
             "decision: failed_checks_gates", "CLAIM_SET_NAMES_NO_RESOURCE"),
            ("a claim set beside another failure", claim_set["request_hash"], "failed_checks", alone + listed,
             "decision: failed_checks_gates", "CLAIM_SET_FAILS_ALONE"),
        )
        for label, request_hash, field, value, detail, marker in rows:
            with self.subTest(row=label):
                changed = copy.deepcopy(state)
                changed["decisions"][request_hash][field] = value
                with self.assertRaisesRegex(IntegrityViolation, r"^STATE_SHAPE(:|$)", msg=marker) as caught:
                    engine._restore_state(changed)
                self.assertEqual(caught.exception.detail, detail, marker)
                self.assertEqual(caught.exception.__cause__.code, "STATE_SHAPE", marker)

    def test_the_resource_window_slides(self) -> None:
        # Positive integer windows have no schema maximum. Both admission and
        # commit must work beyond the calendar and timedelta ranges.
        for seconds in (10**12, 10**40):
            declaration = copy.deepcopy(self.declaration)
            for limit in declaration["resource_limits"]:
                limit["window_seconds"] = seconds
            engine, intent, _ = self.engine(declaration=declaration)
            try:
                allowed = engine.evaluate_intent(
                    intent, self.evidence, actor_scope="nc25.operator"
                )
                self.assertEqual(
                    allowed["disposition"], "ALLOW", "large_resource_window_admission"
                )
                committed = engine.commit_execution(
                    self.execution_request(engine, allowed, intent),
                    actor_scope="nc25.executor",
                    route_permit_hash=allowed["permit_hash"],
                )
            except OverflowError as exc:
                self.fail(f"resource_window_integer_range:{seconds}:{exc}")
            self.assertEqual(committed["outcome"], "COMMITTED")
            self.assertEqual(
                engine._committed_resource_in_window(
                    self.fx.resource_id, self.clock.now(), seconds
                ),
                self.fx.claim,
                "large_resource_window_counts_commit",
            )

        # 800 Gregorian years still fit in datetime, but float seconds lose a
        # microsecond at this distance. The literal boundary is independent of
        # the implementation; future records retain the existing inclusion.
        engine, _, _ = self.engine()
        now = datetime(2026, 8, 1, 10, 0, 0, tzinfo=timezone.utc)
        boundary = now - timedelta(seconds=25_245_561_600)
        engine.committed_resources = [
            (boundary, {self.fx.resource_id: 1}),
            (boundary + timedelta(microseconds=1), {self.fx.resource_id: 2}),
            (boundary - timedelta(microseconds=1), {self.fx.resource_id: 4}),
            (now + timedelta(microseconds=1), {self.fx.resource_id: 8}),
        ]
        self.assertEqual(
            engine._committed_resource_in_window(
                self.fx.resource_id, now, 25_245_561_600
            ),
            11,
            "resource_window_inclusive_microsecond_boundary",
        )

        # A committed claim counts against its window only until window_seconds have passed.
        # The boundary tests pin the inclusive edge; this one pins that old commitments age out.
        declaration = copy.deepcopy(self.declaration)
        window_seconds = None
        for limit in declaration["resource_limits"]:
            if limit["resource_id"] == self.fx.resource_id:
                limit["max_per_intent"] = self.fx.claim
                limit["max_committed_per_window"] = self.fx.claim
                window_seconds = limit["window_seconds"]
        self.assertIsNotNone(window_seconds)
        engine, first_intent, _ = self.engine(declaration=declaration)
        first = engine.evaluate_intent(first_intent, self.evidence, actor_scope="nc25.operator")
        self.assertEqual(first["disposition"], "ALLOW")
        engine.commit_execution(
            self.execution_request(engine, first, first_intent),
            actor_scope="nc25.executor",
            route_permit_hash=first["permit_hash"],
        )
        # Inside the window the committed claim binds: the window is not simply open.
        full_intent, full_evidence = unique_intent(first_intent, self.evidence, "window-full")
        full = engine.evaluate_intent(full_intent, full_evidence, actor_scope="nc25.operator")
        self.assertEqual(
            engine.architect_decision(full["request_hash"], actor_scope="nc25.architect")["message_code"],
            "RESOURCE_WINDOW_LIMIT",
        )
        self.clock.advance(seconds=window_seconds + 1)
        later_intent, later_evidence = unique_intent(first_intent, self.evidence, "window-slid")
        later = engine.evaluate_intent(later_intent, later_evidence, actor_scope="nc25.operator")
        self.assertEqual(later["disposition"], "ALLOW")

    def test_commit_recomputes_the_window_for_every_claimed_resource(self) -> None:
        # The contract says the commit recomputes committed usage for EVERY
        # claimed resource. No shipped action requires two, so on every shipped
        # fixture that claim is checked over a set of one - and over a set of
        # one, "every" and "the first one found" are the same program. A second
        # resource is declared here and made the offender, and it is named so
        # that it sorts AFTER the first, because the commit walks the claims in
        # sorted order: a loop that stopped at the first claim would commit
        # exactly what the second resource's window forbids.
        second = f"{self.fx.resource_id}_secondary"
        self.assertGreater(second, self.fx.resource_id)

        profile = copy.deepcopy(self.profile)
        action = next(
            item
            for item in profile["action_alphabet"]
            if item["action_id"] == self.intent["action_id"]
        )
        action["required_resource_ids"].append(second)
        profile["resource_catalog"].append(
            {
                "resource_id": second,
                "unit": "secondary units",
                "claim_rule": "POSITIVE",
                # Reservation waived, so an outstanding permit holds none of
                # this resource's window and both permits are issued before
                # either commits. The refusal below can then only come from the
                # commit-time recomputation, not from the issue-time gate.
                "reservation_required": False,
            }
        )
        declaration = copy.deepcopy(self.declaration)
        declaration["resource_limits"].append(
            {
                "resource_id": second,
                "max_per_intent": 2,
                "max_committed_per_window": 3,
                "window_seconds": 86400,
            }
        )
        intent = copy.deepcopy(self.intent)
        intent["resource_claims"][second] = 2

        engine, first_intent, _ = self.engine(
            profile=profile,
            declaration=declaration,
            intent=intent,
        )
        first = engine.evaluate_intent(
            first_intent,
            self.evidence,
            actor_scope="nc25.operator",
        )
        self.assertEqual(first["disposition"], "ALLOW")
        second_intent, second_evidence = unique_intent(
            first_intent,
            self.evidence,
            "every-resource-002",
        )
        issued = engine.evaluate_intent(
            second_intent,
            second_evidence,
            actor_scope="nc25.operator",
        )
        # This ALLOW is the second claim this fixture witnesses: the runbook
        # says EACH resource declares its own `reservation_required`, and here
        # the two resources declare opposite values. Were the flag read once
        # for the engine rather than per resource, the outstanding permit would
        # hold 2 of the second resource's 3-unit window and this second permit
        # would be refused at issue.
        self.assertEqual(issued["disposition"], "ALLOW")

        engine.commit_execution(
            self.execution_request(engine, first, first_intent),
            actor_scope="nc25.executor",
            route_permit_hash=first["permit_hash"],
        )
        # 2 of the second resource's 3-unit window are now committed, while the
        # first resource is still far inside its own. A commit that recomputed
        # only the first claim would admit this one.
        record = engine.permits[issued["permit_hash"]]
        with self.assertRaisesRegex(
            ContractViolation,
            "^RESOURCE_WINDOW_LIMIT(:|$)",
        ):
            engine.commit_execution(
                self.execution_request(engine, issued, second_intent),
                actor_scope="nc25.executor",
                route_permit_hash=issued["permit_hash"],
            )
        self.assertFalse(record.reservation_active)
        self.assertEqual(record.invalidated_reason, "RESOURCE_WINDOW_LIMIT")

    def test_expired_permit_releases_reservation(self) -> None:
        declaration = copy.deepcopy(self.declaration)
        declaration["structural_budget"]["capacity"] = self.fx.action_cost
        engine, first_intent, _ = self.engine(declaration=declaration)
        first = engine.evaluate_intent(first_intent, self.evidence, actor_scope="nc25.operator")
        self.assertEqual(first["disposition"], "ALLOW")
        first_record = engine.permits[first["permit_hash"]]
        self.clock.advance(seconds=301)
        second_intent, second_evidence = unique_intent(
            first_intent,
            self.evidence,
            "expired-reservation-002",
        )
        second = engine.evaluate_intent(second_intent, second_evidence, actor_scope="nc25.operator")
        self.assertEqual(second["disposition"], "ALLOW")
        self.assertFalse(first_record.reservation_active)
        self.assertEqual(first_record.invalidated_reason, "PERMIT_EXPIRED")

    def test_grant_expiry_between_evaluation_and_commit_blocks(self) -> None:
        grant = copy.deepcopy(self.grant)
        grant["valid_until"] = "2026-08-01T10:00:30Z"
        engine, intent, _ = self.engine(grant=grant)
        result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        record = engine.permits[result["permit_hash"]]
        self.clock.advance(seconds=120)
        request = self.execution_request(engine, result, intent)
        request["committed_at"] = "2026-08-01T10:02:00Z"
        with self.assertRaisesRegex(ContractViolation, "^AUTHORITY_EXPIRED(:|$)"):
            engine.commit_execution(
                request,
                actor_scope="nc25.executor",
                route_permit_hash=request["permit_hash"],
            )
        self.assertFalse(record.reservation_active)
        self.assertEqual(record.invalidated_reason, "AUTHORITY_EXPIRED")
        self.assertEqual(engine.structural_remaining, self.fx.capacity)
        self.assertFalse(engine.committed_resources)

    def test_revocation_invalidates_outstanding_permit(self) -> None:
        # TWO outstanding permits, because the contract says revocation
        # invalidates EVERY permit issued under the grant. With one permit the
        # claim and "invalidate the first match you find" are indistinguishable,
        # and the regression from the former to the latter would stay green.
        engine, intent, grant = self.engine()
        result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        second_intent, second_evidence = unique_intent(
            intent, self.evidence, "revocation-sibling"
        )
        second = engine.evaluate_intent(
            second_intent, second_evidence, actor_scope="nc25.operator"
        )
        self.assertNotEqual(result["permit_hash"], second["permit_hash"])
        engine.revoke_grant(
            {
                "message_type": "authority_revocation",
                "grant_id": grant["grant_id"],
                "declaration_hash": engine.declaration_hash,
                "revoked_at": "2026-08-01T10:00:00Z",
                "revoked_by": self.fx.authority_issuer,
                "reason_code": "SYNTHETIC_REVOCATION",
                "evidence_ref": "evidence://synthetic/revocation/001",
            },
            actor_scope="nc25.governance",
        )
        registry = engine.registry_record(engine.declaration["connector"]["connector_id"], actor_scope="nc25.architect")
        self.assertTrue(registry["revoked"])
        self.assertEqual(registry["status"], "ACTIVE")
        # Assert the invalidation ITSELF, not the commit refusal. A refused
        # commit proves nothing about plurality: commit re-checks grant
        # validity independently, so a permit whose reservation was never
        # released still refuses there. Measured - with the release loop cut
        # to its first match, the commit-based version of this test stayed
        # green. The record state is the observable that separates "every"
        # from "the first one".
        for label, outcome, source_intent in (
            ("first", result, intent),
            ("second", second, second_intent),
        ):
            with self.subTest(permit=label):
                record = engine.permits[outcome["permit_hash"]]
                self.assertEqual(record.invalidated_reason, "AUTHORITY_REVOKED")
                self.assertFalse(record.reservation_active)
                with self.assertRaisesRegex(ContractViolation, "^AUTHORITY_REVOKED(:|$)"):
                    engine.commit_execution(
                        self.execution_request(engine, outcome, source_intent),
                        actor_scope="nc25.executor",
                        route_permit_hash=outcome["permit_hash"],
                    )

    def test_a_fresh_intent_under_a_revoked_grant_is_refused(self) -> None:
        # The test above observes the invalidation of permits that already exist. That loop
        # runs apart from the grant check, so a grant check consulting the wrong revocation
        # set passes it. A FRESH intent evaluated after the revocation is the observable of
        # the grant check itself.
        engine, intent, grant = self.engine()
        engine.revoke_grant(
            {
                "message_type": "authority_revocation",
                "grant_id": grant["grant_id"],
                "declaration_hash": engine.declaration_hash,
                "revoked_at": "2026-08-01T10:00:00Z",
                "revoked_by": self.fx.authority_issuer,
                "reason_code": "SYNTHETIC_REVOCATION",
                "evidence_ref": "evidence://synthetic/revocation/002",
            },
            actor_scope="nc25.governance",
        )
        fresh_intent, fresh_evidence = unique_intent(intent, self.evidence, "after-revocation")
        result = engine.evaluate_intent(fresh_intent, fresh_evidence, actor_scope="nc25.operator")
        self.assertEqual(result["disposition"], "REFUSAL")
        self.assertFalse(result["permit_hash"])
        self.assertEqual(
            engine.architect_decision(result["request_hash"], actor_scope="nc25.architect")["message_code"],
            "AUTHORITY_REVOKED",
        )

    def test_state_anchor_change_blocks_commit(self) -> None:
        import tempfile

        for persistent in (False, True):
            with self.subTest(sqlite=persistent):
                with tempfile.TemporaryDirectory() as temporary_directory:
                    engine, intent, grant = self.engine()
                    state_path = Path(temporary_directory) / "state.sqlite"
                    if persistent:
                        engine = UniversalConnectionLedger(
                            engine.profile, engine.declaration,
                            signing_key=b"synthetic-reference-signing-key", clock=self.clock,
                            state_path=state_path,
                            runtime_mode="demonstration")
                        engine.activate(self.fx.approval_owner, "evidence://synthetic/activation", actor_scope="nc25.governance")
                        engine.issue_grant(grant, actor_scope="nc25.governance")
                    result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
                    self.assertEqual(result["disposition"], "ALLOW")
                    head = engine.ledger.head()
                    capacity = engine.structural_remaining
                    receipts = list(engine.receipt_hashes)
                    with self.assertRaisesRegex(ContractViolation, "^STATE_ANCHOR_CHANGED(:|$)"):
                        engine.commit_execution(
                            self.execution_request(engine, result, intent, state_anchor="8" * 64),
                            actor_scope="nc25.executor", route_permit_hash=result["permit_hash"],
                        )
                    view = engine.architect_permit(result["permit_hash"], actor_scope="nc25.architect")
                    self.assertEqual(view["invalidated_reason"], "STATE_ANCHOR_CHANGED")
                    self.assertFalse(view["reservation_active"])
                    self.assertFalse(view["consumed"])
                    replay = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
                    self.assertEqual(replay["disposition"], "REFUSAL")
                    self.assertEqual(replay["message_code"], "EXECUTION_DENIED")
                    self.assertIsNone(replay["permit_hash"])
                    with self.assertRaisesRegex(ContractViolation, "^STATE_ANCHOR_CHANGED(:|$)"):
                        engine.commit_execution(self.execution_request(engine, result, intent), actor_scope="nc25.executor", route_permit_hash=result["permit_hash"])
                    # The first refusal recorded its report, and the repeat with the sealed
                    # anchor appended nothing.
                    after = engine.ledger.head()
                    last = engine.ledger.events_copy()[-1]
                    self.assertEqual(
                        (after["event_count"], last["event_type"], last["payload"].get("refusal_code")),
                        (head["event_count"] + 1, "EXECUTION_REPORT_REFUSED", "STATE_ANCHOR_CHANGED"),
                        "ANCHOR_REFUSAL_RECORDED_ONCE",
                    )
                    self.assertEqual(engine.structural_remaining, capacity)
                    self.assertEqual(engine.receipt_hashes, receipts)
                    if persistent:
                        reopened = UniversalConnectionLedger(engine.profile, engine.declaration, signing_key=b"synthetic-reference-signing-key", clock=self.clock, state_path=state_path, runtime_mode="demonstration")
                        with self.assertRaisesRegex(ContractViolation, "^STATE_ANCHOR_CHANGED(:|$)"):
                            reopened.commit_execution(self.execution_request(reopened, result, intent), actor_scope="nc25.executor", route_permit_hash=result["permit_hash"])
                        self.assertEqual(reopened.ledger_head(actor_scope=ROLE_ARCHITECT), after, "ANCHOR_REFUSAL_RECORDED_ONCE")
                    fresh_intent, fresh_evidence = unique_intent(intent, self.evidence, "fresh-after-anchor")
                    fresh = engine.evaluate_intent(fresh_intent, fresh_evidence, actor_scope="nc25.operator")
                    self.assertEqual(fresh["disposition"], "ALLOW")
                    try:
                        receipt = engine.commit_execution(self.execution_request(engine, fresh, fresh_intent), actor_scope="nc25.executor", route_permit_hash=fresh["permit_hash"])
                    except ContractViolation as exc:
                        self.fail("honest fresh execution after anchor refusal failed: " + exc.code)
                    self.assertEqual(receipt["outcome"], "COMMITTED")

    def revoke(self, engine: UniversalConnectionLedger, grant: dict, evidence_ref: str) -> None:
        engine.revoke_grant(
            {
                "message_type": "authority_revocation",
                "grant_id": grant["grant_id"],
                "declaration_hash": engine.declaration_hash,
                "revoked_at": "2026-08-01T10:00:00Z",
                "revoked_by": self.fx.authority_issuer,
                "reason_code": "SYNTHETIC_REVOCATION",
                "evidence_ref": evidence_ref,
            },
            actor_scope="nc25.governance",
        )

    def refuse(self, engine: UniversalConnectionLedger, request: dict, code: str, route: str | None = None) -> None:
        with self.assertRaisesRegex(ContractViolation, f"^{code}(:|$)"):
            engine.commit_execution(
                request, actor_scope="nc25.executor", route_permit_hash=route or request["permit_hash"]
            )

    @staticmethod
    def refused_reports(engine: UniversalConnectionLedger) -> list[dict]:
        return [
            event for event in engine.ledger.events_copy()
            if event["event_type"] == "EXECUTION_REPORT_REFUSED"
        ]

    def test_a_refused_report_of_a_revoked_permit_is_recorded_once_for_each_outcome(self) -> None:
        # An effect released just before a late withdrawal of authority is reported after it.
        # The commit refuses with the code it gave before, and the chain records the report it
        # refused. A repeat and a later report of the same outcome append nothing, and a report of
        # another outcome is another fact and is recorded beside the first.
        engine, intent, grant = self.engine()
        result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        self.revoke(engine, grant, "evidence://synthetic/revocation/refused-report")
        request = self.execution_request(engine, result, intent)
        request["downstream_receipt_hash"] = "ab" * 32
        count = engine.ledger.head()["event_count"]
        self.refuse(engine, request, "AUTHORITY_REVOKED")
        events = engine.ledger.events_copy()
        self.assertEqual(len(events), count + 1, "REFUSED_REPORT_APPENDS_ONE_EVENT")
        event = events[-1]
        self.assertEqual(
            (event["event_type"], event["actor_role"], event["subject_ref"]),
            ("EXECUTION_REPORT_REFUSED", ROLE_EXECUTOR, intent["intent_id"]),
            "REFUSED_REPORT_IS_AN_EXECUTOR_EVENT_OF_THE_INTENT",
        )
        self.assertEqual(
            event["payload"],
            {
                "permit_hash": result["permit_hash"],
                "execution_request_hash": sha256_hex(_normalize_declared_hash_case(request)),
                "outcome": "COMMITTED",
                "downstream_receipt_hash": "AB" * 32,
                "refusal_code": "AUTHORITY_REVOKED",
            },
            "REFUSED_REPORT_NAMES_PERMIT_REQUEST_OUTCOME_RECEIPT_AND_CODE",
        )
        for repeat in (request, dict(request, downstream_receipt_hash="8" * 64)):
            self.refuse(engine, repeat, "AUTHORITY_REVOKED")
        self.assertEqual(engine.ledger.head()["event_count"], count + 1, "ONE_RECORD_FOR_ONE_OUTCOME")
        for outcome in ("FAILED", "ABORTED"):
            for _ in range(2):
                self.refuse(engine, self.execution_request(engine, result, intent, outcome=outcome), "AUTHORITY_REVOKED")
        self.assertEqual(
            [event["payload"]["outcome"] for event in self.refused_reports(engine)], ["COMMITTED", "FAILED", "ABORTED"],
            "ANOTHER_OUTCOME_IS_RECORDED_BESIDE_IT",
        )
        self.assertTrue(engine.ledger.verify())
        engine._restore_state(engine._snapshot_state())
        with self.assertRaisesRegex(ContractViolation, r"^EXECUTION_UNKNOWN(:|$)"):
            engine.architect_execution(result["permit_hash"], actor_scope=ROLE_ARCHITECT)

    def test_each_refusal_that_invalidates_a_permit_at_commit_records_its_report(self) -> None:
        # Each refusal the commit stores as the permit's invalidation, in an engine of its own. The
        # first refused report records the code the permit now carries, and the repeat that the
        # stored invalidation refuses appends nothing.
        def permit_expired():
            engine, intent, _grant = self.engine()
            result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
            self.clock.advance(seconds=301)
            return engine, result, self.execution_request(engine, result, intent)

        def grant_expired():
            engine, intent, _grant = self.engine(grant=dict(self.grant, valid_until="2026-08-01T10:00:30Z"))
            result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
            self.clock.advance(seconds=120)
            request = self.execution_request(engine, result, intent)
            request["committed_at"] = "2026-08-01T10:02:00Z"
            return engine, result, request

        def state_anchor_changed():
            engine, intent, _grant = self.engine()
            result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
            return engine, result, self.execution_request(engine, result, intent, state_anchor="8" * 64)

        def window_limit():
            profile = copy.deepcopy(self.profile)
            for resource in profile["resource_catalog"]:
                if resource["resource_id"] == self.fx.resource_id:
                    resource["reservation_required"] = False
            declaration = copy.deepcopy(self.declaration)
            for limit in declaration["resource_limits"]:
                if limit["resource_id"] == self.fx.resource_id:
                    limit["max_per_intent"] = self.fx.claim
                    limit["max_committed_per_window"] = 2 * self.fx.claim - 1
            engine, intent, _grant = self.engine(profile=profile, declaration=declaration)
            first = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
            later_intent, later_evidence = unique_intent(intent, self.evidence, "refused-report-window")
            later = engine.evaluate_intent(later_intent, later_evidence, actor_scope="nc25.operator")
            engine.commit_execution(
                self.execution_request(engine, first, intent),
                actor_scope="nc25.executor", route_permit_hash=first["permit_hash"],
            )
            return engine, later, self.execution_request(engine, later, later_intent)

        for code, build in (
            ("PERMIT_EXPIRED", permit_expired),
            ("AUTHORITY_EXPIRED", grant_expired),
            ("STATE_ANCHOR_CHANGED", state_anchor_changed),
            ("RESOURCE_WINDOW_LIMIT", window_limit),
        ):
            with self.subTest(refusal=code):
                self.clock = FixedClock(datetime(2026, 8, 1, 10, 0, 0, tzinfo=timezone.utc))
                engine, result, request = build()
                self.assertEqual(result["disposition"], "ALLOW")
                count = engine.ledger.head()["event_count"]
                self.refuse(engine, request, code)
                self.assertEqual(
                    engine.architect_permit(result["permit_hash"], actor_scope=ROLE_ARCHITECT)["invalidated_reason"],
                    code,
                )
                events = engine.ledger.events_copy()
                self.assertEqual(
                    (len(events), events[-1]["event_type"], events[-1]["payload"].get("permit_hash"),
                     events[-1]["payload"].get("refusal_code")),
                    (count + 1, "EXECUTION_REPORT_REFUSED", result["permit_hash"], code),
                    "INVALIDATING_REFUSAL_RECORDS_ITS_REPORT",
                )
                self.refuse(engine, request, code)
                self.assertEqual(engine.ledger.head()["event_count"], count + 1, "STORED_REFUSAL_REPEAT_RECORDS_NOTHING")

    def test_a_clock_before_the_grant_or_the_declaration_began_leaves_an_issued_permit_live(self) -> None:
        # The permit was issued while both were in force, so a clock that reads before one of them
        # began is behind. Within the five seconds a report may lie ahead of the clock, the commit,
        # the replay and the check before a send answer as by the right clock. Further behind, the
        # time is what each refuses by, nothing is recorded and the permit commits afterwards.
        grant = dict(self.grant, valid_from="2026-08-01T10:00:00Z")
        declaration = copy.deepcopy(self.declaration)
        declaration["effective_from"] = "2026-08-01T10:00:00Z"
        for began, options in (("grant", {}), ("declaration", {"declaration": declaration})):
            for behind in (0, 1, 5, 6, 86400 * 400):
                with self.subTest(began=began, seconds_behind=behind):
                    self.clock = FixedClock(datetime(2026, 8, 1, 10, 0, 0, tzinfo=timezone.utc))
                    engine, intent, _grant = self.engine(grant=grant, **options)
                    result = engine.evaluate_intent(intent, self.evidence, actor_scope=ROLE_OPERATOR)
                    self.assertEqual(result["disposition"], "ALLOW")
                    request, permit = self.execution_request(engine, result, intent), result["permit_hash"]
                    count = engine.ledger.head()["event_count"]
                    self.clock.advance(seconds=-behind)
                    view = engine.architect_permit_verification(
                        permit, actor_scope=ROLE_ARCHITECT, state_anchor_hash=request["state_anchor_hash"])
                    if behind <= 5:
                        self.assertEqual(view, {"permit_hash": permit, "verified": True})
                        if began == "grant":
                            self.assertEqual(
                                engine.evaluate_intent(intent, self.evidence, actor_scope=ROLE_OPERATOR), result)
                    else:
                        self.assertEqual(view["reason"], "EXECUTION_TIME_PRECEDES_PERMIT")
                        self.refuse(engine, request, "EXECUTION_TIME_IN_FUTURE")
                        record = engine.permits[permit]
                        self.assertEqual(
                            (engine.ledger.head()["event_count"], record.reservation_active, record.invalidated_reason),
                            (count, True, None))
                        self.clock.advance(seconds=behind)
                    receipt = engine.commit_execution(request, actor_scope=ROLE_EXECUTOR, route_permit_hash=permit)
                    self.assertEqual(receipt["outcome"], "COMMITTED")

    def test_one_reading_of_the_clock_decides_a_report(self) -> None:
        # A report that arrives in the last second of the declaration is decided by that second, however
        # late the later steps of the call run. Two readings could refuse it and record nothing.
        declaration = copy.deepcopy(self.declaration)
        declaration["expires_at"] = "2026-08-01T10:01:00Z"
        engine, intent, _grant = self.engine(declaration=declaration)
        end = parse_utc(engine.declaration["expires_at"])
        result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        request = self.execution_request(engine, result, intent)

        class Crossing:
            readings = 0

            def now(self):
                self.readings += 1
                return end - timedelta(seconds=1) if self.readings == 1 else end

        engine.clock = Crossing()
        try:
            receipt = engine.commit_execution(
                request, actor_scope="nc25.executor", route_permit_hash=result["permit_hash"])
        except ContractViolation as exc:
            self.fail(f"ONE_READING_DECIDES_THE_REPORT refused with {exc}")
        self.assertEqual(
            (receipt["outcome"], parse_utc(receipt["recorded_at"])), ("COMMITTED", end - timedelta(seconds=1)),
            "ONE_READING_DECIDES_THE_REPORT",
        )

    def test_a_report_after_the_end_of_the_declaration_is_recorded(self) -> None:
        # No permit outlives its declaration, so the report finds the permit expired. The caller reads
        # the code of the declaration, and the chain keeps the report under the permit's own reason.
        engine, intent, grant = self.engine()
        expired = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        done_intent, done_evidence = unique_intent(intent, self.evidence, "late-report-done")
        done = engine.evaluate_intent(done_intent, done_evidence, actor_scope="nc25.operator")
        done_request = self.execution_request(engine, done, done_intent)
        receipt = engine.commit_execution(
            done_request, actor_scope="nc25.executor", route_permit_hash=done["permit_hash"])
        moved_intent, moved_evidence = unique_intent(intent, self.evidence, "late-report-moved")
        moved = engine.evaluate_intent(moved_intent, moved_evidence, actor_scope="nc25.operator")
        self.refuse(
            engine, self.execution_request(engine, moved, moved_intent, outcome="FAILED", state_anchor="8" * 64),
            "STATE_ANCHOR_CHANGED")
        end = parse_utc(engine.declaration["expires_at"])
        self.clock.advance(seconds=int((end - self.clock.now()).total_seconds()))
        before = len(self.refused_reports(engine))
        unknown = dict(self.execution_request(engine, expired, intent), permit_hash="A" * 64)
        self.refuse(engine, unknown, "DECLARATION_OUTSIDE_VALIDITY", "A" * 64)
        self.assertEqual(len(self.refused_reports(engine)), before, "UNKNOWN_PERMIT_RECORDS_NOTHING")
        for result, own in ((expired, intent), (moved, moved_intent)):
            for _ in range(2):
                self.refuse(engine, self.execution_request(engine, result, own), "DECLARATION_OUTSIDE_VALIDITY")
        self.assertEqual(
            [(event["payload"]["permit_hash"], event["payload"]["outcome"], event["payload"]["refusal_code"])
             for event in self.refused_reports(engine)[before:]],
            [(expired["permit_hash"], "COMMITTED", "PERMIT_EXPIRED"),
             (moved["permit_hash"], "COMMITTED", "STATE_ANCHOR_CHANGED")],
            "LATE_REPORT_RECORDED_UNDER_THE_PERMITS_REASON",
        )
        record = engine.permits[expired["permit_hash"]]
        self.assertEqual((record.reservation_active, record.invalidated_reason), (False, "PERMIT_EXPIRED"))
        # A recorded execution still answers its own request, and the state with these events restores.
        self.assertEqual(
            engine.commit_execution(done_request, actor_scope="nc25.executor", route_permit_hash=done["permit_hash"]),
            receipt,
        )
        engine._restore_state(engine._snapshot_state())

    def test_a_refusal_that_leaves_the_permit_live_records_nothing(self) -> None:
        # A report the commit refuses without invalidating the permit is not a report of a dead
        # permit, and neither is a malformed request, an unknown permit, or a replay of a recorded
        # execution. None of them appends an event, and the permit can still commit.
        engine, intent, grant = self.engine()
        result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        permit = result["permit_hash"]
        request = self.execution_request(engine, result, intent)
        foreign = copy.deepcopy(intent["binding"])
        foreign["declaration_version"] = "9.9.9"
        malformed = copy.deepcopy(request)
        del malformed["committed_at"]
        count = engine.ledger.head()["event_count"]
        for label, report, route, code in (
            ("another binding", dict(request, binding=foreign), permit, "EXECUTION_BINDING_MISMATCH"),
            ("another connector", dict(request, connector_id="another-connector"), permit,
             "EXECUTION_CONNECTOR_MISMATCH"),
            ("a committed_at in the future", dict(request, committed_at="2026-08-01T11:00:00Z"), permit,
             "EXECUTION_TIME_IN_FUTURE"),
            ("a committed_at before the permit", dict(request, committed_at="2026-08-01T09:00:00Z"), permit,
             "EXECUTION_TIME_PRECEDES_PERMIT"),
            ("a malformed request", malformed, permit, "EXECUTION_FIELDS"),
            ("a route naming another permit", request, "B" * 64, "EXECUTION_PERMIT_MISMATCH"),
            ("an unknown permit", dict(request, permit_hash="A" * 64), "A" * 64, "PERMIT_UNKNOWN"),
        ):
            with self.subTest(report=label):
                self.refuse(engine, report, code, route)
                record = engine.permits[permit]
                self.assertEqual(
                    (engine.ledger.head()["event_count"], record.consumed, record.reservation_active,
                     record.invalidated_reason),
                    (count, False, True, None),
                    "LIVE_REFUSAL_RECORDS_NOTHING",
                )
        receipt = engine.commit_execution(request, actor_scope="nc25.executor", route_permit_hash=permit)
        count = engine.ledger.head()["event_count"]
        self.revoke(engine, grant, "evidence://synthetic/revocation/after-commit")
        count += 1
        self.assertEqual(
            engine.commit_execution(request, actor_scope="nc25.executor", route_permit_hash=permit), receipt
        )
        self.refuse(engine, dict(request, downstream_receipt_hash="8" * 64), "EXECUTION_REPLAY_CONFLICT")
        self.assertEqual(engine.ledger.head()["event_count"], count, "REPLAY_OF_A_RECORDED_EXECUTION_RECORDS_NOTHING")
        self.assertEqual(self.refused_reports(engine), [], "LIVE_REFUSAL_RECORDS_NOTHING")

    def test_a_report_naming_another_connection_or_a_permit_that_fails_its_hash_records_nothing(self) -> None:
        # A report that names another connector or binding is refused with the permit's stored
        # reason and is not the report of that permit, so the permit's own report is still the
        # first one recorded. A permit whose stored body no longer hashes to its permit hash is
        # not authentic as stored, and its refused report appends nothing.
        engine, intent, grant = self.engine()
        result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        self.revoke(engine, grant, "evidence://synthetic/revocation/foreign-report")
        own = self.execution_request(engine, result, intent)
        foreign = copy.deepcopy(intent["binding"])
        foreign["declaration_version"] = "9.9.9"
        count = engine.ledger.head()["event_count"]
        for label, report in (
            ("another connector", dict(own, connector_id="another-connector")),
            ("another binding", dict(own, binding=foreign)),
            ("a binding that is not an object", dict(own, binding="text")),
        ):
            with self.subTest(report=label):
                self.refuse(engine, report, "AUTHORITY_REVOKED")
                self.assertEqual(engine.ledger.head()["event_count"], count, "FOREIGN_REPORT_IS_NOT_THE_PERMITS_RECORD")
        self.refuse(engine, own, "AUTHORITY_REVOKED")
        self.assertEqual(
            [event["payload"]["execution_request_hash"] for event in self.refused_reports(engine)],
            [sha256_hex(_normalize_declared_hash_case(own))],
            "OWN_REPORT_RECORDED_AFTER_FOREIGN_ONES",
        )
        engine, intent, grant = self.engine()
        result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        self.revoke(engine, grant, "evidence://synthetic/revocation/tampered-permit")
        engine.permits[result["permit_hash"]].body["structural_cost"] += 1
        self.refuse(engine, self.execution_request(engine, result, intent), "AUTHORITY_REVOKED")
        self.assertEqual(self.refused_reports(engine), [], "PERMIT_FAILING_ITS_HASH_IS_NOT_RECORDED")

    def test_failed_execution_consumes_without_debit(self) -> None:
        engine, intent, _ = self.engine()
        result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        receipt = engine.commit_execution(
            self.execution_request(engine, result, intent, outcome="FAILED"),
            actor_scope="nc25.executor",
            route_permit_hash=result["permit_hash"],
        )
        self.assertEqual(receipt["structural_debit"], 0)
        self.assertEqual(engine.structural_remaining, self.fx.capacity)
        with self.assertRaisesRegex(ContractViolation, "^EXECUTION_REPLAY_CONFLICT(:|$)"):
            engine.commit_execution(
                self.execution_request(engine, result, intent, outcome="COMMITTED"),
                actor_scope="nc25.executor",
                route_permit_hash=result["permit_hash"],
            )

    def test_ledger_tamper_fails_closed(self) -> None:
        engine, intent, _ = self.engine()
        engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        engine.ledger._events[0]["payload"]["activated_by"] = "tampered"
        with self.assertRaisesRegex(IntegrityViolation, "^LEDGER_CHAIN_FAILURE(:|$)"):
            engine.ledger_head(actor_scope="nc25.architect")

    def test_registry_and_observer_are_minimal(self) -> None:
        engine, intent, _ = self.engine()
        result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        registry = engine.registry_record(engine.declaration["connector"]["connector_id"], actor_scope="nc25.architect")
        engine.activated_at = {
            "raw_intent": {"payload": "must-not-leave-local-ledger"}
        }
        with self.assertRaisesRegex(
            IntegrityViolation,
            "^REGISTRY_DATA_EXPANSION(:|$)",
        ):
            engine.registry_record(engine.declaration["connector"]["connector_id"], actor_scope="nc25.architect")
        observer = engine.observer_projection(actor_scope="nc25.architect")
        self.assertTrue(observer)
        self.assertEqual(
            set(observer[-1]),
            {"channel", "message_code", "event_time", "subject_ref"},
        )
        self.assertNotIn(result["permit_hash"], observer[-1].values())
        narrow_profile = copy.deepcopy(self.profile)
        narrow_profile["roles"]["observer_projection_fields"] = [
            "channel",
            "event_time",
        ]
        narrow_engine, narrow_intent, _ = self.engine(profile=narrow_profile)
        narrow_result = narrow_engine.evaluate_intent(
            narrow_intent,
            self.evidence,
            actor_scope="nc25.operator",
        )
        narrow_observer = narrow_engine.observer_projection(actor_scope="nc25.architect")
        self.assertEqual(
            set(narrow_observer[-1]),
            {"channel", "event_time"},
        )
        self.assertNotIn(
            narrow_result["permit_hash"],
            narrow_observer[-1].values(),
        )
        narrow_engine.profile["roles"]["observer_projection_fields"] = [
            "channel",
            "message_code",
            "event_time",
            "subject_ref",
        ]
        with self.assertRaisesRegex(
            IntegrityViolation,
            "^PROFILE_SEAL_FAILURE(:|$)",
        ):
            narrow_engine.observer_projection(actor_scope="nc25.architect")

    def test_registry_projection_is_a_closed_field_set(self) -> None:
        # The test above reaches only the forbidden-name path. One extra top-level key that is
        # NOT a forbidden name must still refuse: the field set is closed, not a minimum.
        engine, _, _ = self.engine()
        record = engine.registry_record(
            engine.declaration["connector"]["connector_id"], actor_scope="nc25.architect"
        )
        extra = "extra_projection_field"
        self.assertNotIn(extra, set(engine.profile["registry_policy"]["forbidden_fields"]))
        record[extra] = "synthetic"
        with self.assertRaisesRegex(IntegrityViolation, "^REGISTRY_DATA_EXPANSION(:|$)"):
            engine._assert_registry_projection(record)

    def test_role_scope_must_be_explicit(self) -> None:
        # Claim one: every public operation refuses without an explicit role.
        # Asserted on a HEALTHY engine, so nothing about the chain can be the
        # reason it refuses. The surface is enumerated by introspection and
        # pinned against the harvested map, so a method added without a scope
        # check fails on arrival rather than shipping unswept.
        engine, _intent, _ = self.engine()
        methods = public_surface_methods()
        roles = harvested_surface_roles()
        self.assertEqual(
            set(methods), set(roles),
            "public surface and harvested scope checks disagree - a public "
            "method exists whose role could not be read from its own source",
        )
        for name, method in methods.items():
            signature = inspect.signature(method)
            self.assertIn(
                "actor_scope", signature.parameters,
                f"{name} declares no actor_scope parameter",
            )
            positional, keyword = dummy_arguments(signature)
            # The argument is OMITTED, not passed as None: an omitted argument
            # is never bound, so a default that had drifted to a live role
            # could not satisfy it silently.
            # Called through the BOUND method, which is the callable a client
            # actually holds - an unbound class function cannot show that the
            # client's own handle carries no role of its own.
            with self.subTest(method=name):
                with self.assertRaises(ContractViolation) as caught:
                    getattr(engine, name)(*positional, **keyword)
                self.assertEqual(
                    type(caught.exception), ContractViolation,
                    f"{name} refused, but with {type(caught.exception).__name__} "
                    f"- a contract refusal promoted to an integrity halt would "
                    f"pass a base-type assertion unnoticed",
                )
                # Anchored like every other code assertion in the suite: a
                # substring match also accepts a code that merely contains
                # this one.
                self.assertRegex(
                    str(caught.exception), r"^ROLE_SCOPE_MISMATCH(:|$)"
                )

    def test_scope_check_precedes_the_integrity_halt(self) -> None:
        # Claim two, and it is a claim in its own right: the role check runs
        # BEFORE the chain is verified. Reordering them would make integrity
        # status observable to a caller holding no role at all. Asserted on a
        # TAMPERED engine: if the halt ran first the call would surface
        # LEDGER_CHAIN_FAILURE, and the code regex below would fail.
        # IntegrityViolation subclasses ContractViolation, so the exception
        # type catches both and only the CODE separates them - do not
        # "simplify" the regex away.
        engine, _intent, _ = self.engine()
        engine.ledger._events[0]["payload"]["activated_by"] = "tampered"
        for name, method in public_surface_methods().items():
            positional, keyword = dummy_arguments(inspect.signature(method))
            with self.subTest(method=name):
                with self.assertRaises(ContractViolation) as caught:
                    getattr(engine, name)(*positional, **keyword)
                # Exact type: on a tampered engine an integrity halt IS a
                # ContractViolation subclass, so the base type alone would
                # accept the very inversion this claim exists to forbid.
                self.assertEqual(
                    type(caught.exception), ContractViolation,
                    f"{name} verified the chain before checking the role",
                )
                self.assertRegex(
                    str(caught.exception), r"^ROLE_SCOPE_MISMATCH(:|$)"
                )

    def test_integrity_halt_covers_the_public_surface(self) -> None:
        # Claim three: a broken chain blocks every public operation. Called
        # with the harvested role so the call reaches past the scope check.
        engine, _intent, _ = self.engine()
        roles = harvested_surface_roles()
        engine.ledger._events[0]["payload"]["activated_by"] = "tampered"
        for name, method in public_surface_methods().items():
            positional, keyword = dummy_arguments(inspect.signature(method))
            with self.subTest(method=name):
                with self.assertRaisesRegex(
                    IntegrityViolation, "^LEDGER_CHAIN_FAILURE(:|$)",
                    msg=f"{name} ran on an engine with a broken event chain",
                ):
                    method(engine, *positional, actor_scope=roles[name], **keyword)

    def test_harvested_roles_agree_with_the_wire_layer(self) -> None:
        # The harvested map is an observation of the engine. On its own it
        # cannot say whether a role is the RIGHT owner - only that it is the
        # one the method happens to demand. The adapter's route table is an
        # independent author of that judgement, so the two sources are made to
        # agree. The five methods with no route are named with their reason
        # rather than skipped silently: "no second source" is a fact worth
        # asserting, and a route appearing for one of them must be noticed.
        roles = harvested_surface_roles()
        wire = harvested_wire_roles()
        unrouted = set(roles) - set(wire)
        self.assertEqual(
            unrouted, set(UNROUTED_BY_DESIGN),
            "the set of public methods with no mounted route changed - a "
            "route appeared or vanished without the reason being recorded",
        )
        # The denominator, not just the rows. Every sweep in this file ranges
        # over the methods that are public NOW, so contracting that set
        # contracts every invariant at once while leaving each sweep green -
        # renaming a public operation to a private helper behind a thin public
        # delegate is an ordinary-looking refactor that does exactly this. The
        # wire layer is the witness: a route still reaches the operation, so a
        # method the adapter drives that is no longer part of the public
        # surface is a contraction, and it reddens here.
        self.assertEqual(
            set(wire) - set(roles), set(),
            "a mounted route reaches an engine method that is not part of the "
            "public surface - the swept domain has contracted under the sweeps",
        )
        for name, scope in wire.items():
            self.assertEqual(
                roles[name], scope,
                f"{name}: the engine demands {roles[name]} but the wire "
                f"mounts it under {scope}",
            )
        # Cardinality, not just membership. With it, a method leaving the
        # public surface has only two exits and both are red: stay routed and
        # the assertion above fires, or join the exempt list and this one does.
        # Without it the list absorbs the loss quietly, which is how an
        # exemption field returns after being refused entry.
        self.assertEqual(
            len(UNROUTED_BY_DESIGN), 7,
            "the exempt list changed size - an operation left the routed set",
        )
        # The other way work escapes every sweep: mount it on the adapter and
        # never call the engine at all. Tie the size of the harvest to the
        # number of route rows, the way http_scope_sweep_covers_all_routes
        # (test_contract_conformance.py) ties its sweep to the route table, so
        # a handler that stops reaching the engine cannot pass unseen.
        self.assertEqual(
            len(wire), adapter_route_row_count(),
            "a mounted route reaches no public engine method - work has moved "
            "to the adapter layer, outside every sweep in this file",
        )

    def test_integrity_guard_covers_all_three_seals(self) -> None:
        # The sweep above runs every public method against ONE integrity fact,
        # which proves the guard is called and called early enough. The guard
        # itself holds three facts, and they live in it rather than in the
        # methods - so they are proved here, once, instead of fifteen times.
        # Without this, deleting either of the two unswept branches stays green.
        # Each seal gets its OWN engine: tampering is not undone, so one shared
        # engine would leave the second break running against the first one's
        # damage and the code asserted would depend on the order of the tuple.
        seals = (
            ("profile seal", lambda e: e.profile.__setitem__("profile_id", "x"),
             "PROFILE_SEAL_FAILURE"),
            ("declaration seal",
             lambda e: e.declaration.__setitem__("declaration_id", "x"),
             "DECLARATION_SEAL_FAILURE"),
            ("event chain",
             lambda e: e.ledger._events[0]["payload"].__setitem__(
                 "activated_by", "tampered"),
             "LEDGER_CHAIN_FAILURE"),
        )
        for label, tamper, code in seals:
            with self.subTest(seal=label):
                fresh, _i, _g = self.engine()
                tamper(fresh)
                with self.assertRaisesRegex(IntegrityViolation, rf"^{code}(:|$)"):
                    fresh.ledger_head(actor_scope=ROLE_ARCHITECT)

    def test_every_public_method_carries_its_scope_at_runtime(self) -> None:
        # A witness that does not read source. The harvester and the wire check
        # both parse text; this one reads what Python actually built, so a role
        # that exists in the file but not in the constructed class - or the
        # reverse - is visible. It also refuses `__wrapped__`: that attribute
        # is a handle onto the undecorated function, which since the scope
        # check moved into the decorator carries no check at all.
        roles = harvested_surface_roles()
        for name, role in roles.items():
            member = getattr(UniversalConnectionLedger, name)
            with self.subTest(method=name):
                self.assertEqual(
                    getattr(member, "__nc25_required_scope__", None), role,
                    f"{name}: the built class does not carry the role its "
                    f"source declares",
                )
                self.assertFalse(
                    hasattr(member, "__wrapped__"),
                    f"{name} publishes __wrapped__, a path around the "
                    f"decorator that now holds the only scope check",
                )

    def test_role_scopes_are_non_interchangeable(self) -> None:
        engine, intent, _ = self.engine()
        result = engine.evaluate_intent(intent, self.evidence, actor_scope="nc25.operator")
        with self.assertRaisesRegex(ContractViolation, "^ROLE_SCOPE_MISMATCH(:|$)"):
            engine.architect_permit(
                result["permit_hash"],
                actor_scope="nc25.operator",
            )

    # ---- revision lineage -------------------------------------------------
    def successor_declaration(
        self, predecessor: UniversalConnectionLedger, **revision: object
    ) -> dict:
        """The next declaration version in the predecessor's lineage."""
        successor = copy.deepcopy(predecessor.declaration)
        major, minor, patch = successor["declaration_version"].split(".")
        successor["declaration_version"] = f"{major}.{minor}.{int(patch) + 1}"
        successor["revision"] = {
            "revision_index": predecessor.declaration["revision"]["revision_index"] + 1,
            "predecessor_declaration_hash": predecessor.declaration_hash,
            "revision_budget": predecessor.declaration["revision"]["revision_budget"],
            **revision,
        }
        return successor

    def lineage_intent(self, intent: dict, suffix: str) -> tuple[dict, dict]:
        fresh = copy.deepcopy(intent)
        fresh["intent_id"] = f"lineage-intent-{suffix}"
        fresh["idempotency_key"] = f"lineage-key-{suffix}"
        evidence = copy.deepcopy(self.evidence)
        evidence["intent_id"] = fresh["intent_id"]
        return fresh, evidence

    def test_revision_carries_remaining_capacity_and_closes_the_predecessor(self) -> None:
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        first, intent, _ = self.engine(lineage=lineage)
        connector_id = first.declaration["connector"]["connector_id"]
        genesis_hash = first.declaration_hash
        committed = first.evaluate_intent(intent, self.evidence, actor_scope=ROLE_OPERATOR)
        first.commit_execution(
            self.execution_request(first, committed, intent),
            actor_scope=ROLE_EXECUTOR, route_permit_hash=committed["permit_hash"],
        )
        pending_intent, pending_evidence = self.lineage_intent(intent, "pending")
        pending = first.evaluate_intent(pending_intent, pending_evidence, actor_scope=ROLE_OPERATOR)
        self.assertEqual(pending["disposition"], "ALLOW")
        carried = self.fx.capacity - 2 * self.fx.action_cost

        successor = self.successor_declaration(first)
        successor_hash = sha256_hex(successor)
        closed = first.close_for_revision(successor_hash, actor_scope=ROLE_GOVERNANCE)
        self.assertEqual(closed["carried_capacity"], carried)
        self.assertEqual(closed["successor_declaration_hash"], successor_hash)
        self.assertEqual(
            first.close_for_revision(successor_hash.lower(), actor_scope=ROLE_GOVERNANCE),
            closed, "a repeated close for the same successor is answered from the record",
        )
        self.assertEqual(first.ledger.events_copy()[-1]["event_type"], "DECLARATION_SUPERSEDED")
        self.assertEqual(
            first.registry_record(connector_id, actor_scope=ROLE_ARCHITECT)["status"], "SUPERSEDED"
        )
        later_intent, later_evidence = self.lineage_intent(intent, "after-close")
        with self.assertRaises(ContractViolation) as caught:
            first.evaluate_intent(later_intent, later_evidence, actor_scope=ROLE_OPERATOR)
        self.assertEqual(caught.exception.code, "DECLARATION_SUPERSEDED")
        # The permit issued before the close still commits here: its reservation
        # was left out of the carried capacity.
        receipt = first.commit_execution(
            self.execution_request(first, pending, pending_intent),
            actor_scope=ROLE_EXECUTOR, route_permit_hash=pending["permit_hash"],
        )
        self.assertEqual(receipt["outcome"], "COMMITTED")

        second, second_intent, _ = self.engine(declaration=successor, lineage=lineage)
        self.assertEqual(second.declaration_hash, successor_hash)
        self.assertEqual(second.structural_remaining, carried)
        activation = second.ledger.events_copy()[0]["payload"]
        self.assertEqual(
            (activation["revision_index"], activation["predecessor_declaration_hash"],
             activation["structural_capacity"]),
            (1, genesis_hash, carried),
        )
        record = lineage.record(connector_id)
        self.assertEqual(
            (record["head_declaration_hash"], record["revision_index"], record["state"]),
            (successor_hash, 1, "OPEN"),
        )
        result = second.evaluate_intent(second_intent, self.evidence, actor_scope=ROLE_OPERATOR)
        self.assertEqual(result["disposition"], "ALLOW")

    def test_a_revision_carries_the_window_usage_to_the_successor(self) -> None:
        # The predecessor commits one claim and issues a second permit, and the window holds two
        # claims. The close carries both, the commitment at its instant and the live claim at its
        # permit's expiry, and the chain records the carry at both ends. The successor's window is
        # full at once, and each entry leaves it at its own instant.
        declaration = copy.deepcopy(self.declaration)
        for limit in declaration["resource_limits"]:
            if limit["resource_id"] == self.fx.resource_id:
                limit["max_per_intent"] = self.fx.claim
                limit["max_committed_per_window"] = 2 * self.fx.claim
                limit["window_seconds"] = 600
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        first, intent, _ = self.engine(declaration=declaration, lineage=lineage)
        connector_id = first.declaration["connector"]["connector_id"]
        committed = first.evaluate_intent(intent, self.evidence, actor_scope=ROLE_OPERATOR)
        committed_at = utc_text(self.clock.now())
        first.commit_execution(
            self.execution_request(first, committed, intent),
            actor_scope=ROLE_EXECUTOR, route_permit_hash=committed["permit_hash"],
        )
        pending_intent, pending_evidence = self.lineage_intent(intent, "carry-pending")
        pending = first.evaluate_intent(pending_intent, pending_evidence, actor_scope=ROLE_OPERATOR)
        self.assertEqual(pending["disposition"], "ALLOW")
        pending_expiry = first.permits[pending["permit_hash"]].body["expires_at"]
        successor = self.successor_declaration(first)
        closed = first.close_for_revision(sha256_hex(successor), actor_scope=ROLE_GOVERNANCE)
        carried = lineage.record(connector_id)["carried_usage"]
        self.assertEqual(
            carried.get(self.fx.resource_id),
            [{"at": committed_at, "amount": self.fx.claim}, {"at": pending_expiry, "amount": self.fx.claim}],
            "CARRY_HOLDS_COMMITS_AND_LIVE_CLAIMS",
        )
        summary = {
            "amount": 2 * self.fx.claim,
            "entries_sha256": sha256_hex(carried[self.fx.resource_id]),
        }
        self.assertEqual(
            closed["carried_window_usage"].get(self.fx.resource_id), summary, "SUPERSESSION_RECORDS_THE_CARRY"
        )
        second, second_intent, _ = self.engine(declaration=successor, lineage=lineage)
        activation = second.ledger.events_copy()[0]["payload"]
        self.assertEqual(
            activation.get("carried_window_usage", {}).get(self.fx.resource_id), summary,
            "ACTIVATION_RECORDS_WHAT_IT_TAKES",
        )
        full = second.evaluate_intent(second_intent, self.evidence, actor_scope=ROLE_OPERATOR)
        self.assertEqual(
            second.architect_decision(full["request_hash"], actor_scope=ROLE_ARCHITECT)["message_code"],
            "RESOURCE_WINDOW_LIMIT", "SUCCESSOR_WINDOW_HOLDS_THE_CARRY",
        )
        # Past the commitment's window and inside the live claim's, one claim fits again.
        self.clock.advance(seconds=601)
        later_intent, later_evidence = self.lineage_intent(second_intent, "carry-later")
        later = second.evaluate_intent(later_intent, later_evidence, actor_scope=ROLE_OPERATOR)
        self.assertEqual(later["disposition"], "ALLOW", "CARRIED_ENTRIES_AGE_ONE_BY_ONE")

    def test_the_carried_usage_merges_its_oldest_entries_forward(self) -> None:
        # More entries than a resource carries merge, oldest first, into the first entry kept,
        # which keeps its own instant and takes their sum. Zero amounts are dropped. Entries of one
        # instant are added first, so an early amount moves only when that is not enough.
        start = datetime(2026, 8, 1, 10, 0, 0, tzinfo=timezone.utc)
        later = start + timedelta(hours=1)
        self.assertEqual(
            _compacted_usage([(start, 1)] + [(later, 1)] * CARRIED_USAGE_ENTRIES),
            [{"at": utc_text(start), "amount": 1}, {"at": utc_text(later), "amount": CARRIED_USAGE_ENTRIES}],
            "EQUAL_INSTANTS_ARE_ADDED_FIRST",
        )
        entries = [(start + timedelta(seconds=index), index + 1) for index in range(CARRIED_USAGE_ENTRIES + 3)]
        compacted = _compacted_usage(list(reversed(entries)))
        self.assertEqual(
            (len(compacted), compacted[0], compacted[1:]),
            (CARRIED_USAGE_ENTRIES,
             {"at": utc_text(start + timedelta(seconds=3)), "amount": 1 + 2 + 3 + 4},
             [{"at": utc_text(instant), "amount": amount} for instant, amount in entries[4:]]),
            "MERGES_THE_OLDEST_FORWARD",
        )
        self.assertEqual(
            _compacted_usage([(start, 0), (start + timedelta(seconds=1), 5)]),
            [{"at": utc_text(start + timedelta(seconds=1)), "amount": 5}],
            "ZERO_AMOUNTS_DROPPED",
        )

    def test_the_lineage_record_holds_the_carried_usage_to_its_form(self) -> None:
        # The successor's open record holds the usage its predecessor's close carried, and a
        # repeated admission takes the same. A closed close refuses a malformed carry before it
        # writes, and a stored record whose usage breaks the form is refused on read, each row
        # by its own check, which the refusal's cause names.
        genesis, successor = "A" * 64, "B" * 64
        usage = {"document_units": [{"at": "2026-08-01T10:00:00Z", "amount": 5}, {"at": "2026-08-01T10:05:00Z", "amount": 7}]}
        registry = DeclarationLineage(b"synthetic-lineage-key")
        registry.admit_with_carry("lineage-connector", genesis, 0, 2, None, 100)
        # A list where the usage map belongs, a form no row below uses, so each row's own break
        # cannot redden this assertion first.
        with self.assertRaisesRegex(ContractViolation, r"^LINEAGE_SHAPE(:|$)", msg="CLOSE_REFUSES_A_MALFORMED_CARRY"):
            registry.close_with_carry("lineage-connector", genesis, successor, 50, 0, [])
        self.assertEqual(registry.record("lineage-connector")["state"], "OPEN", "CLOSE_REFUSES_A_MALFORMED_CARRY")
        closed = registry.close_with_carry("lineage-connector", genesis, successor, 50, 0, usage)
        closed_record = registry.record("lineage-connector")
        admitted = registry.admit_with_carry("lineage-connector", successor, 1, 2, genesis, 100)
        again = registry.admit_with_carry("lineage-connector", successor, 1, 2, genesis, 100)
        self.assertEqual(
            (closed["carried_usage"], admitted["effective_usage"], again["effective_usage"]),
            (usage, usage, usage), "SUCCESSOR_TAKES_THE_CARRIED_USAGE",
        )
        open_record = registry.record("lineage-connector")
        entry = {"at": "2026-08-01T10:00:00Z", "amount": 1}
        rows = (
            ("an empty list", closed_record, {"document_units": []}, "usage entries", "CARRY_ENTRIES_NOT_EMPTY"),
            ("a zero amount", closed_record, {"document_units": [dict(entry, amount=0)]}, "usage amount", "CARRY_AMOUNTS_POSITIVE"),
            ("instants out of order", closed_record,
             {"document_units": [dict(entry, at="2026-08-01T10:05:00Z"), entry]}, "usage order", "CARRY_OLDEST_FIRST"),
            ("an entry with another field", closed_record, {"document_units": [dict(entry, x=1)]},
             "unknown fields: ['x']", "CARRY_ENTRY_FIELDS_EXACT"),
            ("too many entries", closed_record, {"document_units": [entry] * (CARRIED_USAGE_ENTRIES + 1)},
             "usage size", "CARRY_SIZE_BOUNDED"),
            # The open record's own check names no detail.
            ("a carry on an open record", open_record, usage, "", "NO_CARRY_ON_AN_OPEN_RECORD"),
        )
        for label, record, value, detail, marker in rows:
            with self.subTest(row=label):
                registry._memory["lineage-connector"] = registry._seal(dict(record, carried_usage=value))
                with self.assertRaisesRegex(IntegrityViolation, r"^LINEAGE_SHAPE(:|$)", msg=marker) as caught:
                    registry.record("lineage-connector")
                cause = caught.exception.__cause__
                self.assertEqual((cause.code, cause.detail), ("LINEAGE_SHAPE", detail), marker)
        registry._memory["lineage-connector"] = registry._seal(open_record)

    def test_restore_holds_the_carried_usage_to_its_form(self) -> None:
        # A state holds the usage its declaration took from a predecessor in the form of the
        # commitments. The honest form restores, and each row is refused by its own check.
        engine, _intent, _grant = self.engine()
        state = engine._snapshot_state()
        entry = {"committed_at": "2026-08-01T10:00:00Z", "debits": {self.fx.resource_id: 1}}
        engine._restore_state(dict(copy.deepcopy(state), carried_resources=[copy.deepcopy(entry)]))
        self.assertEqual(engine._snapshot_state()["carried_resources"], [entry], "CARRY_RESTORES")
        rows = (
            ("not a list", {}, "carried_resources", "CARRY_IS_A_LIST"),
            ("a negative amount", [dict(entry, debits={self.fx.resource_id: -1})], "-1",
             "CARRY_AMOUNTS_NOT_NEGATIVE"),
            ("not a time", [dict(entry, committed_at="not-a-time")], "carried_resources", "CARRY_INSTANT_A_TIME"),
            ("another field", [dict(entry, x=1)], "unknown fields: ['x']", "CARRY_ENTRY_FIELDS_EXACT_IN_STATE"),
        )
        for label, value, detail, marker in rows:
            with self.subTest(row=label):
                changed = dict(copy.deepcopy(state), carried_resources=value)
                with self.assertRaisesRegex(ContractViolation, r"^STATE_SHAPE(:|$)", msg=marker) as caught:
                    engine._restore_state(changed)
                self.assertEqual(caught.exception.detail, detail, marker)

    def test_a_revision_never_adds_structural_capacity(self) -> None:
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        first, intent, _ = self.engine(lineage=lineage)
        committed = first.evaluate_intent(intent, self.evidence, actor_scope=ROLE_OPERATOR)
        first.commit_execution(
            self.execution_request(first, committed, intent),
            actor_scope=ROLE_EXECUTOR, route_permit_hash=committed["permit_hash"],
        )
        successor = self.successor_declaration(first)
        successor["structural_budget"]["capacity"] = self.fx.capacity * 10
        first.close_for_revision(sha256_hex(successor), actor_scope=ROLE_GOVERNANCE)
        second, _, _ = self.engine(declaration=successor, lineage=lineage)
        self.assertEqual(second.structural_remaining, self.fx.capacity - self.fx.action_cost)

    def test_the_revision_budget_is_finite(self) -> None:
        lineage = DeclarationLineage(b"synthetic-lineage-key")
        genesis = copy.deepcopy(self.declaration)
        genesis["revision"]["revision_budget"] = 1
        first, _, _ = self.engine(declaration=genesis, lineage=lineage)
        successor = self.successor_declaration(first)
        first.close_for_revision(sha256_hex(successor), actor_scope=ROLE_GOVERNANCE)
        second, _, _ = self.engine(declaration=successor, lineage=lineage)
        third = self.successor_declaration(second)
        with self.assertRaises(ContractViolation) as caught:
            second.close_for_revision(sha256_hex(third), actor_scope=ROLE_GOVERNANCE)
        self.assertEqual(caught.exception.code, "REVISION_BUDGET_EXHAUSTED")
        self.assertEqual(second.status, "ACTIVE", "a refused close leaves the head open")

    def test_revision_lineage_refuses_each_break_by_name(self) -> None:
        def refused(code: str, call) -> None:
            with self.subTest(code=code):
                with self.assertRaises(ContractViolation) as caught:
                    call()
                self.assertEqual(caught.exception.code, code)

        # No registry: only a genesis activates, and nothing can be closed.
        plain, _, _ = self.engine()
        successor = self.successor_declaration(plain)
        refused("REVISION_LINEAGE_REQUIRED",
                lambda: plain.close_for_revision(sha256_hex(successor), actor_scope=ROLE_GOVERNANCE))
        refused("REVISION_LINEAGE_REQUIRED", lambda: self.engine(declaration=successor))

        lineage = DeclarationLineage(b"synthetic-lineage-key")
        refused("REVISION_LINEAGE_UNKNOWN", lambda: self.engine(declaration=successor, lineage=lineage))
        first, intent, _ = self.engine(lineage=lineage)
        twin, _, _ = self.engine(lineage=lineage)   # the same genesis again: idempotent
        self.assertEqual(twin.declaration_hash, first.declaration_hash)
        other_genesis = copy.deepcopy(self.declaration)
        other_genesis["declaration_version"] = "9.9.9"
        refused("REVISION_LINEAGE_EXISTS", lambda: self.engine(declaration=other_genesis, lineage=lineage))
        successor = self.successor_declaration(first)
        successor_hash = sha256_hex(successor)
        refused("REVISION_PREDECESSOR_NOT_CLOSED", lambda: self.engine(declaration=successor, lineage=lineage))
        refused("REVISION_SUCCESSOR_HASH",
                lambda: first.close_for_revision("not-a-hash", actor_scope=ROLE_GOVERNANCE))
        refused("REVISION_SUCCESSOR_HASH",
                lambda: first.close_for_revision(first.declaration_hash, actor_scope=ROLE_GOVERNANCE))
        first.close_for_revision(successor_hash, actor_scope=ROLE_GOVERNANCE)
        refused("REVISION_ALREADY_CLOSED",
                lambda: first.close_for_revision("A" * 64, actor_scope=ROLE_GOVERNANCE))
        refused("REVISION_PREDECESSOR_NOT_HEAD", lambda: self.engine(
            declaration=self.successor_declaration(first, predecessor_declaration_hash="B" * 64),
            lineage=lineage))
        refused("REVISION_INDEX_NOT_NEXT", lambda: self.engine(
            declaration=self.successor_declaration(first, revision_index=2), lineage=lineage))
        refused("REVISION_BUDGET_CHANGED", lambda: self.engine(
            declaration=self.successor_declaration(first, revision_budget=7), lineage=lineage))
        second, _, _ = self.engine(declaration=successor, lineage=lineage)
        self.assertEqual(second.declaration_hash, successor_hash)
        # The twin still believes it is ACTIVE; the registry answers for it.
        self.assertEqual(twin.status, "ACTIVE")
        twin_intent, twin_evidence = self.lineage_intent(intent, "twin")
        refused("DECLARATION_SUPERSEDED",
                lambda: twin.evaluate_intent(twin_intent, twin_evidence, actor_scope=ROLE_OPERATOR))
        refused("REVISION_NOT_HEAD",
                lambda: twin.close_for_revision("C" * 64, actor_scope=ROLE_GOVERNANCE))
        refused("LINEAGE_INVALID", lambda: self.engine(lineage=object()))

    def test_material_change_requires_rebinding(self) -> None:
        changed = copy.deepcopy(self.profile)
        changed["domain"]["description"] += " Material revision."
        with self.assertRaisesRegex(ContractViolation, "^PROFILE_HASH_MISMATCH(:|$)"):
            UniversalConnectionLedger(
                changed,
                self.declaration,
                signing_key=b"synthetic-reference-signing-key",
                clock=self.clock,
                runtime_mode="demonstration")


    def test_profile_control_classes_are_pairwise_disjoint(self) -> None:
        changed = copy.deepcopy(self.profile)
        changed["controls"]["hard_block_flag_ids"].append(
            self.fx.prerequisite_id
        )
        with self.assertRaisesRegex(
            ContractViolation,
            "^CONTROL_CLASS_OVERLAP(:|$)",
        ):
            bound = bind_fixture(
                changed,
                self.declaration,
                self.grant,
                self.intent,
            )
            UniversalConnectionLedger(
                bound[0],
                bound[1],
                signing_key=b"synthetic-reference-signing-key",
                clock=self.clock,
                runtime_mode="demonstration")

    def test_concurrent_structural_reservation_is_serialized(self) -> None:
        declaration = copy.deepcopy(self.declaration)
        declaration["structural_budget"]["capacity"] = self.fx.action_cost
        engine, first_intent, _ = self.engine(declaration=declaration)
        second_intent, second_evidence = unique_intent(
            first_intent,
            self.evidence,
            "concurrent-reservation-002",
        )
        original = engine._active_structural_reserved

        def delayed(now: datetime) -> int:
            value = original(now)
            time.sleep(0.05)
            return value

        engine._active_structural_reserved = delayed
        results: list[dict] = []
        errors: list[BaseException] = []

        def evaluate(candidate_intent: dict, candidate_evidence: dict) -> None:
            try:
                results.append(
                    engine.evaluate_intent(
                        candidate_intent,
                        candidate_evidence,
                        actor_scope="nc25.operator",
                    )
                )
            except BaseException as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=evaluate, args=(first_intent, self.evidence)),
            threading.Thread(target=evaluate, args=(second_intent, second_evidence)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        self.assertFalse(errors)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(
            sorted(result["disposition"] for result in results),
            ["ALLOW", "REFUSAL"],
        )

    def test_temporal_causality_is_enforced(self) -> None:
        engine, intent, _ = self.engine()
        future_intent = copy.deepcopy(intent)
        future_intent["received_at"] = "2026-08-01T10:00:06Z"
        with self.assertRaisesRegex(ContractViolation, "^INTENT_TIME_IN_FUTURE(:|$)"):
            engine.evaluate_intent(
                future_intent,
                self.evidence,
                actor_scope="nc25.operator",
            )

        engine, intent, _ = self.engine()
        future_evidence = copy.deepcopy(self.evidence)
        future_evidence["collected_at"] = "2026-08-01T10:00:06Z"
        with self.assertRaisesRegex(ContractViolation, "^EVIDENCE_TIME_IN_FUTURE(:|$)"):
            engine.evaluate_intent(
                intent,
                future_evidence,
                actor_scope="nc25.operator",
            )

        engine, intent, _ = self.engine()
        result = engine.evaluate_intent(
            intent,
            self.evidence,
            actor_scope="nc25.operator",
        )
        request = self.execution_request(engine, result, intent)
        request["committed_at"] = "2026-08-01T09:59:54Z"
        with self.assertRaisesRegex(
            ContractViolation,
            "^EXECUTION_TIME_PRECEDES_PERMIT(:|$)",
        ):
            engine.commit_execution(
                request,
                actor_scope="nc25.executor",
                route_permit_hash=request["permit_hash"],
            )

        engine, _, grant = self.engine()
        # The call below is load-bearing already: it asserts acceptance by not
        # raising, and the five-second skew bound is pinned from both sides
        # (narrowing it reddens here, widening it reddens the anchored case
        # further down). What was never asserted is the EFFECT - that an
        # accepted revocation actually revokes and actually reaches the chain.
        events_before = engine.ledger.head()["event_count"]
        engine.revoke_grant(
            {
                "message_type": "authority_revocation",
                "grant_id": grant["grant_id"],
                "declaration_hash": engine.declaration_hash,
                "revoked_at": "2026-08-01T10:00:05Z",
                "revoked_by": self.fx.authority_issuer,
                "reason_code": "SYNTHETIC_REVOCATION",
                "evidence_ref": "evidence://synthetic/revocation/skew-accepted",
            },
            actor_scope="nc25.governance",
        )
        self.assertIn(grant["grant_id"], engine.revoked_grants)
        self.assertEqual(
            engine.ledger.head()["event_count"],
            events_before + 1,
            "an accepted revocation must reach the chain",
        )

        future_engine, _, future_grant = self.engine()
        with self.assertRaisesRegex(ContractViolation, "^REVOCATION_IN_FUTURE(:|$)"):
            future_engine.revoke_grant(
                {
                    "message_type": "authority_revocation",
                    "grant_id": future_grant["grant_id"],
                    "declaration_hash": future_engine.declaration_hash,
                    "revoked_at": "2026-08-01T10:00:06Z",
                    "revoked_by": self.fx.authority_issuer,
                    "reason_code": "SYNTHETIC_REVOCATION",
                    "evidence_ref": "evidence://synthetic/revocation/skew-rejected",
                },
                actor_scope="nc25.governance",
            )

    def test_utc_range_failures_are_contract_errors(self) -> None:
        import io
        import json
        import nc25_universal_adapter as adapter

        for text, expected in (
            ("2026-08-01T12:00:00+02:00", "2026-08-01T10:00:00Z"),
            ("0001-01-02T00:00:00+14:00", "0001-01-01T10:00:00Z"),
            ("9999-12-30T23:59:59-14:00", "9999-12-31T13:59:59Z"),
        ):
            try:
                actual = utc_text(parse_utc(text))
            except Exception as exc:
                self.fail(f"representable UTC neighbour {text}: {type(exc).__name__}")
            self.assertEqual(actual, expected)
        for text in ("0001-01-01T00:00:00+14:00", "9999-12-31T23:59:59-14:00"):
            try:
                parse_utc(text)
            except Exception as exc:
                self.assertIs(type(exc), ContractViolation)
                self.assertEqual(exc.code, "INVALID_TIMESTAMP")
            else:
                self.fail(f"unrepresentable UTC timestamp accepted: {text}")
            for field in ("received_at", "collected_at"):
                engine, intent, _ = self.engine()
                evidence = copy.deepcopy(self.evidence)
                (intent if field == "received_at" else evidence)[field] = text
                before = engine.ledger.head()
                body = json.dumps({"intent": intent, "evidence_bundle": evidence}).encode()
                statuses = []
                env = {
                    "REQUEST_METHOD": "POST", "PATH_INFO": "/v1/operator/intents:evaluate",
                    "CONTENT_LENGTH": str(len(body)), "wsgi.input": io.BytesIO(body),
                    adapter.SCOPE_HEADER: ROLE_OPERATOR,
                    adapter.IDEMPOTENCY_HEADER: intent["idempotency_key"],
                }
                reply = b"".join(adapter.UniversalConnectionHttpAdapter(engine)(
                    env, lambda status, headers: statuses.append(status)))
                self.assertEqual(statuses, ["400 Bad Request"])
                self.assertEqual(json.loads(reply)["code"], "INVALID_TIMESTAMP")
                self.assertEqual(engine.ledger.head(), before)
                self.assertNotIn(intent["idempotency_key"], engine.idempotency)

    def test_request_path_is_read_as_utf8_before_the_control_guard(self) -> None:
        # PEP 3333 hands PATH_INFO over one character per byte, so each selector
        # is given as a client sends it: bytes, read as ISO-8859-1. A printable
        # character whose UTF-8 holds a byte 0x80-0x9F (the 0x82 of the euro
        # sign) is not a C1 control and is answered as a malformed selector, and
        # the handler is given the client's characters; a C0 or C1 character or
        # DEL gets the opaque 404. A path that is not UTF-8 as a whole keeps one
        # character per byte, so a lone byte 0x85 is still C1, a lone 0xE9 is
        # not, and the euro sign beside a byte 0xFF is refused for its 0x82. The
        # last two rows are in-process callers: a path with a character above
        # U+00FF is kept as it is, and a str subclass whose iteration hides a
        # line feed is read by str's own implementation.
        import io
        import json
        import nc25_universal_adapter as adapter

        class HidingIteration(str):
            def __iter__(self):
                return iter(())

        prefix = "/v1/registry/connectors/"

        def wire(selector: bytes) -> str:
            return prefix + selector.decode("latin-1")

        engine, _intent, _grant = self.engine()
        app = adapter.UniversalConnectionHttpAdapter(engine)
        before = engine.ledger.head()
        cases = (
            ("euro sign, UTF-8 byte 0x82", wire("€-connector".encode("utf-8")), 400, "€-connector"),
            ("e acute, UTF-8 without 0x80-0x9F", wire("café-connector".encode("utf-8")), 400,
             "café-connector"),
            ("C1 next line, UTF-8", wire("a\u0085b".encode("utf-8")), 404, None),
            ("C1 U+009F, UTF-8", wire("a\u009fb".encode("utf-8")), 404, None),
            ("C0 tab", wire(b"a\tb"), 404, None),
            ("DEL", wire(b"a\x7fb"), 404, None),
            ("not UTF-8, a lone byte 0x85", wire(b"a\x85b"), 404, None),
            ("not UTF-8, a lone byte 0xE9", wire(b"caf\xe9-connector"), 400, "café-connector"),
            ("not UTF-8 as a whole, the euro sign beside a byte 0xFF", wire("€".encode("utf-8") + b"\xff"),
             404, None),
            ("in process, a character above U+00FF", prefix + "€-connector", 400, "€-connector"),
            ("in process, a str subclass hiding a line feed from iteration", HidingIteration(prefix + "a\nb\xff"),
             404, None),
        )
        for label, path_info, status, message in cases:
            with self.subTest(case=label):
                statuses = []
                env = {
                    "REQUEST_METHOD": "GET",
                    "PATH_INFO": path_info,
                    "CONTENT_LENGTH": "0", "wsgi.input": io.BytesIO(b""),
                    adapter.SCOPE_HEADER: ROLE_ARCHITECT,
                }
                reply = json.loads(b"".join(app(env, lambda answer, headers: statuses.append(answer))))
                self.assertEqual(int(statuses[0].split()[0]), status, label)
                if status == 404:
                    self.assertEqual(reply["code"], "NOT_FOUND", label)
                else:
                    self.assertEqual((reply["code"], reply["message"]), ("REGISTRY_CONNECTOR_ID", message), label)
        self.assertEqual(engine.ledger.head(), before)

    def test_calendar_edges_preserve_valid_operations(self) -> None:
        for instant in (
            datetime(1, 1, 1, tzinfo=timezone.utc),
            datetime(9999, 12, 31, 23, 59, 50, tzinfo=timezone.utc),
            datetime(9999, 12, 31, 23, 59, 58, tzinfo=timezone.utc),
        ):
            profile, declaration, grant, intent = copy.deepcopy(
                (self.profile, self.declaration, self.grant, self.intent))
            profile["created_at"] = declaration["created_at"] = "0001-01-01T00:00:00Z"
            declaration["effective_from"] = grant["valid_from"] = "0001-01-01T00:00:00Z"
            declaration["expires_at"] = grant["valid_until"] = "9999-12-31T23:59:59.999999Z"
            intent["received_at"] = utc_text(instant)
            evidence = copy.deepcopy(self.evidence)
            evidence["collected_at"] = utc_text(instant)
            self.clock = FixedClock(instant)
            try:
                engine, bound_intent, bound_grant = self.engine(
                    profile=profile, declaration=declaration, grant=grant, intent=intent)
                result = engine.evaluate_intent(bound_intent, evidence, actor_scope=ROLE_OPERATOR)
                self.assertEqual(result["disposition"], "ALLOW")
                permit = engine.architect_permit(result["permit_hash"], actor_scope=ROLE_ARCHITECT)
                self.assertLessEqual(parse_utc(result["expires_at"]), parse_utc(declaration["expires_at"]))
                self.assertEqual(permit["permit_body"]["ttl_seconds"],
                                 300 if instant.year == 1 else (10 if instant.second == 50 else 2))
                request = self.execution_request(engine, result, bound_intent)
                request["committed_at"] = utc_text(instant)
                receipt = engine.commit_execution(request, actor_scope=ROLE_EXECUTOR,
                                                  route_permit_hash=request["permit_hash"])
                self.assertEqual(receipt["outcome"], "COMMITTED")
                self.assertEqual(receipt["structural_debit"], self.fx.action_cost)
                engine.revoke_grant({
                    "message_type": "authority_revocation", "grant_id": bound_grant["grant_id"],
                    "declaration_hash": engine.declaration_hash, "revoked_at": utc_text(instant),
                    "revoked_by": self.fx.authority_issuer, "reason_code": "SYNTHETIC_REVOCATION",
                    "evidence_ref": "evidence://synthetic/calendar-boundary",
                }, actor_scope=ROLE_GOVERNANCE)
                self.assertIn(bound_grant["grant_id"], engine.revoked_grants)
            except Exception as exc:
                self.fail(f"valid calendar edge {utc_text(instant)}: {type(exc).__name__}: {exc}")


class BankingConnectionTests(ConnectionSuite, unittest.TestCase):
    make_fixtures = staticmethod(banking_fixtures)


class DocumentReleaseConnectionTests(ConnectionSuite, unittest.TestCase):
    make_fixtures = staticmethod(document_release_fixtures)


class OTCSConnectionTests(ConnectionSuite, unittest.TestCase):
    make_fixtures = staticmethod(otcs_fixtures)


if __name__ == "__main__":
    unittest.main(verbosity=2)
