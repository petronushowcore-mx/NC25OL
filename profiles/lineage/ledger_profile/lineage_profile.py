"""Lineage authority and attempt proof overlay for the pinned Ledger and Coura."""

import base64
from contextlib import closing, contextmanager
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import threading
import types


PROFILE = "lineage.ledger.v1"
ASSIGN = "TASK_DELEGATE"
RETURN = "RESULT_RETURN"
GOVERNOR = "nc25.governance"
OPERATOR = "nc25.operator"
EXECUTOR = "nc25.executor"
ARCHITECT = "nc25.architect"
CONNECTOR = "lineage-profile"
UNITS = {ASSIGN: "delegation_units", RETURN: "return_units"}
EVIDENCE = {ASSIGN: "TASK_CAPSULE", RETURN: "RESULT_RECORD"}
HERE = Path(__file__).resolve().parent
_MODULES = {}


class ProfileRefused(ValueError):
    """A refused profile operation, or one whose effect cannot be confirmed."""


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(value):
    return sha(canonical(value))


def require(condition, code):
    if not condition:
        raise ProfileRefused(code)


def pinned_file(root, relative, expected):
    path = root / relative
    data = path.read_bytes()
    require(sha(data) == expected, "DEPENDENCY_PIN_MISMATCH")
    return path, data


def load_pinned(root, module_name, relative, expected):
    path, source = pinned_file(root, relative, expected)
    if (path, expected) in _MODULES:
        loaded = _MODULES[path, expected]
        sys.modules[module_name] = loaded
        return loaded
    loaded = types.ModuleType(module_name)
    loaded.__file__ = str(path)
    previous = sys.modules.get(module_name)
    sys.modules[module_name] = loaded
    try:
        exec(compile(source, str(path), "exec"), loaded.__dict__)
    except Exception:
        if previous is None:
            del sys.modules[module_name]
        else:
            sys.modules[module_name] = previous
        raise
    _MODULES[path, expected] = loaded
    return loaded


def containing_package():
    """The Ledger package that ships this profile, as (root, digests by path), or None for a separate copy.

    The package is the one whose PACKAGE-MANIFEST.json lists this file. Inside it the Ledger SDK
    is taken from the package, each module checked against the manifest before it is imported.
    A separate copy of the profile keeps the declared pins of dependency-pins.json.
    """
    root = (HERE / "../../..").resolve()
    manifest = root / "PACKAGE-MANIFEST.json"
    if not manifest.is_file():
        return None
    digests = {entry["path"]: entry["sha256"].lower() for entry in json.loads(manifest.read_bytes())["files"]}
    if Path(__file__).resolve().relative_to(root).as_posix() not in digests:
        return None
    return root, digests


def dependencies(stack):
    pins = json.loads((HERE / "dependency-pins.json").read_bytes())
    package = containing_package()
    modules = {}
    for name, spec in pins["nc25ol"]["modules"].items():
        if package is None:
            modules[name] = load_pinned(stack / "nc25ol", name, spec["file"], spec["sha256"])
        else:
            root, digests = package
            require(spec["file"] in digests, "PACKAGE_MANIFEST_MODULE_MISSING")
            modules[name] = load_pinned(root, name, spec["file"], digests[spec["file"]])
    spec = pins["coura"]
    coura = load_pinned(stack / "coura", "lineage_pinned_coura", spec["file"], spec["sha256"])
    template = json.loads((HERE / "connection.json").read_bytes())
    return modules["nc25_universal_ledger"], coura, template


def is_name(actor):
    """Whether an actor is text with a UTF-8 form, from which its address is made."""
    try:
        return type(actor) is str and bool(actor.encode("utf-8"))
    except UnicodeEncodeError:
        return False


def actor_id(actor):
    return "p-" + sha(actor.encode("utf-8"))


def connection(ledger, template, participants, valid_from, valid_until):
    profile, declaration, grant = (template[key] for key in ("profile", "declaration", "grant"))
    profile["created_at"] = valid_from
    declaration.update(created_at=valid_from, effective_from=valid_from, expires_at=valid_until)
    grant.update(valid_from=valid_from, valid_until=valid_until)
    witness = profile["mapping_witness"]
    witness["witness_hash"] = ledger.mapping_witness_hash(profile)
    declaration["mapping_witness_binding"]["witness_hash"] = witness["witness_hash"]
    declaration["instance_scope"]["scope_constraints"] = {
        "from_slot": sorted(participants), "to_slot": sorted(participants),
    }
    return ledger.bind_fixture(profile, declaration, grant, {"binding": {}})[:3]


def export_connection(deps, *, participants, valid_from, valid_until):
    """Return canonical SDK documents suitable for schema and semantic validation."""
    ledger, _, template = dependencies(Path(deps).resolve())
    return connection(ledger, template, participants, valid_from, valid_until)


class LedgerProfile:
    """Trusted local connector for one Lineage DB and one native journal.

    The application provisions principals and grants. Wire recipients only receive
    their own bytes. Architect access stays in this connector.
    """

    def __init__(self, deps, work, *, read_grants, key_loader, root_actor, participants,
                 valid_from, valid_until, clock=None, state_witness=None,
                 runtime_mode="working", read_activation=None, read_authority, activation_evidence=None):
        require(runtime_mode == "demonstration" or state_witness is not None, "PROFILE_WITNESS_REQUIRED")
        self.sdk, self.coura, template = dependencies(Path(deps).resolve())
        key = key_loader()
        require(type(key) is bytes and len(key) >= 32, "TRUST_KEY_REQUIRED")
        self.read_grants = read_grants
        self.read_activation = read_activation
        require(callable(read_authority), "TRANSPORT_AUTHORITY_REQUIRED")
        self.read_authority = read_authority
        self.root_actor = root_actor
        try:
            self.participants = frozenset(participants)
            named = root_actor in self.participants and all(is_name(actor) for actor in self.participants)
        except TypeError:  # No collection, or an actor that no text names.
            named = False
        require(named, "PARTICIPANTS_INVALID")
        self.work = Path(work).resolve()
        self.work.mkdir(parents=True, exist_ok=True)
        self.index = self.work / "attempt-index.sqlite"
        with self._index() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS grant_record (id TEXT PRIMARY KEY, body BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS phase (
                    attempt TEXT NOT NULL, action TEXT NOT NULL, record BLOB NOT NULL,
                    permit TEXT,
                    PRIMARY KEY (attempt, action)
                );
                CREATE TABLE IF NOT EXISTS delivery (
                    attempt TEXT NOT NULL, action TEXT NOT NULL, recipient TEXT NOT NULL,
                    carrier BLOB NOT NULL, receipt BLOB NOT NULL, PRIMARY KEY (attempt, action)
                );
                CREATE TABLE IF NOT EXISTS taken_return (attempt TEXT PRIMARY KEY);
            """)
        profile, declaration, self.grant_template = connection(
            self.sdk, template, self.participants, valid_from, valid_until)
        self.clock = clock or self.sdk.SystemClock()
        if callable(state_witness):
            state_witness = state_witness(sys.modules["nc25_state_witness"], self.sdk, CONNECTOR,
                                          self.work / "ledger.sqlite", key)
        self.engine = self.sdk.UniversalConnectionLedger(
            profile, declaration, signing_key=key, clock=self.clock,
            state_path=self.work / "ledger.sqlite", runtime_mode=runtime_mode, state_witness=state_witness,
            control_resolver=self._controls, evidence_resolver=self._evidence,
        )
        if self.engine.registry_record(CONNECTOR, ARCHITECT)["status"] == "DRAFT":
            if runtime_mode == "demonstration" and activation_evidence is None:
                activation_evidence = "evidence://lineage/demonstration-activation"
            require(type(activation_evidence) is str and activation_evidence,
                    "PROFILE_ACTIVATION_EVIDENCE_REQUIRED")
            owner = declaration["governance"]["approval_owner_id"]
            try:
                self.engine.activate(owner, activation_evidence, actor_scope=GOVERNOR)
            except self.sdk.ContractViolation as refusal:
                # Another connector that opened this folder at the same time has activated it.
                if refusal.code != "DECLARATION_ALREADY_ACTIVATED":
                    raise
        addresses = {actor: self.coura.Address("lineage", actor_id(actor)) for actor in self.participants}
        adapter = self.coura.Adapter(self._receive, frozenset({"data", "data_only"}))
        self.transport = self.coura.Courier(self.work / "coura", addresses, adapters={"lineage": adapter})
        self.lock = threading.RLock()
        self.intent = None

        def prover(binding):
            return self.prove(binding)

        prover.reconcile = self.reconcile
        self.prover = prover

    @contextmanager
    def _index(self):
        """The attempt index, whose lock is waited for as long as those of the Ledger's own stores."""
        try:
            with closing(sqlite3.connect(self.index, timeout=30)) as db, db:
                db.row_factory = sqlite3.Row
                yield db
        except sqlite3.DatabaseError as error:
            raise ProfileRefused("ATTEMPT_INDEX_UNAVAILABLE") from error

    @contextmanager
    def envelopes_held(self):
        """Keep every connector on this work folder from storing an envelope until the block ends."""
        with self._index() as db:
            db.execute("BEGIN IMMEDIATE")
            yield

    def _row(self, sql, args):
        with self._index() as db:
            return db.execute(sql, args).fetchone()

    def _write(self, sql, args):
        """Run one statement and say how many rows it wrote."""
        with self._index() as db:
            return db.execute(sql, args).rowcount

    def _tree(self, binding, chain):
        require(isinstance(chain, list) and bool(chain), "GRANT_CHAIN_EMPTY")
        current = chain[-1]
        require((binding["root_id"], binding["step_id"], binding["grant_id"], binding["actor"]) ==
                (current["root_id"], current["step_id"], current["id"], current["actor"]),
                "ATTEMPT_GRANT_MISMATCH")
        parent = None
        for grant in chain:
            require(grant["id"] == digest({key: value for key, value in grant.items() if key != "id"}),
                    "GRANT_ID_MISMATCH")
            require(grant["root_id"] == binding["root_id"] and grant["actor"] in self.participants
                    and grant["issuer"] in self.participants, "GRANT_ROOT_OR_ACTOR_MISMATCH")
            require(type(grant["depth"]) is int and grant["depth"] >= 0
                    and (grant["depth"] > 0 or not grant["required_children"]), "GRANT_DEPTH")
            if parent is None:
                require(grant["step_id"] == binding["root_id"] and grant["parent_grant_id"] is None
                        and grant["issuer"] == self.root_actor, "ROOT_GRANT_MISMATCH")
                # The root's owner may name another actor in a replacement or in an activation.
                # All of them carry that owner as their issuer, which the check above holds. A field
                # without a value names none.
                require(grant["actor"] == self.root_actor or grant.get("previous_grant_id")
                        or grant.get("replaces_unconfirmed") or grant.get("activation"), "ROOT_ACTOR_MISMATCH")
            else:
                prefix, slash, name = grant["step_id"].rpartition("/")
                require(slash and prefix == parent["step_id"] and grant["parent_grant_id"] == parent["id"]
                        and grant["issuer"] == parent["actor"] and name in parent["required_children"]
                        and grant["depth"] < parent["depth"], "DELEGATION_SCOPE_MISMATCH")
            previous_id = grant.get("previous_grant_id")
            if previous_id:
                previous = self._row("SELECT body FROM grant_record WHERE id = ?", (previous_id,))
                require(previous is not None, "GRANT_PREDECESSOR_UNOBSERVED")
                prior = json.loads(previous["body"])
                require(prior["id"] == previous_id
                        and digest({key: value for key, value in prior.items() if key != "id"}) == previous_id,
                        "GRANT_PREDECESSOR_INTEGRITY")
                # The root is that of the step and of the parent grant, whose id is the digest of its fields.
                stable = ("step_id", "parent_grant_id", "issuer", "action", "required_children", "depth",
                          "criterion", "criterion_sha256")
                require(all(grant.get(key) == prior.get(key) for key in stable), "GRANT_REPLACEMENT_SCOPE")
                require(grant["actor"] == prior["actor"] or not grant["required_children"],
                        "GRANT_DELEGATION_TRANSFER_REQUIRED")
            parent = grant
        return current

    def _phase(self, binding, action):
        row = self._row("SELECT record, permit FROM phase WHERE attempt = ? AND action = ?",
                        (binding["attempt_id"], action))
        if row is not None:
            record = json.loads(row["record"])
            require(record["payload"]["binding"] == binding, "PHASE_ATTEMPT_MISMATCH")
            return record, row["permit"]
        return None, None

    def _active_parent(self, binding, grant, chain):
        choice = binding.get("activation")
        require(choice and choice == grant.get("activation"), "ACTIVATION_GRANT_MISMATCH")
        if grant["parent_grant_id"] is None:
            require(choice["parent_attempt"] is None and choice["parent_enablement"] is None,
                    "ACTIVATION_ROOT_HAS_PARENT")
            return None
        require(self.read_activation is not None and choice["parent_attempt"] and choice["parent_enablement"],
                "ACTIVATION_PARENT_UNOBSERVED")
        parent = self.read_activation(choice["parent_attempt"])
        above, native = parent["binding"], self._read(parent["binding"], ASSIGN)
        require(native is not None and above["attempt_id"] == choice["parent_attempt"]
                and parent["enabled_id"] == choice["parent_enablement"]
                and above["actor"] == grant["issuer"] and above["step_id"] == chain[-2]["step_id"]
                and above["root_id"] == grant["root_id"]
                and parent["ledger"]["id"] == native["receipt"]["receipt_hash"].lower(),
                "ACTIVATION_PARENT_UNOBSERVED")
        # The saved phase holds the parent's binding, so the grant is named from there.
        return {"attempt_id": above["attempt_id"], "grant_id": above["grant_id"],
                "enablement_id": parent["enabled_id"], "transition_id": parent["ledger"]["id"]}

    def _resolve(self, intent):
        require(self.intent is not None and intent["intent_id"] == self.intent["intent"]["intent_id"],
                "INTENT_NOT_PREPARED")
        record = self.intent
        phase = record["payload"]
        grant = self._tree(phase["binding"], record["chain"])
        scope = {"from_slot": phase["sender"], "to_slot": phase["recipient"]}
        action = phase["action"]
        require(intent["scope"] == scope and intent["action_id"] == action
                and intent["authority_grant_id"] == record["intent"]["authority_grant_id"]
                and intent["payload_hash"].lower() == digest(phase), "INTENT_PHASE_MISMATCH")
        endpoints = (grant["issuer"], grant["actor"]) if action == ASSIGN else (grant["actor"], grant["issuer"])
        require((phase["sender"], phase["recipient"]) == endpoints, "PHASE_RECIPIENT_MISMATCH")
        if action == RETURN:
            # The predecessor was read before evaluate_intent acquired the SDK write lock.
            require(record["predecessor"] == [phase["dispatch_transition_id"], phase["assignment_sha256"]],
                    "RETURN_ASSIGNMENT_MISMATCH")
        return record

    def _controls(self, intent, _now):
        record = self._resolve(intent)
        phase = record["payload"]
        allowed = self._authority(phase["binding"], phase["action"])
        return {
            "prerequisite_results": {"CAPSULE_BOUND": True, "CHAIN_CONTINUOUS": allowed["current"]},
            "hard_block_flags": {"TASK_CLOSED": allowed["closed"], "DEPTH_EXCEEDED": False},
            "manual_review_flags": {"BOUNDS_UNCERTAIN": False}, "ambiguity_flags": [],
        }

    def _evidence(self, intent, evidence, _now):
        record = self._resolve(intent)
        require(evidence == record["evidence"], "INTENT_EVIDENCE_MISMATCH")
        return evidence

    def _authority(self, binding, action):
        state = self.read_authority(binding, action)
        require(isinstance(state, dict) and set(state) == {"closed", "current"}
                and all(type(value) is bool for value in state.values()), "TRANSPORT_AUTHORITY_UNOBSERVED")
        return state

    def _receive(self, target, carrier, requested, native_attempt):
        payload = json.loads(carrier)
        expected = actor_id(payload["recipient"])
        require(target == self.coura.Address("lineage", expected), "COURA_RECIPIENT_MISMATCH")
        attempt = payload["binding"]["attempt_id"]
        record, permit = self._phase(payload["binding"], payload["action"])
        require(permit is not None and canonical(record["payload"]) == carrier, "COURA_PHASE_MISMATCH")
        receipt = self.coura.Receipt("STORED", "Exact Lineage payload stored at the configured address",
                                     target.identity, recipient_kind=target.client, attempt_id=native_attempt)
        with self._index() as db:
            # The lock, the courier's own record and the check of the permit can each take long, and the permit or the
            # attempt can end meanwhile. So both questions come last, and the quick one after the slow one.
            db.execute("BEGIN IMMEDIATE")
            requested()
            permitted = self.engine.architect_permit_verification(
                permit, ARCHITECT, state_anchor_hash=record["intent"]["state_anchor_hash"])
            require(permitted["verified"] is True, permitted.get("reason"))
            status = self._authority(payload["binding"], payload["action"])
            require(status["current"] and not status["closed"], "TRANSPORT_AUTHORITY_STALE")
            stored = db.execute("INSERT OR IGNORE INTO delivery VALUES (?, ?, ?, ?, ?)",
                                (attempt, payload["action"], expected, carrier, canonical(receipt.as_dict()))).rowcount
        require(stored, "COURA_PHASE_REPEATED")
        return receipt

    def _prepare(self, binding, action, actor=None, body=None):
        current = self._authority(binding, action)
        require(not current["closed"] and current["current"], "TRANSPORT_AUTHORITY_STALE")
        chain = self.read_grants(binding["attempt_id"])
        grant = self._tree(binding, chain)
        for item in chain:
            self._write("INSERT OR IGNORE INTO grant_record VALUES (?, ?)", (item["id"], canonical(item)))
        sender, target = grant["issuer"], grant["actor"]
        phase = {"action": action, "binding": binding, "grant_chain": [item["id"] for item in chain]}
        if "activation" in binding or "activation" in grant:
            phase["activation_parent"] = self._active_parent(binding, grant, chain)
        predecessor = None
        if action == RETURN:
            require(actor == grant["actor"] and type(body) is bytes, "RETURN_AUTHOR_MISMATCH")
            assigned = self._settled(binding, ASSIGN)
            require(assigned is not None, "RETURN_ASSIGNMENT_UNOBSERVED")
            sender, target = target, sender
            phase.update(dispatch_transition_id=assigned["receipt"]["receipt_hash"].lower(),
                         assignment_sha256=assigned["payload_sha256"], body_sha256=sha(body),
                         body_b64=base64.b64encode(body).decode("ascii"))
            predecessor = [assigned["receipt"]["receipt_hash"].lower(), assigned["payload_sha256"]]
        phase.update(sender=sender, recipient=target)
        require(len(canonical(phase)) <= self.coura.MAX_DATA, "COURA_PHASE_TOO_LARGE")
        authority = {
            **self.grant_template,
            "grant_id": "g-" + digest([grant["id"], action]), "subject_id": actor_id(sender),
            "permitted_action_ids": [action], "target_system_ids": ["coura-transport"],
            "approval_evidence_ref": "evidence://lineage/grants/" + digest(phase["grant_chain"]),
        }
        self.engine.issue_grant(authority, actor_scope=GOVERNOR)
        identifier = "i-" + digest([binding, action])
        timestamp = self.sdk.utc_text(self.clock.now())
        intent = {
            "message_type": "intent", "intent_id": identifier, "idempotency_key": identifier,
            "connector_id": CONNECTOR, "requester_id": authority["subject_id"],
            "authority_grant_id": authority["grant_id"], "binding": authority["binding"],
            "action_id": action, "target_system_id": "coura-transport",
            "scope": {"from_slot": sender, "to_slot": target}, "resource_claims": {UNITS[action]: 1},
            "received_at": timestamp, "payload_hash": digest(phase),
            "history_summary_hash": digest(phase["grant_chain"]),
            "state_anchor_hash": self.engine.ledger_head(ARCHITECT)["head_hash"],
            "prerequisite_results": {"CAPSULE_BOUND": True, "CHAIN_CONTINUOUS": True},
            "hard_block_flags": {"TASK_CLOSED": False, "DEPTH_EXCEEDED": False},
            "manual_review_flags": {"BOUNDS_UNCERTAIN": False}, "ambiguity_flags": [],
        }
        kind = EVIDENCE[action]
        parent = (grant["parent_grant_id"] or grant["id"]) if action == ASSIGN else phase["assignment_sha256"]
        evidence = {"message_type": "evidence_bundle", "intent_id": identifier, "collected_at": timestamp, "items": [
            {"evidence_type": kind, "ref": "evidence://lineage/phase", "sha256": digest(phase), "status": "VALID"},
            {"evidence_type": "HOLDER_RECEIPT" if action == ASSIGN else "DELEGATION_RECEIPT",
             "ref": "evidence://lineage/predecessor", "sha256": parent, "status": "VALID"},
        ]}
        return {"payload": phase, "chain": chain, "intent": intent, "evidence": evidence,
                "authority": authority, "predecessor": predecessor}

    def _transfer(self, binding, action, actor=None, body=None):
        with self.lock:
            attempt = binding["attempt_id"]
            record, permit = self._phase(binding, action)
            if record is None:
                prepared = self._prepare(binding, action, actor, body)
                # Another process may have saved this phase meanwhile. The first record stands for both.
                self._write("INSERT OR IGNORE INTO phase VALUES (?, ?, ?, NULL)",
                            (attempt, action, canonical(prepared)))
                record, permit = self._phase(binding, action)
            if action == RETURN:
                require(actor == record["payload"]["sender"] and type(body) is bytes
                        and sha(body) == record["payload"]["body_sha256"], "RETURN_REPLAY_MISMATCH")
            if permit is not None:
                return self._settled(binding, action)
            # A saved record without a permit was never sent. The Ledger is asked about it again, and it answers
            # a request it has decided with that decision.
            intent, evidence = record["intent"], record["evidence"]
            around, self.intent = self.intent, record  # the clock of a request can ask this connector for another one
            try:
                decision = self.engine.evaluate_intent(intent, evidence, OPERATOR)
            except self.sdk.ContractViolation as refusal:
                if refusal.code != "PERMIT_ALREADY_CONSUMED":
                    raise
                return self._read(binding, action)  # another process has carried this record through
            finally:
                self.intent = around
            require(decision["disposition"] == "ALLOW", "NATIVE_AUTHORITY_REFUSED")
            permit = decision["permit_hash"]
            self.engine.architect_permit_verification(permit, ARCHITECT)
            if not self._write("UPDATE phase SET permit = ? WHERE attempt = ? AND action = ? AND permit IS NULL",
                               (permit, attempt, action)):
                return self._read(binding, action)  # another process took the permit, and it alone sends
            payload = record["payload"]
            receipt = self.transport.send_data(payload["recipient"], "lineage/" + intent["intent_id"],
                                               canonical(payload), data_only=True).as_dict()
            require(receipt["status"] == "STORED", "NATIVE_TRANSPORT_UNCONFIRMED")
            self._report(intent, permit, receipt)
            return self._read(binding, action)

    def _report(self, intent, permit, receipt):
        """Report a stored envelope as executed. A report that another connector made meanwhile stands for both."""
        request = {
            "message_type": "execution_request", "permit_hash": permit, "connector_id": CONNECTOR,
            "binding": intent["binding"], "state_anchor_hash": intent["state_anchor_hash"],
            "outcome": "COMMITTED", "downstream_receipt_hash": digest(receipt),
            "committed_at": self.sdk.utc_text(self.clock.now()),
        }
        try:
            self.engine.commit_execution(request, EXECUTOR, route_permit_hash=permit)
        except self.sdk.ContractViolation as refusal:
            if refusal.code != "EXECUTION_REPLAY_CONFLICT":
                raise

    def _settled(self, binding, action):
        """What the Ledger recorded of this phase, or None. A connector can stop between the stored envelope and its
        report, so an envelope without an execution is reported here, as long as its permit stands."""
        detail = self._read(binding, action)
        if detail is not None:
            return detail
        record, permit = self._phase(binding, action)
        receipt = None if permit is None else self._envelope(binding, action, record["payload"])
        if receipt is None:
            return None
        try:
            self._report(record["intent"], permit, receipt)
        except self.sdk.ContractViolation:
            if self.engine.architect_permit(permit, ARCHITECT)["invalidated_reason"] is None:
                raise  # the permit stands, so a later report can still be taken
            return None
        return self._read(binding, action)

    def _envelope(self, binding, action, phase):
        """The receipt of the envelope that the recipient of this phase stored, or None."""
        row = self._row("SELECT recipient, carrier, receipt FROM delivery WHERE attempt = ? AND action = ?",
                        (binding["attempt_id"], action))
        if row is None:
            return None
        require(row["carrier"] == canonical(phase) and row["recipient"] == actor_id(phase["recipient"]),
                "COURA_DETAIL_MISMATCH")
        receipt = json.loads(row["receipt"])
        require(receipt["status"] == "STORED" and receipt["recipient_kind"] == "lineage"
                and receipt["recipient_id"] == row["recipient"] and receipt["attempt_id"], "NATIVE_DETAIL_RECEIPT_MISMATCH")
        return receipt

    def _read(self, binding, action):
        record, permit = self._phase(binding, action)
        if permit is None:
            return None
        try:
            detail = self.engine.architect_execution(permit, ARCHITECT)
        except self.sdk.ContractViolation as refusal:
            # An issued permit with no recorded execution keeps the branch waiting. Every other
            # refusal, an unknown permit and role and integrity failures included, reaches the
            # caller with the branch left open.
            if refusal.code != "EXECUTION_UNKNOWN":
                raise
            return None
        phase, intent = record["payload"], record["intent"]
        grant = self._tree(binding, record["chain"])
        require(phase["grant_chain"] == [item["id"] for item in record["chain"]]
                and intent["authority_grant_id"] == "g-" + digest([grant["id"], action]),
                "NATIVE_GRANT_CHAIN_MISMATCH")
        courier = self._envelope(binding, action, phase)
        require(courier is not None, "COURA_DETAIL_MISMATCH")
        event = detail["event"]
        execution = event["payload"]["receipt_seed"]
        native_permit = self.engine.architect_permit(permit, ARCHITECT)
        permit_body = native_permit["permit_body"]
        request_hash = self.sdk.submitted_request_hash(intent, record["evidence"])
        decision = self.engine.architect_decision(request_hash, ARCHITECT)
        require(decision["request_hash"] == request_hash and decision["permit_hash"] == permit
                and decision["disposition"] == "ALLOW" and permit_body["action_id"] == action
                and self.sdk.sha256_hex(permit_body) == permit
                and detail["request_hash"] == event["payload"]["execution_request_hash"]
                and permit_body["authority_grant_id"] == intent["authority_grant_id"]
                and permit_body["intent_id"] == intent["intent_id"] == execution["intent_id"]
                and intent["scope"] == {"from_slot": phase["sender"], "to_slot": phase["recipient"]}
                and intent["payload_hash"].lower() == digest(phase), "NATIVE_DETAIL_BINDING_MISMATCH")
        require(execution["permit_hash"] == permit and execution["outcome"] == "COMMITTED"
                and execution["downstream_receipt_hash"].lower() == digest(courier),
                "NATIVE_DETAIL_RECEIPT_MISMATCH")
        return {"payload": phase, "payload_sha256": digest(phase), "grant_chain": record["chain"], "transport": courier,
                "permit": native_permit, "receipt": detail["receipt"], "event": event}

    def _assignment_proof(self, binding, detail):
        if detail is None:
            return None
        binding_sha = digest(binding)
        receipt = detail["transport"]
        transport = {"id": digest(receipt), "status": "STORED", "binding_sha256": binding_sha,
                     "recipient": detail["payload"]["recipient"], "attempt_id": receipt["attempt_id"],
                     "receipt": receipt}
        signed = {"profile": PROFILE, "id": detail["receipt"]["receipt_hash"].lower(),
                  "status": "COMMITTED", "binding_sha256": binding_sha, "transport_id": transport["id"],
                  "capsule_sha256": detail["payload_sha256"], "receipt": detail["receipt"],
                  "ledger_event_hash": detail["event"]["event_hash"]}
        return transport, signed

    def prove(self, binding):
        return self._assignment_proof(binding, self._transfer(binding, ASSIGN))

    def reconcile(self, binding):
        return self._assignment_proof(binding, self._settled(binding, ASSIGN))

    def return_result(self, binding, actor, body):
        self._transfer(binding, RETURN, actor, body)
        return self.resolve_return(binding)

    def resolve_return(self, binding):
        # The envelope is asked for before the Ledger. One that comes after that can still be recorded.
        untaken = self._row("""SELECT 1 FROM delivery WHERE attempt = ? AND action = ?
            AND attempt NOT IN (SELECT attempt FROM taken_return)""", (binding["attempt_id"], RETURN))
        result = self._settled(binding, RETURN)
        if result is None:
            # Its bytes are at the address all the same, and the work may be done. The issuer has to hand them in first.
            require(untaken is None, "RETURN_UNRECORDED")
            return None
        assignment = self._read(binding, ASSIGN)
        payload = result["payload"]
        body = base64.b64decode(payload["body_b64"], validate=True)
        require(assignment is not None and payload["assignment_sha256"] == assignment["payload_sha256"]
                and payload["dispatch_transition_id"] == assignment["receipt"]["receipt_hash"].lower()
                and payload["sender"] == assignment["payload"]["recipient"]
                and payload["recipient"] == assignment["payload"]["sender"]
                and result["transport"]["attempt_id"] != assignment["transport"]["attempt_id"]
                and payload["body_sha256"] == sha(body), "RETURN_DETAIL_BINDING_MISMATCH")
        return {"profile": PROFILE, "binding_sha256": digest(binding),
                "dispatch_transition_id": payload["dispatch_transition_id"], "body_sha256": payload["body_sha256"],
                "assignment_sha256": payload["assignment_sha256"], "detail": result}

    def take_unrecorded_return(self, binding, actor, kept=None):
        """Give the issuer the bytes of a return that reached its address and that the Ledger records no more. Without `kept`
        this sets no mark. Once the issuer has stored them, it hands them in as `kept`, which marks the return as taken,
        and from then on it holds up no successor."""
        record, _ = self._phase(binding, RETURN)
        require(record is not None, "RETURN_NOT_DELIVERED")
        require(record["payload"]["recipient"] == actor, "DETAIL_RECIPIENT_MISMATCH")
        # The envelope is asked for before the Ledger. As long as there is none, this return can still be recorded.
        require(self._envelope(binding, RETURN, record["payload"]) is not None, "RETURN_NOT_DELIVERED")
        require(self._settled(binding, RETURN) is None, "RETURN_RECORDED")
        body = base64.b64decode(record["payload"]["body_b64"], validate=True)
        if kept is not None:
            require(type(kept) is bytes and kept == body, "RETURN_BODY_MISMATCH")
            self._write("INSERT OR IGNORE INTO taken_return VALUES (?)", (binding["attempt_id"],))
        return body

    def read(self, binding, action, actor):
        """Read one delivered phase as a participant authenticated by the connector owner."""
        require(action in (ASSIGN, RETURN), "PHASE_UNKNOWN")
        record, _ = self._phase(binding, action)
        require(record is not None and record["payload"]["recipient"] == actor, "DETAIL_RECIPIENT_MISMATCH")
        return self._read(binding, action)
