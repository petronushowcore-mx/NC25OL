"""Task-scoped delegation, execution evidence, and result acceptance."""

import base64
import hashlib
import json
import re
import sqlite3
from contextlib import contextmanager
from copy import deepcopy
from functools import wraps


ATTEMPT_TABLE = """
CREATE TABLE IF NOT EXISTS {table} (
    id TEXT PRIMARY KEY, step TEXT NOT NULL REFERENCES step(id),
    ordinal INTEGER NOT NULL CHECK (ordinal > 0),
    grant TEXT NOT NULL, binding TEXT NOT NULL, transport TEXT, ledger TEXT,
    UNIQUE(step, ordinal), CHECK ((transport IS NULL) = (ledger IS NULL))
);
"""

SCHEMA = """
CREATE TABLE IF NOT EXISTS step (
    id TEXT PRIMARY KEY, parent TEXT REFERENCES step(id), grant TEXT NOT NULL
);
DROP INDEX IF EXISTS one_root;
""" + ATTEMPT_TABLE.format(table="attempt") + """
CREATE TABLE IF NOT EXISTS attempt_grants (
    attempt TEXT PRIMARY KEY REFERENCES attempt(id), snapshots TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS activation (
    attempt TEXT PRIMARY KEY REFERENCES attempt(id),
    delivery_started INTEGER NOT NULL DEFAULT 0 CHECK (delivery_started IN (0, 1)),
    readiness TEXT, readiness_id TEXT, enabled_id TEXT,
    CHECK ((readiness IS NULL) = (readiness_id IS NULL)),
    CHECK (enabled_id IS NULL OR readiness_id IS NOT NULL)
);
CREATE TABLE IF NOT EXISTS artifact (
    id TEXT PRIMARY KEY, attempt TEXT NOT NULL UNIQUE REFERENCES attempt(id),
    manifest TEXT NOT NULL, body BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS acceptance (
    step TEXT PRIMARY KEY REFERENCES step(id),
    artifact TEXT NOT NULL UNIQUE REFERENCES artifact(id),
    id TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS return_proof (
    id TEXT PRIMARY KEY, attempt TEXT NOT NULL UNIQUE REFERENCES attempt(id), proof TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS criterion_verdict (
    artifact TEXT PRIMARY KEY REFERENCES artifact(id),
    criterion TEXT NOT NULL, passed INTEGER NOT NULL CHECK (passed IN (0, 1))
);
CREATE TABLE IF NOT EXISTS event (
    seq INTEGER PRIMARY KEY, step TEXT NOT NULL REFERENCES step(id),
    kind TEXT NOT NULL, ref TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS withdrawn_activation ON event(ref) WHERE kind = 'activation_withdrawn';
-- Older writers that do not know the withdrawal event must also fail closed.
CREATE TRIGGER IF NOT EXISTS withdrawn_stays_inactive BEFORE UPDATE OF delivery_started, readiness, enabled_id ON activation
WHEN EXISTS (SELECT 1 FROM event WHERE kind = 'activation_withdrawn' AND ref = NEW.attempt)
BEGIN
    SELECT RAISE(ABORT, 'ACTIVATION_WITHDRAWN');
END;
CREATE INDEX IF NOT EXISTS events_by_step ON event(step, seq);
"""


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(value):
    return sha256(canonical(value).encode("utf-8"))


class Rejected(Exception):
    """A refused or unresolved operation with a specific reason code."""


def _reads(method):
    """A call that reads outside a transaction. A store that stays locked, is damaged or lies on a failing disk is
    refused by name, as `_write` refuses it."""
    @wraps(method)
    def read(self, *args, **options):
        try:
            return method(self, *args, **options)
        except sqlite3.DatabaseError as error:
            raise Rejected("STORE_UNAVAILABLE") from error
    return read


MAX_DEPTH = 1000


def _is_text(value):
    """Whether a value is text that names something and that the store can keep."""
    try:
        return isinstance(value, str) and bool(value.strip()) and bool(value.encode("utf-8"))
    except UnicodeEncodeError:
        return False


def _kept(value):
    """A list with the store's own copy of a value, or None when the value has no JSON form that the store can keep and
    that reads back as the same form. Who gave the value may change it while the store is waited for."""
    try:
        text = canonical([value])  # One level deeper, as the fingerprints of the store wrap it.
        copy = json.loads(text)
        json.dumps(copy, allow_nan=False)  # The canonical form writes NaN and the infinities.
        return copy if text.encode("utf-8") and canonical(copy) == text else None
    except (TypeError, ValueError, RuntimeError):  # A mapping that changes while it is read, or one too deep.
        return None


class Lineage:
    def __init__(self, path, *, criteria=None, task_id="root"):
        if not isinstance(task_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", task_id):
            raise Rejected("TASK_ID_INVALID")
        self.task_id = task_id
        self.criteria = dict(criteria or {})
        self.db = None
        try:
            # Another process may hold the store while it judges a result, so the wait is that of the
            # Ledger's own stores and not the driver's five seconds.
            self.db = sqlite3.connect(path, timeout=30)
            self.db.row_factory = sqlite3.Row
            self.db.execute("PRAGMA foreign_keys = ON")
            if self._legacy_attempt_table():
                self._migrate_attempts()
            self.db.executescript(SCHEMA)
        except Exception as error:
            if self.db is not None:
                self.db.close()
            if isinstance(error, sqlite3.DatabaseError):
                raise Rejected("STORE_UNAVAILABLE") from error
            raise

    def _legacy_attempt_table(self):
        names = {row["name"] for row in self.db.execute("PRAGMA table_info(attempt)")}
        return bool(names) and "ordinal" not in names

    def _migrate_attempts(self):
        # Preserve referenced attempt IDs and verify their foreign keys before committing the rebuild.
        self.db.execute("PRAGMA foreign_keys = OFF")
        try:
            with self._write():
                if not self._legacy_attempt_table():
                    return
                self.db.execute(ATTEMPT_TABLE.format(table="attempt_next"))
                self.db.execute("""INSERT INTO attempt_next
                    SELECT attempt.id, attempt.step, 1, step.grant, binding, transport, ledger
                    FROM attempt JOIN step ON step.id = attempt.step""")
                counts = self.db.execute("SELECT (SELECT count(*) FROM attempt), (SELECT count(*) FROM attempt_next)").fetchone()
                if counts[0] != counts[1]:
                    raise Rejected("ATTEMPT_MIGRATION_FOREIGN_KEY")
                self.db.execute("DROP TABLE attempt")
                self.db.execute("ALTER TABLE attempt_next RENAME TO attempt")
                if self.db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                    raise Rejected("ATTEMPT_MIGRATION_FOREIGN_KEY")
        finally:
            self.db.execute("PRAGMA foreign_keys = ON")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    @contextmanager
    def _write(self, code="STORE_UNAVAILABLE"):
        """One transaction. A store that stays locked, is damaged or lies on a failing disk is refused with `code`."""
        try:
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                yield
        except sqlite3.DatabaseError as error:
            raise Rejected(code) from error

    def _find(self, table, key):
        """One row by its id, or None. What is no text that the store can keep names no row."""
        if not _is_text(key):
            return None
        return self.db.execute(f"SELECT * FROM {table} WHERE id = ?", (key,)).fetchone()

    def _step(self, step_id):
        if not _is_text(step_id) or (step_id != self.task_id and not step_id.startswith(self.task_id + "/")):
            raise Rejected("STEP_OUTSIDE_TASK")
        row = self.db.execute("SELECT * FROM step WHERE id = ?", (step_id,)).fetchone()
        if row is None:
            raise Rejected("STEP_UNKNOWN")
        # Every walk up the tree follows this column, so a row that names another parent, or itself, ends here.
        if row["parent"] != (None if step_id == self.task_id else step_id.rpartition("/")[0]):
            raise Rejected("STEP_PARENT_MISMATCH")
        return row, json.loads(row["grant"])

    def _event(self, step_id, kind, ref):
        self.db.execute("INSERT INTO event(step, kind, ref) VALUES (?, ?, ?)", (step_id, kind, ref))

    def _acceptance(self, step_id):
        return self.db.execute("SELECT * FROM acceptance WHERE step = ?", (step_id,)).fetchone()

    @staticmethod
    def _check_names(names):
        # A text is not a list of names, though it can be read letter by letter.
        if not isinstance(names, (list, tuple)) or any(
            not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", name) for name in names
        ):
            raise Rejected("STEP_NAME_INVALID")
        if len(set(names)) != len(names):
            raise Rejected("CHILD_DECLARED_TWICE")

    def _assign(self, root_id, step_id, parent, parent_grant, issuer, actor,
                action, expected, children, depth):
        self._check_names(children)
        if not _is_text(actor):
            raise Rejected("EXECUTOR_INVALID")
        if not _is_text(action):
            raise Rejected("ACTION_INVALID")
        if type(depth) is not int or not 0 <= depth <= MAX_DEPTH or (children and depth == 0):
            raise Rejected("DELEGATION_DEPTH")
        grant = {
            "root_id": root_id, "step_id": step_id, "parent_grant_id": parent_grant,
            "issuer": issuer, "actor": actor, "action": action,
            "required_children": sorted(children), "depth": depth,
        }
        if isinstance(expected, dict):
            if set(expected) != {"id", "version"} or any(
                not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", value)
                for value in expected.values()
            ):
                raise Rejected("CRITERION_REFERENCE_INVALID")
            grant["criterion"] = dict(expected)
        elif isinstance(expected, bytes):
            grant["criterion_sha256"] = sha256(expected)
        else:
            raise Rejected("CRITERION_REFERENCE_INVALID")
        grant["id"] = fingerprint(grant)
        self.db.execute("INSERT INTO step VALUES (?, ?, ?)", (step_id, parent, canonical(grant)))
        self._event(step_id, "assigned", grant["id"])
        return step_id

    def root(self, actor, action, expected, children, depth):
        with self._write():
            if self.db.execute("SELECT 1 FROM step WHERE id = ?", (self.task_id,)).fetchone():
                raise Rejected("STEP_ALREADY_ASSIGNED")
            return self._assign(self.task_id, self.task_id, None, None, actor, actor,
                                action, expected, children, depth)

    def delegate(self, parent, issuer, name, actor, action, expected, children=(), depth=0):
        self._check_names((name,))
        with self._write():
            _, grant = self._step(parent)
            if issuer != grant["actor"]:
                raise Rejected("DELEGATOR_MISMATCH")
            if self._acceptance(parent) is not None:
                raise Rejected("PARENT_CLOSED")
            if type(depth) is not int or depth >= grant["depth"]:
                raise Rejected("DELEGATION_DEPTH")
            if name not in grant["required_children"]:
                raise Rejected("DELEGATION_SCOPE")
            step_id = f"{parent}/{name}"
            if self.db.execute("SELECT 1 FROM step WHERE id = ?", (step_id,)).fetchone():
                raise Rejected("STEP_ALREADY_ASSIGNED")
            return self._assign(grant["root_id"], step_id, parent, grant["id"], issuer,
                                actor, action, expected, children, depth)

    @staticmethod
    def _check_proof(binding, transport, ledger):
        digest = fingerprint(binding)
        if (not isinstance(transport, dict) or transport.get("status") != "STORED"
                or transport.get("binding_sha256") != digest
                or not _is_text(transport.get("id"))):
            raise Rejected("TRANSPORT_UNVERIFIED")
        if (not isinstance(ledger, dict) or ledger.get("status") != "COMMITTED"
                or ledger.get("binding_sha256") != digest
                or ledger.get("transport_id") != transport["id"] or not _is_text(ledger.get("id"))):
            raise Rejected("LEDGER_TRANSITION_UNVERIFIED")

    def _latest_attempt(self, step_id):
        return self.db.execute(
            "SELECT * FROM attempt WHERE step = ? ORDER BY ordinal DESC LIMIT 1", (step_id,)
        ).fetchone()

    @staticmethod
    def _binding(grant, ordinal):
        binding = {
            "root_id": grant["root_id"], "step_id": grant["step_id"],
            "grant_id": grant["id"], "actor": grant["actor"],
            "attempt_id": fingerprint(["dispatch", grant["id"], ordinal]),
        }
        if "activation" in grant:
            binding["activation"] = grant["activation"]
        return binding

    @staticmethod
    def _check_prover(prove):
        # Asked before the attempt is handed over, which happens once.
        if not callable(prove):
            raise Rejected("PROVER_INVALID")

    def _reserve(self, grant, ordinal):
        binding = self._binding(grant, ordinal)
        attempt = binding["attempt_id"]
        self.db.execute(
            "INSERT INTO attempt(id, step, ordinal, grant, binding) VALUES (?, ?, ?, ?, ?)",
            (attempt, grant["step_id"], ordinal, canonical(grant), canonical(binding)),
        )
        self.db.execute("INSERT INTO attempt_grants VALUES (?, ?)",
                        (attempt, canonical(self._grant_chain(grant))))
        self._event(grant["step_id"], "dispatch_intent_recorded", attempt)
        return self._latest_attempt(grant["step_id"])

    def _grant_chain(self, grant):
        grants = [grant]
        step, _ = self._step(grant["step_id"])
        while step["parent"] is not None:
            step, parent = self._step(step["parent"])
            grants.append(parent)
        grants.reverse()
        self._verify_grant_chain(grants, grant)
        return grants

    @staticmethod
    def _verify_grant_chain(grants, leaf):
        if not isinstance(grants, list) or not grants or grants[-1] != leaf:
            raise Rejected("GRANT_SNAPSHOT_MISMATCH")
        root_id = leaf["root_id"]
        parent = None
        try:
            for grant in grants:
                if (grant["root_id"] != root_id or grant["depth"] < 0
                        or fingerprint({key: value for key, value in grant.items() if key != "id"}) != grant["id"]):
                    raise Rejected("GRANT_SNAPSHOT_MISMATCH")
                if parent is None:
                    if grant["step_id"] != root_id or grant["parent_grant_id"] is not None:
                        raise Rejected("GRANT_SNAPSHOT_MISMATCH")
                else:
                    path, _, name = grant["step_id"].rpartition("/")
                    if (path != parent["step_id"] or name not in parent["required_children"]
                            or grant["parent_grant_id"] != parent["id"] or grant["issuer"] != parent["actor"]
                            or grant["depth"] >= parent["depth"]):
                        raise Rejected("GRANT_SNAPSHOT_MISMATCH")
                parent = grant
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            raise Rejected("GRANT_SNAPSHOT_MISMATCH") from error

    @_reads
    def dispatch_grants(self, attempt_id):
        """Return the verified historical grant snapshots, root first, for this attempt."""
        attempt = self._find("attempt", attempt_id)
        if attempt is None:
            raise Rejected("ATTEMPT_UNKNOWN")
        _, grant = self._checked_attempt_binding(attempt)
        row = self.db.execute("SELECT snapshots FROM attempt_grants WHERE attempt = ?", (attempt_id,)).fetchone()
        if row is None:
            return self._grant_chain(grant)
        try:
            grants = json.loads(row["snapshots"])
        except ValueError as error:
            raise Rejected("GRANT_SNAPSHOT_MISMATCH") from error
        self._verify_grant_chain(grants, grant)
        return grants

    @_reads
    def transport_authority(self, binding, action):
        """Read the status of an exact reserved assignment or executable return."""
        if action not in ("TASK_DELEGATE", "RESULT_RETURN"):
            raise Rejected("TRANSPORT_ACTION_UNKNOWN")
        attempt = self._find("attempt", binding.get("attempt_id") if isinstance(binding, dict) else None)
        if attempt is None:
            raise Rejected("ATTEMPT_UNKNOWN")
        expected, grant = self._checked_attempt_binding(attempt)
        if expected != binding:
            raise Rejected("ATTEMPT_BINDING_MISMATCH")
        step_id = binding["step_id"]
        closed = self._acceptance(step_id) is not None
        row = self._latest_attempt(step_id) if action == "TASK_DELEGATE" else self._active_attempt(step_id)
        current = row is not None and row["id"] == attempt["id"]
        if "activation" in binding and current:
            if self._activation_state(attempt["id"])["withdrawn"]:
                return {"closed": closed, "current": False}
            if not closed and action == "TASK_DELEGATE":
                self._require_open_activation(binding, grant)
        return {"closed": closed, "current": current}

    def dispatch(self, step_id, issuer, prove):
        with self._write():
            _, grant = self._step(step_id)
            if issuer != grant["issuer"]:
                raise Rejected("ISSUER_MISMATCH")
            row = self._latest_attempt(step_id)
            reserved = row is None
            if reserved:
                self._check_prover(prove)
                row = self._reserve(grant, 1)
            else:
                # While a choice is pending, the plain attempt before it can still be dispatched here.
                row = self._active_attempt(step_id)
                if row is None or "activation" in json.loads(row["grant"]):
                    raise Rejected("ACTIVATION_DELIVERY_REQUIRED")
        return self._confirm_dispatch(row, prove, reserved)

    def retry(self, step_id, issuer, prove, *, after_attempt, actor=None):
        """Authorise a successor to a specific attempt with a recorded criterion rejection."""
        with self._write():
            _, step_grant = self._step(step_id)
            if issuer != step_grant["issuer"]:
                raise Rejected("ISSUER_MISMATCH")
            if self._acceptance(step_id) is not None:
                raise Rejected("STEP_CLOSED")
            prior = self._find("attempt", after_attempt)
            if prior is None or prior["step"] != step_id or not self._criterion_rejected(after_attempt):
                raise Rejected("RETRY_REJECTION_REQUIRED")
            _, _, _, grant = self._attempt(after_attempt)
            target = grant["actor"] if actor is None else actor
            if not _is_text(target):
                raise Rejected("EXECUTOR_INVALID")
            row = self._latest_attempt(step_id)
            if "activation" in json.loads(row["grant"]):
                raise Rejected("ACTIVATION_SELECTION_REQUIRED")
            reserved = row["id"] == after_attempt
            if reserved:
                self._check_prover(prove)
                if target != grant["actor"]:
                    if grant["required_children"]:
                        raise Rejected("DELEGATION_TRANSFER_REQUIRED")
                    grant = {**grant, "actor": target, "previous_grant_id": grant["id"]}
                    grant.pop("id")
                    grant["id"] = fingerprint(grant)
                row = self._reserve(grant, prior["ordinal"] + 1)
            elif row["ordinal"] != prior["ordinal"] + 1 or json.loads(row["grant"])["actor"] != target:
                raise Rejected("RETRY_TARGET_MISMATCH")
        return self._confirm_dispatch(row, prove, reserved)

    @_reads
    def _confirm_dispatch(self, row, prove, reserved):
        binding, _ = self._checked_attempt_binding(row)
        if row["transport"] is not None:
            self._attempt(row["id"])
            return row["id"]
        # A committed intent chooses one caller for the external effect. Every other caller only reads evidence.
        resolve = prove if reserved else getattr(prove, "reconcile", None)
        if resolve is None:
            raise Rejected("DISPATCH_OUTCOME_UNKNOWN")
        try:
            proof = resolve(deepcopy(binding))
        except Exception as error:
            raise Rejected("DISPATCH_OUTCOME_UNKNOWN") from error
        if proof is None:
            raise Rejected("DISPATCH_OUTCOME_UNKNOWN")
        kept = _kept(proof)
        if kept is None or not isinstance(kept[0], list) or len(kept[0]) != 2:
            raise Rejected("DISPATCH_PROOF_FORMAT")
        transport, ledger = kept[0]
        self._check_proof(binding, transport, ledger)
        # The delivery is made by now. When its record cannot be written, the caller learns that the outcome is
        # open here, and a later call reads the evidence.
        with self._write("DISPATCH_OUTCOME_UNKNOWN"):
            latest = self._find("attempt", row["id"])
            if latest is None or self._checked_attempt_binding(latest)[0] != binding:
                raise Rejected("ATTEMPT_BINDING_MISMATCH")
            # The issuer may have withdrawn the choice while the prover was outside the transaction.
            self._require_not_withdrawn(row["id"])
            changed = self.db.execute(
                "UPDATE attempt SET transport = ?, ledger = ? WHERE id = ? AND transport IS NULL",
                (canonical(transport), canonical(ledger), row["id"]),
            ).rowcount
            if changed:
                self._event(row["step"], "transport_stored", transport["id"])
                self._event(row["step"], "ledger_committed", ledger["id"])
            else:
                _, saved_transport, saved_ledger, _ = self._attempt(row["id"])
                if canonical([saved_transport, saved_ledger]) != canonical([transport, ledger]):
                    raise Rejected("DISPATCH_PROOF_CONFLICT")
        return row["id"]

    def _checked_attempt_binding(self, row):
        _, initial_grant = self._step(row["step"])
        grant, binding = (json.loads(row[key]) for key in ("grant", "binding"))
        immutable = initial_grant.keys() - {"id", "actor"}
        if (binding != self._binding(grant, row["ordinal"]) or binding["attempt_id"] != row["id"]
                or grant["id"] != fingerprint({key: value for key, value in grant.items() if key != "id"})
                or any(grant.get(key) != initial_grant[key] for key in immutable)):
            raise Rejected("ATTEMPT_BINDING_MISMATCH")
        return binding, grant

    def _attempt(self, attempt_id):
        row = self._find("attempt", attempt_id)
        if row is None:
            raise Rejected("ATTEMPT_UNKNOWN")
        binding, grant = self._checked_attempt_binding(row)
        if row["transport"] is None:
            raise Rejected("DISPATCH_OUTCOME_UNKNOWN")
        transport, ledger = (json.loads(row[key]) for key in ("transport", "ledger"))
        self._check_proof(binding, transport, ledger)
        return binding, transport, ledger, grant

    def _criterion_rejected(self, attempt_id):
        row = self.db.execute("""SELECT artifact.*, criterion_verdict.criterion, criterion_verdict.passed
            FROM artifact JOIN criterion_verdict ON criterion_verdict.artifact = artifact.id
            WHERE artifact.attempt = ?""", (attempt_id,)).fetchone()
        if row is None or row["passed"]:
            return False
        binding, transport, ledger, grant = self._attempt(attempt_id)
        self._checked_artifact(row, binding, transport, ledger)
        criterion = grant.get("criterion", {"id": "expected-sha256", "version": "1"})
        if row["criterion"] != canonical(criterion):
            raise Rejected("CRITERION_VERDICT_MISMATCH")
        return True

    def _active_attempt(self, step_id):
        return self.db.execute("""SELECT a.* FROM attempt AS a
            LEFT JOIN activation AS e ON a.id = e.attempt
            WHERE a.step = ? AND (json_type(a.grant, '$.activation') IS NULL OR e.enabled_id IS NOT NULL)
            ORDER BY a.ordinal DESC LIMIT 1""", (step_id,)).fetchone()

    def _require_active(self, binding):
        if "activation" in binding and self._activation_state(binding["attempt_id"])["enabled_id"] is None:
            raise Rejected("ACTIVATION_NOT_ENABLED")
        latest = self._active_attempt(binding["step_id"])
        if latest is None or latest["id"] != binding["attempt_id"]:
            raise Rejected("ATTEMPT_SUPERSEDED")

    def _withdrawn(self, attempt_id):
        return self.db.execute("SELECT 1 FROM event WHERE kind = 'activation_withdrawn' AND ref = ?",
                               (attempt_id,)).fetchone() is not None

    def _require_not_withdrawn(self, attempt_id):
        if self._withdrawn(attempt_id):
            raise Rejected("ACTIVATION_WITHDRAWN")

    def withdraw_activation(self, attempt_id, issuer):
        """Withdraw this choice until the grant to start is recorded. Replaying a withdrawal changes nothing."""
        with self._write():
            row, state, binding, grant = self._activation_rows(attempt_id)
            if issuer != grant["issuer"]:
                raise Rejected("ISSUER_MISMATCH")
            if self._withdrawn(attempt_id):
                return attempt_id
            if state["enabled_id"] is not None:
                raise Rejected("ACTIVATION_ALREADY_ENABLED")
            if self._acceptance(row["step"]) is not None:
                raise Rejected("STEP_CLOSED")
            # A change of parent can keep a choice from ever being enabled. It must not prevent the withdrawal.
            self._event(binding["step_id"], "activation_withdrawn", attempt_id)
            return attempt_id

    def select_activation(self, step_id, issuer, *, actor=None, model=None, model_version=None, after_attempt=None):
        """Record a choice. The preceding attempt can still report until its successor is enabled."""
        if (model is None) != (model_version is None) or (
            model is not None and not (_is_text(model) and _is_text(model_version))
        ):
            raise Rejected("ACTIVATION_MODEL_INVALID")
        with self._write():
            step, initial = self._step(step_id)
            if issuer != initial["issuer"]:
                raise Rejected("ISSUER_MISMATCH")
            latest = self._latest_attempt(step_id)
            replaced = None
            if latest is not None:
                saved, _ = self._checked_attempt_binding(latest)
                choice = saved.get("activation", {})
                if self._withdrawn(latest["id"]):
                    if after_attempt != latest["id"]:
                        raise Rejected("ACTIVATION_WITHDRAWN")
                    replaced = latest["id"]
                elif choice and choice.get("replaces_withdrawn", choice["previous_attempt"]) == after_attempt:
                    target = initial["actor"] if after_attempt is None else self._attempt_actor(after_attempt)
                    requested_actor = target if actor is None else actor
                    if (requested_actor, model, model_version) != (saved["actor"], choice["model"], choice["model_version"]):
                        raise Rejected("ACTIVATION_CHOICE_CONFLICT")
                    self._activation_state(saved["attempt_id"])
                    return saved["attempt_id"]
            if self._acceptance(step_id) is not None:
                raise Rejected("STEP_CLOSED")
            if after_attempt != (None if latest is None else latest["id"]):
                raise Rejected("ACTIVATION_PREDECESSOR_MISMATCH")
            # A withdrawn choice used an ordinal, but never became the active predecessor.
            # Its grant may never have reached the Ledger.
            predecessor = self._active_attempt(step_id) if replaced else latest
            if predecessor is None:
                previous_grant, previous_model, anchor = initial, (None, None), initial["id"]
            else:
                previous_binding, previous_grant = self._checked_attempt_binding(predecessor)
                previous_choice = previous_binding.get("activation")
                if previous_choice and self._activation_state(predecessor["id"])["enabled_id"] is None:
                    raise Rejected("ACTIVATION_PREDECESSOR_PENDING")
                previous_model = (None, None) if not previous_choice else (previous_choice["model"], previous_choice["model_version"])
                anchor = previous_grant["id"] if predecessor["ledger"] is None else self._attempt(predecessor["id"])[2]["id"]
            default_actor = saved["actor"] if replaced else previous_grant["actor"]
            target = default_actor if actor is None else actor
            if not _is_text(target):
                raise Rejected("EXECUTOR_INVALID")
            # Returning to the preceding executor after a withdrawal still makes a distinct selection.
            if not replaced and predecessor is not None and (
                target, (model, model_version)
            ) == (previous_grant["actor"], previous_model):
                raise Rejected("ACTIVATION_TARGET_UNCHANGED")
            if target != previous_grant["actor"] and initial["required_children"]:
                raise Rejected("DELEGATION_TRANSFER_REQUIRED")
            parent = self._parent_enablement(step["parent"], issuer)
            selection = {
                "anchor": anchor, "previous_attempt": None if predecessor is None else predecessor["id"],
                "parent_attempt": None if parent is None else parent["binding"]["attempt_id"],
                "parent_enablement": None if parent is None else parent["enabled_id"],
                "model": model, "model_version": model_version,
            }
            if replaced:
                selection["replaces_withdrawn"] = replaced
            grant = {**initial, "actor": target, "activation": selection}
            grant.pop("id")
            if predecessor is not None:
                grant["previous_grant_id"] = previous_grant["id"]
            grant["id"] = fingerprint(grant)
            row = self._reserve(grant, 1 if latest is None else latest["ordinal"] + 1)
            self.db.execute("INSERT INTO activation(attempt) VALUES (?)", (row["id"],))
            self._event(step_id, "activation_selected", row["id"])
            return row["id"]

    def _attempt_actor(self, attempt_id):
        row = self._find("attempt", attempt_id)
        if row is None:
            raise Rejected("ATTEMPT_UNKNOWN")
        return self._checked_attempt_binding(row)[0]["actor"]

    def _parent_enablement(self, parent_id, issuer):
        if parent_id is None:
            return None
        row = self._active_attempt(parent_id)
        if row is None or "activation" not in json.loads(row["grant"]) or self._acceptance(parent_id) is not None:
            raise Rejected("ACTIVATION_PARENT_NOT_ENABLED")
        parent = self._activation_state(row["id"])
        if parent["binding"]["actor"] != issuer or parent["enabled_id"] is None:
            raise Rejected("ACTIVATION_PARENT_NOT_ENABLED")
        return parent

    def deliver_activation(self, attempt_id, prove):
        """Deliver authorisation to prepare. Retry observes the original assignment via reconcile."""
        with self._write():
            row, _, binding, grant = self._activation_rows(attempt_id)
            reserved = False
            if row["transport"] is None:
                self._require_open_activation(binding, grant)
                reserved = self.db.execute("""UPDATE activation SET delivery_started = 1
                    WHERE attempt = ? AND delivery_started = 0""", (attempt_id,)).rowcount
                if reserved:
                    self._check_prover(prove)
            else:
                self._require_not_withdrawn(attempt_id)
        return self._confirm_dispatch(row, prove, reserved)

    def _activation_rows(self, attempt_id):
        row = self._find("attempt", attempt_id)
        activation = None if row is None else self.db.execute(
            "SELECT * FROM activation WHERE attempt = ?", (attempt_id,)).fetchone()
        if activation is None:
            raise Rejected("ACTIVATION_UNKNOWN")
        binding, grant = self._checked_attempt_binding(row)
        if "activation" not in binding:
            raise Rejected("ACTIVATION_BINDING_MISMATCH")
        return row, activation, binding, grant

    def _require_open_activation(self, binding, grant):
        self._require_not_withdrawn(binding["attempt_id"])
        step, _ = self._step(binding["step_id"])
        if self._acceptance(binding["step_id"]) is not None:
            raise Rejected("STEP_CLOSED")
        choice = binding["activation"]
        parent = self._parent_enablement(step["parent"], grant["issuer"])
        if (choice["parent_attempt"], choice["parent_enablement"]) != (
            (None, None) if parent is None else (parent["binding"]["attempt_id"], parent["enabled_id"])
        ):
            raise Rejected("ACTIVATION_PARENT_CHANGED")

    @staticmethod
    def _check_readiness(binding, proof):
        choice = binding["activation"]
        if (not isinstance(proof, dict) or not isinstance(proof.get("id"), str) or not proof["id"].strip()
                or proof.get("status") != "READY" or proof.get("binding_sha256") != fingerprint(binding)
                or proof.get("actor") != binding["actor"] or "model" not in proof or "model_version" not in proof
                or (proof["model"], proof["model_version"]) != (choice["model"], choice["model_version"])):
            raise Rejected("READINESS_BINDING_MISMATCH")
        return fingerprint(proof)

    @staticmethod
    def _enablement_id(binding, readiness_id, transport, ledger):
        return fingerprint(["enablement", binding, readiness_id, transport["id"], ledger["id"]])

    def _activation_state(self, attempt_id):
        row, state, binding, grant = self._activation_rows(attempt_id)
        proof, transport, ledger = None, None, None
        if row["transport"] is not None:
            _, transport, ledger, _ = self._attempt(attempt_id)
        if state["readiness"] is not None:
            try:
                proof = json.loads(state["readiness"])
            except ValueError as error:
                raise Rejected("READINESS_BINDING_MISMATCH") from error
            if ledger is None or self._check_readiness(binding, proof) != state["readiness_id"]:
                raise Rejected("READINESS_BINDING_MISMATCH")
        enabled = state["enabled_id"]
        if enabled is not None and enabled != self._enablement_id(binding, state["readiness_id"], transport, ledger):
            raise Rejected("ENABLEMENT_BINDING_MISMATCH")
        return {"binding": binding, "grant": grant, "transport": transport, "ledger": ledger,
                "withdrawn": self._withdrawn(attempt_id),
                "readiness": proof, "readiness_id": state["readiness_id"], "enabled_id": enabled}

    @_reads
    def readiness_binding(self, attempt_id):
        """Return the exact data a trusted runner must verify for this delivered selection."""
        state = self._activation_state(attempt_id)
        if state["withdrawn"]:
            raise Rejected("ACTIVATION_WITHDRAWN")
        if state["ledger"] is None:
            raise Rejected("ACTIVATION_DELIVERY_UNCONFIRMED")
        return state["binding"]

    @_reads
    def confirm_readiness(self, attempt_id, resolve):
        """Read a verified runner response outside the transaction and store it once."""
        expected = self.readiness_binding(attempt_id)
        observed = self._activation_state(attempt_id)
        if observed["readiness_id"] is not None:
            self._require_not_withdrawn(attempt_id)
            return observed["readiness_id"]
        self._require_open_activation(expected, observed["grant"])
        try:
            proof = resolve(deepcopy(expected))
        except Exception as error:
            raise Rejected("READINESS_UNOBSERVED") from error
        if proof is None:
            raise Rejected("READINESS_UNOBSERVED")
        kept = _kept(proof)
        if kept is None:
            raise Rejected("READINESS_BINDING_MISMATCH")
        proof = kept[0]
        readiness_id = self._check_readiness(expected, proof)
        with self._write():
            observed = self._activation_state(attempt_id)
            if observed["withdrawn"]:
                raise Rejected("ACTIVATION_WITHDRAWN")
            if observed["readiness_id"] not in (None, readiness_id):
                raise Rejected("READINESS_BINDING_MISMATCH")
            if observed["readiness_id"] is None:
                self._require_open_activation(expected, observed["grant"])
                self.db.execute("UPDATE activation SET readiness = ?, readiness_id = ? WHERE attempt = ?",
                                (canonical(proof), readiness_id, attempt_id))
                self._event(expected["step_id"], "activation_ready", readiness_id)
            return readiness_id

    def enable_activation(self, attempt_id):
        """Record the single permission to start execution on the ready target."""
        with self._write():
            state = self._activation_state(attempt_id)
            if state["enabled_id"] is not None:
                return state["enabled_id"]
            binding = state["binding"]
            self._require_open_activation(binding, state["grant"])
            if state["readiness_id"] is None:
                raise Rejected("ACTIVATION_READINESS_REQUIRED")
            step_id = binding["step_id"]
            choice = binding["activation"]
            previous = choice["previous_attempt"]
            active = self._active_attempt(step_id)
            if previous != (None if active is None else active["id"]):
                raise Rejected("ACTIVATION_PREDECESSOR_MISMATCH")
            if previous is not None and not self._criterion_rejected(previous):
                raise Rejected("PREVIOUS_OUTCOME_UNRESOLVED")
            enabled = self._enablement_id(binding, state["readiness_id"], state["transport"], state["ledger"])
            self.db.execute("UPDATE activation SET enabled_id = ? WHERE attempt = ?", (enabled, attempt_id))
            self._event(step_id, "activation_enabled", enabled)
            return enabled

    @_reads
    def activation(self, attempt_id):
        """Read the selected attempt and its ordered chain of parent enablements."""
        selected = self._activation_state(attempt_id)
        node = selected
        path = [node]
        while True:  # every parent stands one step higher, so the walk ends at the root
            binding = node["binding"]
            choice = binding["activation"]
            step, _ = self._step(binding["step_id"])
            parent_id = choice["parent_attempt"]
            if parent_id is None:
                if step["parent"] is not None or choice["parent_enablement"] is not None:
                    raise Rejected("ACTIVATION_PARENT_MISMATCH")
                return {**selected, "path": list(reversed(path))}
            parent = self._activation_state(parent_id)
            if (parent["binding"]["step_id"] != step["parent"] or parent["binding"]["root_id"] != binding["root_id"]
                    or parent["enabled_id"] is None or parent["enabled_id"] != choice["parent_enablement"]
                    or parent["binding"]["actor"] != node["grant"]["issuer"]):
                raise Rejected("ACTIVATION_PARENT_MISMATCH")
            path.append(parent)
            node = parent

    def bind_return_reader(self, reader):
        """Install the operator's read-only, authenticated source of native returns."""
        if not callable(reader):
            raise TypeError("return reader must be callable")
        self._return_reader = reader

    @_reads
    def attempt_binding(self, attempt_id):
        """Return the verified binding of a delivered attempt in this task."""
        binding, _, _, _ = self._attempt(attempt_id)
        return binding

    @_reads
    def recover_return(self, attempt_id):
        """Recover the bytes of a committed return without starting an executor."""
        binding, _, dispatch, _ = self._attempt(attempt_id)
        if dispatch.get("profile") != "lineage.ledger.v1":
            raise Rejected("RETURN_PROFILE_REQUIRED")
        reader = getattr(self, "_return_reader", None)
        if reader is None:
            raise Rejected("RETURN_READER_REQUIRED")
        proof = reader(deepcopy(binding))
        if proof is None:
            return {"status": "UNKNOWN", "reason": "RESULT_UNOBSERVED"}
        try:
            body = base64.b64decode(proof["detail"]["payload"]["body_b64"], validate=True)
        except (KeyError, TypeError, ValueError) as error:
            raise Rejected("RETURN_PROOF_MISMATCH") from error
        artifact = self.save_result(attempt_id, binding["actor"], body, return_proof=proof)
        return {"status": "RESULT_STORED", "artifact_id": artifact}

    def _check_return(self, proof, body, transport, dispatch, binding):
        """Check evidence from the trusted native reader against its local assignment and return the copy that was checked."""
        kept = _kept(proof)
        if kept is None:
            raise Rejected("RETURN_PROOF_MISMATCH")
        proof = kept[0]
        if dispatch.get("profile") == "lineage.ledger.v1":
            reader = getattr(self, "_return_reader", None)
            if reader is None:
                raise Rejected("RETURN_READER_REQUIRED")
            if (not isinstance(proof, dict) or proof.get("profile") != dispatch["profile"]
                    or proof.get("body_sha256") != sha256(body)
                    or proof.get("binding_sha256") != fingerprint(binding)
                    or proof.get("dispatch_transition_id") != dispatch["id"]):
                raise Rejected("RETURN_PROOF_MISMATCH")
            observed = reader(deepcopy(binding))
            if observed is None:
                raise Rejected("RETURN_UNCONFIRMED")
            kept = _kept(observed)
            if kept is None or canonical(kept[0]) != canonical(proof):
                raise Rejected("RETURN_PROOF_MISMATCH")
            return proof
        try:
            doc, courier = proof["doc"], proof["transport_receipt"]
            permit, receipt = proof["ledger_permit"], proof["ledger_receipt"]
            seed = {key: value for key, value in receipt.items() if key != "receipt_hash"}
            courier_attempt = transport.get("attempt_id", transport.get("coura_attempt_id"))
            valid = (
                doc["kind"] == "result_record" and doc["schema"] == 1
                and doc["capsule"] == dispatch["capsule_sha256"]
                and doc["body"] == proof["body"] and doc["body"].encode("utf-8") == body
                and isinstance(doc["task_id"], str) and bool(doc["task_id"])
                and proof["payload_sha256"] == fingerprint(doc)
                and isinstance(proof["attempt_id"], str) and bool(proof["attempt_id"])
                and proof["attempt_id"] != courier_attempt
                and courier["attempt_id"] == proof["attempt_id"] and courier["status"] == "STORED"
                and permit["action_id"] == "RESULT_RETURN" and permit["state_anchor_hash"].lower() == dispatch["id"].lower()
                and fingerprint(permit) == proof["permit"].lower() == receipt["permit_hash"].lower()
                and receipt["outcome"] == "COMMITTED" and receipt["ledger_event_hash"] == proof["event_hash"]
                and fingerprint(seed) == receipt["receipt_hash"].lower() == proof["receipt_hash"].lower()
            )
        except (AttributeError, KeyError, TypeError) as error:
            raise Rejected("RETURN_PROOF_MISMATCH") from error
        if not valid:
            raise Rejected("RETURN_PROOF_MISMATCH")
        return proof

    def save_result(self, attempt_id, actor, body, *, return_proof=None):
        if not isinstance(body, bytes):
            raise Rejected("RESULT_BODY_INVALID")
        with self._write():
            binding, transport, ledger, _ = self._attempt(attempt_id)
            if actor != binding["actor"]:
                raise Rejected("EXECUTOR_MISMATCH")
            self._require_active(binding)
            manifest = {
                "binding": binding,
                "ledger_transition_id": ledger["id"],
                "body_sha256": sha256(body),
            }
            if return_proof is not None:
                return_proof = self._check_return(return_proof, body, transport, ledger, binding)
                proof_id = fingerprint([attempt_id, return_proof])
                manifest["return_proof_id"] = proof_id
            artifact_id = fingerprint(manifest)
            previous = self.db.execute("SELECT id, body FROM artifact WHERE attempt = ?", (attempt_id,)).fetchone()
            if previous is not None:
                if previous["id"] != artifact_id or previous["body"] != body:
                    raise Rejected("RESULT_ALREADY_RECORDED")
                return artifact_id
            if return_proof is not None:
                self.db.execute("INSERT INTO return_proof VALUES (?, ?, ?)",
                                (proof_id, attempt_id, canonical(return_proof)))
            elif "capsule_sha256" in ledger or ledger.get("profile") == "lineage.ledger.v1":
                raise Rejected("RETURN_PROOF_REQUIRED")
            self.db.execute("INSERT INTO artifact VALUES (?, ?, ?, ?)",
                            (artifact_id, attempt_id, canonical(manifest), body))
            self._event(binding["step_id"], "result_stored", artifact_id)
            return artifact_id

    def _checked_artifact(self, artifact, binding, transport, ledger):
        manifest = json.loads(artifact["manifest"])
        if (manifest["binding"] != binding or manifest["ledger_transition_id"] != ledger["id"]
                or fingerprint(manifest) != artifact["id"]):
            raise Rejected("RESULT_BINDING_MISMATCH")
        if sha256(artifact["body"]) != manifest["body_sha256"]:
            raise Rejected("RESULT_INTEGRITY_MISMATCH")
        row = self.db.execute("SELECT id, proof FROM return_proof WHERE attempt = ?",
                              (artifact["attempt"],)).fetchone()
        proof_id = manifest.get("return_proof_id")
        if row is None and proof_id is None:
            if ledger.get("profile") == "lineage.ledger.v1":
                raise Rejected("RETURN_PROOF_REQUIRED")
            return None
        if row is None or row["id"] != proof_id:
            raise Rejected("RETURN_PROOF_MISMATCH")
        try:
            proof = json.loads(row["proof"])
        except ValueError as error:
            raise Rejected("RETURN_PROOF_MISMATCH") from error
        if fingerprint([artifact["attempt"], proof]) != proof_id:
            raise Rejected("RETURN_PROOF_MISMATCH")
        self._check_return(proof, artifact["body"], transport, ledger, binding)
        return proof

    def _criterion(self, artifact, grant):
        criterion = grant.get("criterion", {"id": "expected-sha256", "version": "1"})
        definition = canonical(criterion)
        recorded = self.db.execute("SELECT * FROM criterion_verdict WHERE artifact = ?",
                                   (artifact["id"],)).fetchone()
        if recorded is not None:
            if recorded["criterion"] != definition:
                raise Rejected("CRITERION_VERDICT_MISMATCH")
            return bool(recorded["passed"])
        if "criterion_sha256" in grant:
            passed = sha256(artifact["body"]) == grant["criterion_sha256"]
        else:
            verify = self.criteria.get((criterion["id"], criterion["version"]))
            if verify is None:
                raise Rejected("CRITERION_UNAVAILABLE")
            try:
                passed = verify(artifact["body"])
            except Exception as error:
                raise Rejected("CRITERION_EVALUATION_FAILED") from error
            if type(passed) is not bool:
                raise Rejected("CRITERION_VERDICT_INVALID")
        self.db.execute("INSERT INTO criterion_verdict VALUES (?, ?, ?)",
                        (artifact["id"], definition, int(passed)))
        if not passed:
            self._event(grant["step_id"], "result_rejected", artifact["id"])
        return passed

    def accept(self, attempt_id, issuer, artifact_id=None):
        with self._write():
            binding, transport, ledger, grant = self._attempt(attempt_id)
            if issuer != grant["issuer"]:
                raise Rejected("ACCEPTOR_MISMATCH")
            artifact = self.db.execute("SELECT * FROM artifact WHERE attempt = ?", (attempt_id,)).fetchone()
            if artifact_id is not None and (artifact is None or artifact["id"] != artifact_id):
                raise Rejected("RESULT_OTHER_ATTEMPT")
            self._require_active(binding)
            if artifact is None:
                return {"status": "UNKNOWN", "reason": "RESULT_UNOBSERVED"}
            self._checked_artifact(artifact, binding, transport, ledger)
            step_id = binding["step_id"]
            previous = self._acceptance(step_id)
            if previous is not None:
                if previous["artifact"] != artifact["id"]:
                    raise Rejected("RESULT_OTHER_ATTEMPT")
                return {"status": "ALREADY_ACCEPTED", "id": previous["id"]}
            if self._criterion(artifact, grant):
                required = [f"{step_id}/{name}" for name in grant["required_children"]]
                accepted = [self._acceptance(child) for child in required]
                if any(row is None for row in accepted):
                    raise Rejected("REQUIRED_CHILD_PENDING")
                accepted_id = fingerprint([step_id, artifact["id"], [row["id"] for row in accepted]])
                self.db.execute("INSERT INTO acceptance VALUES (?, ?, ?)", (step_id, artifact["id"], accepted_id))
                self._event(step_id, "result_accepted", accepted_id)
                return {"status": "ACCEPTED", "id": accepted_id}
        raise Rejected("RESULT_CRITERION_MISMATCH")

    @_reads
    def branch(self, step_id):
        """Read a step with its grant, its attempts and its history, every transition in the order it was stored."""
        _, grant = self._step(step_id)
        rows = self.db.execute("SELECT seq, kind, ref FROM event WHERE step = ? ORDER BY seq", (step_id,))
        history = [dict(row) for row in rows]
        attempt = self._active_attempt(step_id)
        branch = {
            "id": step_id, "grant": grant, "waiting": self._acceptance(step_id) is None,
            "latest": history[-1], "history": history,
            "active_attempt": None if attempt is None else {
                "id": attempt["id"], "ordinal": attempt["ordinal"],
                "actor": json.loads(attempt["grant"])["actor"], "confirmed": attempt["transport"] is not None,
            },
        }
        candidate = self._latest_attempt(step_id)
        if candidate is not None and "activation" in json.loads(candidate["grant"]):
            activation = self._activation_state(candidate["id"])
            branch["activation_attempt"] = {
                "id": candidate["id"], "actor": activation["binding"]["actor"],
                "delivery_id": None if activation["transport"] is None else activation["transport"]["id"],
                "readiness_id": activation["readiness_id"], "enabled_id": activation["enabled_id"],
            }
            if activation["withdrawn"]:
                branch["activation_attempt"]["withdrawn"] = True
        return branch

    def follow(self, names):
        if not isinstance(names, (list, tuple)):
            raise Rejected("STEP_NAME_INVALID")
        step_id = self.task_id
        route = [self.branch(step_id)]
        for name in names:
            self._check_names((name,))
            step_id += f"/{name}"
            route.append(self.branch(step_id))
        return route

    @_reads
    def trace_result(self, artifact_id):
        """Read a result with its proofs and its verdict, and the steps above it from its own step to the root."""
        artifact = self._find("artifact", artifact_id)
        if artifact is None:
            raise Rejected("RESULT_UNKNOWN")
        binding, transport, ledger, _ = self._attempt(artifact["attempt"])
        return_proof = self._checked_artifact(artifact, binding, transport, ledger)
        verdict = self.db.execute("SELECT criterion, passed FROM criterion_verdict WHERE artifact = ?",
                                  (artifact_id,)).fetchone()
        route = []
        step_id = binding["step_id"]
        while step_id is not None:
            row, _ = self._step(step_id)
            route.append(self.branch(step_id))
            step_id = row["parent"]
        return {
            "path": route, "manifest": json.loads(artifact["manifest"]),
            "transport": transport, "ledger": ledger, "return_proof": return_proof,
            "criterion_verdict": None if verdict is None else {
                "criterion": json.loads(verdict["criterion"]), "passed": bool(verdict["passed"]),
            },
        }
