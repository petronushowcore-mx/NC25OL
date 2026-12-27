"""A simulated payment rail that decides each release for itself and keeps its own record.

The rail has its own SQLite store and its own append-only, hash-chained log, and its only view of the Ledger is a read
client bound to one architect-scoped credential. It takes no statement about authority from the executor.

The point of irrevocability is the decision after which a withdrawal no longer stops the release.
Mode A accepts on the call and reads nothing. Its acceptance is that point.
Mode A_FENCED reads the ledger head, the permit, the registry record and the head again inside its acceptance
transaction. That bracketed read is the point.
Mode B makes the same bracketed read, records STAGED and holds the amount. It releases only after it has itself read a
committed EXECUTION_RECORDED for the permit that names its staging receipt. That event is the point, and once it exists
the rail completes the release when it is asked to settle.
The declaration is compared in the bracketed read. A close after the staging does not stop the wire by itself, because
the Ledger still accepts the commit of a permit issued before the closing.
"""
from __future__ import annotations

from contextlib import closing, contextmanager
import io
import json
import re
import sqlite3

from nc25_universal_ledger import canonical_json, parse_utc, sha256_hex, utc_text

MODES = ("A", "A_FENCED", "B")
INSTRUCTION_TYPES = {"instruction_id": str, "account": str, "account_version": int, "amount_minor": int,
                     "currency": str, "beneficiary": str}
HASH = re.compile(r"[0-9A-F]{64}")
NOTHING_READ = {"event_count": None, "head_hash": None, "event_index": None, "event_hash": None,
                "invalidated_reason": None, "payload_hash": None}


class RailError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


@contextmanager
def database(path):
    with closing(sqlite3.connect(path, timeout=30)) as connection:
        with connection:
            yield connection


def chained(previous, at, fields):
    """The next entry of a hash-chained log after `previous`, which is None for the first entry."""
    entry = {"seq": previous["seq"] + 1 if previous else 0, "prev": previous["hash"] if previous else "0" * 64,
             "at": at, **fields}
    return {**entry, "hash": sha256_hex(entry)}


def is_text(value):
    """Whether this is a printable text, which every store and every reader of the example keeps as it is."""
    return type(value) is str and value != "" and value.isprintable()


def is_instruction(value):
    """Whether this is an object with exactly the fields of an instruction, each a printable text or a number that the
    account table can hold, and a positive amount."""
    return (type(value) is dict and set(value) == set(INSTRUCTION_TYPES)
            and all(is_text(value[key]) if kind is str else type(value[key]) is int and abs(value[key]) < 2**63
                    for key, kind in INSTRUCTION_TYPES.items()) and value["amount_minor"] > 0)


def is_permit_hash(value):
    """Whether this is a permit hash as the Ledger writes it. The Ledger reads one in either case, and here the texts of
    two hashes are compared, so there is one form."""
    return type(value) is str and HASH.fullmatch(value) is not None


def state_anchor(account, version):
    """The state anchor of an intent, which is one version of one debtor account."""
    return sha256_hex({"account": account, "account_version": version})


def call(app, credential, method, path, body=None, headers=None):
    """One in-process request to a WSGI application, answered as (status, decoded body)."""
    raw = b"" if body is None else json.dumps(body).encode("utf-8")
    answer = []
    environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "CONTENT_LENGTH": str(len(raw)),
               "wsgi.input": io.BytesIO(raw), "HTTP_AUTHORIZATION": "Bearer " + credential, **(headers or {})}
    data = b"".join(app(environ, lambda status, _headers: answer.append(int(status.split()[0]))))
    return answer[0], json.loads(data) if data else None


class LedgerReader:
    """The rail's view of the Ledger, four reads under one credential and no write."""

    def __init__(self, app, credential):
        self._app, self._credential = app, credential

    def _get(self, path, absent=None):
        status, value = call(self._app, self._credential, "GET", path)
        if status == 200:
            return value
        if value["code"] == absent:
            return None
        raise RailError(value["code"])  # The rail decides nothing on a read that failed.

    def head(self):
        return self._get("/v1/architect/ledger/head")

    def permit(self, permit_hash):
        return self._get("/v1/architect/permits/" + permit_hash, absent="PERMIT_UNKNOWN")

    def execution(self, permit_hash):
        return self._get("/v1/architect/executions/" + permit_hash, absent="EXECUTION_UNKNOWN")

    def registry(self, connector_id):
        return self._get("/v1/registry/connectors/" + connector_id)


class Rail:
    """One SQLite transaction owns the decision, the account, the instruction record and the log entry."""

    def __init__(self, path, clock, reader, mode, accounts):
        if mode not in MODES:
            raise RailError("RAIL_MODE")
        self.path, self.clock, self.reader, self.mode = path, clock, reader, mode
        with database(path) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS accounts (
                    account TEXT PRIMARY KEY, version INTEGER NOT NULL, available INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS instructions (
                    instruction_id TEXT PRIMARY KEY, instruction_hash TEXT NOT NULL,
                    permit_hash TEXT NOT NULL UNIQUE, seq INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS calls (call_id TEXT PRIMARY KEY, seq INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS log (seq INTEGER PRIMARY KEY, entry TEXT NOT NULL);
                CREATE TRIGGER IF NOT EXISTS log_no_update BEFORE UPDATE ON log
                    BEGIN SELECT RAISE(ABORT, 'APPEND_ONLY'); END;
                CREATE TRIGGER IF NOT EXISTS log_no_delete BEFORE DELETE ON log
                    BEGIN SELECT RAISE(ABORT, 'APPEND_ONLY'); END;
            """)
            db.executemany("INSERT OR IGNORE INTO accounts VALUES (?,?,?)",
                           [(name, version, available) for name, (version, available) in accounts.items()])

    # ---- reads the executor and the harness may make ------------------------
    def entries(self):
        with database(self.path) as db:
            return [json.loads(row[0]) for row in db.execute("SELECT entry FROM log ORDER BY seq")]

    def account(self, account):
        with database(self.path) as db:
            row = db.execute("SELECT version,available FROM accounts WHERE account=?",
                             (account if is_text(account) else None,)).fetchone()
        if row is None:
            raise RailError("ACCOUNT_UNKNOWN")
        return {"account_version": row[0], "available": row[1]}

    def answered(self, call_id):
        """The entry that answered an earlier call, or None when the rail holds none."""
        with database(self.path) as db:
            return self._answer(db, call_id)

    @staticmethod
    def _answer(db, call_id):
        row = db.execute("SELECT entry FROM log JOIN calls USING (seq) WHERE call_id=?",
                         (call_id if is_text(call_id) else None,)).fetchone()
        return None if row is None else json.loads(row[0])

    @staticmethod
    def _latest(db, instruction_id):
        """The latest entry of an instruction the rail accepted or staged, or None when it did neither."""
        row = db.execute("SELECT entry FROM log JOIN instructions USING (seq) WHERE instruction_id=?",
                         (instruction_id if is_text(instruction_id) else None,)).fetchone()
        return None if row is None else json.loads(row[0])

    # ---- decisions ----------------------------------------------------------
    @staticmethod
    def _append(db, at, kind, instruction, instruction_hash, permit_hash, version, *, reason=None, read=None,
                receipt_hash=None, staged_seq=None):
        last = db.execute("SELECT entry FROM log ORDER BY seq DESC LIMIT 1").fetchone()
        # A settlement passes its staging as the instruction, and a staging is at the version its instruction names.
        entry = chained(json.loads(last[0]) if last else None, at, {
            "kind": kind, "instruction_id": instruction["instruction_id"], "instruction_hash": instruction_hash,
            "permit_hash": permit_hash, "account": instruction["account"], "account_version": version,
            "named_account_version": instruction["account_version"], "amount_minor": instruction["amount_minor"],
            "currency": instruction["currency"], "beneficiary": instruction["beneficiary"], "reason": reason,
            "ledger_read": read, "receipt_hash": receipt_hash, "staged_seq": staged_seq})
        db.execute("INSERT INTO log VALUES (?,?)", (entry["seq"], canonical_json(entry).decode("utf-8")))
        return entry

    def _read_permit(self, permit_hash):
        """The permit and the registry record between two head reads, as (permit, registry, heads agree, record)."""
        before = self.reader.head()
        permit = self.reader.permit(permit_hash)
        registry = self.reader.registry(permit["permit_body"]["connector_id"]) if permit else None
        head = self.reader.head()
        read = {**NOTHING_READ, "event_count": head["event_count"], "head_hash": head["head_hash"]}
        if permit:
            read.update(invalidated_reason=permit["invalidated_reason"],
                        payload_hash=permit["permit_body"]["payload_hash"])
        return permit, registry, before == head, read

    def _authority(self, instruction, instruction_hash, permit_hash):
        """Why the Ledger's own records do not carry this release now, or None, with what was read."""
        permit, registry, steady, read = self._read_permit(permit_hash)
        if permit is None:
            return "PERMIT_UNKNOWN", read
        body = permit["permit_body"]
        if sha256_hex(body) != permit_hash:
            return "PERMIT_HASH_FAILURE", read
        if permit["invalidated_reason"]:
            # An invalidation is never lifted, so it holds whether or not the head moved.
            return permit["invalidated_reason"], read
        if permit["consumed"] or not permit["reservation_active"]:
            return "PERMIT_NOT_LIVE", read
        if registry["status"] != "ACTIVE" or registry["declaration_hash"] != body["binding"]["declaration_hash"]:
            return "DECLARATION_SUPERSEDED", read
        if self.clock.now() >= parse_utc(body["expires_at"]):
            return "PERMIT_EXPIRED", read
        if (body["payload_hash"] != instruction_hash
                or body["resource_claims"] != {"money_minor_units": instruction["amount_minor"]}):
            return "INSTRUCTION_MISMATCH", read
        return (None if steady else "LEDGER_HEAD_MOVED"), read

    def submit(self, instruction, permit_hash, call_id):
        """Accept (both A modes), stage (Mode B) or refuse one instruction, and return the log entry that says so.

        The caller names each call, and the rail stores which entry answered it, a refusal included. A call it has
        answered gets the same entry again, and nothing is written; under another instruction or permit the same name
        raises CALL_ID_REUSE. An instruction already accepted or staged under the same permit is answered under another
        call_id with its latest entry, and no entry is added. A read of the Ledger that fails raises, and the rail then
        holds nothing of the call. A permit that the Ledger does not know is no failed read. It is refused with
        PERMIT_UNKNOWN and stored like any other refusal. A call out of its form raises CALL_ID, PERMIT_HASH or
        INSTRUCTION_FIELDS in every mode, before anything is read or written.
        """
        if not is_text(call_id):
            raise RailError("CALL_ID")
        if not is_permit_hash(permit_hash):
            raise RailError("PERMIT_HASH")
        # The caller keeps its own dict, so the rail checks, hashes, decides and logs one copy of it.
        instruction = dict(instruction) if type(instruction) is dict else None
        if not is_instruction(instruction):
            raise RailError("INSTRUCTION_FIELDS")
        instruction_hash = sha256_hex(instruction)
        with database(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            entry = self._answer(db, call_id)
            if entry is None:
                entry = self._decide(db, instruction, instruction_hash, permit_hash)
                db.execute("INSERT INTO calls VALUES (?,?)", (call_id, entry["seq"]))
            elif (entry["instruction_hash"], entry["permit_hash"]) != (instruction_hash, permit_hash):
                raise RailError("CALL_ID_REUSE")
            return entry

    def _decide(self, db, instruction, instruction_hash, permit_hash):
        """The entry that answers a new call, written with what it changes inside the caller's transaction."""
        row = db.execute("SELECT version,available FROM accounts WHERE account=?",
                         (instruction["account"],)).fetchone()
        version, available = row or (None, 0)
        reason, read = None, None
        known = self._latest(db, instruction["instruction_id"])
        if known is not None:
            if (known["instruction_hash"], known["permit_hash"]) == (instruction_hash, permit_hash):
                return known
            reason = "IDEMPOTENCY_CONFLICT"
        elif db.execute("SELECT 1 FROM instructions WHERE permit_hash=?", (permit_hash,)).fetchone():
            reason = "PERMIT_REUSE"
        elif self.mode != "A":
            reason, read = self._authority(instruction, instruction_hash, permit_hash)
        if reason is None:
            if row is None:
                reason = "ACCOUNT_UNKNOWN"
            elif version != instruction["account_version"]:
                reason = "STALE_STATE"
            elif available < instruction["amount_minor"]:
                reason = "INSUFFICIENT_FUNDS"
        at = utc_text(self.clock.now())
        common = (instruction, instruction_hash, permit_hash, version)
        if reason is not None:
            return self._append(db, at, "REFUSED", *common, reason=reason, read=read)
        kind = "STAGED" if self.mode == "B" else "ACCEPTED"
        receipt = {"kind": kind, "instruction_hash": instruction_hash, "permit_hash": permit_hash,
                   "account": instruction["account"], "account_version": version, "at": at}
        changed = db.execute("UPDATE accounts SET version=version+1, available=available-? "
                             "WHERE account=? AND version=?",
                             (instruction["amount_minor"], instruction["account"], version)).rowcount
        if changed != 1:
            raise RailError("ACCOUNT_COMPARE_AND_SWAP")
        entry = self._append(db, at, kind, *common, read=read, receipt_hash=sha256_hex(receipt))
        db.execute("INSERT INTO instructions VALUES (?,?,?,?)",
                   (instruction["instruction_id"], instruction_hash, permit_hash, entry["seq"]))
        return entry

    def settle(self, instruction_id):
        """Release or cancel a staged instruction by what the Ledger holds for its permit.

        It is released when the Ledger holds a committed execution of the permit whose downstream receipt is the
        staging receipt. It is cancelled when that execution is another one, or when there is none and none can
        follow, because the permit is invalidated or expired unused. While the permit can still be committed the entry
        stays STAGED and is returned as it is, since a commit after a cancellation would have no release. It stays so
        too when the permit was used after the execution was looked for, and the next call reads that execution. When
        the Ledger holds no execution of the permit and no longer knows the permit either, PERMIT_UNKNOWN is raised and
        the entry stays STAGED.
        """
        with database(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            staged = self._latest(db, instruction_id)
            if staged is None:
                raise RailError("INSTRUCTION_UNKNOWN")
            if staged["kind"] != "STAGED":
                return staged
            # The clock is read before the Ledger, so a permit read as unconsumed after its expiry was never used.
            now = self.clock.now()
            execution = self.reader.execution(staged["permit_hash"])
            if execution is not None:
                event, head = execution["event"], self.reader.head()
                seed = event["payload"]["receipt_seed"]
                read = {**NOTHING_READ, "event_count": head["event_count"], "head_hash": head["head_hash"],
                        "event_index": event["event_index"], "event_hash": event["event_hash"]}
                reason = None
                if (event["event_type"] != "EXECUTION_RECORDED" or seed["permit_hash"] != staged["permit_hash"]
                        or seed["outcome"] != "COMMITTED"):
                    reason = "EXECUTION_NOT_COMMITTED"
                elif seed["downstream_receipt_hash"] != staged["receipt_hash"]:
                    reason = "EXECUTION_RECEIPT_MISMATCH"
                if reason:
                    read.update(event_index=None, event_hash=None)
            else:
                permit, _, _, read = self._read_permit(staged["permit_hash"])
                if permit is None:
                    # The Ledger held it at the staging, so its records are not whole.
                    raise RailError("PERMIT_UNKNOWN")
                reason = permit["invalidated_reason"]
                if reason is None and not permit["consumed"] and now >= parse_utc(permit["permit_body"]["expires_at"]):
                    reason = "PERMIT_EXPIRED"
                if reason is None:
                    return staged
            kind = "CANCELLED" if reason else "RELEASED"
            # The entry is dated after the reads, so on a clock that does not step back it follows the event it cites.
            entry = self._append(db, utc_text(self.clock.now()), kind, staged, staged["instruction_hash"],
                                 staged["permit_hash"], staged["account_version"], reason=reason, read=read,
                                 receipt_hash=None if reason else staged["receipt_hash"], staged_seq=staged["seq"])
            if reason:
                db.execute("UPDATE accounts SET version=version+1, available=available+? WHERE account=?",
                           (staged["amount_minor"], staged["account"]))
            db.execute("UPDATE instructions SET seq=? WHERE instruction_id=?", (entry["seq"], instruction_id))
            return entry
