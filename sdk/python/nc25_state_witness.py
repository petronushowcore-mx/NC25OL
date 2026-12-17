"""Authenticated monotonic state witness.

The service must run outside the ledger's storage/rollback authority. A separate
file under the same account is not that boundary. Runtime cannot enrol identities;
enrolment is an administrative call on the service store. The witness stores only
commitments, not ledger snapshots, and does not decide admissibility.
"""
from __future__ import annotations

import copy
from contextlib import closing
import hashlib
import json
import secrets
import socketserver
import sqlite3
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from nc25_universal_ledger import (
    ContractViolation, IntegrityViolation, Ed25519DetachedSigner,
    canonical_json, sha256_hex,
)


def _head(sequence, digest):
    if type(sequence) is not int or sequence < 0:
        raise ContractViolation("WITNESS_SHAPE", "sequence")
    if type(digest) is not str or len(digest) != 64 or any(c not in '0123456789ABCDEF' for c in digest):
        raise ContractViolation("WITNESS_SHAPE", "digest")
    return {"sequence": sequence, "digest": digest}


def _identifier(value):
    if type(value) is not str or not 1 <= len(value) <= 200 or any(ord(c) < 33 for c in value):
        raise ContractViolation("WITNESS_SHAPE", "identifier")
    return value


def empty_bundle(connector_id):
    return {"connector_id": _identifier(connector_id), "lineage": None, "states": {}}


class WitnessStore:
    """CAS service storage. Only the administrator calls enrol; no reset API."""
    def __init__(self, path, signer):
        if type(signer) is not Ed25519DetachedSigner:
            raise ContractViolation("WITNESS_SIGNER")
        self.path, self.signer = Path(path), signer
        # closing(), not the connect() context manager: the sqlite3 context
        # manager only commits or rolls back and never closes, and an open
        # connection keeps the file undeletable on Windows.
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS heads (
                  connector TEXT PRIMARY KEY, sequence INTEGER NOT NULL,
                  digest TEXT NOT NULL, client_key_id TEXT NOT NULL,
                  client_public BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS operations (
                  connector TEXT NOT NULL, operation_id TEXT NOT NULL,
                  request_digest TEXT NOT NULL, sequence INTEGER NOT NULL,
                  digest TEXT NOT NULL, PRIMARY KEY(connector, operation_id));
            ''')

    def enrol(self, connector_id, client_key_id, client_public):
        connector_id, client_key_id = _identifier(connector_id), _identifier(client_key_id)
        Ed25519DetachedSigner.from_public_bytes(client_key_id, client_public)
        try:
            with closing(sqlite3.connect(self.path)) as db:
                db.execute('INSERT INTO heads VALUES (?,?,?,?,?)',
                    (connector_id, 0, sha256_hex(empty_bundle(connector_id)), client_key_id, client_public))
                db.commit()
        except sqlite3.IntegrityError as exc:
            raise ContractViolation("WITNESS_IDENTITY_EXISTS") from exc

    def respond(self, envelope):
        if type(envelope) is not dict or set(envelope) != {"body", "signature"}:
            raise ContractViolation("WITNESS_SHAPE", "envelope")
        body = envelope['body']
        if type(body) is not dict or set(body) != {"connector", "nonce", "action", "operation"}:
            raise ContractViolation("WITNESS_SHAPE", "request")
        connector = _identifier(body['connector'])
        nonce = _identifier(body['nonce'])
        db = sqlite3.connect(self.path, isolation_level=None)
        try:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute('SELECT sequence,digest,client_key_id,client_public FROM heads WHERE connector=?', (connector,)).fetchone()
            if row is None:
                raise ContractViolation("WITNESS_IDENTITY_UNKNOWN")
            verifier = Ed25519DetachedSigner.from_public_bytes(row[2], row[3])
            if not verifier.verify(canonical_json(body), envelope['signature']):
                raise IntegrityViolation("WITNESS_CLIENT_SIGNATURE")
            current = _head(row[0], row[1])
            if body['action'] == 'read' and body['operation'] is None:
                result = current
            elif body['action'] == 'advance':
                op = body['operation']
                if type(op) is not dict or set(op) != {'operation_id', 'expected', 'digest'}:
                    raise ContractViolation("WITNESS_SHAPE", "operation")
                operation_id = _identifier(op['operation_id'])
                if type(op['expected']) is not dict or set(op['expected']) != {'sequence', 'digest'}:
                    raise ContractViolation("WITNESS_SHAPE", "expected")
                expected = _head(**op['expected'])
                proposed = _head(expected['sequence'] + 1, op['digest'])
                request_digest = sha256_hex(op)
                prior = db.execute('SELECT request_digest,sequence,digest FROM operations WHERE connector=? AND operation_id=?', (connector, operation_id)).fetchone()
                if prior is not None:
                    if prior[0] != request_digest:
                        raise ContractViolation("WITNESS_REPLAY_CONFLICT")
                    result = _head(prior[1], prior[2])
                else:
                    if current != expected:
                        raise ContractViolation("WITNESS_CAS_CONFLICT")
                    db.execute('UPDATE heads SET sequence=?,digest=? WHERE connector=?', (proposed['sequence'], proposed['digest'], connector))
                    db.execute('INSERT INTO operations VALUES (?,?,?,?,?)',
                        (connector, operation_id, request_digest, proposed['sequence'], proposed['digest']))
                    result = proposed
            else:
                raise ContractViolation("WITNESS_ACTION")
            db.commit()
            response = {"connector": connector, "nonce": nonce,
                        "request_digest": sha256_hex(body), "head": result}
            return {"body": response, "signature": self.signer.sign(canonical_json(response))}
        finally:
            if db.in_transaction:
                db.rollback()
            db.close()


class WitnessClient:
    """Pinned identities and a fresh signed response for every call.

    HTTPS is required except for explicit loopback development transports. No key
    or endpoint is learned from the response. Redirects are not followed.
    """
    def __init__(self, url, connector_id, signer, verifier, *, loopback_development=False, timeout=10):
        parsed = urlsplit(url)
        loopback = parsed.scheme == 'http' and parsed.hostname in {'127.0.0.1', '::1', 'localhost'}
        if parsed.scheme != 'https' and not (loopback and loopback_development is True):
            raise ContractViolation("WITNESS_TLS_REQUIRED")
        if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in {'', '/state'}:
            raise ContractViolation("WITNESS_ENDPOINT")
        if type(signer) is not Ed25519DetachedSigner or type(verifier) is not Ed25519DetachedSigner:
            raise ContractViolation("WITNESS_SIGNER")
        if type(timeout) not in (int, float) or not 0 < timeout <= 60:
            raise ContractViolation("WITNESS_TIMEOUT")
        self.url = url.rstrip('/') if parsed.path == '/state' else url.rstrip('/') + '/state'
        self.connector_id, self.signer, self.verifier = _identifier(connector_id), signer, verifier
        self.timeout = timeout

    def _exchange(self, envelope):
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None
        request = urllib.request.Request(self.url, canonical_json(envelope), {'Content-Type': 'application/json'}, method='POST')
        try:
            with urllib.request.build_opener(NoRedirect).open(request, timeout=self.timeout) as response:
                raw = response.read(65537)
            if len(raw) > 65536:
                raise ValueError('response size')
            return json.loads(raw)
        except (OSError, ValueError) as exc:
            if isinstance(exc, urllib.error.HTTPError):
                exc.close()
            raise IntegrityViolation("WITNESS_UNAVAILABLE") from exc

    def _request(self, action, operation):
        body = {'connector': self.connector_id, 'nonce': secrets.token_hex(32), 'action': action, 'operation': operation}
        response = self._exchange({'body': body, 'signature': self.signer.sign(canonical_json(body))})
        if type(response) is not dict or set(response) != {'body', 'signature'}:
            raise IntegrityViolation("WITNESS_RESPONSE")
        answer = response['body']
        if type(answer) is not dict or set(answer) != {'connector', 'nonce', 'request_digest', 'head'}:
            raise IntegrityViolation("WITNESS_RESPONSE")
        if not self.verifier.verify(canonical_json(answer), response['signature']):
            raise IntegrityViolation("WITNESS_SIGNATURE")
        if answer['connector'] != self.connector_id or answer['nonce'] != body['nonce'] or answer['request_digest'] != sha256_hex(body):
            raise IntegrityViolation("WITNESS_RESPONSE_BINDING")
        if type(answer['head']) is not dict or set(answer['head']) != {'sequence', 'digest'}:
            raise IntegrityViolation("WITNESS_RESPONSE")
        return _head(**answer['head'])

    def read(self):
        return self._request('read', None)

    def advance(self, operation_id, expected, digest):
        return self._request('advance', {'operation_id': operation_id, 'expected': expected, 'digest': digest})


def witness_server(address, store):
    """Reference HTTP handler; deploy behind TLS and a separate service identity."""
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            try:
                if self.path != '/state' or self.headers.get('Transfer-Encoding'):
                    raise ValueError('route')
                length = int(self.headers.get('Content-Length', '0'))
                if not 0 < length <= 65536:
                    raise ValueError('size')
                self.connection.settimeout(10)
                raw = self.rfile.read(length)
                if len(raw) != length:
                    raise ValueError('truncated request')
                output = canonical_json(store.respond(json.loads(raw)))
            except (ValueError, OSError, sqlite3.Error, ContractViolation):
                self.send_error(409)
                return
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(output)))
            self.end_headers()
            self.wfile.write(output)

        def log_message(self, *args):
            pass

    class Server(ThreadingHTTPServer):
        def server_bind(self):
            # The base class resolves the bound address back to a host name here. Where reverse
            # lookup is slow (seen on hosted macOS) every start waited on it; the name is never used.
            socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = self.server_address[:2]
    return Server(address, Handler)


class ProtectedStateStore:
    """One durable bundle: every declaration state plus the connector lineage.

    A pending bundle is committed locally before contacting the independent CAS.
    Recovery promotes exactly that bundle or refuses; it never creates a genesis.
    The HMAC key, code, configured identity and witness trust root are trusted.
    """
    def __init__(self, path, key, witness, connector_id):
        if type(witness) is not WitnessClient or witness.connector_id != connector_id:
            raise ContractViolation("WITNESS_IDENTITY_BINDING")
        if type(key) is not bytes or not key or str(path) == ':memory:':
            raise ContractViolation("PROTECTED_STATE_REQUIRED")
        self.path = Path(path).resolve()
        self.key, self.witness, self.connector_id = key, witness, connector_id
        self.in_call = False

    @classmethod
    def create(cls, path, key, witness):
        """Explicit local provisioning after independent administrative enrolment."""
        store = cls(path, key, witness, witness.connector_id)
        bundle = empty_bundle(witness.connector_id)
        expected = _head(0, sha256_hex(bundle))
        if witness.read() != expected:
            raise ContractViolation("WITNESS_ALREADY_STARTED")
        # Exclusive creation never overwrites a prior local registry.
        with store.path.open('xb'):
            pass
        with closing(sqlite3.connect(store.path)) as db:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('CREATE TABLE protected_state (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL, mac TEXT NOT NULL)')
            store._write(db, {'head': expected, 'bundle': bundle, 'pending': None})
            db.commit()
        return store

    def _open(self):
        # mode=rw refuses a missing registry instead of silently creating one.
        db = None
        try:
            db = sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True, isolation_level=None)
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            return db
        except sqlite3.Error as exc:
            if db is not None:
                db.close()
            raise IntegrityViolation("PROTECTED_STATE_UNAVAILABLE") from exc

    def _mac(self, text):
        import hmac
        return hmac.new(self.key, text.encode('utf-8'), hashlib.sha256).hexdigest()

    def _write(self, db, value):
        text = canonical_json(value).decode('utf-8')
        db.execute('INSERT INTO protected_state VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body,mac=excluded.mac', (text, self._mac(text)))

    def _read(self, db):
        import hmac
        try:
            rows = db.execute('SELECT id,body,mac FROM protected_state').fetchall()
            if len(rows) != 1 or rows[0][0] != 1:
                raise ValueError('row')
            text, mac = rows[0][1:]
            if type(text) is not str or type(mac) is not str or not hmac.compare_digest(mac, self._mac(text)):
                raise ValueError('mac')
            value = json.loads(text)
            if set(value) != {'head', 'bundle', 'pending'}:
                raise ValueError('fields')
            if value['bundle']['connector_id'] != self.connector_id or set(value['bundle']) != {'connector_id', 'lineage', 'states'}:
                raise ValueError('identity')
            if _head(**value['head'])['digest'] != sha256_hex(value['bundle']):
                raise ValueError('digest')
            pending = value['pending']
            if pending is not None:
                if set(pending) != {'operation_id', 'expected', 'bundle'} or pending['expected'] != value['head']:
                    raise ValueError('pending')
                _identifier(pending['operation_id'])
                if pending['bundle']['connector_id'] != self.connector_id:
                    raise ValueError('pending identity')
            return value
        except (sqlite3.Error, ValueError, TypeError, KeyError, ContractViolation) as exc:
            raise IntegrityViolation("PROTECTED_STATE_INTEGRITY") from exc

    def _recover(self, db):
        value = self._read(db)
        latest = self.witness.read()
        pending = value['pending']
        if pending is not None:
            target = _head(value['head']['sequence'] + 1, sha256_hex(pending['bundle']))
            if latest not in (value['head'], target):
                raise IntegrityViolation("WITNESS_STATE_MISMATCH")
            # A coincidentally identical target is not this operation's receipt.
            # Exact replay is checked by the independent operation-id registry.
            confirmed = self.witness.advance(pending['operation_id'], value['head'], target['digest'])
            if confirmed != target:
                raise IntegrityViolation("WITNESS_COMMIT_BINDING")
            # An old exact replay receipt alone is not a current head.
            latest = self.witness.read()
            if latest != target:
                raise IntegrityViolation("WITNESS_STATE_MISMATCH")
            value = {'head': target, 'bundle': pending['bundle'], 'pending': None}
            self._write(db, value)
        elif latest != value['head']:
            raise IntegrityViolation("WITNESS_STATE_MISMATCH")
        return value

    def _restore(self, engine, bundle):
        from nc25_universal_ledger import DeclarationLineage
        lineage = DeclarationLineage(engine._key)
        record = bundle['lineage']
        if record is not None:
            lineage._memory[self.connector_id] = lineage._seal(record)
            lineage.record(self.connector_id)  # full existing record validation
        engine._lineage = lineage
        state = bundle['states'].get(engine.declaration_hash)
        engine._restore_state(copy.deepcopy(state if state is not None else engine._protected_initial_state))
        engine._assert_integrity()

    def restore(self, engine):
        db = self._open()
        try:
            value = self._recover(db)
            self._restore(engine, value['bundle'])
            db.commit()
        finally:
            if db.in_transaction:
                db.rollback()
            db.close()

    def invoke(self, engine, method, args, kwargs, *, write):
        if self.in_call:
            return method(engine, *args, **kwargs)
        db = self._open()
        before = None
        signer_before = (engine._permit_signer, dict(engine._permit_verifiers))
        self.in_call = True
        try:
            value = self._recover(db)
            self._restore(engine, value['bundle'])
            before = copy.deepcopy(value['bundle'])
            failure = None
            try:
                result = method(engine, *args, **kwargs)
            except IntegrityViolation:
                raise
            except ContractViolation as exc:
                if not write:
                    raise
                failure = exc
                result = None
            if write:
                bundle = copy.deepcopy(value['bundle'])
                bundle['states'][engine.declaration_hash] = engine._snapshot_state()
                bundle['lineage'] = engine._lineage.record(self.connector_id)
                if bundle != value['bundle']:
                    value['pending'] = {'operation_id': secrets.token_hex(32), 'expected': value['head'], 'bundle': bundle}
                    self._write(db, value)
                    db.commit()  # durable intent BEFORE the independent witness
                    db.execute('BEGIN IMMEDIATE')
                    committed = self._recover(db)
                    # Another writer may have recovered and advanced this store.
                    # Do not overwrite its state or report this result as current.
                    if committed['head'] != _head(value['head']['sequence'] + 1, sha256_hex(bundle)):
                        raise IntegrityViolation("WITNESS_STATE_ADVANCED")
                    self._restore(engine, committed['bundle'])
            db.commit()
            before = None
            if failure is not None:
                raise failure
            return result
        finally:
            try:
                # The engine is restored even when the rollback or close raises.
                try:
                    try:
                        if db.in_transaction:
                            db.rollback()
                    finally:
                        db.close()
                finally:
                    if before is not None:
                        engine._permit_signer, engine._permit_verifiers = signer_before
                        self._restore(engine, before)
            finally:
                self.in_call = False