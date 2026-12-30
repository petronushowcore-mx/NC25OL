"""Authenticated monotonic state witness.

The service must run outside the ledger's storage/rollback authority. A separate
file under the same account is not that boundary. Runtime cannot enrol identities;
enrolment is an administrative call on the service store. The witness stores only
commitments, not ledger snapshots, and does not decide admissibility.
"""
from __future__ import annotations

import copy
from contextlib import closing, contextmanager
import hashlib
import http.client
import json
import re
import secrets
import socket
import socketserver
import sqlite3
import time
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from nc25_universal_ledger import (
    ContractViolation, IntegrityViolation, Ed25519DetachedSigner,
    _decode_stored_text, canonical_json, refuse_unreadable_database, sha256_hex,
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
        # Closing the connection rolls back whatever a refusal left open.
        with closing(sqlite3.connect(self.path, isolation_level=None)) as db:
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


class WitnessClient:
    """Pinned identities and a fresh signed response for every call.

    HTTPS is required except for explicit loopback development transports. No key
    or endpoint is learned from the response. Redirects are not followed. An answer has
    arrived within `timeout` seconds of the call, its headers included, or it is refused.
    The lookup of the witness's name, the connection to each of its addresses and the TLS
    handshake count into that time. The lookup is the one step that no limit here ends.
    """
    def __init__(self, url, connector_id, signer, verifier, *, loopback_development=False, timeout=10):
        # The text itself is asked first, since the parser drops line ends and tabs and would ask another host. User
        # information and an escape have no place in this address.
        if type(url) is not str or re.search(r'[\x00-\x20\x7f%@\\]', url):
            raise ContractViolation("WITNESS_ENDPOINT")
        try:
            parsed = urlsplit(url)
            host, port = parsed.hostname, parsed.port
        except ValueError as exc:
            raise ContractViolation("WITNESS_ENDPOINT") from exc
        loopback = parsed.scheme == 'http' and host in {'127.0.0.1', '::1', 'localhost'}
        if parsed.scheme != 'https' and not (loopback and loopback_development is True):
            raise ContractViolation("WITNESS_TLS_REQUIRED")
        if not host or port == 0 or parsed.query or parsed.fragment or parsed.path not in {'', '/state'}:
            raise ContractViolation("WITNESS_ENDPOINT")
        if type(signer) is not Ed25519DetachedSigner or type(verifier) is not Ed25519DetachedSigner:
            raise ContractViolation("WITNESS_SIGNER")
        if type(timeout) not in (int, float) or not 0 < timeout <= 60:
            raise ContractViolation("WITNESS_TIMEOUT")
        self.url = f'{parsed.scheme}://{parsed.netloc}/state'
        self.connector_id, self.signer, self.verifier = _identifier(connector_id), signer, verifier
        self.timeout = timeout

    def _exchange(self, envelope):
        ends = time.monotonic() + self.timeout

        def left():
            remaining = ends - time.monotonic()
            if remaining <= 0:  # zero included, since a socket with that timeout does not wait and gives nothing
                raise TimeoutError('the answer took too long')
            return remaining

        def reach(address, _timeout, source):
            # The library gives each address of a name the whole timeout again. Here they share what is
            # left, so one that does not answer leaves time for the next.
            targets = [found[4] for found in socket.getaddrinfo(*address, type=socket.SOCK_STREAM)]
            for after, (host, port, *scope) in zip(reversed(range(len(targets))), targets):
                zone = f'%{scope[1]}' if scope and scope[1] else ''  # the interface of a link-local address
                try:
                    sock = socket.create_connection((host + zone, port), left() / (after + 1), source)
                    break
                except OSError:
                    if not after:
                        raise
            else:
                raise OSError('the name has no address')
            sock.settimeout(max(ends - time.monotonic(), 0.001))  # a TLS handshake runs under this
            return sock

        class Answer(http.client.HTTPResponse):
            # A socket's own timeout holds for one read, so an answer that comes a piece at a time would
            # have no limit, and the caller holds the local store meanwhile. Every read here, those of the
            # headers included, runs under what is left of the time.
            def __init__(self, sock, *args, **kwargs):
                super().__init__(sock, *args, **kwargs)
                raw = self.fp.raw
                read = raw.readinto

                def readinto(buffer):
                    sock.settimeout(left())
                    return read(buffer)
                raw.readinto = readinto

        class Timed:
            def do_open(self, http_class, req, **settings):
                class Connection(http_class):
                    response_class = Answer

                    def connect(self):
                        self._create_connection = reach
                        super().connect()
                        self.sock.settimeout(left())  # the request is sent under this

                    def _tunnel(self):
                        super()._tunnel()
                        self.sock.settimeout(left())  # and so is the handshake behind a proxy
                return super().do_open(Connection, req, **settings)

        class Http(Timed, urllib.request.HTTPHandler):
            pass

        class Https(Timed, urllib.request.HTTPSHandler):
            pass

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None
        request = urllib.request.Request(self.url, canonical_json(envelope), {'Content-Type': 'application/json'}, method='POST')
        try:
            with urllib.request.build_opener(NoRedirect, Http, Https).open(request, timeout=self.timeout) as response:
                raw = response.read(65537)
            if len(raw) > 65536:
                raise ValueError('response size')
            return json.loads(raw)
        # http.client names a broken answer by classes of its own, which are no OSError, and
        # an answer nested past the interpreter's limit ends in a RecursionError.
        except (OSError, ValueError, RecursionError, http.client.HTTPException) as exc:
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
        if type(answer['head']) is not dict or set(answer['head']) != {'sequence', 'digest'}:
            raise IntegrityViolation("WITNESS_RESPONSE")
        try:
            signed, head = canonical_json(answer), _head(**answer['head'])
        except ContractViolation as exc:
            # The witness failed, and nothing was refused by policy. A caller that already acted
            # downstream, such as the OTCS bridge, ends its operation on a refusal by policy.
            raise IntegrityViolation("WITNESS_RESPONSE") from exc
        if not self.verifier.verify(signed, response['signature']):
            raise IntegrityViolation("WITNESS_SIGNATURE")
        if answer['connector'] != self.connector_id or answer['nonce'] != body['nonce'] or answer['request_digest'] != sha256_hex(body):
            raise IntegrityViolation("WITNESS_RESPONSE_BINDING")
        return head

    def read(self):
        return self._request('read', None)

    def advance(self, operation_id, expected, digest):
        return self._request('advance', {'operation_id': operation_id, 'expected': expected, 'digest': digest})


def witness_server(address, store):
    """Reference HTTP handler; deploy behind TLS and a separate service identity."""
    class Handler(BaseHTTPRequestHandler):
        # For every read of the connection, the request line included, so a peer that sends nothing
        # does not keep its thread.
        timeout = 10

        def do_POST(self):
            try:
                try:
                    if self.path != '/state' or self.headers.get('Transfer-Encoding'):
                        raise ValueError('route')
                    declared = self.headers.get('Content-Length', '')
                    # Digits alone. int() also reads a sign, an underscore and digits of other scripts.
                    if re.fullmatch('[0-9]{1,5}', declared) is None or not 0 < int(declared) <= 65536:
                        raise ValueError('size')
                    length = int(declared)
                    raw = self.rfile.read(length)
                    if len(raw) != length:
                        raise ValueError('truncated request')
                    output = canonical_json(store.respond(json.loads(raw)))
                except (ValueError, OSError, RecursionError, sqlite3.Error, ContractViolation):
                    self.send_error(409)
                    return
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(output)))
                self.end_headers()
                self.wfile.write(output)
            except OSError:
                # The peer went away before its answer. What it asked for stands, and it asks again.
                pass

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
        """Explicit local provisioning after independent administrative enrolment.

        A path that exists is refused and left as it is. A creation that fails takes its own file
        away again, so it can be repeated. One whose process was killed can leave a file that no
        engine opens, and while the witness is still at its first head that file may be deleted.
        """
        store = cls(path, key, witness, witness.connector_id)
        bundle = empty_bundle(witness.connector_id)
        expected = _head(0, sha256_hex(bundle))
        if witness.read() != expected:
            raise ContractViolation("WITNESS_ALREADY_STARTED")
        try:
            # Exclusive creation never overwrites a prior local registry.
            with store.path.open('xb'):
                pass
            whole = False
            try:
                with closing(sqlite3.connect(store.path)) as db:
                    db.execute('PRAGMA synchronous=FULL')
                    db.execute('CREATE TABLE protected_state (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL, mac TEXT NOT NULL)')
                    store._write(db, {'head': expected, 'bundle': bundle, 'pending': None})
                    db.commit()
                whole = True
            finally:
                if not whole:
                    for left in (store.path, store.path.with_name(store.path.name + '-journal')):
                        left.unlink(missing_ok=True)
        except (OSError, sqlite3.Error) as exc:
            raise IntegrityViolation("PROTECTED_STATE_UNAVAILABLE", type(exc).__name__) from exc
        return store

    def _open(self):
        # mode=rw refuses a missing registry instead of silently creating one.
        db, opened = None, False
        try:
            with self._driver_errors():
                # The process that holds the store may wait for four answers of the witness, and for
                # six when it completes a pending change first. So the wait for its lock is the 30
                # seconds of the package's other local stores, which slow answers can outlast.
                db = sqlite3.connect(self.path.as_uri() + '?mode=rw', uri=True, isolation_level=None, timeout=30)
                db.text_factory = _decode_stored_text
                db.execute('PRAGMA synchronous=FULL')
                db.execute('BEGIN IMMEDIATE')
            opened = True
            return db
        finally:
            # Closed on an interrupt too, or the lock stays with a connection nobody can reach.
            if db is not None and not opened:
                db.close()

    @staticmethod
    @contextmanager
    def _driver_errors():
        """Every failure of the local database under a published code.

        A file that is no database, or not this one, is content the store does not vouch for. Every other
        failure says nothing about the content, a store that stays locked and a disk that fails included.
        """
        try:
            yield
        except sqlite3.Error as exc:
            if refuse_unreadable_database(exc) is not None:
                raise IntegrityViolation("PROTECTED_STATE_INTEGRITY") from exc
            raise IntegrityViolation("PROTECTED_STATE_UNAVAILABLE") from exc

    def _mac(self, text):
        import hmac
        return hmac.new(self.key, text.encode('utf-8'), hashlib.sha256).hexdigest()

    def _write(self, db, value):
        text = canonical_json(value).decode('utf-8')
        db.execute('INSERT INTO protected_state VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body,mac=excluded.mac', (text, self._mac(text)))

    def _read(self, db):
        import hmac
        with self._driver_errors():
            rows = db.execute('SELECT id,body,mac FROM protected_state').fetchall()
        try:
            if len(rows) != 1 or rows[0][0] != 1:
                raise ValueError('row')
            text, mac = rows[0][1:]
            if type(text) is not str or not hmac.compare_digest(mac, self._mac(text)):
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
        except (ValueError, TypeError, KeyError, ContractViolation) as exc:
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
            with self._driver_errors():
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
        engine._restore_state(
            copy.deepcopy(state if state is not None else engine._protected_initial_state), loaded=state is not None)

    def restore(self, engine):
        with closing(self._open()) as db:
            value = self._recover(db)
            self._restore(engine, value['bundle'])
            with self._driver_errors():
                db.commit()

    def invoke(self, engine, method, args, kwargs, *, write):
        if self.in_call:
            return method(engine, *args, **kwargs)
        db = before = None
        signer_before = (engine._permit_signer, dict(engine._permit_verifiers))
        try:
            self.in_call = True
            db = self._open()
            value = self._recover(db)
            self._restore(engine, value['bundle'])
            # In the form of this version. The stored record can be of an earlier one, which has fewer fields.
            lineage = engine._lineage.record(self.connector_id)
            adopting = engine._adopt_resolver_configuration
            before = copy.deepcopy(value['bundle'])
            failure = None
            try:
                result = method(engine, *args, **kwargs)
            except IntegrityViolation:
                raise
            except ContractViolation as exc:
                failure = exc
                result = None
            if write:
                bundle = copy.deepcopy(value['bundle'])
                bundle['states'][engine.declaration_hash] = engine._snapshot_state()
                bundle['lineage'] = engine._lineage.record(self.connector_id)
                if failure is not None and bundle['lineage'] != lineage:
                    # The engine writes the lineage last before the event that belongs to it, so what was
                    # refused here is the event, by the signer or by the chain. Neither of the two is kept.
                    raise failure
                if bundle != value['bundle']:
                    value['pending'] = {'operation_id': secrets.token_hex(32), 'expected': value['head'], 'bundle': bundle}
                    with self._driver_errors():
                        self._write(db, value)
                        db.commit()  # durable intent BEFORE the independent witness
                        db.execute('BEGIN IMMEDIATE')
                    committed = self._recover(db)
                    # Another writer may have recovered and advanced this store.
                    # Do not overwrite its state or report this result as current.
                    if committed['head'] != _head(value['head']['sequence'] + 1, sha256_hex(bundle)):
                        raise IntegrityViolation("WITNESS_STATE_ADVANCED")
                    self._restore(engine, committed['bundle'])
            with self._driver_errors():
                db.commit()
            before = None
            if failure is not None:
                raise failure
            return result
        finally:
            try:
                # Closing rolls back what was not committed, and the engine is restored even when it raises.
                try:
                    if db is not None:
                        db.close()
                finally:
                    if before is not None:
                        engine._permit_signer, engine._permit_verifiers = signer_before
                        # The witness may have confirmed the bundle of this call, which ends an
                        # adoption, and the bundle put back may still hold the adopted record.
                        engine._adopt_resolver_configuration = adopting
                        self._restore(engine, before)
            finally:
                self.in_call = False