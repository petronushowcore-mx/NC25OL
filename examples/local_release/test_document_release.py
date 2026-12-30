import base64
from contextlib import closing
import copy
import hashlib
import http.client
import json
import os
from pathlib import Path
import queue
import secrets
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

ROOT = Path(os.environ.get('NC25_LEDGER_ROOT', Path(__file__).resolve().parents[2])).resolve()
sys.path.insert(0, str(ROOT / 'sdk' / 'python'))
from nc25_universal_ledger import (UniversalConnectionLedger, FixedClock, bind_fixture, ContractViolation,
                                   IntegrityViolation)
import document_release as dr


class Cases(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.clock = FixedClock(datetime(2026, 8, 1, 10, tzinfo=timezone.utc))
        self.raw = json.loads((ROOT/'profiles/document-release/reference-connection.json').read_text(encoding='utf-8'))
        self.op = {'document_id': 'release-1', 'content_base64': base64.b64encode(b'Actual document bytes\n').decode(),
                   'target_system_id': 'document-sandbox-repository', 'expected_head': dr.GENESIS, 'idempotency_key': 'release-1'}
        self.profile, self.declaration, self.grant, self.intent = bind_fixture(*(self.raw[k] for k in ('profile','declaration','grant','intent')))
        self.intent.update(idempotency_key='release-1', payload_hash=dr.payload_hash(self.op),
                           state_anchor_hash=dr.GENESIS, history_summary_hash=dr.GENESIS)
        self.approved_hash = dr.payload_hash(self.op)
        self.hold = self.manual = False
        self.evidence = copy.deepcopy(self.raw['evidence'])
        # Actual authority-record digests; these remain explicit synthetic decisions.
        for item in self.evidence['items']:
            item['sha256'] = dr.digest({'evidence_type': item['evidence_type'], 'payload_hash': self.approved_hash,
                                      'target': self.op['target_system_id'], 'approved_by': 'synthetic-reviewer'})
        self.signing_key, self.outbox_key = secrets.token_bytes(32), secrets.token_bytes(32)
        self.engine = self.restore_engine()
        self.engine.activate(self.declaration['governance']['approval_owner_id'], 'evidence://synthetic/activation', actor_scope='nc25.governance')
        self.engine.issue_grant(self.grant, actor_scope='nc25.governance')
        self.reader, self.executor = secrets.token_hex(32), secrets.token_hex(32)
        self.fixed_time = '2026-08-01T10:00:00Z'
        self.process = None

    def restore_engine(self):
        def controls(intent, now):
            return {'prerequisite_results': {'CONTENT_APPROVED': intent['payload_hash'] == self.approved_hash,
                      'DESTINATION_AUTHORIZED': intent['target_system_id'] == self.op['target_system_id']},
                    'hard_block_flags': {'RETENTION_HOLD': self.hold, 'TARGET_DELISTED': False},
                    'manual_review_flags': {'CLASSIFICATION_UNCERTAIN': self.manual}, 'ambiguity_flags': []}
        def evidence(intent, submitted, now):
            resolved = copy.deepcopy(self.evidence)
            resolved['intent_id'] = intent['intent_id']
            return resolved
        return UniversalConnectionLedger(self.profile, self.declaration, self.signing_key, clock=self.clock,
            state_path=self.path/'ledger.sqlite', evidence_resolver=evidence, control_resolver=controls, runtime_mode="demonstration")

    def start(self, drop=False, fault=lambda p: None):
        self.process = subprocess.Popen([sys.executable, '-B', '-u', str(Path(dr.__file__))], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding='utf-8')
        self.addCleanup(self.stop)
        self.process.stdin.write(json.dumps({'database': str(self.path/'target.sqlite'), 'target_id': self.op['target_system_id'],
            'fixed_time': self.fixed_time, 'reader': self.reader, 'executor': self.executor,
            'drop_first_response': drop})+'\n')
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        if not line:
            self.fail(self.process.stderr.read())
        self.port = json.loads(line)['port']
        self.client = dr.Client(self.port, self.executor)
        self.read_client = dr.Client(self.port, self.reader, 'reader')
        self.gateway = dr.Gateway(self.engine, self.client, self.path/'outbox.sqlite', self.outbox_key, fault)
        return self.gateway

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            self.process.wait(timeout=30)
        if self.process:
            for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
                stream.close()

    def submit(self):
        return self.gateway.submit(self.op, self.intent, self.evidence)

    def counts(self):
        with dr.database(self.path/'target.sqlite') as db:
            return tuple(db.execute('SELECT COUNT(*) FROM '+name).fetchone()[0] for name in ('documents','receipts'))

    def reopen(self):
        self.engine = self.restore_engine()
        self.gateway = dr.Gateway(self.engine, self.client, self.path/'outbox.sqlite', self.outbox_key)

    def revoke(self):
        self.engine.revoke_grant({'message_type':'authority_revocation', 'grant_id':self.grant['grant_id'],
            'declaration_hash':self.engine.declaration_hash, 'revoked_at':'2026-08-01T10:00:00Z',
            'revoked_by':self.declaration['governance']['authority_issuer_id'], 'reason_code':'APPROVAL_WITHDRAWN',
            'evidence_ref':'evidence://synthetic/withdrawal'}, actor_scope='nc25.governance')

    def test_bytes_and_durable_exact_replay(self):
        self.start()
        first = self.submit()
        self.assertEqual(first['state'], 'COMMITTED', 'RELEASE_COMMITTED')
        self.assertEqual(self.read_client.call('GET','/documents/release-1')['content_base64'], self.op['content_base64'], 'EXACT_BYTES')
        self.assertEqual(self.counts(), (1,1), 'ONE_TARGET_EFFECT')
        self.assertEqual(self.engine.structural_remaining, 360, 'ONE_DEBIT')
        self.reopen()
        self.clock.advance(seconds=301)
        self.assertEqual(self.gateway.recover('release-1'), first, 'DURABLE_REPLAY')
        self.assertEqual(self.counts(), (1,1), 'REPLAY_EFFECTS')
        self.assertEqual(self.engine.structural_remaining, 360, 'REPLAY_DEBIT')

    def test_reader_and_forged_role_cannot_write(self):
        self.start()
        for credential in (self.reader, 'wrong-credential', '', 'bad-' + chr(233)):
            with self.subTest(credential=credential==self.reader):
                with self.assertRaisesRegex(dr.ReleaseError, 'TARGET_CREDENTIAL|TARGET_RESPONSE_AUTH', msg='CREDENTIAL_BOUNDARY'):
                    dr.Client(self.port, credential, 'reader' if credential == self.reader else 'executor').call('POST','/append', {'operation':self.op,'permit_hash':'A'*64,'expires_at':'2026-08-01T10:05:00Z'},
                        {'X-Workload-Scope':'nc25.executor'})
        self.assertEqual(self.counts(), (0,0), 'NO_CREDENTIAL_EFFECT')
        self.assertEqual(self.submit()['state'],'COMMITTED', 'CREDENTIAL_POSITIVE_CONTROL')

    def test_substitution_never_reaches_target(self):
        self.start()
        for field, value in [('content_base64',base64.b64encode(b'changed').decode()), ('document_id','other'),
                             ('target_system_id','other-target'), ('expected_head','B'*64), ('idempotency_key','other-key')]:
            altered = {**self.op,field:value}
            with self.assertRaisesRegex(dr.ReleaseError,'DOCUMENT_INTENT_BINDING', msg='EXACT_OPERATION_BINDING'):
                self.gateway.submit(altered,self.intent,self.evidence)
        self.assertEqual(self.counts(),(0,0),'NO_SUBSTITUTED_EFFECT')
        self.assertEqual(self.submit()['state'],'COMMITTED', 'BINDING_POSITIVE_CONTROL')

    def test_authoritative_refusal_and_manual_review(self):
        self.start()
        self.hold=True
        refused=self.submit()
        self.assertEqual(refused.get('status'),'NOT_ADMISSIBLE','HOLD_DENIES')
        self.assertEqual(refused['operator_result']['disposition'],'REFUSAL','HOLD_REASON')
        self.hold=False
        self.manual=True
        op={**self.op,'idempotency_key':'manual'}
        intent={**self.intent,'idempotency_key':'manual','intent_id':'manual'}
        evidence={**self.evidence,'intent_id':'manual'}
        reviewed=self.gateway.submit(op,intent,evidence)
        self.assertEqual(reviewed['operator_result']['disposition'],'MANUAL_REVIEW','REVIEW_NOT_PERMISSION')
        self.assertEqual(self.counts(),(0,0),'NO_NONEXECUTABLE_EFFECT')

    def test_prepared_expiry_prevents_post(self):
        self.start(fault=lambda point:self.clock.advance(seconds=301) if point=='after_prepare' else None)
        row=self.submit()
        self.assertEqual(row['state'],'NOT_EXECUTED','EXPIRED_BEFORE_POST')
        self.assertEqual(self.counts(),(0,0),'NO_EXPIRED_EFFECT')

    def test_prepared_revocation_prevents_post(self):
        self.start(fault=lambda point:self.revoke() if point=='after_prepare' else None)
        row=self.submit()
        self.assertEqual(row['state'],'NOT_EXECUTED','REVOKED_BEFORE_POST')
        self.assertEqual(row['reason'],'EXECUTION_DENIED','REVOCATION_REASON')
        permit=self.engine.architect_permit(row['permit_hash'],actor_scope='nc25.architect')
        self.assertEqual(permit['invalidated_reason'],'AUTHORITY_REVOKED','ARCHITECT_REVOCATION_REASON')
        self.assertEqual(self.counts(),(0,0),'NO_REVOKED_EFFECT')

    def test_lost_response_recovers_one_effect(self):
        self.start(drop=True)
        with self.assertRaises(Exception, msg='RESPONSE_WAS_LOST'):
            self.submit()
        self.assertEqual(self.gateway.record('release-1')['state'],'AMBIGUOUS','AMBIGUOUS_RECORDED')
        self.assertEqual(self.counts(),(1,1),'EFFECT_BEFORE_RESPONSE')
        self.reopen()
        row=self.gateway.recover('release-1')
        self.assertEqual(row['state'],'COMMITTED','LOST_RESPONSE_RECOVERED')
        self.assertEqual(self.counts(),(1,1),'NO_DUPLICATE_AFTER_LOSS')
        self.assertEqual(self.engine.structural_remaining,360,'SINGLE_RECOVERY_DEBIT')

    def test_ambiguous_expiry_never_redrives(self):
        self.start(drop=True)
        with self.assertRaises(Exception): self.submit()
        self.clock.advance(seconds=301)
        self.reopen()
        self.client.append=lambda *args: self.fail('DEAD_PERMIT_REDRIVEN')
        row=self.gateway.recover('release-1')
        self.assertEqual(row['state'],'RECONCILIATION_REQUIRED','AMBIGUOUS_NOT_ABSENCE')
        self.assertEqual(self.counts(),(1,1),'OLD_EFFECT_PRESERVED')
        self.assertEqual(self.engine.structural_remaining,400,'NO_FALSE_DEBIT')

    def test_expiry_after_effect_is_reconciliation(self):
        self.start(fault=lambda point:self.clock.advance(seconds=301) if point=='before_finalize' else None)
        row=self.submit()
        self.assertEqual(row['state'],'RECONCILIATION_REQUIRED','FINALIZATION_EXPIRED')
        self.assertEqual(self.counts(),(1,1),'EFFECT_NOT_UNDONE')
        self.assertEqual(self.engine.structural_remaining,400,'NO_FALSE_FINALIZATION')

    def test_crash_after_local_commit_replays(self):
        def fault(point):
            if point=='after_ledger': raise RuntimeError('simulated process stop')
        self.start(fault=fault)
        with self.assertRaisesRegex(RuntimeError,'simulated'):self.submit()
        self.assertEqual(self.gateway.record('release-1')['state'],'TARGET_COMMITTED','CRASH_SEAM_PRESERVED')
        self.reopen()
        self.clock.advance(seconds=301)
        row=self.gateway.recover('release-1')
        self.assertEqual(row['state'],'COMMITTED','LOCAL_REPLAY_AFTER_CRASH')
        self.assertEqual(self.counts(),(1,1),'NO_POST_AFTER_LOCAL_COMMIT')
        self.assertEqual(self.engine.structural_remaining,360,'NO_SECOND_LOCAL_DEBIT')

    def test_invalid_receipt_is_not_success(self):
        self.start()
        append=self.client.append
        def corrupt(*args):
            result=append(*args)
            result['payload_hash']='C'*64
            return result
        self.client.append=corrupt
        row=self.submit()
        self.assertEqual(row['state'],'RECONCILIATION_REQUIRED','RECEIPT_CHECKED')
        self.assertEqual(row['reason'],'TARGET_RECEIPT_BINDING','RECEIPT_REASON')
        self.assertEqual(self.engine.structural_remaining,400,'BAD_RECEIPT_NO_DEBIT')

    def test_outbox_tampering_is_refused(self):
        self.start()
        self.submit()
        with dr.database(self.path/'outbox.sqlite') as db:
            body=db.execute('SELECT body FROM outbox').fetchone()[0]
            db.execute('UPDATE outbox SET body=?',(body.replace('release-1','release-2'),))
        with self.assertRaisesRegex(dr.ReleaseError,'OUTBOX_AUTHENTICATION',msg='OUTBOX_AUTHENTICATED'):
            self.gateway.recover('release-1')

    def test_target_stale_head_and_key_conflict(self):
        self.start()
        row=self.submit()
        with self.assertRaisesRegex(dr.ReleaseError,'STALE_HEAD',msg='TARGET_CAS'):
            self.client.append({**self.op,'document_id':'second','idempotency_key':'second'},'B'*64,'2026-08-01T10:05:00Z')
        with self.assertRaisesRegex(dr.ReleaseError,'TARGET_IDEMPOTENCY_CONFLICT',msg='TARGET_KEY_BINDING'):
            self.client.append({**self.op,'content_base64':base64.b64encode(b'different').decode()},row['permit_hash'],'2026-08-01T10:05:00Z')
        with self.assertRaisesRegex(dr.ReleaseError,'TARGET_PERMIT_REUSE',msg='TARGET_PERMIT_SINGLE_USE'):
            self.client.append({**self.op,'document_id':'second','idempotency_key':'second','expected_head':row['downstream']['head']},row['permit_hash'],'2026-08-01T10:05:00Z')
        self.assertEqual(self.counts(),(1,1),'TARGET_REFUSALS_NO_EFFECT')


    def test_impostor_receipt_cannot_debit(self):
        self.start()
        self.stop()
        case = self
        class Impostor(BaseHTTPRequestHandler):
            def log_message(self,*args): pass
            def do_POST(self):
                wire=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                op=wire['operation']
                seed={'operation_hash':dr.digest(op),'previous_head':op['expected_head'],
                      'payload_hash':dr.payload_hash(op),'effective_at':'2026-08-01T10:00:00Z',
                      'target_system_id':op['target_system_id'],'idempotency_key':op['idempotency_key'],
                      'permit_hash':wire['permit_hash']}
                body=dr.encode({**seed,'head':dr.digest(seed)}).encode('ascii')
                self.send_response(200)
                self.send_header('Content-Length',str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        fake=HTTPServer(('127.0.0.1',self.port),Impostor)
        thread=threading.Thread(target=fake.handle_request)
        thread.start()
        try:
            with self.assertRaisesRegex(dr.ReleaseError,'TARGET_RESPONSE_AUTH',msg='IMPOSTOR_REFUSED'):
                self.submit()
        finally:
            thread.join(timeout=4)
            fake.server_close()
        self.assertEqual(self.counts(),(0,0),'IMPOSTOR_NO_TARGET_EFFECT')
        self.assertEqual(self.engine.structural_remaining,400,'IMPOSTOR_NO_DEBIT')

    def test_incomplete_headers_have_read_timeout(self):
        self.start()
        stalled=socket.create_connection(('127.0.0.1',self.port),timeout=30)
        try:
            stalled.sendall(b'GET /head HTTP/1.0\r\n')
            try:
                result=self.read_client.call('GET','/head')
            except TimeoutError:
                self.fail('EARLY_HEADER_TIMEOUT')
            self.assertEqual(result['head'],dr.GENESIS,'VALID_REQUEST_AFTER_STALL')
        finally:
            stalled.close()



    def test_target_expired_request_cannot_create_first_effect(self):
        self.start()
        with self.assertRaisesRegex(dr.ReleaseError,'TARGET_REQUEST_EXPIRED',msg='TARGET_DEADLINE'):
            self.client.append(self.op,'A'*64,'2026-08-01T09:59:59Z')
        self.assertEqual(self.counts(),(0,0),'NO_DELAYED_FIRST_EFFECT')
        self.assertEqual(self.submit()['state'],'COMMITTED','DEADLINE_POSITIVE_CONTROL')

    def test_invalid_request_mac_is_refused(self):
        self.start()
        body={'operation':self.op,'permit_hash':'A'*64,'expires_at':'2026-08-01T10:05:00Z'}
        with self.assertRaisesRegex(dr.ReleaseError,'TARGET_CREDENTIAL',msg='REQUEST_MAC_REQUIRED'):
            self.client.call('POST','/append',body,{'X-Request-MAC':'0'*64})
        self.assertEqual(self.counts(),(0,0),'NO_UNAUTHENTICATED_EFFECT')
        self.assertEqual(self.submit()['state'],'COMMITTED','MAC_POSITIVE_CONTROL')


    def test_authentic_response_replay_is_refused(self):
        self.start()
        origin_port = self.port
        captured, nonces = [], []
        class Relay(BaseHTTPRequestHandler):
            def log_message(self, *args): pass
            def do_GET(self):
                nonces.append(self.headers['X-Nonce'])
                if len(nonces) == 2:
                    status, body, signature = captured[0]
                else:
                    conn = dr.http.client.HTTPConnection('127.0.0.1', origin_port, timeout=30)
                    try:
                        conn.request('GET', self.path, headers=dict(self.headers))
                        response = conn.getresponse()
                        status = response.status
                        body = response.read()
                        signature = response.getheader('X-Response-MAC')
                    finally:
                        conn.close()
                    captured.append((status, body, signature))
                self.send_response(status)
                self.send_header('Content-Length', str(len(body)))
                self.send_header('X-Response-MAC', signature)
                self.end_headers()
                self.wfile.write(body)
        relay = HTTPServer(('127.0.0.1', 0), Relay)
        thread = threading.Thread(target=relay.serve_forever, kwargs={'poll_interval': 0.01})
        thread.start()
        client = dr.Client(relay.server_port, self.reader, 'reader')
        try:
            try:
                current = client.call('GET', '/head')
            except dr.ReleaseError as exc:
                self.fail('LIVE_RESPONSE_POSITIVE: ' + exc.code)
            self.assertEqual(current, {'head': dr.GENESIS}, 'LIVE_RESPONSE_BYTES')
            with self.assertRaisesRegex(dr.ReleaseError, 'TARGET_RESPONSE_AUTH', msg='CROSS_REQUEST_REPLAY'):
                client.call('GET', '/head')
            self.assertEqual(client.call('GET', '/head'), current, 'FRESH_RESPONSE_AFTER_REPLAY')
            self.assertEqual(len(set(nonces)), 3, 'DISTINCT_REQUEST_NONCES')
            self.assertEqual(captured[0][1], captured[1][1], 'UNCHANGED_RESPONSE_BODY')
        finally:
            relay.shutdown()
            relay.server_close()
            thread.join(timeout=4)
        self.assertEqual(self.counts(), (0, 0), 'REPLAY_TEST_READ_ONLY')

    def test_mac_distinguishes_each_message_field(self):
        original = ['response', 'a'*48, 'GET', '/head', 200, b'{"head":"A"}']
        fields = ['direction', 'nonce', 'method', 'path', 'status', 'body']
        alternatives = ['request', 'b'*48, 'POST', '/documents/other', 409, b'{"head":"B"}']
        signature = dr.wire_mac(self.reader, *original)
        for index, field in enumerate(fields):
            with self.subTest(field=field):
                changed = original.copy()
                changed[index] = alternatives[index]
                self.assertNotEqual(signature, dr.wire_mac(self.reader, *changed), 'MAC_BINDS_' + field)
        self.assertEqual(signature, dr.wire_mac(self.reader, *original), 'MAC_EXACT_REPLAY')

    def test_target_start_does_not_resolve_its_own_address(self):
        # The target printed its port only after the HTTP server resolved the bound address back to a
        # host name. Where reverse lookup is slow (seen on hosted macOS) a start outlasted the scenario's
        # ten-second wait. Both lookups fail in this child, so the port line arrives only without them.
        boot = ('import runpy, socket, sys\n'
                'def refuse(*args, **kwargs):\n'
                '    raise AssertionError("TARGET_START_RESOLVED_ITS_ADDRESS")\n'
                'socket.getfqdn = socket.gethostbyaddr = refuse\n'
                'sys.argv = sys.argv[1:]\n'
                'runpy.run_path(sys.argv[0], run_name="__main__")\n')
        process = subprocess.Popen([sys.executable, '-B', '-u', '-c', boot, str(Path(dr.__file__))], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding='utf-8')
        try:
            process.stdin.write(json.dumps({'database': str(self.path/'start.sqlite'), 'target_id': self.op['target_system_id'],
                'fixed_time': '2026-08-01T10:00:00Z', 'reader': self.reader, 'executor': self.executor,
                'drop_first_response': False})+'\n')
            process.stdin.flush()
            # The scenario waits a minute for this line (scenario.py); a start that hangs fails here by name.
            lines = queue.Queue()
            threading.Thread(target=lambda: lines.put(process.stdout.readline()), daemon=True).start()
            try:
                line = lines.get(timeout=60)
            except queue.Empty:
                self.fail('TARGET_START_TIMEOUT')
            if not line:
                process.wait(timeout=30)
                self.fail(process.stderr.read())
            self.assertGreater(json.loads(line)['port'], 0, 'TARGET_START_PORT')
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=30)
            for stream in (process.stdin, process.stdout, process.stderr):
                stream.close()

    # The target alone, in this process.

    def target(self, clock=lambda: '2026-08-01T10:00:00Z'):
        return dr.Target(self.path/'target.sqlite', self.op['target_system_id'], clock)

    def test_operation_values_are_refused_by_name(self):
        self.assertEqual(dr.operation(self.op), b'Actual document bytes\n')
        for value in (None, [], {}, {**self.op, 'extra': 'x'}):
            with self.subTest(value=str(value)[:20]), self.assertRaisesRegex(dr.ReleaseError, '^OPERATION_FIELDS$'):
                dr.operation(value)
        for field, code, values in [('document_id', 'OPERATION_IDENTIFIER', ('../outside', None)),
                                    ('target_system_id', 'OPERATION_IDENTIFIER', ('a' * 129,)),
                                    ('idempotency_key', 'OPERATION_IDENTIFIER', ('',)),
                                    ('expected_head', 'OPERATION_HEAD', ('a' * 64, None)),
                                    ('content_base64', 'OPERATION_CONTENT', (None, 'QQ', 'QR==', '\u00e9' * 4))]:
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaisesRegex(dr.ReleaseError, '^' + code + '$'):
                    dr.operation({**self.op, field: value})

    def test_target_refuses_by_name_and_writes_nothing(self):
        target, later = self.target(), '2026-08-01T10:00:01Z'
        first = target.append(self.op, 'A'*64, later)
        self.assertEqual(target.read(), {'head': first['head']})
        next_op = {**self.op, 'document_id': 'second', 'idempotency_key': 'second', 'expected_head': first['head']}
        for op, permit, expires, code in [
                (next_op, None, later, 'TARGET_PERMIT_HASH'), (next_op, 'b'*64, later, 'TARGET_PERMIT_HASH'),
                ({**next_op, 'target_system_id': 'other-target'}, 'B'*64, later, 'TARGET_MISMATCH'),
                (next_op, 'B'*64, None, 'TARGET_EXPIRY'), (next_op, 'B'*64, 'tomorrow', 'TARGET_EXPIRY'),
                (next_op, 'B'*64, '2026-08-01T10:05:00', 'TARGET_EXPIRY'),
                # The deadline itself is already too late.
                (next_op, 'B'*64, '2026-08-01T10:00:00Z', 'TARGET_REQUEST_EXPIRED'),
                (next_op, 'A'*64, later, 'TARGET_PERMIT_REUSE'),
                ({**next_op, 'expected_head': dr.GENESIS}, 'B'*64, later, 'STALE_HEAD'),
                ({**next_op, 'document_id': 'release-1'}, 'B'*64, later, 'DOCUMENT_EXISTS'),
                ({**self.op, 'document_id': 'second'}, 'A'*64, later, 'TARGET_IDEMPOTENCY_CONFLICT'),
                (self.op, 'B'*64, later, 'TARGET_IDEMPOTENCY_CONFLICT')]:
            with self.subTest(code=code, permit=permit), self.assertRaisesRegex(dr.ReleaseError, '^' + code + '$'):
                target.append(op, permit, expires)
            self.assertEqual((self.counts(), target.read()), ((1, 1), {'head': first['head']}))
        for moment in (None, 'noon', '2026-08-01T10:00:00'):
            with self.subTest(clock=moment), self.assertRaisesRegex(dr.ReleaseError, '^TARGET_CLOCK$'):
                self.target(lambda: moment).append(next_op, 'B'*64, later)
            self.assertEqual((self.counts(), target.read()), ((1, 1), {'head': first['head']}))
        # The same request is answered with the same receipt, also after its deadline and with one nobody can read.
        self.assertEqual(self.target(lambda: '2026-08-01T11:00:00Z').append(self.op, 'A'*64, later), first)
        self.assertEqual(target.append(self.op, 'A'*64, 'tomorrow'), first, 'A_FINISHED_REQUEST_KEEPS_ITS_RECEIPT')
        self.assertEqual(target.read('release-1'), {'content_base64': self.op['content_base64']})
        for name in ('', 'Release-1', '\u00e9', '\ud800', b'release-1', 2**70, ['release-1'], {}):
            with self.subTest(document=str(name)[:9].encode('ascii', 'replace')):
                self.assertIsNone(target.read(name))
        self.assertEqual(target.append(next_op, 'B'*64, later)['previous_head'], first['head'])
        self.assertEqual(self.counts(), (2, 2))

    def test_target_keeps_a_competing_writer_out_between_its_checks_and_its_writes(self):
        attempts = []
        def clock():
            with closing(sqlite3.connect(self.path/'target.sqlite', timeout=0)) as other:
                try:
                    other.execute("UPDATE head SET value='CHANGED'")
                    other.commit()
                    attempts.append('WRITTEN')
                except sqlite3.OperationalError as exc:
                    attempts.append(str(exc))
            return '2026-08-01T10:00:00Z'
        receipt = self.target(clock).append(self.op, 'A'*64, '2026-08-01T10:05:00Z')
        self.assertEqual(attempts, ['database is locked'])
        self.assertEqual(self.target().read(), {'head': receipt['head']})

    def test_target_failure_between_its_writes_leaves_none_of_them(self):
        target = self.target()
        with dr.database(self.path/'target.sqlite') as db:
            db.execute("CREATE TRIGGER stop BEFORE UPDATE ON head BEGIN SELECT RAISE(ABORT, 'STOPPED'); END")
        with self.assertRaisesRegex(sqlite3.IntegrityError, 'STOPPED'):
            target.append(self.op, 'A'*64, '2026-08-01T10:05:00Z')
        self.assertEqual((self.counts(), target.read()), ((0, 0), {'head': dr.GENESIS}))
        with dr.database(self.path/'target.sqlite') as db:
            db.execute('DROP TRIGGER stop')
        target.append(self.op, 'A'*64, '2026-08-01T10:05:00Z')
        self.assertEqual(self.counts(), (1, 1))

    def test_target_records_the_moment_it_compared_with_the_deadline(self):
        moments = iter(['2026-08-01T10:00:00Z', '2026-08-01T10:05:00Z'])
        receipt = self.target(lambda: next(moments)).append(self.op, 'A'*64, '2026-08-01T10:05:00Z')
        self.assertEqual(receipt['effective_at'], '2026-08-01T10:00:00Z')

    # The target process on the wire.

    def send(self, method, path, raw=b'', identity='executor', key=None, headers=None, nonce='a'*48):
        """One request with a valid MAC over exactly these bytes, unless a header says otherwise."""
        key = key or {'reader': self.reader, 'executor': self.executor}.get(identity, 'unknown')
        connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=30)
        try:
            connection.request(method, path, body=raw, headers={'X-Identity': identity, 'X-Nonce': nonce,
                'X-Request-MAC': dr.wire_mac(key, 'request', nonce, method, path, 0, raw), **(headers or {})})
            response = connection.getresponse()
            return response.status, json.loads(response.read()), response.headers
        finally:
            connection.close()

    def test_target_process_answers_each_bad_request_by_name(self):
        self.start()
        good = {'operation': self.op, 'permit_hash': 'A'*64, 'expires_at': '2026-08-01T10:05:00Z'}
        raw = dr.encode(good).encode('ascii')
        for body, status, code in [(b'{', 400, 'INVALID_JSON'), (b'\xff\xfe\xfd', 400, 'INVALID_JSON'),
                                   (b'[' * 200000, 400, 'INVALID_JSON'),
                                   (dr.encode(list(good)).encode(), 409, 'WIRE_FIELDS'),
                                   (dr.encode({**good, 'extra': 1}).encode(), 409, 'WIRE_FIELDS'),
                                   (dr.encode({**good, 'expires_at': 5}).encode(), 409, 'TARGET_EXPIRY'),
                                   (dr.encode({**good, 'operation': None}).encode(), 409, 'OPERATION_FIELDS')]:
            with self.subTest(body=body[:12], code=code):
                self.assertEqual(self.send('POST', '/append', body)[:2], (status, {'error': code}))
        for length in ('0', '-1', 'many', '1_0', '16777217', '9'*5000):
            with self.subTest(length=length[:9]):
                self.assertEqual(self.send('POST', '/append', b'', headers={'Content-Length': length})[:2],
                                 (409, {'error': 'BODY_SIZE'}))
        refused = (403, {'error': 'TARGET_CREDENTIAL'})
        for changed in ({'nonce': 'a'*47}, {'nonce': 'A'*48}, {'key': 'unknown'}, {'identity': 'reader'},
                        {'headers': {'X-Request-MAC': '\u00e9'*64}}):
            with self.subTest(changed=str(changed)[:30]):
                self.assertEqual(self.send('POST', '/append', raw, **changed)[:2], refused)
        self.assertEqual(self.send('GET', '/head', key='unknown')[:2], refused)
        for method, path in (('POST', '/other'), ('GET', '/other'), ('GET', '/documents/release-1')):
            with self.subTest(method=method, path=path):
                body = raw if method == 'POST' else b''
                self.assertEqual(self.send(method, path, body)[:2], (404, {'error': 'NOT_FOUND'}))
        self.assertEqual(self.counts(), (0, 0))
        status, receipt, headers = self.send('POST', '/append', raw)
        self.assertEqual((status, receipt['permit_hash'], headers['Content-Type'], headers['Content-Length']),
                         (200, 'A'*64, 'application/json', str(len(dr.encode(receipt)))))
        self.assertEqual(self.send('GET', '/documents/release-1')[1], {'content_base64': self.op['content_base64']})
        # A path of the same length under another name reads no document.
        self.assertEqual(self.send('GET', '/something/release-1')[:2], (404, {'error': 'NOT_FOUND'}))

    def test_target_process_signs_no_answer_with_another_configured_value(self):
        # The database path stands in the same configuration as the credentials, and is no secret.
        self.start()
        status, answer, headers = self.send('GET', '/head', identity='database', key=str(self.path/'target.sqlite'))
        self.assertEqual((status, answer, headers['X-Response-MAC']), (403, {'error': 'TARGET_CREDENTIAL'}, None))
        self.assertRegex(self.send('GET', '/head')[2]['X-Response-MAC'], '^[a-f0-9]{64}$')

    def test_target_process_waits_longer_for_a_body_than_for_a_header(self):
        self.start()
        raw = dr.encode({'operation': self.op, 'permit_hash': 'A'*64, 'expires_at': '2026-08-01T10:05:00Z'}).encode()
        mac = dr.wire_mac(self.executor, 'request', 'a'*48, 'POST', '/append', 0, raw)
        head = '\r\n'.join(['POST /append HTTP/1.0', 'Content-Length: %d' % len(raw), 'X-Identity: executor',
                            'X-Nonce: ' + 'a'*48, 'X-Request-MAC: ' + mac, '', ''])
        with socket.create_connection(('127.0.0.1', self.port), timeout=30) as slow:
            slow.sendall(head.encode('ascii'))
            time.sleep(1.2)
            slow.sendall(raw)
            self.assertRegex(slow.makefile('rb').readline(), rb'^HTTP/1\.0 200 ')
        self.assertEqual(self.counts(), (1, 1))

    def test_target_process_without_a_fixed_time_uses_the_wall_clock(self):
        self.fixed_time = None
        self.start()
        now = datetime.now(timezone.utc).replace(microsecond=0)
        with self.assertRaisesRegex(dr.ReleaseError, '^TARGET_REQUEST_EXPIRED$'):
            self.client.append(self.op, 'A'*64, (now - timedelta(seconds=1)).isoformat())
        receipt = self.client.append(self.op, 'A'*64, (now + timedelta(minutes=5)).isoformat())
        self.assertLess(abs(datetime.fromisoformat(receipt['effective_at']) - now), timedelta(minutes=1))

    def test_target_process_needs_two_different_long_credentials(self):
        good = {'reader': 'r'*32, 'executor': 'e'*32, 'database': 'unused', 'target_id': 'unused'}
        with patch.object(dr, 'Target', side_effect=RuntimeError('CREDENTIALS_ACCEPTED')):
            with self.assertRaisesRegex(RuntimeError, '^CREDENTIALS_ACCEPTED$'):
                dr.serve(good)
            for changed in ({'reader': 'r'*31}, {'executor': 'e'*31}, {'executor': None}, {'reader': ['r']*32},
                            {'executor': 'r'*32}):
                with self.subTest(changed=changed), \
                     self.assertRaisesRegex(dr.ReleaseError, '^CREDENTIAL_CONFIGURATION$'):
                    dr.serve({**good, **changed})

    def test_client_closes_its_connection_after_a_failure(self):
        self.start()
        opened = []
        class Failing(http.client.HTTPConnection):
            def getresponse(self):
                opened.append((self, self.sock))
                raise TimeoutError
        with patch.object(dr.http.client, 'HTTPConnection', Failing), self.assertRaises(TimeoutError):
            self.read_client.call('GET', '/head')
        (connection, sock), = opened
        self.assertEqual((connection.sock, sock.fileno()), (None, -1))

    def test_client_refuses_an_oversized_or_unreadable_authentication(self):
        case, answers = self, {}
        class Peer(BaseHTTPRequestHandler):
            def log_message(self, *args): pass
            def do_GET(self):
                body = answers['body']
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.send_header('X-Response-MAC', answers['mac'] or dr.wire_mac(
                    case.reader, 'response', self.headers['X-Nonce'], 'GET', self.path, 200, body))
                self.end_headers()
                self.wfile.write(body)
        peer = HTTPServer(('127.0.0.1', 0), Peer)
        thread = threading.Thread(target=peer.serve_forever, kwargs={'poll_interval': 0.01})
        thread.start()
        try:
            client = dr.Client(peer.server_port, self.reader, 'reader')
            with patch.object(dr, 'MAX_BODY', 100):
                for size, mac, refused in ((100, None, False), (101, None, True), (100, '\u00e9'*64, True),
                                           (100, 'a', True)):
                    answers.update(body=b'"' + b'x'*(size - 2) + b'"', mac=mac)
                    with self.subTest(size=size, mac=mac):
                        if refused:
                            with self.assertRaisesRegex(dr.ReleaseError, '^TARGET_RESPONSE_AUTH$'):
                                client.call('GET', '/head')
                        else:
                            self.assertEqual(client.call('GET', '/head'), 'x'*98)
        finally:
            peer.shutdown()
            peer.server_close()
            thread.join(timeout=4)

    # The gateway and its outbox.

    def outbox(self, statement, *values):
        with dr.database(self.path/'outbox.sqlite') as db:
            db.execute(statement, values)

    def test_gateway_refuses_a_changed_request_under_a_used_key(self):
        self.start()
        for intent in (None, [], {**self.intent, 'resource_claims': {'document_units': 2}}):
            with self.subTest(intent=str(intent)[:10]), \
                 self.assertRaisesRegex(dr.ReleaseError, '^DOCUMENT_INTENT_BINDING$'):
                self.gateway.submit(self.op, intent, self.evidence)
        with self.assertRaisesRegex(dr.ReleaseError, '^OPERATION_FIELDS$'):
            self.gateway.submit({'idempotency_key': 'release-1'}, self.intent, self.evidence)
        endless = []
        endless.append(endless)
        for odd in (b'bytes', {1, 2}, float('nan'), threading.Lock(), {1: 'a', 'b': 2}, endless):
            for position in range(3):
                request = [self.op, self.intent, self.evidence]
                request[position] = {**request[position], 'odd': odd}
                with self.subTest(odd=type(odd).__name__, position=position), \
                     self.assertRaisesRegex(dr.ReleaseError, '^REQUEST_JSON$'):
                    self.gateway.submit(*request)
        for key in ('release-1', None, [1], 2**70, '\ud800'):
            with self.subTest(key=str(key)[:9].encode('ascii', 'replace')), \
                 self.assertRaisesRegex(dr.ReleaseError, '^OUTBOX_MISSING$'):
                self.gateway.recover(key)
        first = self.submit()
        with self.assertRaisesRegex(dr.ReleaseError, '^GATEWAY_IDEMPOTENCY_CONFLICT$'):
            self.gateway.submit(self.op, self.intent, {**self.evidence, 'collected_by': 'another-hand'})
        self.assertEqual(self.gateway.record('release-1'), first)
        self.assertEqual(self.submit(), first)
        self.assertEqual((self.counts(), self.engine.structural_remaining), ((1, 1), 360))

    def test_outbox_changed_by_another_hand_is_refused_by_name(self):
        self.start()
        self.submit()
        with dr.database(self.path/'outbox.sqlite') as db:
            stored = db.execute('SELECT request_key,body,mac FROM outbox').fetchone()
        for column, value in (('body', stored[1] + ' '), ('body', '\u00e9'), ('body', b'\xff'), ('mac', '\u00e9'*64),
                              ('mac', b'\x00'), ('mac', '0'*64)):
            self.outbox('UPDATE outbox SET ' + column + '=?', value)
            with self.subTest(column=column, value=value), \
                 self.assertRaisesRegex(dr.ReleaseError, '^OUTBOX_AUTHENTICATION$'):
                self.gateway.recover('release-1')
            self.outbox('UPDATE outbox SET body=?,mac=?', *stored[1:])
        self.outbox('UPDATE outbox SET body=CAST(? AS TEXT)', b'\xff')
        with self.assertRaisesRegex(dr.ReleaseError, '^OUTBOX_AUTHENTICATION$'):
            self.gateway.recover('release-1')
        # The same bytes under another type are the same row, since the key covers the bytes.
        self.outbox('UPDATE outbox SET body=CAST(? AS BLOB),mac=CAST(? AS BLOB)', *stored[1:])
        self.assertEqual(self.gateway.recover('release-1')['state'], 'COMMITTED')
        # An authentic row moved to another request does not answer for that request.
        self.outbox('UPDATE outbox SET body=?,request_key=?', stored[1], 'release-2')
        with self.assertRaisesRegex(dr.ReleaseError, '^OUTBOX_KEY_BINDING$'):
            self.gateway.recover('release-2')
        # A table that another hand made anew may hold nothing in a column.
        self.outbox('DROP TABLE outbox')
        self.outbox('CREATE TABLE outbox (request_key TEXT, body TEXT, mac TEXT)')
        for key, body, mac in (('no body', None, stored[2]), ('no mac', stored[1], None)):
            self.outbox('INSERT INTO outbox VALUES (?,?,?)', key, body, mac)
            with self.subTest(row=key), self.assertRaisesRegex(dr.ReleaseError, '^OUTBOX_AUTHENTICATION$'):
                self.gateway.recover(key)
        self.assertEqual(self.counts(), (1, 1))

    def test_a_stop_at_each_point_is_recovered_to_one_effect(self):
        for point, state in (('after_prepare', 'PREPARED'), ('after_target', 'AMBIGUOUS'),
                             ('before_finalize', 'TARGET_COMMITTED'), ('after_ledger', 'TARGET_COMMITTED')):
            with self.subTest(point=point):
                self.doCleanups()
                self.setUp()
                def fault(reached):
                    if reached == point:
                        raise OSError('synthetic stop')
                self.start(fault=fault)
                with self.assertRaisesRegex(OSError, '^synthetic stop$'):
                    self.submit()
                self.assertEqual(self.gateway.record('release-1')['state'], state)
                self.reopen()
                row = self.gateway.recover('release-1')
                self.assertEqual((row['state'], self.counts(), self.engine.structural_remaining),
                                 ('COMMITTED', (1, 1), 360))

    def test_the_outbox_says_a_call_may_have_happened_before_it_happens(self):
        self.start()
        append, seen = self.client.append, []
        def watched(*args):
            seen.append(self.gateway.record('release-1')['state'])
            raise KeyboardInterrupt
        self.client.append = watched
        with self.assertRaises(KeyboardInterrupt):
            self.submit()
        self.assertEqual((seen, self.gateway.record('release-1')['state']), (['CALLING'], 'CALLING'))
        self.client.append = append
        self.assertEqual(self.gateway.recover('release-1')['state'], 'COMMITTED')

    def test_a_lost_target_is_named_in_the_outbox(self):
        self.start()
        self.stop()
        with self.assertRaises(ConnectionRefusedError):
            self.submit()
        row = self.gateway.record('release-1')
        self.assertEqual((row['state'], row['reason']), ('AMBIGUOUS', 'ConnectionRefusedError'))

    def test_a_closed_release_is_not_opened_again(self):
        self.start(fault=lambda point: setattr(self, 'hold', True) if point == 'after_prepare' else None)
        evaluate = self.engine.evaluate_intent
        calls = []
        def second_refused(*args, **kwargs):
            calls.append(args)
            if len(calls) == 2:
                raise ContractViolation('SYNTHETIC_REFUSAL')
            return evaluate(*args, **kwargs)
        self.engine.evaluate_intent = second_refused
        row = self.submit()
        self.assertEqual((row['state'], row['reason']), ('NOT_EXECUTED', 'SYNTHETIC_REFUSAL'))
        self.assertEqual(self.gateway.recover('release-1'), row)
        self.assertEqual(self.submit(), row)
        self.gateway._save({**row, 'state': 'RECONCILIATION_REQUIRED'})
        self.assertEqual(self.gateway.recover('release-1')['state'], 'RECONCILIATION_REQUIRED')
        self.assertEqual((len(calls), self.counts()), (2, (0, 0)))

    def test_a_permit_of_another_ledger_does_not_continue_a_release(self):
        def fault(point):
            if point == 'after_prepare':
                raise OSError('synthetic stop')
        self.start(fault=fault)
        with self.assertRaises(OSError):
            self.submit()
        first = self.gateway.record('release-1')
        outbox, self.path = self.path/'outbox.sqlite', self.path/'other'
        self.path.mkdir()
        self.clock.advance(seconds=1)
        other = self.restore_engine()
        self.path = self.path.parent
        other.activate(self.declaration['governance']['approval_owner_id'], 'evidence://synthetic/activation',
                       actor_scope='nc25.governance')
        other.issue_grant(self.grant, actor_scope='nc25.governance')
        for state, closed in (('PREPARED', 'NOT_EXECUTED'), ('AMBIGUOUS', 'RECONCILIATION_REQUIRED')):
            gateway = dr.Gateway(other, self.client, outbox, self.outbox_key)
            gateway._save({**first, 'state': state})
            with self.subTest(state=state):
                row = gateway.recover('release-1')
                self.assertEqual((row['state'], row['reason'], self.counts()), (closed, 'PERMIT_BINDING', (0, 0)))
                self.assertEqual(gateway.record('release-1'), row)

    def test_only_a_contract_refusal_closes_a_release(self):
        # An integrity failure or an unknown error says nothing about this release, so the row stays as it was.
        def stop(point):
            if point == wanted:
                raise OSError('synthetic stop')
        for wanted, method, state in (('after_prepare', 'evaluate_intent', 'PREPARED'),
                                      ('before_finalize', 'commit_execution', 'TARGET_COMMITTED')):
            self.doCleanups()
            self.setUp()
            self.start(fault=stop)
            with self.assertRaises(OSError):
                self.submit()
            self.gateway.fault = lambda point: None
            for error in (IntegrityViolation('SYNTHETIC_DAMAGE'), RuntimeError('unknown')):
                with self.subTest(method=method, error=str(error)), \
                     patch.object(self.engine, method, side_effect=error):
                    with self.assertRaises(type(error)) as raised:
                        self.gateway.recover('release-1')
                    self.assertIs(raised.exception, error)
                    self.assertEqual(self.gateway.record('release-1')['state'], state)
            with patch.object(self.engine, method, side_effect=ContractViolation('SYNTHETIC_REFUSAL')):
                row = self.gateway.recover('release-1')
            closed = 'NOT_EXECUTED' if state == 'PREPARED' else 'RECONCILIATION_REQUIRED'
            self.assertEqual((row['state'], row['reason']), (closed, 'SYNTHETIC_REFUSAL'))
            self.assertEqual(self.gateway.record('release-1'), row)

    def test_a_receipt_with_any_changed_part_is_not_finalized(self):
        self.start()
        real = self.client.append
        def rehashed(receipt, **changed):
            body = {k: v for k, v in {**receipt, **changed}.items() if k != 'head'}
            return {**body, 'head': dr.digest(body)}
        cases = [lambda r: None, lambda r: [r], lambda r: rehashed(r, extra='x'), lambda r: {**r, 'head': 'B'*64},
                 lambda r: {k: v for k, v in r.items() if k != 'effective_at'}]
        cases += [lambda r, field=field: rehashed(r, **{field: 'other'}) for field in
                  ('operation_hash', 'previous_head', 'permit_hash', 'payload_hash', 'target_system_id',
                   'idempotency_key')]
        for index, change in enumerate(cases):
            self.client.append = lambda *args: change(real(*args))
            gateway = dr.Gateway(self.engine, self.client, self.path/('outbox-%d.sqlite' % index), self.outbox_key)
            with self.subTest(index=index):
                row = gateway.submit(self.op, self.intent, self.evidence)
                self.assertEqual((row['state'], row['reason']), ('RECONCILIATION_REQUIRED', 'TARGET_RECEIPT_BINDING'))
                self.assertEqual(gateway.record('release-1'), row)
                self.assertEqual(self.engine.structural_remaining, 400)
        self.client.append = real
        self.assertEqual(self.submit()['state'], 'COMMITTED')

    def test_a_row_whose_document_is_not_the_intended_one_is_not_sent(self):
        self.start(fault=lambda point: self.stop())
        with self.assertRaises(ConnectionRefusedError):
            self.submit()
        row = self.gateway.record('release-1')
        self.client.append = lambda *args: self.fail('UNBOUND_DOCUMENT_SENT')
        self.gateway._save({**row, 'op': {**row['op'], 'document_id': 'other'}})
        with self.assertRaisesRegex(dr.ReleaseError, '^DOCUMENT_INTENT_BINDING$'):
            self.gateway.recover('release-1')

    def test_a_committed_row_must_carry_the_receipt_of_the_ledger(self):
        self.start()
        row = self.submit()
        self.gateway._save({**row, 'ledger_receipt': {**row['ledger_receipt'], 'extra': 'x'}})
        with self.assertRaisesRegex(dr.ReleaseError, '^LEDGER_RECEIPT_BINDING$'):
            self.gateway.recover('release-1')
        self.gateway._save({**row, 'state': 'SOME_LATER_STATE'})
        with self.assertRaisesRegex(dr.ReleaseError, '^OUTBOX_STATE$'):
            self.gateway.recover('release-1')


if __name__=='__main__':
    unittest.main(verbosity=2)
