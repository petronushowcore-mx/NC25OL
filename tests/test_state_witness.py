"""Working-mode rollback, fresh witness and crash recovery scenarios."""
from contextlib import closing
import copy
import json
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'sdk/python'))
from nc25_universal_ledger import (
    UniversalConnectionLedger, Ed25519DetachedSigner, FixedClock,
    ContractViolation, IntegrityViolation, HmacDetachedSigner, bind_fixture, sha256_hex,
)
from nc25_state_witness import WitnessStore, WitnessClient, ProtectedStateStore, empty_bundle, witness_server
from test_universal_connection import banking_fixtures, document_release_fixtures, otcs_fixtures, ConnectionSuite


class ProtectedStateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.folder = Path(self.tmp.name)
        self.server_key = Ed25519DetachedSigner.generate('witness-test')
        self.client_key = Ed25519DetachedSigner.generate('connector-test')
        self.store = WitnessStore(self.folder / 'remote.sqlite', self.server_key)
        self.server = witness_server(('127.0.0.1', 0), self.store)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop_server)
        self.key = b'synthetic-protected-state-key'
        self.fx = banking_fixtures()
        self.profile, self.declaration, self.grant, self.intent = bind_fixture(self.fx.profile, self.fx.declaration, self.fx.grant, self.fx.intent)
        self.clock = FixedClock(datetime(2026,8,1,10,0,tzinfo=timezone.utc))
        self.client = self.make_client(self.declaration['connector']['connector_id'])
        self.store.enrol(self.client.connector_id, self.client_key.key_id, self.client_key.public_key_bytes())
        self.path = self.folder / 'local.sqlite'
        ProtectedStateStore.create(self.path, self.key, self.client)

    def stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)

    def make_client(self, connector):
        verifier = Ed25519DetachedSigner.from_public_bytes(self.server_key.key_id, self.server_key.public_key_bytes())
        return WitnessClient(f'http://127.0.0.1:{self.server.server_port}', connector, self.client_key, verifier, loopback_development=True)

    def engine(self, **options):
        return UniversalConnectionLedger(self.profile, self.declaration, self.key, clock=self.clock,
            state_path=self.path, state_witness=self.client, **options)

    def active(self):
        engine = self.engine()
        engine.activate(self.fx.approval_owner, 'evidence://test/activation', actor_scope='nc25.governance')
        engine.issue_grant(self.grant, actor_scope='nc25.governance')
        return engine

    def test_working_default_requires_protection(self):
        with self.assertRaisesRegex(ContractViolation,'^PROTECTED_STATE_REQUIRED(?:$|:)'):
            UniversalConnectionLedger(self.profile, self.declaration, self.key)
        demo = UniversalConnectionLedger(self.profile, self.declaration, self.key, runtime_mode='demonstration')
        self.assertIsNone(demo._protected_store)
        with self.assertRaisesRegex(ContractViolation,'^RUNTIME_MODE(?:$|:)'):
            self.engine(runtime_mode='demonstration')

    def test_cold_rollback_after_consumption_is_refused(self):
        engine = self.active()
        old = self.path.read_bytes()
        result = engine.evaluate_intent(self.intent, self.fx.evidence, actor_scope='nc25.operator')
        self.assertEqual(result['disposition'], 'ALLOW')
        request = ConnectionSuite.execution_request(self, engine, result, self.intent)
        engine.commit_execution(request, actor_scope='nc25.executor', route_permit_hash=request['permit_hash'])
        self.assertEqual(engine.structural_remaining, self.fx.capacity - self.fx.action_cost)
        self.path.write_bytes(old)
        with self.assertRaisesRegex(IntegrityViolation, '^WITNESS_STATE_MISMATCH(?:$|:)', msg='[CONTRACT:cold_rollback]'):
            self.engine()

    def test_empty_registry_and_unknown_identity_cannot_enrol_at_runtime(self):
        self.active()
        self.path.write_bytes(b'')
        with self.assertRaisesRegex(IntegrityViolation, '^PROTECTED_STATE_INTEGRITY(?:$|:)'):
            self.engine()
        with self.assertRaisesRegex(ContractViolation, '^WITNESS_ALREADY_STARTED(?:$|:)'):
            ProtectedStateStore.create(self.folder/'new.sqlite', self.key, self.client)
        unknown = self.make_client('unknown-test-connector')
        with self.assertRaisesRegex(ContractViolation, '^WITNESS_UNAVAILABLE(?:$|:)'):
            ProtectedStateStore.create(self.folder/'unknown.sqlite', self.key, unknown)
        self.assertFalse((self.folder/'unknown.sqlite').exists())

    def test_restart_and_exact_execution_replay(self):
        engine = self.active()
        result = engine.evaluate_intent(self.intent, self.fx.evidence, actor_scope='nc25.operator')
        request = ConnectionSuite.execution_request(self, engine, result, self.intent)
        receipt = engine.commit_execution(request, actor_scope='nc25.executor', route_permit_hash=request['permit_hash'])
        head = self.client.read()
        reopened = self.engine()
        self.assertEqual(reopened.commit_execution(request, actor_scope='nc25.executor', route_permit_hash=request['permit_hash']), receipt)
        self.assertEqual(self.client.read(), head)
        self.assertEqual(reopened.structural_remaining, self.fx.capacity-self.fx.action_cost)

    def test_non_event_key_revocation_cannot_be_rolled_back(self):
        engine = self.active()
        engine.rotate_permit_signer(HmacDetachedSigner(b'next-test-key','next'), actor_scope='nc25.governance')
        event_head = engine.ledger.head()
        old = self.path.read_bytes()
        engine.revoke_permit_key('reference-hmac', actor_scope='nc25.governance')
        self.assertEqual(engine.ledger.head(), event_head)
        self.assertIn('reference-hmac', self.engine(permit_signer=engine._permit_signer)._revoked_permit_keys)
        self.path.write_bytes(old)
        with self.assertRaisesRegex(IntegrityViolation, '^WITNESS_STATE_MISMATCH(?:$|:)', msg='[CONTRACT:terminal_fact_rollback]'):
            self.engine()

    def test_signed_response_must_be_fresh_and_from_pinned_key(self):
        real = self.client._exchange
        saved = []
        def capture(envelope):
            result = real(envelope)
            saved.append(result)
            return result
        with patch.object(self.client, '_exchange', side_effect=capture):
            self.client.read()
        with patch.object(self.client, '_exchange', return_value=saved[0]):
            with self.assertRaisesRegex(IntegrityViolation, '^WITNESS_RESPONSE_BINDING(?:$|:)', msg='[CONTRACT:fresh_response]'):
                self.client.read()
        wrong = Ed25519DetachedSigner.generate('witness-test')
        with patch.object(self.client, 'verifier', wrong):
            with self.assertRaisesRegex(IntegrityViolation, '^WITNESS_SIGNATURE(?:$|:)', msg='[CONTRACT:pinned_server_key]'):
                self.client.read()

    def test_witness_cas_and_replay(self):
        before = self.client.read()
        first = self.client.advance('test-op', before, 'A'*64)
        self.assertEqual(first, {'sequence':1,'digest':'A'*64})
        self.assertEqual(self.client.advance('test-op', before, 'A'*64), first)
        with self.assertRaises(ContractViolation, msg='[CONTRACT:changed_replay]'):
            self.client.advance('test-op', before, 'B'*64)
        with self.assertRaises(ContractViolation, msg='[CONTRACT:cas_conflict]'):
            self.client.advance('racing-op', before, 'C'*64)
        self.assertEqual(self.client.read(), first)

    def test_pending_recovers_before_and_after_remote_commit(self):
        engine = self.active()
        advance = self.client.advance
        for phase in ('before', 'after'):
            with self.subTest(phase=phase):
                called=[]
                def lost(*args):
                    called.append(args)
                    if phase == 'after':
                        advance(*args)
                    raise IntegrityViolation('WITNESS_UNAVAILABLE')
                # Distinct durable terminal facts without relying on event count.
                next_signer=HmacDetachedSigner(('key-'+phase).encode(),phase)
                engine.rotate_permit_signer(next_signer, actor_scope='nc25.governance')
                victim='reference-hmac' if phase=='before' else 'before'
                with patch.object(self.client, 'advance', side_effect=lost):
                    with self.assertRaisesRegex(ContractViolation, '^WITNESS_UNAVAILABLE(?:$|:)'):
                        engine.revoke_permit_key(victim, actor_scope='nc25.governance')
                self.assertEqual(len(called),1)
                reopened=self.engine(permit_signer=next_signer)
                self.assertIn(victim,reopened._revoked_permit_keys, msg='[CONTRACT:durable_intent]')
                # Keep current process key custody for the second phase.
                engine._protected_store.restore(engine)

    def test_unavailable_witness_prevents_operation_and_read(self):
        engine=self.active()
        saved=self.path.read_bytes()
        with patch.object(self.client,'read',side_effect=IntegrityViolation('WITNESS_UNAVAILABLE')):
            with self.assertRaisesRegex(ContractViolation,'^WITNESS_UNAVAILABLE(?:$|:)'):
                engine.evaluate_intent(self.intent,self.fx.evidence,actor_scope='nc25.operator')
            with self.assertRaisesRegex(ContractViolation,'^WITNESS_UNAVAILABLE(?:$|:)'):
                engine.ledger_head(actor_scope='nc25.architect')
        self.assertEqual(self.path.read_bytes(),saved)

    def test_every_operation_rechecks_current_head(self):
        engine=self.active()
        saved=self.path.read_bytes()
        engine.evaluate_intent(self.intent,self.fx.evidence,actor_scope='nc25.operator')
        self.path.write_bytes(saved)
        with self.assertRaisesRegex(IntegrityViolation,'^WITNESS_STATE_MISMATCH(?:$|:)', msg='[CONTRACT:warm_rollback]'):
            engine.ledger_head(actor_scope='nc25.architect')

    def test_pending_tamper_is_not_sent_to_witness(self):
        engine=self.active()
        head=self.client.read()
        with patch.object(self.client,'advance',side_effect=IntegrityViolation('WITNESS_UNAVAILABLE')):
            with self.assertRaises(ContractViolation):
                engine.evaluate_intent(self.intent,self.fx.evidence,actor_scope='nc25.operator')
        with closing(sqlite3.connect(self.path)) as db:
            text=db.execute('SELECT body FROM protected_state').fetchone()[0]
            value=json.loads(text)
            value['pending']['bundle']['states'][engine.declaration_hash]['structural_remaining']+=1
            db.execute('UPDATE protected_state SET body=?',(json.dumps(value),))
            db.commit()
        with self.assertRaisesRegex(IntegrityViolation,'^PROTECTED_STATE_INTEGRITY(?:$|:)', msg='[CONTRACT:pending_authentication]'):
            self.engine()
        self.assertEqual(self.client.read(),head)

    def test_scope_refusal_precedes_witness_access(self):
        engine=self.active()
        with patch.object(self.client,'read',side_effect=AssertionError('scope reached witness')):
            with self.assertRaisesRegex(ContractViolation,'^ROLE_SCOPE_MISMATCH(?:$|:)'):
                engine.evaluate_intent(self.intent,self.fx.evidence)


    def test_lineage_and_state_fail_atomically_before_pending(self):
        engine=self.engine()
        original=self.path.read_bytes()
        with patch.object(engine._protected_store,'_write',side_effect=OSError('write failed')):
            with self.assertRaises(OSError):
                engine.activate(self.fx.approval_owner,'evidence://test/activation',actor_scope='nc25.governance')
        self.assertEqual(engine.status,'DRAFT', msg='[CONTRACT:bundle_restore]')
        self.assertIsNone(engine._lineage.record(self.client.connector_id))
        self.assertEqual(self.path.read_bytes(),original)
        self.assertEqual(self.client.read()['sequence'],0)
        engine.activate(self.fx.approval_owner,'evidence://test/activation',actor_scope='nc25.governance')
        self.assertEqual(self.engine().status,'ACTIVE')

    def test_engine_is_restored_when_local_cleanup_fails(self):
        # After a failed write the engine is restored even when the rollback or the close of the
        # local connection raises; that error reaches the caller.
        for broken in ('rollback','close'):
            with self.subTest(cleanup=broken):
                engine=self.engine()
                store=engine._protected_store
                signer=engine._permit_signer.key_id
                opened=store._open
                class Failing:
                    def __init__(self,db):self._db=db
                    def __getattr__(self,name):return getattr(self._db,name)
                def failing_open():
                    db=Failing(opened())
                    def fail():
                        getattr(db._db,broken)()
                        raise RuntimeError(broken+' failed')
                    setattr(db,broken,fail)
                    return db
                def mutate_then_fail(db,value):
                    engine._permit_signer=HmacDetachedSigner(b'stray-signer-key','stray-key-1')
                    engine._permit_verifiers['stray-key-1']=engine._permit_signer
                    raise OSError('write failed')
                with patch.object(store,'_open',side_effect=failing_open):
                    with patch.object(store,'_write',side_effect=mutate_then_fail):
                        with self.assertRaisesRegex(RuntimeError,'^'+broken+' failed$'):
                            engine.activate(self.fx.approval_owner,'evidence://test/cleanup',actor_scope='nc25.governance')
                self.assertEqual(engine.status,'DRAFT')
                self.assertEqual(engine._permit_signer.key_id,signer)
                self.assertNotIn('stray-key-1',engine._permit_verifiers)
                self.assertFalse(store.in_call)

    def test_failure_after_cas_recovers_exact_pending_bundle(self):
        engine=self.engine()
        real=engine._protected_store._write
        calls=[]
        def fail_final(db,value):
            calls.append(value['pending'] is None)
            if value['pending'] is None:raise OSError('final local commit failed')
            return real(db,value)
        with patch.object(engine._protected_store,'_write',side_effect=fail_final):
            with self.assertRaises(OSError):
                engine.activate(self.fx.approval_owner,'evidence://test/activation',actor_scope='nc25.governance')
        self.assertEqual(calls,[False,True])
        self.assertEqual(self.client.read()['sequence'],1)
        reopened=self.engine()
        self.assertEqual(reopened.status,'ACTIVE')
        self.assertEqual(len(reopened.ledger.events_copy()),1)
        self.assertEqual(self.client.read()['sequence'],1)

    def test_successor_carries_capacity_and_keeps_predecessor(self):
        first=self.active()
        permit=first.evaluate_intent(self.intent,self.fx.evidence,actor_scope='nc25.operator')
        successor=ConnectionSuite.successor_declaration(self,first)
        carried=self.fx.capacity-self.fx.action_cost
        closed=first.close_for_revision(sha256_hex(successor),actor_scope='nc25.governance')
        self.assertEqual(closed['carried_capacity'],carried)
        second=UniversalConnectionLedger(self.profile,successor,self.key,clock=self.clock,state_path=self.path,state_witness=self.client)
        second.activate(self.fx.approval_owner,'evidence://test/successor',actor_scope='nc25.governance')
        self.assertEqual(second.structural_remaining,carried)
        # The predecessor may still settle its earlier reserved permit.
        request=ConnectionSuite.execution_request(self,first,permit,self.intent)
        first.commit_execution(request,actor_scope='nc25.executor',route_permit_hash=request['permit_hash'])
        self.assertEqual(self.engine().status,'SUPERSEDED')
        second.ledger_head(actor_scope='nc25.architect')
        self.assertEqual(second.structural_remaining,carried)
        with self.assertRaisesRegex(ContractViolation,'^DECLARATION_SUPERSEDED(?:$|:)'):
            first.evaluate_intent(self.intent,self.fx.evidence,actor_scope='nc25.operator')

    def test_two_local_copies_cannot_both_advance(self):
        other_path=self.folder/'copy.sqlite'
        shutil.copyfile(self.path,other_path)
        one=self.engine()
        two=UniversalConnectionLedger(self.profile,self.declaration,self.key,clock=self.clock,state_path=other_path,state_witness=self.client)
        barrier=threading.Barrier(2)
        outputs=[]
        def activate(engine):
            barrier.wait(timeout=10)
            try:
                engine.activate(self.fx.approval_owner,'evidence://test/race',actor_scope='nc25.governance')
                outputs.append('accepted')
            except ContractViolation:
                outputs.append('refused')
        threads=[threading.Thread(target=activate,args=(e,)) for e in (one,two)]
        for thread in threads:thread.start()
        for thread in threads:thread.join(15)
        self.assertTrue(all(not t.is_alive() for t in threads))
        self.assertEqual(sorted(outputs),['accepted','refused'])
        self.assertEqual(self.client.read()['sequence'],1)

    def test_identical_digest_is_not_another_operations_receipt(self):
        # Prepare two independent operation IDs for the exact same target bytes.
        # No scheduling race: both intents are durable before either remote CAS.
        other_path = self.folder / 'same-target-copy.sqlite'
        shutil.copyfile(self.path, other_path)
        one = self.engine()
        two = UniversalConnectionLedger(
            self.profile, self.declaration, self.key, clock=self.clock,
            state_path=other_path, state_witness=self.client,
        )
        with patch.object(self.client, 'advance', side_effect=IntegrityViolation('WITNESS_UNAVAILABLE')):
            for engine in (one, two):
                with self.assertRaisesRegex(IntegrityViolation, '^WITNESS_UNAVAILABLE(?:$|:)'):
                    engine.activate(self.fx.approval_owner, 'evidence://test/same-target', actor_scope='nc25.governance')
        pending = []
        for path in (self.path, other_path):
            db = sqlite3.connect(path)
            try:
                pending.append(json.loads(db.execute('SELECT body FROM protected_state').fetchone()[0])['pending'])
            finally:
                db.close()
        self.assertNotEqual(pending[0]['operation_id'], pending[1]['operation_id'])
        self.assertEqual(pending[0]['expected'], pending[1]['expected'])
        self.assertEqual(pending[0]['bundle'], pending[1]['bundle'])
        self.assertEqual(self.client.read()['sequence'], 0)
        self.assertEqual(self.engine().status, 'ACTIVE')
        self.assertEqual(self.client.read()['sequence'], 1)
        with self.assertRaisesRegex(IntegrityViolation, '^WITNESS_UNAVAILABLE(?:$|:)', msg='[CONTRACT:operation_identity]'):
            UniversalConnectionLedger(
                self.profile, self.declaration, self.key, clock=self.clock,
                state_path=other_path, state_witness=self.client,
            )
        self.assertEqual(self.client.read()['sequence'], 1)

    def test_old_replay_receipt_does_not_hide_a_later_head(self):
        engine = self.engine()
        write = engine._protected_store._write
        def fail_final(db, value):
            if value['pending'] is None:
                raise OSError('synthetic final write failure')
            return write(db, value)
        with patch.object(engine._protected_store, '_write', side_effect=fail_final):
            with self.assertRaisesRegex(OSError, 'synthetic final write failure'):
                engine.activate(self.fx.approval_owner, 'evidence://test/replay-head', actor_scope='nc25.governance')
        pending_bytes = self.path.read_bytes()
        self.assertEqual(self.client.read()['sequence'], 1)
        advance = self.client.advance
        receipts = []
        def replay_then_advance(*args):
            receipt = advance(*args)
            receipts.append(receipt)
            self.assertEqual(receipt['sequence'], 1)
            later = advance('synthetic-later-operation', receipt, 'D'*64)
            self.assertEqual(later['sequence'], 2)
            return receipt
        with patch.object(self.client, 'advance', side_effect=replay_then_advance):
            with self.assertRaisesRegex(IntegrityViolation, '^WITNESS_STATE_MISMATCH(?:$|:)', msg='[CONTRACT:post_replay_head]'):
                self.engine()
        self.assertEqual(len(receipts), 1)
        self.assertEqual(self.client.read()['sequence'], 2)
        self.assertEqual(self.path.read_bytes(), pending_bytes)

    def test_witness_failure_after_otcs_effect_stays_recoverable(self):
        from test_otcs_bridge import FakeOTCSClient, OTCSBridge
        bundle=json.loads((ROOT/'profiles/otcs/reference-connection.json').read_text())
        connector=bundle['declaration']['connector']['connector_id']
        client=self.make_client(connector)
        self.store.enrol(connector,self.client_key.key_id,self.client_key.public_key_bytes())
        path=self.folder/'otcs-local.sqlite'
        ProtectedStateStore.create(path,self.key,client)
        engine=UniversalConnectionLedger(bundle['profile'],bundle['declaration'],self.key,clock=self.clock,state_path=path,state_witness=client)
        engine.activate(bundle['declaration']['governance']['approval_owner_id'],'evidence://test/activation',actor_scope='nc25.governance')
        engine.issue_grant(bundle['grant'],actor_scope='nc25.governance')
        downstream=FakeOTCSClient(bundle['downstream_receipt'])
        bridge=OTCSBridge(engine,downstream,self.folder/'outbox.sqlite')
        exchange=self.store.respond
        def fail_after_effect(envelope):
            if downstream.effects and envelope['body']['action']=='advance':
                raise OSError('service unavailable after effect')
            return exchange(envelope)
        with patch.object(self.store,'respond',side_effect=fail_after_effect):
            try:
                with self.assertRaisesRegex(IntegrityViolation,'^WITNESS_UNAVAILABLE(?:$|:)', msg='[CONTRACT:technical_failure]'):
                    bridge.execute(bundle['bridge_operation'],bundle['intent'],bundle['evidence'])
            except ContractViolation as exc:
                if str(exc) != 'WITNESS_UNAVAILABLE':
                    raise
                self.fail('[CONTRACT:technical_failure] witness outage became a policy refusal')
        operation=bundle['bridge_operation']
        row=bridge.outbox_record(operation['project_id'],operation['idempotency_key'])
        self.assertEqual(row['state'],'DOWNSTREAM_COMMITTED')
        result=bridge.execute(operation,bundle['intent'],bundle['evidence'])
        self.assertEqual(result['status'],'COMMITTED')
        self.assertEqual(downstream.effects,1)
        self.assertEqual(downstream.calls,1)


    def test_cleanup_failure_never_leaves_nested_bypass(self):
        engine=self.engine()
        store=engine._protected_store
        original=store._restore
        calls=[]
        def fail_cleanup(*args):
            calls.append(True)
            if len(calls)==2:raise OSError('restore failed')
            return original(*args)
        with patch.object(store,'_restore',side_effect=fail_cleanup):
            with patch.object(store,'_write',side_effect=OSError('write failed')):
                with self.assertRaisesRegex(OSError,'restore failed'):
                    engine.activate(self.fx.approval_owner,'evidence://test/cleanup',actor_scope='nc25.governance')
        self.assertFalse(store.in_call, msg='[CONTRACT:cleanup_bypass]')
        with patch.object(self.client,'read',side_effect=IntegrityViolation('WITNESS_UNAVAILABLE')):
            with self.assertRaisesRegex(IntegrityViolation,'^WITNESS_UNAVAILABLE(?:$|:)'):
                engine.ledger_head(actor_scope='nc25.architect')

    def test_restoring_the_current_copy_at_another_path_is_allowed(self):
        try:
            engine=self.active()
            other=self.folder/'restored current.sqlite'
            shutil.copyfile(self.path,other)
            reopened=UniversalConnectionLedger(self.profile,self.declaration,self.key,clock=self.clock,state_path=other,state_witness=self.client)
            self.assertEqual(reopened.ledger_head(actor_scope='nc25.architect'),engine.ledger_head(actor_scope='nc25.architect'))
        except IntegrityViolation as exc:
            if str(exc) != 'WITNESS_STATE_MISMATCH':
                raise
            self.fail('[CONTRACT:false_refusal] current authenticated state was refused')

    def test_other_client_cannot_advance_registered_identity(self):
        before=self.client.read()
        with patch.object(self.client,'signer',Ed25519DetachedSigner.generate('connector-test')):
            with self.assertRaisesRegex(IntegrityViolation,'^WITNESS_UNAVAILABLE(?:$|:)', msg='[CONTRACT:client_identity]'):
                self.client.advance('forged-request',before,'B'*64)
        self.assertEqual(self.client.read(),before)


    def test_configuration_and_service_refusals_are_explicit(self):
        from nc25_universal_ledger import canonical_json
        from nc25_state_witness import _head
        cases=[
            ('WITNESS_SHAPE',lambda:_head(True,'A'*64)),
            ('WITNESS_SIGNER',lambda:WitnessStore(self.folder/'invalid.sqlite',None)),
            ('WITNESS_IDENTITY_EXISTS',lambda:self.store.enrol(self.client.connector_id,self.client_key.key_id,self.client_key.public_key_bytes())),
            ('WITNESS_TLS_REQUIRED',lambda:WitnessClient('http://example.org',self.client.connector_id,self.client_key,self.server_key)),
            ('WITNESS_ENDPOINT',lambda:WitnessClient('https://example.org/other',self.client.connector_id,self.client_key,self.server_key)),
            ('WITNESS_TIMEOUT',lambda:WitnessClient('https://example.org',self.client.connector_id,self.client_key,self.server_key,timeout=0)),
            ('WITNESS_IDENTITY_BINDING',lambda:ProtectedStateStore(self.path,self.key,self.client,'another-identity')),
            ('PROTECTED_STATE_REQUIRED',lambda:ProtectedStateStore(self.path,b'',self.client,self.client.connector_id)),
            ('PROTECTED_STATE_UNAVAILABLE',lambda:UniversalConnectionLedger(self.profile,self.declaration,self.key,state_path=self.folder/'missing.sqlite',state_witness=self.client)),
        ]
        for code,call in cases:
            with self.subTest(code=code):
                with self.assertRaisesRegex(ContractViolation,'^'+code):call()
        self.assertFalse((self.folder/'missing.sqlite').exists())
        before=self.client.read()
        body={'connector':self.client.connector_id,'nonce':'test-nonce','action':'invalid','operation':None}
        def envelope():return {'body':body,'signature':self.client_key.sign(canonical_json(body))}
        with self.assertRaisesRegex(ContractViolation,'^WITNESS_ACTION(?:$|:)'):self.store.respond(envelope())
        body['connector']='unregistered'
        with self.assertRaisesRegex(ContractViolation,'^WITNESS_IDENTITY_UNKNOWN(?:$|:)'):self.store.respond(envelope())
        body['connector']=self.client.connector_id
        forged=envelope();forged['signature']=self.server_key.sign(canonical_json(body))
        with self.assertRaisesRegex(IntegrityViolation,'^WITNESS_CLIENT_SIGNATURE(?:$|:)'):self.store.respond(forged)
        # Direct service responses retain their precise CAS and replay codes.
        body.update(action='advance',operation={'operation_id':'test-precise','expected':before,'digest':'A'*64})
        self.store.respond(envelope())
        body['operation']['digest']='B'*64
        with self.assertRaisesRegex(ContractViolation,'^WITNESS_REPLAY_CONFLICT(?:$|:)'):self.store.respond(envelope())
        body['operation']['operation_id']='test-precise-2'
        with self.assertRaisesRegex(ContractViolation,'^WITNESS_CAS_CONFLICT(?:$|:)'):self.store.respond(envelope())

    def test_malformed_response_and_wrong_commit_are_refused(self):
        with patch.object(self.client,'_exchange',return_value={}):
            with self.assertRaisesRegex(IntegrityViolation,'^WITNESS_RESPONSE(?:$|:)'):self.client.read()
        engine=self.engine()
        with patch.object(self.client,'advance',return_value={'sequence':1,'digest':'C'*64}):
            with self.assertRaisesRegex(IntegrityViolation,'^WITNESS_COMMIT_BINDING(?:$|:)', msg='[CONTRACT:commit_binding]'):
                engine.activate(self.fx.approval_owner,'evidence://test/wrong-commit',actor_scope='nc25.governance')
        self.assertEqual(self.client.read()['sequence'],0)
        self.assertEqual(self.engine().status,'ACTIVE')


    def test_later_writer_cannot_be_overwritten_after_pending_commit(self):
        one=self.engine(); two=self.engine()
        committed=threading.Event(); finished=threading.Event(); errors=[]
        original=one._protected_store._open
        class PauseAfterCommit:
            def __init__(self,db):self.db=db;self.paused=False
            def __getattr__(self,name):return getattr(self.db,name)
            def commit(self):
                self.db.commit()
                if not self.paused:
                    self.paused=True;committed.set()
                    if not finished.wait(15):raise RuntimeError('writer timeout')
        def writer():
            try:
                if not committed.wait(15):raise RuntimeError('pending timeout')
                two.issue_grant(self.grant,actor_scope='nc25.governance')
            except Exception as exc:errors.append(repr(exc))
            finally:finished.set()
        thread=threading.Thread(target=writer)
        thread.start()
        try:
            with patch.object(one._protected_store,'_open',side_effect=lambda:PauseAfterCommit(original())):
                with self.assertRaisesRegex(IntegrityViolation,'^WITNESS_STATE_ADVANCED(?:$|:)', msg='[CONTRACT:write_interleaving]'):
                    one.activate(self.fx.approval_owner,'evidence://test/interleaving',actor_scope='nc25.governance')
        finally:
            committed.set();thread.join(20)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors,[])
        self.assertEqual(self.client.read()['sequence'],2)
        self.assertEqual(self.engine().status,'ACTIVE')

    def test_service_start_does_not_resolve_its_own_address(self):
        # The base HTTP server resolved the bound address back to a host name at every start. Where
        # reverse lookup is slow (seen on hosted macOS) each start waited on it; nothing uses the name.
        def refuse(*args, **kwargs):
            raise AssertionError('WITNESS_START_RESOLVED_ITS_ADDRESS')
        with patch('socket.getfqdn', refuse), patch('socket.gethostbyaddr', refuse):
            server = witness_server(('127.0.0.1', 0), self.store)
        server.server_close()
        self.assertGreater(server.server_port, 0)

if __name__=='__main__':
    unittest.main(verbosity=2)