"""Working-mode rollback, fresh witness and crash recovery scenarios."""
from contextlib import closing, suppress
import copy
import http.client
import io
import json
import shutil
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'sdk/python'))
from nc25_universal_ledger import (
    UniversalConnectionLedger, Ed25519DetachedSigner, FixedClock,
    ContractViolation, IntegrityViolation, HmacDetachedSigner, bind_fixture, canonical_json, sha256_hex,
)
from nc25_state_witness import WitnessStore, WitnessClient, ProtectedStateStore, empty_bundle, witness_server
from test_universal_connection import (
    banking_fixtures, document_release_fixtures, otcs_fixtures, unique_intent, CallsBack, ConnectionSuite, DeclaredResolver,
)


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

    def test_a_refused_report_is_kept_by_the_witnessed_state(self):
        # Working mode persists a refusal's state change under the witness, and the refused
        # report's event is part of it. A restarted engine reads the event from the protected
        # state, and a repeat of the report appends nothing and leaves the witness head as it was.
        engine = self.active()
        result = engine.evaluate_intent(self.intent, self.fx.evidence, actor_scope='nc25.operator')
        engine.revoke_grant({
            'message_type': 'authority_revocation', 'grant_id': self.grant['grant_id'],
            'declaration_hash': engine.declaration_hash, 'revoked_at': '2026-08-01T10:00:00Z',
            'revoked_by': self.fx.authority_issuer, 'reason_code': 'APPROVAL_WITHDRAWN',
            'evidence_ref': 'evidence://test/late-withdrawal',
        }, actor_scope='nc25.governance')
        request = ConnectionSuite.execution_request(self, engine, result, self.intent)
        with self.assertRaisesRegex(ContractViolation, '^AUTHORITY_REVOKED(?:$|:)'):
            engine.commit_execution(request, actor_scope='nc25.executor', route_permit_hash=request['permit_hash'])
        head = self.client.read()
        reopened = self.engine()
        events = reopened.ledger.events_copy()
        self.assertEqual(
            (events[-1]['event_type'], events[-1]['payload'].get('permit_hash'),
             events[-1]['payload'].get('refusal_code')),
            ('EXECUTION_REPORT_REFUSED', result['permit_hash'], 'AUTHORITY_REVOKED'),
            '[CONTRACT:refused_report_witnessed]',
        )
        with self.assertRaisesRegex(ContractViolation, '^AUTHORITY_REVOKED(?:$|:)'):
            reopened.commit_execution(request, actor_scope='nc25.executor', route_permit_hash=request['permit_hash'])
        self.assertEqual(
            (reopened.ledger.events_copy(), self.client.read()), (events, head),
            '[CONTRACT:refused_report_once]',
        )

    def test_a_refusal_is_kept_in_a_store_that_an_earlier_version_wrote(self):
        # The lineage record of 01.13.02 lacks five fields, which this version reads as empty. That difference is
        # no change of the refused call, so the call keeps what its refusal decided.
        engine = self.active()
        result = engine.evaluate_intent(self.intent, self.fx.evidence, actor_scope='nc25.operator')
        store = engine._protected_store
        with closing(sqlite3.connect(self.path)) as db:
            value = store._read(db)
        later = {'carried_escrow', 'effective_escrow', 'carried_usage', 'effective_usage', 'retired_event_key_ids'}
        self.assertLess(later, value['bundle']['lineage'].keys())
        lineage = {field: kept for field, kept in value['bundle']['lineage'].items() if field not in later}
        bundle = dict(value['bundle'], lineage=lineage)
        head = self.client.advance('earlier-version', self.client.read(), sha256_hex(bundle))
        with closing(sqlite3.connect(self.path)) as db:
            store._write(db, {'head': head, 'bundle': bundle, 'pending': None})
            db.commit()
        engine = self.engine()
        request = ConnectionSuite.execution_request(self, engine, result, self.intent)
        with self.assertRaisesRegex(ContractViolation, '^STATE_ANCHOR_CHANGED(?:$|:)'):
            engine.commit_execution(dict(request, state_anchor_hash='AB'*32), actor_scope='nc25.executor',
                                    route_permit_hash=request['permit_hash'])
        reopened = self.engine()
        permit = reopened.architect_permit(result['permit_hash'], actor_scope='nc25.architect')
        self.assertEqual(
            (permit['invalidated_reason'], permit['reservation_active'],
             reopened.ledger.events_copy()[-1]['event_type']),
            ('STATE_ANCHOR_CHANGED', False, 'EXECUTION_REPORT_REFUSED'),
            'A_REFUSAL_OF_AN_EARLIER_STORE_IS_KEPT',
        )

    def test_a_witness_failure_replaces_a_recorded_refusal_and_the_next_call_promotes_it(self):
        # The recorded refusal is a state change, so working mode confirms it with the witness.
        # When the witness does not answer, the caller receives that failure and not the refusal,
        # and the pending record is promoted once the witness answers.
        engine = self.active()
        result = engine.evaluate_intent(self.intent, self.fx.evidence, actor_scope='nc25.operator')
        engine.revoke_grant({
            'message_type': 'authority_revocation', 'grant_id': self.grant['grant_id'],
            'declaration_hash': engine.declaration_hash, 'revoked_at': '2026-08-01T10:00:00Z',
            'revoked_by': self.fx.authority_issuer, 'reason_code': 'APPROVAL_WITHDRAWN',
            'evidence_ref': 'evidence://test/late-withdrawal',
        }, actor_scope='nc25.governance')
        request = ConnectionSuite.execution_request(self, engine, result, self.intent)
        with patch.object(self.client, 'advance', side_effect=IntegrityViolation('WITNESS_UNAVAILABLE')):
            with self.assertRaises(ContractViolation) as caught:
                engine.commit_execution(request, actor_scope='nc25.executor', route_permit_hash=request['permit_hash'])
        self.assertEqual(
            (type(caught.exception), caught.exception.code), (IntegrityViolation, 'WITNESS_UNAVAILABLE'),
            'WITNESS_FAILURE_REPLACES_THE_RECORDED_REFUSAL',
        )
        engine.ledger_head(actor_scope='nc25.architect')
        last = engine.ledger.events_copy()[-1]
        self.assertEqual(
            (last['event_type'], last['payload'].get('permit_hash')),
            ('EXECUTION_REPORT_REFUSED', result['permit_hash']),
            'NEXT_CALL_PROMOTES_THE_RECORD',
        )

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

    def test_a_read_neither_writes_the_store_nor_advances_the_witness(self):
        engine = self.engine()  # not activated, so the store holds no state of its declaration yet
        stored, head = self.path.read_bytes(), self.client.read()
        self.assertEqual(engine.ledger_head(actor_scope='nc25.architect')['event_count'], 0)
        self.assertEqual((self.path.read_bytes(), self.client.read()), (stored, head), msg='[CONTRACT:read_writes]')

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
        # After a failed write the engine is restored even when the close of the local connection
        # raises; that error reaches the caller.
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
                db._db.close()
                raise RuntimeError('close failed')
            db.close=fail
            return db
        def mutate_then_fail(db,value):
            engine._permit_signer=HmacDetachedSigner(b'stray-signer-key','stray-key-1')
            engine._permit_verifiers['stray-key-1']=engine._permit_signer
            raise OSError('write failed')
        with patch.object(store,'_open',side_effect=failing_open):
            with patch.object(store,'_write',side_effect=mutate_then_fail):
                with self.assertRaisesRegex(RuntimeError,'^close failed$'):
                    engine.activate(self.fx.approval_owner,'evidence://test/cleanup',actor_scope='nc25.governance')
        self.assertEqual(engine.status,'DRAFT')
        self.assertEqual(engine._permit_signer.key_id,signer)
        self.assertNotIn('stray-key-1',engine._permit_verifiers)
        self.assertFalse(store.in_call)

    def test_a_commit_lost_after_the_witness_confirmed_keeps_its_error_and_the_adoption(self):
        # The witness holds the adopter's record when the last local commit fails. The bundle that is put
        # back holds no permit and still names the replaced wiring, so the call leaves with its own error,
        # and the next call loads what the witness confirmed.
        self.active()
        adopter = self.engine(adopt_resolver_configuration=True, evidence_resolver=DeclaredResolver('resolver-b'))
        store = adopter._protected_store
        opened = store._open
        sequence = self.client.read()['sequence']

        class LosesItsSecondCommit:
            def __init__(self, db):
                self._db, self._commits = db, 0

            def __getattr__(self, name):
                return getattr(self._db, name)

            def commit(self):
                self._commits += 1
                if self._commits == 2:
                    raise OSError('local commit lost')
                self._db.commit()

        with patch.object(store, '_open', side_effect=lambda: LosesItsSecondCommit(opened())):
            with self.assertRaises((OSError, IntegrityViolation)) as lost:
                adopter.evaluate_intent(self.intent, self.fx.evidence, actor_scope='nc25.operator')
        self.assertEqual(str(lost.exception), 'local commit lost', 'LOST_COMMIT_KEEPS_ITS_ERROR')
        self.assertEqual((adopter._adopt_resolver_configuration, adopter.permits), (True, {}), 'THE_BUNDLE_IS_PUT_BACK')
        self.assertEqual(self.client.read()['sequence'], sequence + 1)
        result = adopter.evaluate_intent(self.intent, self.fx.evidence, actor_scope='nc25.operator')
        self.assertEqual((result['disposition'], self.client.read()['sequence']), ('ALLOW', sequence + 1))
        with self.assertRaisesRegex(IntegrityViolation, '^STATE_RESOLVER_CONFIGURATION_MISMATCH(?:$|:)'):
            self.engine()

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

    def test_a_refused_close_leaves_the_protected_bundle_and_the_witness_head(self):
        """Working mode stores the bundle after a refusal too, so a refused close must have changed nothing in it."""
        from test_contract_regressions import ContractRegressions
        profile, declaration, grant = ContractRegressions.escrow_documents(self.fx, 400)
        self.profile, self.declaration, self.grant, self.intent = bind_fixture(
            profile, declaration, grant, self.fx.intent)
        connector = self.declaration['connector']['connector_id']
        first = self.active()

        def allowed(action_id, suffix):
            intent, evidence = unique_intent(self.intent, self.fx.evidence, suffix)
            intent['action_id'] = action_id
            result = first.evaluate_intent(intent, evidence, actor_scope='nc25.operator')
            self.assertEqual(result['disposition'], 'ALLOW', 'FIXTURE')
            return ConnectionSuite.execution_request(self, first, result, intent)

        def commit(request):
            first.commit_execution(request, actor_scope='nc25.executor', route_permit_hash=request['permit_hash'])

        def successor(capacity):
            document = ConnectionSuite.successor_declaration(self, first)
            document['structural_budget']['capacity'] = capacity
            return document

        def close(document):
            try:
                first.close_for_revision(
                    sha256_hex(document), actor_scope='nc25.governance', successor_declaration=document)
            except ContractViolation as exc:
                return exc.code
            return None

        def stored():
            fresh = self.engine()
            return (fresh.status, fresh._lineage.record(connector), len(fresh.ledger.events_copy()),
                    self.client.read()['sequence'])

        commit(allowed('BANK_PAYMENT_POST', 'post-1'))
        commit(allowed('BANK_PAYMENT_POST', 'post-2'))
        before = stored()
        self.assertEqual((before[0], before[1]['state']), ('ACTIVE', 'OPEN'), 'FIXTURE')
        self.assertEqual(close(successor(100)), 'REVISION_ESCROW_NOT_COVERED', 'WORKING_MODE_REFUSES_A_SMALLER_SUCCESSOR')
        self.assertEqual(stored(), before, 'REFUSED_CLOSE_LEAVES_THE_BUNDLE_AND_THE_HEAD[a smaller successor]')
        live = allowed('BANK_PAYMENT_RETURN', 'return-1')
        before = stored()
        self.assertEqual(close(successor(400)), 'REVISION_ESCROW_IN_FLIGHT', 'WORKING_MODE_REFUSES_DURING_A_LIVE_DRAW')
        self.assertEqual(stored(), before, 'REFUSED_CLOSE_LEAVES_THE_BUNDLE_AND_THE_HEAD[a live draw]')
        # Once the exit commits, the smaller successor covers what is left and the same store records the close.
        commit(live)
        self.assertIsNone(close(successor(100)), 'WORKING_MODE_CLOSES_ONCE_COVERED')
        status, record, _events, _sequence = stored()
        self.assertEqual((status, record['state'], record['carried_escrow']), ('SUPERSEDED', 'CLOSED', 100),
                         'WORKING_MODE_CLOSES_ONCE_COVERED')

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

    def otcs_bridge(self):
        """A bridge over a witnessed store with its downstream, the fixture and the witness client."""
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
        return OTCSBridge(engine,downstream,self.folder/'outbox.sqlite'),downstream,bundle,client

    def test_witness_failure_after_otcs_effect_stays_recoverable(self):
        bridge,downstream,bundle,_client=self.otcs_bridge()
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
            ('WITNESS_TIMEOUT',lambda:WitnessClient('https://example.org',self.client.connector_id,self.client_key,self.server_key,timeout=True)),
            ('WITNESS_TIMEOUT',lambda:WitnessClient('https://example.org',self.client.connector_id,self.client_key,self.server_key,timeout='10')),
            *(('WITNESS_ENDPOINT',lambda url=url:WitnessClient(url,self.client.connector_id,self.client_key,self.server_key))
              for url in ('https://name@example.org/state','https://:word@example.org/state','https://example.org/state?a=1','https://example.org/state#part')),
            ('WITNESS_IDENTITY_BINDING',lambda:ProtectedStateStore(self.path,self.key,SimpleNamespace(connector_id=self.client.connector_id),self.client.connector_id)),
            ('PROTECTED_STATE_REQUIRED',lambda:ProtectedStateStore(':memory:',self.key,self.client,self.client.connector_id)),
            ('PROTECTED_STATE_REQUIRED',lambda:ProtectedStateStore(self.path,'text key',self.client,self.client.connector_id)),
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

    def test_a_broken_answer_is_a_failure_of_the_witness(self):
        # Every answer arrives over a real socket. None of them refuses by policy, and none leaves as
        # an exception of the HTTP library or of the interpreter.
        def http(body, headers=b''):
            return b'HTTP/1.1 200 OK\r\n' + headers + b'Content-Length: %d\r\n\r\n' % len(body) + body
        def answer(**changed):
            fields = {'connector': 'c', 'nonce': 'n', 'request_digest': 'd', 'head': {'sequence': 0, 'digest': 'A'*64}}
            return http(json.dumps({'body': {**fields, **changed}, 'signature': {}}).encode())
        chunked = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n'
        nested = 'deep'
        for _ in range(200):
            nested = [nested]
        unsigned = answer().partition(b'\r\n\r\n')[2]
        cases = (
            ('no answer', b'', 'WITNESS_UNAVAILABLE'),
            ('another protocol', b'SSH-2.0-OpenSSH_9.6\r\n', 'WITNESS_UNAVAILABLE'),
            ('two hundred headers', http(b'{}', b'X: y\r\n'*200), 'WITNESS_UNAVAILABLE'),
            ('a chunk cut short', chunked + b'20\r\n{"body"', 'WITNESS_UNAVAILABLE'),
            ('nested past the interpreter', http(b'['*60000), 'WITNESS_UNAVAILABLE'),
            ('no JSON', http(b'{'), 'WITNESS_UNAVAILABLE'),
            ('the largest answer', http(unsigned + b' '*(65536 - len(unsigned))), 'WITNESS_SIGNATURE'),
            ('one byte more', http(unsigned + b' '*(65537 - len(unsigned))), 'WITNESS_UNAVAILABLE'),
            ('no envelope', http(b'[]'), 'WITNESS_RESPONSE'),
            ('a field missing', http(b'{"body":{"connector":"c"},"signature":{}}'), 'WITNESS_RESPONSE'),
            ('a head without its digest', answer(head={'sequence': 0}), 'WITNESS_RESPONSE'),
            ('a head of another form', answer(head={'sequence': 0, 'digest': 'a'*64}), 'WITNESS_RESPONSE'),
            ('not a number', answer(nonce=float('nan')), 'WITNESS_RESPONSE'),
            ('a lone surrogate', answer(nonce='\ud800'), 'WITNESS_RESPONSE'),
            ('a field nested too deeply', answer(nonce=nested), 'WITNESS_RESPONSE'),
            ('no signature', answer(), 'WITNESS_SIGNATURE'),
        )
        for label, raw, code in cases:
            with self.subTest(answer=label):
                try:
                    self.answered_by(raw).read()
                except IntegrityViolation as refused:
                    seen = refused.code
                except Exception as other:
                    seen = f'{type(other).__name__} {other}'
                self.assertEqual(seen, code, '[CONTRACT:broken_answer]')

    def answered_by(self, raw, at_once=None):
        """A client of a loopback endpoint that reads one request and answers it with these bytes.

        With `at_once` that many go out together and the rest a few at a time, 50 ms apart.
        """
        listener = socket.create_server(('127.0.0.1', 0))
        def serve():
            with listener, listener.accept()[0] as connection:
                stream = connection.makefile('rb')
                length = 0
                while (line := stream.readline().strip()):
                    if line.lower().startswith(b'content-length:'):
                        length = int(line.partition(b':')[2])
                stream.read(length)
                with suppress(OSError):  # the client may have read enough and closed
                    connection.sendall(raw if at_once is None else raw[:at_once])
                    for start in range(len(raw) if at_once is None else at_once, len(raw), 4):
                        time.sleep(0.05)
                        connection.sendall(raw[start:start + 4])
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 10)
        client = self.make_client(self.client.connector_id)
        client.url = f'http://127.0.0.1:{listener.getsockname()[1]}/state'
        return client

    def test_an_answer_nobody_can_read_after_the_otcs_effect_stays_recoverable(self):
        # The append happened, so a failure of the witness must leave the row where a later call ends it.
        bridge, downstream, bundle, client = self.otcs_bridge()
        exchange = client._exchange
        def unreadable_after_the_effect(envelope):
            answer = exchange(envelope)
            if downstream.effects and envelope['body']['action'] == 'advance' and not spoiled:
                spoiled.append(answer['body'].update(nonce='\ud800'))
            return answer
        spoiled = []
        with patch.object(client, '_exchange', side_effect=unreadable_after_the_effect):
            with self.assertRaises(Exception) as raised:
                bridge.execute(bundle['bridge_operation'], bundle['intent'], bundle['evidence'])
        self.assertEqual(len(spoiled), 1)
        operation = bundle['bridge_operation']
        row = bridge.outbox_record(operation['project_id'], operation['idempotency_key'])
        self.assertEqual((type(raised.exception).__name__, raised.exception.code, row['state']),
                         ('IntegrityViolation', 'WITNESS_RESPONSE', 'DOWNSTREAM_COMMITTED'), '[CONTRACT:unreadable_answer]')
        result = bridge.execute(operation, bundle['intent'], bundle['evidence'])
        self.assertEqual((result['status'], downstream.effects, downstream.calls), ('COMMITTED', 1, 1))

    def test_a_store_another_process_holds_is_named_and_the_stored_intent_stands(self):
        # The store can be taken by another process at three moments of a write. The caller reads the
        # published code at each, and what was stored as pending takes effect with the next call.
        def reader(rival):
            rival.execute('BEGIN')
            rival.execute('SELECT body FROM protected_state').fetchone()
        def writer(rival):
            rival.execute('BEGIN IMMEDIATE')
        moments = (
            ('the intent is committed', 'before', 1, reader, ('DRAFT', 0)),
            ('the lock is taken again', 'after', 1, writer, ('ACTIVE', 1)),
            ('the confirmed update is committed', 'before', 2, reader, ('ACTIVE', 1)),
        )
        for label, when, number, hold, expected in moments:
            with self.subTest(moment=label):
                self.setUp()
                engine = self.engine()
                store = engine._protected_store
                opened, path = store._open, self.path
                with closing(sqlite3.connect(path, isolation_level=None)) as rival:
                    class Contended:
                        commits = 0
                        def __init__(self, db):
                            self.db = db
                            db.execute('PRAGMA busy_timeout=0')
                        def __getattr__(self, name):
                            return getattr(self.db, name)
                        def commit(self):
                            self.commits += 1
                            if (when, number) == ('before', self.commits):
                                hold(rival)
                            self.db.commit()
                            if (when, number) == ('after', self.commits):
                                hold(rival)
                    with patch.object(store, '_open', side_effect=lambda: Contended(opened())):
                        try:
                            engine.activate(self.fx.approval_owner, 'evidence://test/contended', actor_scope='nc25.governance')
                            seen = 'no refusal'
                        except Exception as refused:
                            seen = f'{type(refused).__name__} {refused}'
                self.assertEqual(seen, 'IntegrityViolation PROTECTED_STATE_UNAVAILABLE', '[CONTRACT:driver_errors]')
                self.assertEqual((engine.status, store.in_call), ('DRAFT', False))
                self.assertEqual((self.engine().status, self.client.read()['sequence']), expected)

    def test_a_change_whose_event_cannot_be_signed_leaves_nothing(self):
        # The lineage is written last before the event that belongs to it. A signer that refuses, here a
        # key held only as its public half, leaves both as they were, and the call goes through later.
        first, second = (Ed25519DetachedSigner.generate(name) for name in ('event-a', 'event-b'))
        public = Ed25519DetachedSigner.from_public_bytes(first.key_id, first.public_key_bytes())
        reads, signs = (public, second), (first, second)
        def activate(engine):
            engine.activate(self.fx.approval_owner, 'evidence://test/activation', actor_scope='nc25.governance')
        def rotate(engine):
            engine.rotate_event_signer(actor_scope='nc25.governance')
        def close(engine, successor='B'*64):
            engine.close_for_revision(successor, actor_scope='nc25.governance')
        def stored():
            engine = self.engine(event_signers=signs)
            record = engine._lineage.record(self.client.connector_id)
            return self.client.read(), record, [event['event_type'] for event in engine.ledger.events_copy()]
        for label, call, before in (('activation', activate, ()), ('rotation', rotate, (activate,)),
                                    ('close', close, (activate, rotate))):
            with self.subTest(refused=label):
                self.setUp()
                for earlier in before:
                    earlier(self.engine(event_signers=signs))
                state = stored()
                # After the rotation the second key signs, so the close needs that one refused.
                refusing = reads if call is not close else (first, Ed25519DetachedSigner.from_public_bytes(
                    second.key_id, second.public_key_bytes()))
                engine = self.engine(event_signers=refusing)
                with self.assertRaisesRegex(ContractViolation, '^ED25519_PRIVATE_KEY_REQUIRED(?:$|:)'):
                    call(engine)
                self.assertEqual(stored(), state, 'REFUSED_EVENT_KEEPS_NO_LINEAGE_CHANGE')
                self.assertEqual(engine.status, 'DRAFT' if call is activate else 'ACTIVE')
                if call is close:
                    close(self.engine(event_signers=signs), 'C'*64)  # another successor is still free to be named
                else:
                    call(self.engine(event_signers=signs))
                self.assertEqual(self.client.read()['sequence'], state[0]['sequence'] + 1)
        self.setUp()
        with self.assertRaises(ContractViolation):
            activate(self.engine(event_signers=reads))
        self.declaration = dict(self.declaration, declaration_version='1.0.1')  # the corrected one is still the first
        activate(self.engine(event_signers=signs))

    def test_a_failed_read_and_a_foreign_file_have_their_own_codes(self):
        self.active()
        whole = self.path.read_bytes()
        def failing(code):
            error = sqlite3.OperationalError('synthetic')
            error.sqlite_errorcode = code
            return error
        class Failing:
            def __init__(self, db, error):
                self.db, self.error = db, error
            def __getattr__(self, name):
                return getattr(self.db, name)
            def execute(self, statement, *arguments):
                if statement.startswith('SELECT'):
                    raise self.error
                return self.db.execute(statement, *arguments)
        for label, code, expected in (
            ('a disk that fails', sqlite3.SQLITE_IOERR_READ, 'PROTECTED_STATE_UNAVAILABLE'),
            ('a page that is broken', sqlite3.SQLITE_CORRUPT, 'PROTECTED_STATE_INTEGRITY'),
        ):
            with self.subTest(read=label):
                engine = self.engine()
                opened = engine._protected_store._open
                with patch.object(engine._protected_store, '_open', side_effect=lambda: Failing(opened(), failing(code))):
                    with self.assertRaisesRegex(IntegrityViolation, f'^{expected}(?:$|:)'):
                        engine.ledger_head(actor_scope='nc25.architect')
                engine.ledger_head(actor_scope='nc25.architect')
        def text_in_the_mac():
            with closing(sqlite3.connect(self.path)) as db, db:
                db.execute("UPDATE protected_state SET mac = CAST(x'ff' AS TEXT)")
        for label, change in (
            ('a text file', lambda: self.path.write_bytes(b'not a database, and long enough to be read as one' * 40)),
            ('half of the store', lambda: self.path.write_bytes(whole[:len(whole)//2])),
            ('an empty file', lambda: self.path.write_bytes(b'')),
            ('a column that is no text', text_in_the_mac),
        ):
            with self.subTest(file=label):
                self.path.write_bytes(whole)
                change()
                with self.assertRaisesRegex(IntegrityViolation, '^PROTECTED_STATE_INTEGRITY(?:$|:)'):
                    self.engine()

    def test_a_creation_that_fails_takes_its_file_away_again(self):
        self.setUp_unused_store()
        def interrupted(*_arguments):
            raise KeyboardInterrupt
        def full(*_arguments):
            raise sqlite3.OperationalError('disk I/O error')
        for label, failure, raised in (('a disk that fails', full, IntegrityViolation),
                                       ('an interrupt', interrupted, KeyboardInterrupt)):
            with self.subTest(creation=label):
                with patch.object(ProtectedStateStore, '_write', side_effect=failure):
                    with self.assertRaises(raised) as caught:
                        ProtectedStateStore.create(self.unused, self.key, self.client)
                if raised is IntegrityViolation:
                    self.assertEqual((caught.exception.code, caught.exception.detail),
                                     ('PROTECTED_STATE_UNAVAILABLE', 'OperationalError'))
                self.assertEqual(list(self.unused.parent.iterdir()), [], 'FAILED_CREATION_LEAVES_NO_FILE')
        ProtectedStateStore.create(self.unused, self.key, self.client)
        whole = self.unused.read_bytes()
        for label, path in (('a store that exists', self.unused), ('no such folder', self.folder/'absent'/'local.sqlite')):
            with self.subTest(creation=label):
                with self.assertRaisesRegex(IntegrityViolation, '^PROTECTED_STATE_UNAVAILABLE(?:$|:)'):
                    ProtectedStateStore.create(path, self.key, self.client)
        self.assertEqual(self.unused.read_bytes(), whole, 'CREATION_NEVER_TOUCHES_A_STORE_THAT_EXISTS')

    def setUp_unused_store(self):
        self.unused = self.folder/'unused'/'local.sqlite'
        self.unused.parent.mkdir()

    def test_an_answer_that_arrives_too_slowly_is_refused_in_time(self):
        # Each piece comes well inside the timeout of one read, and the whole of it does not.
        answer = b'HTTP/1.1 200 OK\r\nContent-Length: 600\r\nX: ' + b'x'*600 + b'\r\n\r\n' + b' '*600
        cases = (('headers', answer, 40), ('body', answer, 660), ('continue', b'HTTP/1.1 100 Continue\r\n\r\n'*40, 0), ('proxy', answer, 40))
        for label, raw, at_once in cases:
            with self.subTest(slow=label):
                client, proxies = self.answered_by(raw, at_once=at_once), {}
                if label == 'proxy':  # the same endpoint stands before a witness reached over TLS
                    proxies, client.url = {'https': client.url}, 'https://witness.invalid/state'
                client.timeout = 0.5
                began = time.monotonic()
                with patch('urllib.request.getproxies', lambda: proxies), patch('urllib.request.proxy_bypass', lambda _host: False), \
                        self.assertRaisesRegex(IntegrityViolation, '^WITNESS_UNAVAILABLE(?:$|:)'):
                    client.read()
                took = time.monotonic() - began
                self.assertTrue(0.4 < took < 5, f'refused after {took:.1f} s')

    def test_an_answer_is_refused_when_exactly_nothing_is_left_of_its_time(self):
        # A clock that moves in steps can say so. A socket with a timeout of zero does not wait, and a read gives None.
        # The answer itself can be read, so only the time can be the reason.
        answer = b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX: ' + b'x'*60 + b'\r\n\r\n{}'
        for reads in (1, 2, 3, 4, 5, 7):  # the first three belong to the connection
            with self.subTest(reads_before=reads):
                client = self.answered_by(answer, at_once=40)
                said = iter([0.0] + [1.0]*reads)
                stepped = SimpleNamespace(monotonic=lambda: next(said, float(client.timeout)))
                with patch('nc25_state_witness.time', stepped):
                    try:
                        said = client.read()
                    except Exception as exc:  # a raw error of the socket or of the reader is no refusal either
                        cause = getattr(exc.__cause__, 'reason', exc.__cause__)
                        said = getattr(exc, 'code', type(exc).__name__), type(cause).__name__
                self.assertEqual(said, ('WITNESS_UNAVAILABLE', 'TimeoutError'), '[CONTRACT:no_time_left]')

    def test_the_addresses_of_a_name_share_one_time(self):
        # None answers, or only the last one does, a second later. What is left then is for the handshake and the request.
        # A slow lookup of the name takes from the same time, and a name can turn out to have no address. What an
        # address that refuses at once leaves of its share goes to the others.
        found = [('fe80::2', 80, 0, 3), ('2001:db8::2', 80, 0, 0), ('192.0.2.1', 80), ('192.0.2.2', 80)]
        names = ['fe80::2%3', '2001:db8::2', '192.0.2.1', '192.0.2.2']
        for given, lookup, answering, refuses, shares, later, ends in (
                (found, 0, None, None, [2.5]*4, [], 10.0),
                (found, 0, None, 1, [2.5, 3.0, 3.0, 3.0], [], 10.0),
                (found, 2, '192.0.2.2', None, [2.0]*4, [('settimeout', 1.0), ('settimeout', 0.5)], 9.5),
                ([], 0, None, None, [], [], 0.0)):
            now, asked = [0.0], []

            class Reached:
                def settimeout(self, seconds):
                    asked.append(('settimeout', seconds))

                def setsockopt(self, *_):
                    now[0] += 0.5  # as long as a handshake

                def sendall(self, _data):
                    raise OSError('gone')

                def close(self):
                    pass

            def connect(address, timeout, _source):
                asked.append((address[0], timeout))
                now[0] += 1 if address[0] == answering else refuses if refuses and len(asked) == 1 else timeout
                if address[0] != answering:
                    raise TimeoutError('timed out')
                return Reached()

            def addresses(*_, type):
                now[0] += lookup
                return [(0, type, 6, '', target) for target in given]

            network = SimpleNamespace(SOCK_STREAM=socket.SOCK_STREAM, create_connection=connect, getaddrinfo=addresses)
            with self.subTest(addresses=len(given), answering=answering, refuses=refuses), patch('nc25_state_witness.socket', network), \
                    patch('nc25_state_witness.time', SimpleNamespace(monotonic=lambda: now[0])):
                with self.assertRaisesRegex(IntegrityViolation, '^WITNESS_UNAVAILABLE(?:$|:)'):
                    self.make_client(self.client.connector_id).read()
                self.assertEqual((asked, now[0]), ([*zip(names, shares)] + later, ends),
                                 'ONE_TIME_FOR_EVERY_ADDRESS [CONTRACT:time_of_each_address]')

    def test_a_handshake_runs_under_what_is_left(self):
        # The connection, or the answer of a proxy before it, takes nine of the ten seconds, and one is left for the handshake.
        now, limits = [0.0], []

        class Late(io.RawIOBase):
            def readable(self):
                return True

            def readinto(self, buffer):
                now[0] = 9.0
                answer = b'HTTP/1.1 200 OK\r\n\r\n'
                buffer[:len(answer)] = answer
                return len(answer)

        class Proxy:
            def settimeout(self, seconds):
                self.limit = seconds

            def makefile(self, *_mode):
                return io.BufferedReader(Late())

            setsockopt = sendall = close = lambda *_: None

        def handshake(_context, sock, **_options):
            limits.append(sock.limit)
            raise OSError('gone')

        client = self.make_client(self.client.connector_id)
        client.url = 'https://witness.invalid/state'
        for proxies in ({}, {'https': 'http://proxy.invalid:3128'}):
            def connect(*_):
                now[0] = 0.0 if proxies else 9.0
                return Proxy()

            network = SimpleNamespace(SOCK_STREAM=socket.SOCK_STREAM, create_connection=connect,
                                      getaddrinfo=lambda *_, type: [(0, type, 6, '', ('192.0.2.1', 3128))])
            now[0] = 0.0
            limits.clear()
            with self.subTest(proxies=proxies), patch('nc25_state_witness.socket', network), \
                    patch('ssl.SSLContext.wrap_socket', handshake), \
                    patch('nc25_state_witness.time', SimpleNamespace(monotonic=lambda: now[0])), \
                    patch('urllib.request.getproxies', lambda: proxies), \
                    patch('urllib.request.proxy_bypass', lambda _host: False):
                with self.assertRaisesRegex(IntegrityViolation, '^WITNESS_UNAVAILABLE(?:$|:)'):
                    client.read()
                self.assertEqual(limits, [1.0], '[CONTRACT:time_of_the_handshake]')

    def test_a_peer_that_sends_nothing_does_not_keep_its_thread(self):
        with patch.object(self.server.RequestHandlerClass, 'timeout', 0.2):
            with closing(socket.create_connection(self.server.server_address, timeout=10)) as silent:
                self.assertEqual(silent.recv(1), b'', 'the service closed the connection')
        self.assertEqual(self.server.RequestHandlerClass.timeout, 10)

    def test_a_peer_that_goes_away_ends_its_connection_quietly(self):
        body = {'connector': self.client.connector_id, 'nonce': 'n', 'action': 'read', 'operation': None}
        request = json.dumps({'body': body, 'signature': self.client_key.sign(canonical_json(body))}).encode()
        for label, payload in (('an answer', request), ('a refusal', b'{}')):
            class Gone:
                sent = 0
                def makefile(self, *_mode):
                    return io.BytesIO(b'POST /state HTTP/1.1\r\nContent-Length: %d\r\n\r\n' % len(payload) + payload)
                def sendall(self, _data):
                    Gone.sent += 1
                    raise BrokenPipeError
                def settimeout(self, _seconds):
                    pass
            with self.subTest(unsent=label):
                self.server.RequestHandlerClass(Gone(), ('127.0.0.1', 0), self.server)
                self.assertEqual(Gone.sent, 1)

    def test_the_wait_for_the_store_is_that_of_the_other_stores(self):
        with closing(self.engine()._protected_store._open()) as db:
            self.assertEqual(db.execute('PRAGMA busy_timeout').fetchone()[0], 30000)

    def test_an_interrupt_while_the_store_opens_leaves_no_lock(self):
        engine = self.engine()
        real = sqlite3.connect
        class InterruptedOnceItHoldsTheLock:
            def __init__(self, db):
                self.db = db
            def __getattr__(self, name):
                return getattr(self.db, name)
            def execute(self, statement):
                self.db.execute(statement)
                if statement == 'BEGIN IMMEDIATE':
                    raise KeyboardInterrupt
        with patch('nc25_state_witness.sqlite3.connect',
                   side_effect=lambda *args, **options: InterruptedOnceItHoldsTheLock(real(*args, **options))):
            try:
                engine.ledger_head(actor_scope='nc25.architect')
                self.fail('the interrupt was lost')
            except KeyboardInterrupt:
                # Read while the exception and every frame of the call are still alive.
                with closing(real(self.path, isolation_level=None, timeout=0)) as other:
                    try:
                        other.execute('BEGIN IMMEDIATE')
                        locked = False
                    except sqlite3.OperationalError:
                        locked = True
        self.assertEqual((locked, engine._protected_store.in_call), (False, False), 'INTERRUPTED_OPENING_KEEPS_NO_LOCK')
        engine.ledger_head(actor_scope='nc25.architect')

    def test_the_service_answers_only_a_request_it_can_read(self):
        def envelope():
            body = {'connector': self.client.connector_id, 'nonce': 'n', 'action': 'read', 'operation': None}
            return json.dumps({'body': body, 'signature': self.client_key.sign(canonical_json(body))}).encode()
        # Asked over bytes in memory. A real socket closed before the whole body was read may lose the answer.
        class Wire:
            def __init__(self, received):
                self.received, self.sent = received, b''
            def makefile(self, *_mode):
                return io.BytesIO(self.received)
            def sendall(self, data):
                self.sent += data
            def settimeout(self, _seconds):
                pass
        def status(payload, length=None, path='/state', headers=''):
            length = len(payload) if length is None else length
            request = f'POST {path} HTTP/1.1\r\nHost: witness\r\nContent-Length: {length}\r\n{headers}\r\n'
            wire = Wire(request.encode() + payload)
            self.server.RequestHandlerClass(wire, ('127.0.0.1', 0), self.server)
            return wire.sent.split()[1:2]
        good = envelope()
        cases = (
            ('a request', good, {}, b'200'),
            ('the largest request', good + b' '*(65536 - len(good)), {}, b'200'),
            ('one byte more', good + b' '*(65537 - len(good)), {}, b'409'),
            ('no body', b'', {}, b'409'),
            ('a signed length', good, {'length': f'+{len(good)}'}, b'409'),
            ('a length with an underscore', good, {'length': f'{len(good)//10}_{len(good)%10}'}, b'409'),
            ('a body cut short', good, {'length': len(good) + 1}, b'409'),
            ('another route', good, {'path': '/other'}, b'409'),
            ('a coded body', good, {'headers': 'Transfer-Encoding: gzip\r\n'}, b'409'),
            ('nested past the interpreter', b'['*60000, {}, b'409'),
        )
        for label, payload, options, expected in cases:
            with self.subTest(request=label):
                self.assertEqual(status(payload, **options), [expected])

    def test_the_service_holds_a_signed_request_to_its_form(self):
        connector, head = self.client.connector_id, self.client.read()
        operation = {'operation_id': 'form', 'expected': head, 'digest': 'A'*64}
        def body(**changed):
            return {'connector': connector, 'nonce': 'n', 'action': 'advance', 'operation': operation, **changed}
        def signed(value):
            return {'body': value, 'signature': self.client_key.sign(canonical_json(value))}
        cases = [
            ('no envelope', []),
            ('the names of an envelope alone', ['body', 'signature']),
            ('the names of a request alone', {'body': ['connector', 'nonce', 'action', 'operation'], 'signature': {}}),
            ('an envelope with more fields', dict(signed(body()), more=1)),
            ('no request', {'body': [], 'signature': {}}),
            ('a request with more fields', signed(body(more=1))),
            ('an operation of another kind', signed(body(operation=None))),
            ('an operation with more fields', signed(body(operation=dict(operation, more=1)))),
            ('an expected head of another kind', signed(body(operation=dict(operation, expected=None)))),
            ('an expected head with more fields', signed(body(operation=dict(operation, expected=dict(head, more=1))))),
        ]
        cases += [(f'an identifier {value!r:.12}', signed(body(nonce=value)))
                  for value in ('', ' ', 'a b', '\x1f', 'n'*201, 1, None)]
        cases += [(f'a digest {value!r:.12}', signed(body(operation=dict(operation, digest=value))))
                  for value in ('a'*64, 'A'*63, 'A'*65, 'G'*64, 1, None)]
        cases += [(f'a sequence {value!r}', signed(body(operation=dict(operation, expected=dict(head, sequence=value)))))
                  for value in (-1, True, '0', None)]
        for label, envelope in cases:
            with self.subTest(form=label):
                with self.assertRaisesRegex(ContractViolation, '^WITNESS_SHAPE(?:$|:)'):
                    self.store.respond(envelope)
        self.assertEqual(self.client.read(), head)
        # The first printable character and the greatest length are identifiers.
        for nonce in ('!', 'n'*200):
            self.assertEqual(self.store.respond(signed(body(nonce=nonce, action='read', operation=None)))['body']['head'], head)

    def test_each_part_of_an_answer_is_held(self):
        # Signed by the pinned key, so only the part that differs can refuse it.
        connector, honest = self.client.connector_id, self.client.read()
        def answer(body, **changed):
            value = {'connector': connector, 'nonce': body['nonce'], 'request_digest': sha256_hex(body), 'head': honest, **changed}
            return {'body': value, 'signature': self.server_key.sign(canonical_json(value))}
        def read(change):
            with patch.object(self.client, '_exchange', side_effect=lambda envelope: change(envelope['body'])):
                return self.client.read()
        self.assertEqual(read(answer), honest)
        for label, change, code in (
            ('another connector', lambda body: answer(body, connector='another-connector'), 'WITNESS_RESPONSE_BINDING'),
            ('another nonce', lambda body: answer(body, nonce='another-nonce'), 'WITNESS_RESPONSE_BINDING'),
            ('another request', lambda body: answer(body, request_digest='A'*64), 'WITNESS_RESPONSE_BINDING'),
            ('the names of a response alone', lambda body: ['body', 'signature'], 'WITNESS_RESPONSE'),
            ('the names of an answer alone', lambda body: {'body': list(answer(body)['body']), 'signature': {}}, 'WITNESS_RESPONSE'),
            ('the names of a head alone', lambda body: answer(body, head=['sequence', 'digest']), 'WITNESS_RESPONSE'),
        ):
            with self.subTest(answer=label):
                with self.assertRaisesRegex(IntegrityViolation, f'^{code}(?:$|:)'):
                    read(change)

    def test_the_client_takes_only_the_pinned_signer_class(self):
        for signer, verifier in ((None, self.server_key), (self.client_key, None),
                                 (HmacDetachedSigner(b'key', 'witness-test'), self.server_key)):
            with self.subTest(signer=type(signer).__name__, verifier=type(verifier).__name__):
                with self.assertRaisesRegex(ContractViolation, '^WITNESS_SIGNER(?:$|:)'):
                    WitnessClient('https://example.org', self.client.connector_id, signer, verifier)

    def test_a_signature_that_does_not_verify_is_not_recorded(self):
        # One wrong signature in the chain would close the connector for good. The signer is well again afterwards.
        class Faulty(HmacDetachedSigner):
            wrong = {}

            def sign(self, message):
                return {**super().sign(message), **self.wrong}

            def verify(self, message, signature):
                # It reads the signature and nothing beside it, and answers with 1 and 0 as a library of C does.
                own = {**super().sign(message), 'signature': signature['signature']}
                return int(super().verify(message, own))

        class Service(HmacDetachedSigner):
            wrong = None

            def sign(self, message):
                answer = super().sign(message)
                return answer if self.wrong is None else self.wrong(answer)

        # A permit under one of these could never be used, and one of another form would close the state for good.
        permits = (
            (lambda answer: {**answer, 'more': '1'}, 'PERMIT_SIGNATURE_ENVELOPE'),
            (lambda answer: {**answer, 'version': 1}, 'PERMIT_SIGNATURE_ENVELOPE'),
            (lambda answer: None, 'PERMIT_SIGNATURE_ENVELOPE'),
            (lambda answer: {**answer, 'signature': '0'*64}, 'PERMIT_SIGNATURE_FAILURE'),
            (lambda answer: {**answer, 'key_id': 'permit-b'}, 'PERMIT_KEY_UNKNOWN'))
        signer = Faulty(b'synthetic-event-key', 'event-a')
        service = Service(b'synthetic-permit-key', 'permit-a')
        def plain(event_signer=signer, **store):
            return UniversalConnectionLedger(self.profile, self.declaration, self.key, clock=self.clock,
                runtime_mode='demonstration', event_signers=[event_signer], permit_signer=service, **store)
        def commit(engine):
            permit = next(event['payload']['permit_hash'] for event in engine.ledger.events_copy()
                          if event['event_type'] == 'PERMIT_ISSUED')
            return engine.commit_execution({
                'message_type': 'execution_request', 'permit_hash': permit, 'connector_id': self.declaration['connector']['connector_id'],
                'binding': self.intent['binding'], 'state_anchor_hash': self.intent['state_anchor_hash'],
                'outcome': 'COMMITTED', 'downstream_receipt_hash': '9'*64,
                'committed_at': self.clock.now().strftime('%Y-%m-%dT%H:%M:%SZ')},
                actor_scope='nc25.executor', route_permit_hash=permit)
        calls = (
            lambda engine: engine.activate(self.fx.approval_owner, 'evidence://test/activation', actor_scope='nc25.governance'),
            lambda engine: engine.issue_grant(self.grant, actor_scope='nc25.governance'),
            lambda engine: engine.evaluate_intent(self.intent, self.fx.evidence, actor_scope='nc25.operator'),
            commit)
        alone = plain()
        for label, opened in (('with a witness', lambda: self.engine(event_signers=[signer], permit_signer=service)),
                              ('a store', lambda: plain(state_path=self.folder / 'plain.sqlite')), ('memory', lambda: alone)):
            with self.subTest(store=label):
                for number, call in enumerate(calls):
                    for wrong in ({'signature': '0'*64}, {'key_id': 'event-b'}, {'algorithm': 'another'}, {'more': '1'}):
                        signer.wrong = wrong
                        with self.assertRaisesRegex(IntegrityViolation, '^LEDGER_CHAIN_FAILURE(?:$|:)', msg=wrong):
                            call(opened())
                        signer.wrong = {}
                        self.assertEqual(len(opened().ledger.events_copy()), number, 'A_WRONG_SIGNATURE_LEAVES_NOTHING')
                    for wrong, code in permits if number == 2 else ():
                        service.wrong = wrong
                        with self.assertRaisesRegex(IntegrityViolation, f'^{code}(?:$|:)', msg=code):
                            call(opened())
                        service.wrong = None
                        self.assertEqual(len(opened().ledger.events_copy()), number, 'A_WRONG_PERMIT_LEAVES_NOTHING')
                    answer = call(opened())
                self.assertEqual(answer['outcome'], 'COMMITTED')
                self.assertTrue(opened().ledger.verify())

        class Odd(HmacDetachedSigner):
            # Its own check asks for a form that no store gives back.
            def sign(self, message):
                return self.form(super().sign(message))

            def verify(self, message, signature):
                value = signature['signature']
                return type(value) is tuple and super().verify(message, {**signature, 'signature': value[0]})

        for label, form in (('a tuple', lambda answer: {**answer, 'signature': (answer['signature'],)}),
                            ('bytes', lambda answer: {**answer, 'signature': answer['signature'].encode()}),
                            ('nothing', lambda answer: None), ('a text', lambda answer: 'signed')):
            with self.subTest(answer=label):
                odd = Odd(b'synthetic-event-key', 'event-a')
                odd.form = form
                engine = plain(odd)
                with self.assertRaisesRegex(IntegrityViolation, '^LEDGER_CHAIN_FAILURE(?:$|:)'):
                    calls[0](engine)
                self.assertEqual(engine.ledger.events_copy(), [])

    def test_a_permit_is_issued_under_the_key_in_force_alone(self):
        # A service that still signs under the retired key would give a permit that no restarted process accepts.
        retired = HmacDetachedSigner(b'synthetic-permit-key', 'permit-a')

        class Late(HmacDetachedSigner):
            def sign(self, message):
                return retired.sign(message)

        engine = UniversalConnectionLedger(self.profile, self.declaration, self.key, clock=self.clock,
            runtime_mode='demonstration', permit_signer=retired)
        engine.activate(self.fx.approval_owner, 'evidence://test/activation', actor_scope='nc25.governance')
        engine.issue_grant(self.grant, actor_scope='nc25.governance')
        engine.rotate_permit_signer(Late(b'synthetic-next-permit-key', 'permit-b'), actor_scope='nc25.governance')
        with self.assertRaisesRegex(IntegrityViolation, '^PERMIT_KEY_UNKNOWN(?:$|:)'):
            engine.evaluate_intent(self.intent, self.fx.evidence, actor_scope='nc25.operator')
        self.assertEqual((engine.permits, len(engine.ledger.events_copy())), ({}, 2))

    def test_what_a_call_asks_can_read_a_witnessed_engine_and_cannot_change_it(self):
        """Such a change used to break the chain, and nobody could open the witnessed store any more. It is refused now."""
        calls = CallsBack()
        engine = self.engine(**calls.options)
        engine.activate(self.fx.approval_owner, 'evidence://test/activation', actor_scope='nc25.governance')
        engine.issue_grant(self.grant, actor_scope='nc25.governance')
        calls.watch(self.clock)

        def reads():
            engine.ledger_head(actor_scope='nc25.architect')

        def changes():
            with self.assertRaisesRegex(ContractViolation, '^ENGINE_CALL_NESTED(?:$|:)'):
                engine.issue_grant({}, actor_scope='nc25.governance')

        for number, (part, act) in enumerate((part, act) for part in CallsBack.PARTS for act in (reads, changes)):
            with self.subTest(part=part, act=act.__name__):
                intent, evidence = unique_intent(self.intent, self.fx.evidence, f'nested-{number}')
                calls.part, calls.act, calls.questions = part, act, 0
                result = engine.evaluate_intent(intent, evidence, actor_scope='nc25.operator')
                request = ConnectionSuite.execution_request(self, engine, result, intent)
                engine.commit_execution(request, actor_scope='nc25.executor', route_permit_hash=request['permit_hash'])
                calls.part = None
                self.assertGreater(calls.questions, 0)
                self.assertEqual(self.engine(**calls.options)._snapshot_state(), engine._snapshot_state(), 'STORE_OPENS')

    def test_the_protected_store_is_held_to_its_form_behind_the_mac(self):
        # Written by the store itself, so each value carries a good MAC and only its form is wrong.
        store = self.active()._protected_store
        with patch.object(self.client, 'advance', side_effect=IntegrityViolation('WITNESS_UNAVAILABLE')):
            with self.assertRaises(IntegrityViolation):
                self.engine().evaluate_intent(self.intent, self.fx.evidence, actor_scope='nc25.operator')
        with closing(sqlite3.connect(self.path)) as db:
            honest = store._read(db)
        self.assertIsNotNone(honest['pending'])
        bundle, pending = honest['bundle'], honest['pending']
        other = dict(bundle, connector_id='another-connector')
        def settled(changed):
            return {'bundle': changed, 'head': dict(honest['head'], digest=sha256_hex(changed)), 'pending': None}
        forms = (
            ('a field more', dict(honest, more=1)),
            ('another connector', settled(other)),
            ('a bundle with a field more', settled(dict(bundle, more=1))),
            ('a bundle of no connector', settled({'lineage': bundle['lineage'], 'states': bundle['states']})),
            ('a head of another bundle', dict(honest, head=dict(honest['head'], digest='A'*64), pending=None)),
            ('a pending update with a field more', dict(honest, pending=dict(pending, more=1))),
            ('a pending update of another head', dict(honest, pending=dict(pending, expected=dict(honest['head'], sequence=0)))),
            ('a pending update of another connector', dict(honest, pending=dict(pending, bundle=other))),
            ('a pending update without a name', dict(honest, pending=dict(pending, operation_id=''))),
        )
        def refused(label):
            with self.subTest(form=label):
                with closing(sqlite3.connect(self.path)) as db:
                    with self.assertRaisesRegex(IntegrityViolation, '^PROTECTED_STATE_INTEGRITY(?:$|:)'):
                        store._read(db)
        for label, value in forms:
            with closing(sqlite3.connect(self.path)) as db:
                store._write(db, value)
                db.commit()
            refused(label)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('DELETE FROM protected_state')
            db.commit()
        refused('no row')
        text = canonical_json(honest).decode('utf-8')
        with closing(sqlite3.connect(self.path)) as db:  # The whole row, in a table that lets it stand elsewhere.
            db.execute('ALTER TABLE protected_state RENAME TO first')
            db.execute('CREATE TABLE protected_state (id, body, mac)')
            db.execute('INSERT INTO protected_state VALUES (2, ?, ?)', (text, store._mac(text)))
            db.commit()
        refused('a row in another place')
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('UPDATE protected_state SET id = 1, body = ?', (text.encode('utf-8'),))
            db.commit()
        refused('a body in bytes')
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('UPDATE protected_state SET body = ?, mac = ?', (text, store._mac(text).encode('ascii')))
            db.commit()
        refused('a MAC in bytes')
        with closing(sqlite3.connect(self.path)) as db:
            db.execute('DROP TABLE protected_state')
            db.execute('ALTER TABLE first RENAME TO protected_state')
            db.commit()
        with closing(sqlite3.connect(self.path)) as db:
            store._write(db, honest)
            db.commit()
        self.assertEqual(self.engine().status, 'ACTIVE')

    def test_a_pending_update_is_not_sent_once_the_witness_moved_elsewhere(self):
        engine = self.active()
        with patch.object(self.client, 'advance', side_effect=IntegrityViolation('WITNESS_UNAVAILABLE')):
            with self.assertRaises(IntegrityViolation):
                engine.evaluate_intent(self.intent, self.fx.evidence, actor_scope='nc25.operator')
        self.client.advance('another-operation', self.client.read(), 'E'*64)
        with patch.object(self.client, 'advance', side_effect=AssertionError('PENDING_SENT_TO_A_MOVED_WITNESS')):
            with self.assertRaisesRegex(IntegrityViolation, '^WITNESS_STATE_MISMATCH(?:$|:)'):
                self.engine()

    def test_a_read_inside_a_call_uses_the_store_that_call_opened(self):
        # A resolver may read the engine it serves. That read is part of the call and opens nothing.
        heads = []
        def resolver(_intent, submitted, _resolved_at):
            heads.append(engine.ledger_head(actor_scope='nc25.architect'))
            return submitted
        self.active()
        engine = self.engine(evidence_resolver=resolver, adopt_resolver_configuration=True)
        store = engine._protected_store
        with patch.object(store, '_open', side_effect=store._open) as opened:
            result = engine.evaluate_intent(self.intent, self.fx.evidence, actor_scope='nc25.operator')
        self.assertEqual((result['disposition'], len(heads), opened.call_count), ('ALLOW', 1, 1))

    def test_service_start_does_not_resolve_its_own_address(self):
        # The base HTTP server resolved the bound address back to a host name at every start. Where
        # reverse lookup is slow (seen on hosted macOS) each start waited on it; nothing uses the name.
        def refuse(*args, **kwargs):
            raise AssertionError('WITNESS_START_RESOLVED_ITS_ADDRESS')
        with patch('socket.getfqdn', refuse), patch('socket.gethostbyaddr', refuse):
            server = witness_server(('127.0.0.1', 0), self.store)
        server.server_close()
        self.assertGreater(server.server_port, 0)

    def test_a_client_key_that_is_none_is_not_enrolled(self):
        # An enrolment cannot be taken back, so a wrong key must leave the identity free.
        for key in (b'short', b'', 'k'*32):
            with self.subTest(key=key):
                with self.assertRaisesRegex(ContractViolation, '^ED25519_PUBLIC_KEY(?:$|:)'):
                    self.store.enrol('another-connector', 'connector-test', key)
        self.store.enrol('another-connector', 'connector-test', self.client_key.public_key_bytes())
        self.assertEqual(self.make_client('another-connector').read()['sequence'], 0)

    def signed(self, action, operation):
        body = {'connector': self.client.connector_id, 'nonce': 'n', 'action': action, 'operation': operation}
        return {'body': body, 'signature': self.client_key.sign(canonical_json(body))}

    def held(self, path):
        """Whether another connection is kept from writing to this database right now."""
        with closing(sqlite3.connect(path, isolation_level=None, timeout=0)) as other:
            try:
                other.execute('BEGIN IMMEDIATE')
            except sqlite3.OperationalError:
                return True
            return False

    def test_a_read_of_the_witness_names_no_operation(self):
        head = self.client.read()
        operation = {'operation_id': 'read', 'expected': head, 'digest': 'A'*64}
        for value in (operation, {}, ''):
            with self.subTest(operation=value):
                with self.assertRaisesRegex(ContractViolation, '^WITNESS_ACTION(?:$|:)'):
                    self.store.respond(self.signed('read', value))
        self.assertEqual(self.client.read(), head)

    def test_the_service_lets_no_other_writer_between_its_read_and_its_write(self):
        # A second request arrives once the first has read the head and before it has moved it.
        head = self.client.read()
        def advance(operation_id, digest):
            operation = {'operation_id': operation_id, 'expected': head, 'digest': digest}
            return self.store.respond(self.signed('advance', operation))['body']['head']
        connect, public, second = sqlite3.connect, Ed25519DetachedSigner.from_public_bytes, []
        def interleaved(*key):
            if not second:
                second.append('asked')
                try:
                    second.append(advance('second', 'B'*64))
                except sqlite3.OperationalError as refused:
                    second.append(str(refused))
            return public(*key)
        def at_once(path, **options):
            return connect(path, timeout=0, **options)
        with patch('nc25_state_witness.sqlite3.connect', side_effect=at_once):
            with patch.object(Ed25519DetachedSigner, 'from_public_bytes', side_effect=interleaved):
                first = advance('first', 'A'*64)
        self.assertEqual((first, second), ({'sequence': 1, 'digest': 'A'*64}, ['asked', 'database is locked']))
        self.assertEqual(self.client.read(), first)

    def test_the_local_store_is_held_during_every_exchange_of_a_call(self):
        engine = self.engine()
        exchange, seen = self.client._exchange, []
        def observed(envelope):
            seen.append((envelope['body']['action'], self.held(self.path)))
            return exchange(envelope)
        with patch.object(self.client, '_exchange', side_effect=observed):
            engine.activate(self.fx.approval_owner, 'evidence://test/held', actor_scope='nc25.governance')
        self.assertEqual(seen, [('read', True), ('read', True), ('advance', True), ('read', True)])
        self.assertFalse(self.held(self.path))

    def test_a_refusal_that_is_still_handled_holds_no_store(self):
        with patch.object(self.client, 'read', side_effect=IntegrityViolation('WITNESS_UNAVAILABLE')):
            for label, call, path in (
                ('the service', lambda: self.store.respond(self.signed('other', None)), self.store.path),
                ('the ledger', self.engine, self.path),
            ):
                with self.subTest(refused_by=label):
                    try:
                        call()
                        self.fail('nothing was refused')
                    except ContractViolation:
                        # Read while the exception and every frame of the call are still alive.
                        self.assertFalse(self.held(path))

    def test_the_local_store_writes_through_whatever_the_default_of_the_build_is(self):
        self.setUp_unused_store()
        connect, write, seen = sqlite3.connect, ProtectedStateStore._write, []
        def relaxed(*args, **options):
            db = connect(*args, **options)
            db.execute('PRAGMA synchronous=OFF')
            return db
        def observed(store, db, value):
            seen.append(db.execute('PRAGMA synchronous').fetchone()[0])
            write(store, db, value)
        with patch('nc25_state_witness.sqlite3.connect', side_effect=relaxed):
            with patch.object(ProtectedStateStore, '_write', autospec=True, side_effect=observed):
                ProtectedStateStore.create(self.unused, self.key, self.client)
                self.engine().activate(self.fx.approval_owner, 'evidence://test/full', actor_scope='nc25.governance')
        self.assertEqual(seen, [2, 2, 2], 'the creation, the pending update and its promotion run with FULL')

    def test_a_lineage_record_of_another_form_is_refused_behind_the_mac(self):
        # The store wrote it and the witness confirmed it, so only the check of the record itself can refuse.
        store = self.active()._protected_store
        with closing(sqlite3.connect(self.path)) as db:
            value = store._read(db)
        for label, change in (('an index below zero', {'revision_index': -1}), ('a field more', {'more': 1})):
            with self.subTest(record=label):
                bundle = dict(value['bundle'], lineage=dict(value['bundle']['lineage'], **change))
                head = self.client.advance(label.replace(' ', '-'), self.client.read(), sha256_hex(bundle))
                with closing(sqlite3.connect(self.path)) as db:
                    store._write(db, {'head': head, 'bundle': bundle, 'pending': None})
                    db.commit()
                with self.assertRaisesRegex(IntegrityViolation, '^LINEAGE_SHAPE(?:$|:)'):
                    self.engine()

    def test_a_pending_update_is_completed_once(self):
        engine = self.active()
        with patch.object(self.client, 'advance', side_effect=IntegrityViolation('WITNESS_UNAVAILABLE')):
            with self.assertRaises(IntegrityViolation):
                engine.evaluate_intent(self.intent, self.fx.evidence, actor_scope='nc25.operator')
        for label, times in (('the first start completes it', 1), ('the next one finds it completed', 0)):
            with self.subTest(start=label):
                with patch.object(self.client, 'advance', side_effect=self.client.advance) as advance:
                    self.engine()
                self.assertEqual(advance.call_count, times)

    def test_an_adoption_ends_with_the_first_change_the_witness_confirmed(self):
        # The adopter's own record is in the store by then, so the wiring it replaced is not adopted again.
        self.active()
        adopter = self.engine(adopt_resolver_configuration=True, evidence_resolver=DeclaredResolver('resolver-b'))
        adopter.evaluate_intent(self.intent, self.fx.evidence, actor_scope='nc25.operator')
        former = self.engine(adopt_resolver_configuration=True)
        former.evaluate_intent(self.intent, self.fx.evidence, actor_scope='nc25.operator')
        self.engine()  # the store names the former wiring again
        with self.assertRaisesRegex(IntegrityViolation, '^STATE_RESOLVER_CONFIGURATION_MISMATCH(?:$|:)'):
            adopter.ledger_head(actor_scope='nc25.architect')

    def test_plain_http_is_for_a_loopback_host_in_explicit_development_alone(self):
        def client(url, **options):
            return WitnessClient(url, self.client.connector_id, self.client_key, self.server_key, **options)
        development = {'loopback_development': True}
        for url, options, code in (
            ('http://127.0.0.1:8081', {}, 'WITNESS_TLS_REQUIRED'),
            ('http://127.0.0.1:8081', {'loopback_development': 1}, 'WITNESS_TLS_REQUIRED'),
            ('http://example.org', development, 'WITNESS_TLS_REQUIRED'),
            ('http://localhost.example.org', development, 'WITNESS_TLS_REQUIRED'),
            ('ftp://127.0.0.1', development, 'WITNESS_TLS_REQUIRED'),
            ('//127.0.0.1', development, 'WITNESS_TLS_REQUIRED'),
            ('https://', {}, 'WITNESS_ENDPOINT'),
            ('https:///state', {}, 'WITNESS_ENDPOINT'),
            ('https://[::1/state', {}, 'WITNESS_ENDPOINT'),
            ('https://example.org:port', {}, 'WITNESS_ENDPOINT'),
            ('https://example.org:65536', {}, 'WITNESS_ENDPOINT'),
            ('https://example.org:0', {}, 'WITNESS_ENDPOINT'),
            ('https://exam\nple.org', {}, 'WITNESS_ENDPOINT'),
            ('https://example.org/sta\tte', {}, 'WITNESS_ENDPOINT'),
            ('https://example org', {}, 'WITNESS_ENDPOINT'),
            ('https://example.org\x00', {}, 'WITNESS_ENDPOINT'),
            ('https://example.org\x7f', {}, 'WITNESS_ENDPOINT'),
            ('https://example.org%0d%0a', {}, 'WITNESS_ENDPOINT'),
            ('https://example.org\\state', {}, 'WITNESS_ENDPOINT'),
            ('https://@example.org', {}, 'WITNESS_ENDPOINT'),
            ('https://:@example.org', {}, 'WITNESS_ENDPOINT'),
            (b'https://example.org', {}, 'WITNESS_ENDPOINT'),
            (None, {}, 'WITNESS_ENDPOINT'),
        ):
            with self.subTest(url=url, **options):
                with self.assertRaisesRegex(ContractViolation, f'^{code}(?:$|:)'):
                    client(url, **options)
        for url, options, asked in (
            ('https://example.org', {}, 'https://example.org/state'),
            ('https://example.org:8443/state', {}, 'https://example.org:8443/state'),
            ('https://example.org?', {}, 'https://example.org/state'),
            ('http://127.0.0.1:8081/state', development, 'http://127.0.0.1:8081/state'),
            ('http://localhost:8081', development, 'http://localhost:8081/state'),
            ('http://[::1]:8081', development, 'http://[::1]:8081/state'),
        ):
            with self.subTest(url=url, **options):
                self.assertEqual(client(url, **options).url, asked)

    def test_a_redirect_is_refused_and_its_target_is_never_asked(self):
        for status in (301, 302, 303, 307, 308):
            with self.subTest(status=status), socket.create_server(('127.0.0.1', 0)) as target:
                place = f'http://127.0.0.1:{target.getsockname()[1]}/state'
                answer = f'HTTP/1.1 {status} Elsewhere\r\nLocation: {place}\r\nContent-Length: 0\r\n\r\n'
                client = self.answered_by(answer.encode())
                client.timeout = 2
                with self.assertRaisesRegex(IntegrityViolation, '^WITNESS_UNAVAILABLE(?:$|:)'):
                    client.read()
                target.setblocking(False)
                with self.assertRaises(BlockingIOError, msg='the target of the redirect was asked'):
                    target.accept()[0].close()

    def test_a_refused_request_keeps_no_connection_open(self):
        client = self.answered_by(b'HTTP/1.1 409 Conflict\r\nContent-Length: 4\r\n\r\nbody')
        with self.assertRaisesRegex(IntegrityViolation, '^WITNESS_UNAVAILABLE(?:$|:)') as refused:
            client.read()
        self.assertEqual((refused.exception.__cause__.code, refused.exception.__cause__.closed), (409, True))

    def posted(self, envelope):
        """The status, the headers and the body the service answers this envelope with."""
        with closing(http.client.HTTPConnection(*self.server.server_address, timeout=10)) as connection:
            connection.request('POST', '/state', json.dumps(envelope))
            response = connection.getresponse()
            return response.status, response.headers, response.read()

    def test_the_service_names_the_form_and_the_length_of_its_answer(self):
        # Without the length a peer could not tell an answer that breaks off from a whole one.
        status, headers, body = self.posted(self.signed('read', None))
        self.assertEqual((status, headers['Content-Type'], headers['Content-Length']),
                         (200, 'application/json', str(len(body))))
        self.assertEqual(json.loads(body)['body']['head'], self.client.read())

    def test_a_service_that_cannot_read_its_database_refuses_the_request(self):
        self.store.path.write_bytes(b'not a database, and long enough to be read as one'*40)
        self.assertEqual(self.posted(self.signed('read', None))[0], 409)

    def test_a_peer_that_stops_within_its_request_is_refused(self):
        with patch.object(self.server.RequestHandlerClass, 'timeout', 0.2):
            with closing(socket.create_connection(self.server.server_address, timeout=10)) as slow:
                slow.sendall(b'POST /state HTTP/1.1\r\nContent-Length: 10\r\n\r\n{')
                self.assertEqual(slow.makefile('rb').read().split()[1:2], [b'409'])

if __name__=='__main__':
    unittest.main(verbosity=2)