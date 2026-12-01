"""Local observation boundary checks with synthetic source-process output."""
import base64
import copy
from contextlib import closing
import gzip
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import spectrum_observation as s
from nc25_universal_ledger import ContractViolation, FixedClock, UniversalConnectionLedger, bind_fixture

MODULE_PATHS = dict(s.MODULES)
LAUNCHER_PATHS = dict(s.LAUNCHER_MODULES)
LAYER_PATHS = dict(s.LAYER_MODULES)
ALL_PATHS = {**MODULE_PATHS, **LAUNCHER_PATHS, **LAYER_PATHS}
REVISIONS = {'spectrum': 'a'*40, 'XIV': 'b'*40, 'XV': 'c'*40, 'Identity': 'd'*40,
             'PoA': 'e'*40, 'Person': 'f'*40, 'ProbeVI': 'a'*40,
             'DoubleFibre': 'g'*40, 'NCNC': 'h'*40,
             'DeltaE': 'i'*40, 'Crown2': 'a'*40,
             'Crown2-Mirrors': 'j'*40, 'Crown2-WarriorIII': 'k'*40,
             'Crown2-BodyIV': 'l'*40}
IDENTITY_PROV_KEYS = ('finite', 'bc', 'robust', 'graph', 'nest', 'core', 'xiv_stitch',
                      'identity_transport', 'identity_replay', 'identity_certificate')
POA_PROV_KEYS = IDENTITY_PROV_KEYS + ('poa_audit',)
DF_PROV_KEYS = POA_PROV_KEYS + ('double_fibre_audit',)
EXPECTED_PROV = {'identity_stitch': IDENTITY_PROV_KEYS, 'poa_stitch': POA_PROV_KEYS,
                 'recomposition_stitch': POA_PROV_KEYS, 'person_stitch': POA_PROV_KEYS,
                 'double_fibre_stitch': DF_PROV_KEYS, 'common_control_stitch': ('probe', 'poa')}
SCENARIO_IDS = '''SIMPLE SELF_LOOP REPEATED_EDGE NU_NOT_BUDGET_RESPECTING ZERO_COST_MOTION
EXPLICIT_WINDOW_SELECTOR SEALED_CORE NO_ADMISSIBLE_MOTION SINGLETON_REJECTED PARALLEL_REFUSAL
INFINITE_CAPACITY_REFUSAL PAIRING_IS_NOT_GLOBAL_CLASS TREE_GLOBAL_CLASS_ZERO NONZERO_EXACT_CLASS_ZERO
NONZERO_PERIOD_CLASS'''.split()
CONTROL_IDS = '''map_missing_state map_foreign_state map_not_monic missing_image_edge image_outside_K
wrong_Adm_mode nonpath_in_lower_Adm missing_admissible_window foreign_adapter_type extra_admissible_recombination
negative_lower_burden nonunit_nonnegative_burden unused_upper_structure_survives extra_lower_state extra_lower_edge
lower_does_not_exhaust count_distinct_edges_not_traversals upper_joint_exhaustion fractional_lower_capacity
burden_evaluator_never_crosses burden_evaluator_overshoots upstream_m_IE_wrong_value upstream_ie_verdict_wrong_value
foreign_cochain_edge inexact_cochain unrelated_crash_is_not_a_model_refusal shared_window_generator_omits_singleton
positive_controls_survive_mutations'''.split()


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


class Cases(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.source = (self.folder/'spectrum').resolve()
        self.source.mkdir()
        self.revisions = REVISIONS
        hashes = {}
        for name, relative in ALL_PATHS.items():
            p = self.source/relative
            p.parent.mkdir(parents=True, exist_ok=True)
            raw = ('synthetic source '+name+'\n').encode()
            p.write_bytes(raw)
            hashes[name] = hashlib.sha256(raw).hexdigest()
        self.snapshot = {'revisions': self.revisions.copy(), 'source_sha256': hashes}
        self.provenance = {name: {'path': str(self.source/relative), 'sha256': hashes[name]}
                           for name, relative in MODULE_PATHS.items()}
        self.transport = {'pairing_verdict': 'ANNIHILATING', 'global_class_zero': False,
                          'full_regime_w': 'NOT_EVALUATED', 'reason': 'Finite supplied witnesses only.'}

    def pinned_sources_output(self):
        return (['SOURCE_PROVENANCE '+wire(self.provenance).decode()]
                + ['[PASS] '+name for name in SCENARIO_IDS]
                + ['xiv_stitch selftest: 15/15 OK']
                + ['[PASS] control '+name for name in CONTROL_IDS]
                + ['xiv_stitch mutation/control rows: 28/28 OK',
                   'TRANSPORT '+wire(self.transport).decode(),
                   'xiv_stitch: PASS (finite supplied witnesses only)'])

    def child_report(self, name):
        report = {'scope': 'synthetic connection', 'commits': dict(self.revisions)}
        if name in EXPECTED_PROV:
            report['source_provenance'] = {
                key: {'path': '/synthetic/' + key,
                      'sha256': self.snapshot['source_sha256'][s.PROVENANCE_MAP[key]]}
                for key in EXPECTED_PROV[name]}
        if name == 'person_stitch':
            report['person_source_sha256'] = self.snapshot['source_sha256']['person_harness']
        return report

    def connection_output(self):
        lines = []
        contracts = s.CONNECTION_CONTRACTS
        for name, _ in s.CONNECTIONS[1:]:
            rows, teeth, marker = contracts[name]
            if rows is not None:
                prefix, ids = rows
                lines += [prefix + check_id for check_id in ids]
            if teeth is not None:
                lines.append(teeth)
            if name == 'ncnc_stitch':
                native = {child: self.snapshot['source_sha256'][snap]
                          for child, snap in s.NCNC_NATIVE_KEYS}
                lines.append(wire({'catalogue': [], 'sources': {
                    'NCNC_SOURCE_SHA256': native,
                    'PoA_SOURCE_SHA256': self.snapshot['source_sha256']['poa_seam']}}).decode())
            elif name == 'deltae_stitch':
                lines.append(wire({'acting_mask': ['FAR'], 'selected': 'FAR'}).decode())
            elif name == 'crown2_stitch':
                lines.append(wire({'schema': 'spectrum.crown2.v1',
                                   'source_bindings': {k: v for k, v in self.revisions.items() if k != 'spectrum'},
                                   'observer_reports': [{'reading': 'synthetic'}]}).decode())
            elif name != 'severance_stitch':
                lines += json.dumps(self.child_report(name), indent=1, sort_keys=True).splitlines()
            if marker is not None:
                lines.append(marker)
        return lines

    def output(self):
        return ([name + '_COMMIT ' + self.revisions[name] for name in s.LAYERS]
                + self.pinned_sources_output() + self.connection_output())

    def result(self, lines=None, code=0, stderr=b''):
        return subprocess.CompletedProcess(['synthetic-launcher'], code,
            ('\n'.join(self.output() if lines is None else lines)+'\n').encode(), stderr)

    def interpret(self, result=None):
        return s.interpret(self.result() if result is None else result, self.source, self.snapshot)

    def fake_git(self, folder, *args):
        folder = Path(folder).resolve()
        if args[:1] == ('ls-tree',):
            name = args[-1].split('/')[-1]
            if name in s.TRACKED_LAYERS:
                return '040000 tree ' + '1'*40 + '\tlayers/' + name
            return '160000 commit ' + self.revisions[name] + '\tlayers/' + name
        name = 'spectrum' if folder == self.source else folder.name
        if args == ('rev-parse', '--show-toplevel'):
            return str(folder)
        if args == ('rev-parse', 'HEAD'):
            return self.revisions[name]
        if args == ('ls-files', '-v', '-z'):
            return 'H tracked.py\0'
        if args == ('status', '--porcelain=v1', '--untracked-files=all', '--ignored'):
            return ''
        if args[:1] == ('ls-files',) and args[-2:] == ('--', 'layers/ProbeVI'):
            return ''
        if args[:1] == ('status',) and args[-2:] == ('--', 'layers/ProbeVI'):
            return ''
        if len(args) >= 2 and args[-2] == '--' and args[-1].startswith('layers/') and args[-1].split('/')[-1] in s.TRACKED_LAYERS:
            if args[0] == 'ls-files':
                return ''
            if args[0] == 'status':
                return ''
        raise AssertionError(('UNEXPECTED_GIT_COMMAND', folder, args))

    def engine(self):
        raw = json.loads((s.ROOT/'profiles/document-release/reference-connection.json').read_bytes())
        profile, declaration, _, _ = bind_fixture(*(raw[k] for k in ('profile', 'declaration', 'grant', 'intent')))
        return UniversalConnectionLedger(profile, declaration, b'synthetic-observation-key-32-bytes',
            clock=FixedClock(datetime(2026, 8, 1, 10, tzinfo=timezone.utc)),
            state_path=self.folder/'ledger.sqlite', runtime_mode="demonstration")

    def session(self, engine=None, nonce='1'*64):
        if not hasattr(self, 'snapshot_mock'):
            snapshot_patch = patch.object(s, 'source_snapshot', side_effect=lambda *a: copy.deepcopy(self.snapshot))
            self.snapshot_mock = snapshot_patch.start()
            self.addCleanup(snapshot_patch.stop)
            execute_patch = patch.object(s, 'execute', return_value=self.result())
            self.execute_mock = execute_patch.start()
            self.addCleanup(execute_patch.stop)
        engine = engine or self.engine()
        with patch.object(s.secrets, 'token_hex', return_value=nonce):
            session = s.ObservationSession(engine, engine.declaration['connector']['connector_id'],
                                           self.source, self.revisions['spectrum'])
        return session, engine

    def test_01_source_snapshot_checks_exact_git_boundaries_and_bytes(self):
        with patch.object(s, 'git', side_effect=self.fake_git):
            self.assertEqual(s.source_snapshot(self.source, 'a'*40), self.snapshot)
        rows = [
            (('ls-tree', 'HEAD', '--', 'layers/XIV'), '100644 blob '+'b'*40+'\tlayers/XIV', 'LAYER_PIN_REQUIRED'),
            (('rev-parse', '--show-toplevel'), str(self.folder), 'SOURCE_ROOT'),
            (('rev-parse', 'HEAD'), 'd'*40, 'SOURCE_REVISION'),
            (('ls-files',), 'h tracked.py\0', 'SOURCE_HIDDEN_FLAGS'),
            (('ls-files',), 'S tracked.py\0', 'SOURCE_HIDDEN_FLAGS'),
            (('status',), ' M tracked.py', 'SOURCE_DIRTY'),
            (('status',), '!! ignored.py', 'SOURCE_DIRTY'),
        ]
        for prefix, value, code in rows:
            def changed(folder, *args, _prefix=prefix, _value=value):
                return _value if args[:len(_prefix)] == _prefix else self.fake_git(folder, *args)
            with self.subTest(code=code, value=value), patch.object(s, 'git', side_effect=changed):
                with self.assertRaisesRegex(s.Refusal, '^'+code+'$'):
                    s.source_snapshot(self.source, 'a'*40)
        # A submodule layer checked out at a different commit is refused.
        def wrong_layer_revision(folder, *args):
            if Path(folder).name == 'PoA' and args == ('rev-parse', 'HEAD'):
                return '0'*40
            return self.fake_git(folder, *args)
        with patch.object(s, 'git', side_effect=wrong_layer_revision):
            with self.assertRaisesRegex(s.Refusal, '^SOURCE_REVISION$'):
                s.source_snapshot(self.source, 'a'*40)
        # A dirty ProbeVI subtree (scoped status) is refused.
        def dirty_probevi(folder, *args):
            if args == ('status', '--porcelain=v1', '--untracked-files=all', '--ignored', '--', 'layers/ProbeVI'):
                return ' M layers/ProbeVI/harness/probe_vi.py'
            return self.fake_git(folder, *args)
        with patch.object(s, 'git', side_effect=dirty_probevi):
            with self.assertRaisesRegex(s.Refusal, '^SOURCE_DIRTY$'):
                s.source_snapshot(self.source, 'a'*40)
        with patch.object(s, 'git', side_effect=self.fake_git):
            with self.assertRaisesRegex(s.Refusal, '^REVISION_REQUIRED$'):
                s.source_snapshot(self.source, 'HEAD')
            (self.source/ALL_PATHS['ncnc_core']).write_bytes(b'new exact bytes')
            actual = s.source_snapshot(self.source, 'a'*40)
            self.assertEqual(actual['source_sha256']['ncnc_core'],
                             hashlib.sha256(b'new exact bytes').hexdigest())
            self.assertNotEqual(actual, self.snapshot)

    def test_02_layer_commit_header_binds_all_eight_revisions(self):
        self.assertEqual(self.interpret()['status'], 'VERIFIED')
        for layer in ('XIV', 'ProbeVI', 'NCNC'):
            lines = self.output()
            index = s.LAYERS.index(layer)
            lines[index] = lines[index][:-1] + '0'
            with self.subTest(layer=layer), self.assertRaisesRegex(s.Refusal, '^LAYER_COMMITS$'):
                self.interpret(self.result(lines))
        short = self.output()[:-len(self.connection_output())]
        with self.assertRaisesRegex(s.Refusal, '^OUTPUT_SHAPE$'):
            self.interpret(self.result(short))

    def test_03_provenance_binds_exact_paths_and_hashes(self):
        for field, value in [('path', str(self.folder/'same-name.py')), ('sha256', '0'*64)]:
            bad = copy.deepcopy(self.provenance)
            bad['finite'][field] = value
            lines = self.output()
            lines[s.HEADER_LINES] = 'SOURCE_PROVENANCE '+wire(bad).decode()
            with self.subTest(field=field), self.assertRaisesRegex(s.Refusal, '^SOURCE_PROVENANCE$'):
                self.interpret(self.result(lines))
        self.assertEqual(self.interpret()['code'], 'SUPPLIED_FIXTURES')

    def test_04_scenario_identity_is_not_a_pass_count(self):
        for value in ('[PASS] INVENTED_SCENARIO', '[PASS] '+SCENARIO_IDS[1]):
            lines = self.output(); lines[s.HEADER_LINES+1] = value
            with self.assertRaisesRegex(s.Refusal, '^SCENARIO_SET$'):
                self.interpret(self.result(lines))
        self.assertEqual(self.interpret()['facts']['scenario_ids'], sorted(SCENARIO_IDS))

    def test_05_control_identity_is_not_a_pass_count(self):
        for value in ('[PASS] control invented_control', '[PASS] control '+CONTROL_IDS[1]):
            lines = self.output(); lines[s.HEADER_LINES+17] = value
            with self.assertRaisesRegex(s.Refusal, '^CONTROL_SET$'):
                self.interpret(self.result(lines))
        self.assertEqual(self.interpret()['facts']['control_rows'], 28)

    def test_06_transport_keeps_unevaluated_scope(self):
        for field, value in [('full_regime_w', 'VERIFIED'), ('global_class_zero', True),
                             ('global_class_zero', 0), ('pairing_verdict', 'CERTIFIED')]:
            transport = {**self.transport, field: value}
            lines = self.output(); lines[s.HEADER_LINES+46] = 'TRANSPORT '+wire(transport).decode()
            with self.subTest(field=field, value=value), self.assertRaisesRegex(s.Refusal, '^TRANSPORT_SCOPE$'):
                self.interpret(self.result(lines))
        self.assertEqual(self.interpret()['facts']['transport']['full_regime_w'], 'NOT_EVALUATED')

    def unmeasured_facts(self):
        return {'layers': {layer: {'stitch': name, 'result': 'NOT_MEASURED'}
                           for name, owners in s.CONNECTIONS for layer in owners},
                'connections': {name: {'result': 'NOT_MEASURED'} for name, _ in s.CONNECTIONS}}

    def refused_facts(self, refusals, refused_connections=()):
        layers = {layer: {'stitch': s.LAYER_STITCH.get(layer), 'result': 'NOT_MEASURED'}
                  for layer in s.LAYERS}
        connections = {name: {'result': 'NOT_MEASURED'} for name, _ in s.CONNECTIONS}
        for layer, code in refusals.items():
            stitch = layers[layer]['stitch']
            layers[layer] = {'stitch': stitch, 'result': 'REFUSED', 'code': code}
        for name in refused_connections:
            connections[name] = {'result': 'REFUSED', 'code': refusals and next(iter(refusals.values()))}
        return {'layers': layers, 'connections': connections}

    def test_07_exit_status_is_not_a_named_model_refusal(self):
        rows = [
            (1, b'xiv_stitch: FAIL MAP_NOT_MONIC\n', 'REFUSED', 'MAP_NOT_MONIC', None,
             {'XIV': 'MAP_NOT_MONIC', 'XV': 'MAP_NOT_MONIC'}, ('pinned_sources',)),
            (1, b'xiv_stitch: FAIL MISSING_REFUSAL: NU_MONIC\n', 'REFUSED', 'MISSING_REFUSAL',
             'NU_MONIC', {'XIV': 'MISSING_REFUSAL', 'XV': 'MISSING_REFUSAL'}, ('pinned_sources',)),
            (1, b'xiv_stitch: FAIL WRONG_FIRST_MARKER: wanted=NU_MONIC got=NU_TOTAL\n',
             'REFUSED', 'WRONG_FIRST_MARKER', 'wanted=NU_MONIC got=NU_TOTAL',
             {'XIV': 'WRONG_FIRST_MARKER', 'XV': 'WRONG_FIRST_MARKER'}, ('pinned_sources',)),
            (2, b'xiv_stitch: FAIL MAP_NOT_MONIC\n', 'NOT_MEASURED', 'RUN_INCOMPLETE', None, {}, ()),
            (1, b'xiv_stitch: FAIL MAP_NOT_MONIC: extra\n', 'NOT_MEASURED', 'RUN_INCOMPLETE', None, {}, ()),
            (1, b'Traceback: crash\n', 'NOT_MEASURED', 'RUN_INCOMPLETE', None, {}, ()),
            (2, b'TECTONICA: REFUSED DEPENDENCY_DIRTY: XIV\n', 'REFUSED', 'DEPENDENCY_DIRTY',
             'XIV', {'XIV': 'DEPENDENCY_DIRTY'}, ()),
            (2, b'PINNED_SOURCES: REFUSED REVISION_MISMATCH: XV\n', 'REFUSED', 'REVISION_MISMATCH',
             'XV', {'XIV': 'REVISION_MISMATCH', 'XV': 'REVISION_MISMATCH'}, ('pinned_sources',)),
            (2, b'IDENTITY_CONNECTION: REFUSED SOURCE_MISSING: Identity/harness/x\n',
             'REFUSED', 'SOURCE_MISSING', 'Identity/harness/x', {'Identity': 'SOURCE_MISSING'},
             ('identity_stitch',)),
            (2, b'NCNC: REFUSED GIT_UNAVAILABLE\n', 'REFUSED', 'GIT_UNAVAILABLE', None,
             {'NCNC': 'GIT_UNAVAILABLE'}, ('ncnc_stitch',)),
            (1, b'xiv_stitch: FAIL MAP_NOT_MONIC\nextra\n', 'NOT_MEASURED', 'RUN_INCOMPLETE', None, {}, ()),
            (2, b'TECTONICA: REFUSED\n', 'NOT_MEASURED', 'RUN_INCOMPLETE', None, {}, ()),
            (2, b'TECTONICA: refused lower case\n', 'NOT_MEASURED', 'RUN_INCOMPLETE', None, {}, ())]
        for code, stderr, status, reason, diagnostic, refusals, refused_connections in rows:
            with self.subTest(code=code, stderr=stderr):
                got = self.interpret(self.result(lines=[], code=code, stderr=stderr))
                expected = {'status': status, 'code': reason,
                            'facts': self.refused_facts(refusals, refused_connections)
                                     if status == 'REFUSED' else {}}
                if status == 'REFUSED':
                    expected['subject'] = ('xiv_stitch' if stderr.startswith(b'xiv_stitch')
                                           else stderr.split(b':')[0].decode('ascii'))
                if diagnostic is not None:
                    expected['diagnostic'] = diagnostic
                self.assertEqual(got, expected)
        with self.assertRaisesRegex(s.Refusal, '^OUTPUT_STDERR$'):
            self.interpret(self.result(stderr=b'warning'))

    def ncnc_json_line(self):
        return wire({'catalogue': [], 'sources': {'NCNC_SOURCE_SHA256': {
            child: self.snapshot['source_sha256'][snap] for child, snap in s.NCNC_NATIVE_KEYS},
            'PoA_SOURCE_SHA256': self.snapshot['source_sha256']['poa_seam']}}).decode()

    def test_08_output_shape_duplicate_keys_and_byte_limit(self):
        lines = self.output()
        lines[lines.index('NCNC CONTEXT: 7/7; first_red=-')] = 'NCNC CONTEXT: 7/7; first_red=INVENTED'
        with self.assertRaisesRegex(s.Refusal, '^CONNECTION_RESULT$'):
            self.interpret(self.result(lines))
        lines = self.output()
        lines[lines.index(self.ncnc_json_line())] = 'not-a-json-report'
        with self.assertRaisesRegex(s.Refusal, '^OUTPUT_SHAPE$'):
            self.interpret(self.result(lines))
        result = self.result(); result.stdout = b'\xff'
        with self.assertRaisesRegex(s.Refusal, '^OUTPUT_ENCODING$'): self.interpret(result)
        result = self.result(); result.stdout = b'x'*1048577
        with self.assertRaisesRegex(s.Refusal, '^OUTPUT_BYTES$'): self.interpret(result)
        lines = self.output(); lines[s.HEADER_LINES+46] = 'TRANSPORT '+wire(self.transport).decode()[:-1]+',"full_regime_w":"NOT_EVALUATED"}'
        with self.assertRaisesRegex(s.Refusal, '^OUTPUT_DUPLICATE_KEY$'): self.interpret(self.result(lines))
        with self.assertRaisesRegex(s.Refusal, '^OUTPUT_NUMBER$'): s.decode(b'{"x":NaN}')

    def test_09_collection_binds_bytes_and_declares_association_only(self):
        session, engine = self.session()
        # Wall clock can step backwards; this collector does not claim monotonic time.
        with patch.object(s, 'datetime') as wall_clock:
            wall_clock.now.side_effect = [datetime(2026, 8, 1, 10, tzinfo=timezone.utc),
                                          datetime(2026, 8, 1, 9, tzinfo=timezone.utc)]
            raw = session.collect()
        report = json.loads(raw)
        self.assertEqual(report['measured_subject'], 'TECTONICA_ALL_LAYERS_SUPPLIED_FINITE_FIXTURES')
        self.assertEqual(report['collection']['stdout_sha256'], hashlib.sha256(self.result().stdout).hexdigest())
        self.assertEqual(report['collection']['stderr_sha256'], hashlib.sha256(b'').hexdigest())
        self.assertEqual(report['collection']['returncode'], 0)
        self.assertEqual(report['source'], self.snapshot)
        self.assertEqual(report['association'], {'kind': 'LOCAL_CONTEXT_ONLY',
            'ledger_registry': engine.registry_record(engine.declaration['connector']['connector_id'], actor_scope='nc25.architect'),
            'measurement_to_declaration': 'NOT_EVALUATED'})
        self.assertEqual(report['temporal'], {'clock': 'collector_wall_clock', 'semantic_validity': 'NOT_ESTABLISHED',
            'structural_time': 'NOT_MEASURED', 'c1_c4_deployment': 'NOT_EVALUATED'})
        self.assertIs(report['executable'], False)
        self.assertEqual(report['admission'], 'NOT_REQUESTED')
        for field in ('started_at', 'finished_at'):
            instant = datetime.fromisoformat(report['collection'][field])
            self.assertIsNotNone(instant.tzinfo)
            self.assertEqual(instant.utcoffset().total_seconds(), 0)
        self.execute_mock.assert_called_once_with(self.source)

    def test_10_receive_requires_local_bytes_and_rejects_tampering(self):
        session, _ = self.session()
        with self.assertRaisesRegex(s.Refusal, '^LOCAL_COLLECTION_REQUIRED$'): session.receive(b'{}')
        raw = session.collect(); changed = json.loads(raw)
        changed['observation']['facts']['control_rows'] = 29
        with self.assertRaisesRegex(s.Refusal, '^REPORT_CHANGED$'): session.receive(wire(changed))
        self.assertEqual(session.receive(raw), json.loads(raw))

    def test_11_replay_same_and_other_session_is_refused(self):
        first, engine = self.session(nonce='1'*64)
        second, _ = self.session(engine, nonce='2'*64)
        raw = first.collect(); second_raw = second.collect()
        with self.assertRaisesRegex(s.Refusal, '^REPORT_CHANGED$'): second.receive(raw)
        self.assertEqual(second.receive(second_raw), json.loads(second_raw))
        self.assertEqual(first.receive(raw), json.loads(raw))
        with self.assertRaisesRegex(s.Refusal, '^OBSERVATION_REPLAY$'): first.receive(raw)

    def test_12_collection_is_single_attempt_even_after_failure(self):
        session, _ = self.session()
        lines = self.output()
        lines[lines.index(self.ncnc_json_line())] = 'not-a-json-report'
        self.execute_mock.return_value = self.result(lines)
        with self.assertRaisesRegex(s.Refusal, '^OUTPUT_SHAPE$'): session.collect()
        self.execute_mock.return_value = self.result()
        with self.assertRaisesRegex(s.Refusal, '^COLLECTION_ALREADY_ATTEMPTED$'): session.collect()
        self.assertEqual(self.execute_mock.call_count, 1)

    def test_13_receive_refuses_registry_drift_and_foreign_connector(self):
        session, engine = self.session()
        raw = session.collect()
        engine.status = 'ACTIVE'
        with self.assertRaisesRegex(s.Refusal, '^LEDGER_CONTEXT_CHANGED$'): session.receive(raw)
        engine.status = 'DRAFT'
        self.assertEqual(session.receive(raw), json.loads(raw))
        with self.assertRaisesRegex(ContractViolation, '^CONNECTOR_NOT_FOUND(:|$)'):
            s.ObservationSession(engine, 'different-connector', self.source, 'a'*40)

    def test_14_receive_refuses_source_drift(self):
        session, _ = self.session()
        raw = session.collect()
        old = self.snapshot['source_sha256']['finite']
        self.snapshot['source_sha256']['finite'] = 'd'*64
        with self.assertRaisesRegex(s.Refusal, '^SOURCE_CHANGED$'): session.receive(raw)
        self.snapshot['source_sha256']['finite'] = old
        self.assertEqual(session.receive(raw), json.loads(raw))

    def test_15_collection_rechecks_source_after_child(self):
        session, _ = self.session()
        def changed(_):
            self.snapshot['source_sha256']['finite'] = 'd'*64
            return self.result()
        self.execute_mock.side_effect = changed
        with self.assertRaisesRegex(s.Refusal, '^SOURCE_CHANGED$'): session.collect()

    def test_16_receive_preserves_full_engine_and_sqlite_state(self):
        session, engine = self.session()
        before = copy.deepcopy(engine._snapshot_state())
        def database():
            with closing(sqlite3.connect(self.folder/'ledger.sqlite')) as db:
                return db.serialize()
        before_db = database()
        with patch.object(engine, 'activate', side_effect=AssertionError('ACTIVATION_FORBIDDEN')), \
             patch.object(engine, 'issue_grant', side_effect=AssertionError('GRANT_FORBIDDEN')), \
             patch.object(engine, 'evaluate_intent', side_effect=AssertionError('PERMIT_FORBIDDEN')), \
             patch.object(engine, 'commit_execution', side_effect=AssertionError('EFFECT_FORBIDDEN')):
            raw = session.collect(); got = session.receive(raw)
        self.assertEqual(got['association']['ledger_registry']['status'], 'DRAFT')
        self.assertEqual(engine._snapshot_state(), before)
        self.assertEqual(database(), before_db)
        self.assertEqual(engine.ledger.events_copy(), [])

    def test_17_execute_runs_the_root_launcher_and_classifies_unavailable_child(self):
        command = [sys.executable, '-B', str(self.source/'tectonica.py')]
        completed = self.result()
        with patch.object(s.subprocess, 'run', return_value=completed) as run:
            self.assertIs(s.execute(self.source), completed)
            run.assert_called_once_with(command, cwd=self.source, capture_output=True, timeout=300,
                env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'))
        for failure in (subprocess.TimeoutExpired(command, 300), OSError('synthetic child unavailable')):
            with self.subTest(failure=type(failure).__name__), patch.object(s.subprocess, 'run', side_effect=failure):
                result = s.execute(self.source)
                self.assertEqual(result.args, command)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b'RUN_UNAVAILABLE'))
                self.assertEqual(self.interpret(result),
                    {'status': 'NOT_MEASURED', 'code': 'RUN_INCOMPLETE', 'facts': {}})

    def test_18_connection_markers_are_unique_ordered_and_pinned(self):
        marker = s.CONNECTION_CONTRACTS['double_fibre_stitch'][2]
        lines = self.output() + [marker]
        with self.subTest(case='duplicate'), self.assertRaisesRegex(s.Refusal, '^CONNECTION_RESULT$'):
            self.interpret(self.result(lines))
        lines = self.output(); lines[-1] = 'NCNC CONTEXT: 7/7; first_red=CASE_BOUND_CONTEXT'
        with self.subTest(case='wrong-first-red'), self.assertRaisesRegex(s.Refusal, '^CONNECTION_RESULT$'):
            self.interpret(self.result(lines))

    def test_19_check_rows_are_pinned_not_counted(self):
        for name, index in (('severance_stitch', 56 + 48 + 16 + 2 + 11 + 11),  # first severance row
                            ('person_stitch', None), ('ncnc_stitch', None)):
            lines = self.output()
            prefix, ids = s.CONNECTION_CONTRACTS[name][0]
            row = prefix + ids[0]
            position = lines.index(row)
            lines[position] = prefix + 'INVENTED_ROW'
            with self.subTest(connection=name), self.assertRaisesRegex(s.Refusal, '^CHECK_ROWS$'):
                self.interpret(self.result(lines))
        self.assertIn('teeth: 16/16', self.output())

    def test_20_severance_teeth_immediately_follows_its_rows(self):
        lines = self.output()
        position = lines.index('teeth: 11/11')
        lines.insert(position, 'noise between rows and teeth')
        with self.assertRaisesRegex(s.Refusal, '^CONNECTION_RESULT$'):
            self.interpret(self.result(lines))

    def test_21_connection_reports_start_with_json(self):
        lines = self.output()
        position = lines.index('IDENTITY_CONNECTION: PASS (4 finite schedules; window accounting and boundary IE)')
        start = position - 1
        while lines[start] != '{':
            start -= 1
        lines[start] = 'not-a-json-boundary'
        with self.assertRaisesRegex(s.Refusal, '^OUTPUT_SHAPE$'):
            self.interpret(self.result(lines))

    def test_22_each_layer_result_is_recorded_separately(self):
        facts = self.interpret()['facts']
        self.assertEqual(tuple(facts['layers']), s.LAYERS)
        self.assertEqual(facts['layers']['XIV']['stitch'], 'pinned_sources')
        self.assertEqual(facts['layers']['XIV']['result'], 'VERIFIED')
        self.assertEqual(facts['layers']['ProbeVI']['stitch'], 'common_control_stitch')
        self.assertEqual(facts['layers']['NCNC']['stitch'], 'ncnc_stitch')
        self.assertEqual(tuple(facts['connections']),
                         tuple(name for name, _ in s.CONNECTIONS[1:]))
        self.assertEqual(facts['connections']['ncnc_stitch']['marker'],
                         'NCNC CONTEXT: 7/7; first_red=-')
        # Every connection's byte count and digest over the exact stdout bytes.
        lines = self.output()
        sections = {'pinned_sources': lines[s.PINNED_SPAN[0]:s.PINNED_SPAN[1]]}
        rest_pos = s.PINNED_SPAN[1]
        for name, _ in s.CONNECTIONS[1:]:
            begin = rest_pos
            rows, teeth, marker = s.CONNECTION_CONTRACTS[name]
            if rows is not None:
                rest_pos += len(rows[1])
            if teeth is not None:
                rest_pos += 1
            if name in s.JSON_REPORTS:
                end = rest_pos + 1
            else:
                end = lines.index(marker, rest_pos) + 1
            sections[name] = lines[begin:end]
            rest_pos = end
        for name, section in sections.items():
            raw = ('\n'.join(section) + '\n').encode()
            for owner in dict(s.CONNECTIONS)[name]:
                self.assertEqual(facts['layers'][owner]['bytes'], len(raw), name)
                self.assertEqual(facts['layers'][owner]['sha256'], hashlib.sha256(raw).hexdigest())
            if name in facts['connections']:
                self.assertEqual(facts['connections'][name]['bytes'], len(raw))
        total = sum(facts['connections'][name]['bytes'] for name in facts['connections'])
        total += len(('\n'.join(lines[s.PINNED_SPAN[0]:s.PINNED_SPAN[1]]) + '\n').encode())
        self.assertEqual(total + sum(len(line.encode()) + 1 for line in lines[:s.HEADER_LINES]),
                         len(self.result().stdout))
        self.assertEqual(set(self.snapshot['source_sha256']), set(ALL_PATHS))

    def cut_through(self, marker):
        lines = self.output()
        return lines[:lines.index(marker) + 1]

    def test_23_partial_refusal_attributes_each_layer(self):
        # Identity completes, PoA refuses: earlier layers keep their own result,
        # the refusing layer carries the reason code, later layers are unmeasured.
        lines = self.cut_through('IDENTITY_CONNECTION: PASS (4 finite schedules; window accounting and boundary IE)')
        stderr = b'POA_CONNECTION: REFUSED SOURCE_MISSING: PoA/harness/seam_audit.py\n'
        got = self.interpret(self.result(lines, code=2, stderr=stderr))
        self.assertEqual(got['status'], 'REFUSED')
        self.assertEqual(got['code'], 'SOURCE_MISSING')
        self.assertEqual(got['subject'], 'POA_CONNECTION')
        self.assertEqual(got['diagnostic'], 'PoA/harness/seam_audit.py')
        layers = got['facts']['layers']
        self.assertEqual(layers['XIV']['result'], 'VERIFIED')
        self.assertEqual(layers['Identity']['result'], 'VERIFIED')
        self.assertEqual(layers['Identity']['bytes'] > 0, True)
        self.assertEqual(layers['PoA'], {'stitch': 'poa_stitch', 'result': 'REFUSED',
                                         'code': 'SOURCE_MISSING'})
        for layer in ('Person', 'ProbeVI', 'DoubleFibre', 'NCNC'):
            self.assertEqual(layers[layer]['result'], 'NOT_MEASURED', layer)
        self.assertEqual(got['facts']['connections']['pinned_sources']['result'], 'VERIFIED')
        self.assertEqual(got['facts']['connections']['poa_stitch'],
                         {'result': 'REFUSED', 'code': 'SOURCE_MISSING'})
        self.assertEqual(got['facts']['connections']['ncnc_stitch'], {'result': 'NOT_MEASURED'})

    def test_24_pinned_sources_refusal_is_attributed_to_xiv_and_xv(self):
        lines = self.output()[:s.HEADER_LINES]  # the header only
        stderr = b'PINNED_SOURCES: REFUSED REVISION_MISMATCH: XIV\n'
        got = self.interpret(self.result(lines, code=2, stderr=stderr))
        self.assertEqual((got['status'], got['code']), ('REFUSED', 'REVISION_MISMATCH'))
        self.assertEqual(got['subject'], 'PINNED_SOURCES')
        self.assertEqual(got['facts']['layers']['XIV'],
                         {'stitch': 'pinned_sources', 'result': 'REFUSED', 'code': 'REVISION_MISMATCH'})
        self.assertEqual(got['facts']['layers']['XV']['result'], 'REFUSED')
        self.assertEqual(got['facts']['layers']['Identity']['result'], 'NOT_MEASURED')


    def test_25_crash_stays_not_measured_with_empty_facts(self):
        # A traceback with a partial stream: nothing is attributable.
        lines = self.output()[:61]  # header, pinned_sources, complete identity section
        got = self.interpret(self.result(lines, code=1, stderr=b'Traceback: crash\n'))
        self.assertEqual(got['status'], 'NOT_MEASURED')
        self.assertEqual(got['code'], 'RUN_INCOMPLETE')
        self.assertEqual(got['facts'], {})

    def test_26_each_connection_output_is_bounded_and_hashed(self):
        original = s.CONNECTION_LIMITS['identity_stitch']
        padded = self.output()
        start = padded.index('{')
        report = json.loads('\n'.join(padded[start:padded.index(
            'IDENTITY_CONNECTION: PASS (4 finite schedules; window accounting and boundary IE)')]))
        report['source_provenance']['finite']['path'] = '/long/' + 'x' * 200
        end = padded.index('IDENTITY_CONNECTION: PASS (4 finite schedules; window accounting and boundary IE)')
        padded[start:end] = json.dumps(report, indent=1, sort_keys=True).splitlines()
        try:
            s.CONNECTION_LIMITS['identity_stitch'] = 50
            got = self.interpret(self.result(padded))
        finally:
            s.CONNECTION_LIMITS['identity_stitch'] = original
        # The over-budget child refuses only itself: no exception, never VERIFIED.
        self.assertEqual((got['status'], got['code']), ('REFUSED', 'CONNECTION_OUTPUT'))
        self.assertEqual(got['subject'], 'identity_stitch')
        facts = got['facts']
        self.assertEqual(facts['layers']['XIV']['result'], 'VERIFIED')
        identity = facts['layers']['Identity']
        self.assertEqual(identity['stitch'], 'identity_stitch')
        self.assertEqual(identity['result'], 'REFUSED')
        self.assertEqual(identity['code'], 'CONNECTION_OUTPUT')
        self.assertGreater(identity['bytes'], 100)
        self.assertEqual(len(identity['sha256']), 64)
        self.assertEqual(facts['connections']['identity_stitch']['code'], 'CONNECTION_OUTPUT')
        self.assertEqual(facts['layers']['PoA']['result'], 'NOT_MEASURED')
        self.assertNotIn('code', facts['layers']['PoA'])
        # In-budget facts are unchanged on a successful run.
        facts_ok = self.interpret()['facts']
        expected = sum(len(('ok ' + check_id + '\n').encode()) for check_id in s.SEVERANCE_CHECKS)
        expected += len('teeth: 11/11\n')
        self.assertEqual(facts_ok['connections']['severance_stitch']['bytes'], expected)

    def test_32_partial_run_budget_overage_refuses_only_itself(self):
        # Non-zero exit, empty stderr, an over-budget completed section: the
        # budget refusal wins over any later anomaly and only that connection
        # is REFUSED.
        original = s.CONNECTION_LIMITS['identity_stitch']
        padded = self.output()
        position = padded.index('IDENTITY_CONNECTION: PASS (4 finite schedules; window accounting and boundary IE)')
        padded.insert(position - 1, 'x' * 100)
        try:
            s.CONNECTION_LIMITS['identity_stitch'] = 50
            got = self.interpret(self.result(padded, code=1, stderr=b''))
            self.assertEqual((got['status'], got['code']), ('REFUSED', 'CONNECTION_OUTPUT'))
            self.assertEqual(got['facts']['layers']['Identity']['code'], 'CONNECTION_OUTPUT')
            self.assertEqual(got['facts']['layers']['XIV']['result'], 'VERIFIED')
            self.assertEqual(got['facts']['layers']['PoA']['result'], 'NOT_MEASURED')
            # A later failure line does not win over the earlier budget break.
            lines = list(padded)
            lines[lines.index('PASS ORDERED_WINDOWS')] = 'FAIL ORDERED_WINDOWS'
            got = self.interpret(self.result(lines, code=1, stderr=b''))
            self.assertEqual((got['status'], got['code']), ('REFUSED', 'CONNECTION_OUTPUT'))
            self.assertEqual(got['facts']['layers']['Identity']['code'], 'CONNECTION_OUTPUT')
            self.assertEqual(got['facts']['layers']['Person']['result'], 'NOT_MEASURED')
        finally:
            s.CONNECTION_LIMITS['identity_stitch'] = original

    def test_27_every_executed_file_is_digest_pinned(self):
        for name in ('runner', 'pinned_sources', 'person_stitch', 'person_adapter',
                     'common_control_stitch', 'controlled_adapter', 'ncnc_stitch',
                     'ncnc_adapter', 'probe_vi', 'probevi_certificate'):
            self.assertIn(name, self.snapshot['source_sha256'])
        self.assertEqual(self.snapshot['source_sha256']['probevi_certificate'],
                         hashlib.sha256(b'synthetic source probevi_certificate\n').hexdigest())

    def test_28_silent_failure_row_attributes_the_failing_layer(self):
        # Non-zero exit, empty stderr: the failing check names itself on stdout.
        lines = self.output()
        lines[lines.index('PASS ORDERED_WINDOWS')] = 'FAIL ORDERED_WINDOWS'
        lines[lines.index('teeth: 8/8')] = 'teeth: 7/8'
        got = self.interpret(self.result(lines, code=1, stderr=b''))
        self.assertEqual((got['status'], got['code']), ('REFUSED', 'ORDERED_WINDOWS'))
        self.assertEqual(got['facts']['layers']['Person'],
                         {'stitch': 'person_stitch', 'result': 'REFUSED', 'code': 'ORDERED_WINDOWS'})
        self.assertEqual(got['facts']['layers']['XIV']['result'], 'VERIFIED')
        self.assertEqual(got['facts']['layers']['PoA']['result'], 'VERIFIED')
        self.assertEqual(got['facts']['layers']['ProbeVI']['result'], 'NOT_MEASURED')
        self.assertNotIn('code', got['facts']['layers']['ProbeVI'])
        # Severance prints a bare "FAIL <reason>" line and exits 1.
        lines = self.output()
        position = lines.index('ok exact_budget_boundary')
        lines[position] = 'FAIL SOURCE_MISSING: PoA/harness/seam_audit.py'
        got = self.interpret(self.result(lines, code=1, stderr=b''))
        self.assertEqual((got['status'], got['code']), ('REFUSED', 'SOURCE_MISSING'))
        self.assertEqual(got['facts']['layers']['PoA']['result'], 'VERIFIED')
        self.assertEqual(got['facts']['connections']['severance_stitch'],
                         {'result': 'REFUSED', 'code': 'SOURCE_MISSING'})
        self.assertEqual(got['facts']['layers']['Person']['result'], 'NOT_MEASURED')

    def test_29_silent_first_red_attributes_ncnc(self):
        lines = self.output()
        lines[lines.index('NCNC CONTEXT: 7/7; first_red=-')] = 'NCNC CONTEXT: 6/7; first_red=CASE_BOUND_CONTEXT'
        got = self.interpret(self.result(lines, code=1, stderr=b''))
        self.assertEqual((got['status'], got['code']), ('REFUSED', 'CASE_BOUND_CONTEXT'))
        self.assertEqual(got['facts']['layers']['DoubleFibre']['result'], 'VERIFIED')
        self.assertEqual(got['facts']['layers']['NCNC'],
                         {'stitch': 'ncnc_stitch', 'result': 'REFUSED', 'code': 'CASE_BOUND_CONTEXT'})

    def test_30_silent_truncation_and_bad_encoding(self):
        lines = self.cut_through('IDENTITY_CONNECTION: PASS (4 finite schedules; window accounting and boundary IE)')
        got = self.interpret(self.result(lines, code=1, stderr=b''))
        self.assertEqual((got['status'], got['code']), ('NOT_MEASURED', 'RUN_INCOMPLETE'))
        self.assertEqual(got['facts']['layers']['Identity']['result'], 'VERIFIED')
        identity_size = sum(len((row + '\n').encode()) for row in lines[s.PINNED_SPAN[1]:])
        self.assertEqual(got['facts']['layers']['Identity']['bytes'], identity_size)
        self.assertEqual(got['facts']['layers']['PoA']['result'], 'NOT_MEASURED')
        for entry in got['facts']['layers'].values():
            self.assertNotIn('code', entry)
        # Non-UTF-8 stdout is a crash: nothing is attributable.
        bad = self.result(code=1, stderr=b'')
        bad.stdout = b'\xff'
        self.assertEqual(self.interpret(bad),
                         {'status': 'NOT_MEASURED', 'code': 'RUN_INCOMPLETE', 'facts': {}})

    def test_33_tracked_layer_tree_pins_are_checked(self):
        for layer in ('ProbeVI', 'Crown2'):
            def wrong_kind(folder, *args, _layer=layer):
                if args == ('ls-tree', 'HEAD', '--', 'layers/' + _layer):
                    return '160000 commit ' + '0'*40 + '\tlayers/' + _layer
                return self.fake_git(folder, *args)
            with self.subTest(layer=layer), patch.object(s, 'git', side_effect=wrong_kind):
                with self.assertRaisesRegex(s.Refusal, '^LAYER_PIN_REQUIRED$'):
                    s.source_snapshot(self.source, 'a'*40)
        def crown_as_gitlink(folder, *args):
            if args == ('ls-tree', 'HEAD', '--', 'layers/Crown2'):
                return '160000 commit ' + '0'*40 + '\tlayers/Crown2'
            return self.fake_git(folder, *args)
        with patch.object(s, 'git', side_effect=crown_as_gitlink):
            with self.assertRaisesRegex(s.Refusal, '^LAYER_PIN_REQUIRED$'):
                s.source_snapshot(self.source, 'a'*40)
        # A dirty Crown2 subtree (scoped status) is refused.
        def dirty_crown2(folder, *args):
            if args == ('status', '--porcelain=v1', '--untracked-files=all', '--ignored',
                        '--', 'layers/Crown2'):
                return ' M layers/Crown2/crown2.py'
            return self.fake_git(folder, *args)
        with patch.object(s, 'git', side_effect=dirty_crown2):
            with self.assertRaisesRegex(s.Refusal, '^SOURCE_DIRTY$'):
                s.source_snapshot(self.source, 'a'*40)

    def test_34_new_layer_modules_are_digest_pinned(self):
        for name in ('deltae_self_observation', 'crown2_entry', 'crown2_adapter',
                     'crown2_composition', 'crown2_poa_paths', 'deltae_stitch', 'crown2_stitch'):
            self.assertIn(name, self.snapshot['source_sha256'])

    def test_35_json_report_children_contracts(self):
        lines = self.output()
        position = lines.index(wire({'acting_mask': ['FAR'], 'selected': 'FAR'}).decode())
        lines[position] = wire({'acting_mask': ['FAR'], 'selected': 'NEAR'}).decode()
        with self.assertRaisesRegex(s.Refusal, '^CONNECTION_RESULT$'):
            self.interpret(self.result(lines))
        lines = self.output()
        crown = json.loads(lines[lines.index(wire({'schema': 'spectrum.crown2.v1',
            'source_bindings': {k: v for k, v in self.revisions.items() if k != 'spectrum'},
            'observer_reports': [{'reading': 'synthetic'}]}).decode())])
        crown['source_bindings'] = dict(crown['source_bindings'], Crown2='0'*40)
        lines[lines.index(wire({'schema': 'spectrum.crown2.v1',
            'source_bindings': {k: v for k, v in self.revisions.items() if k != 'spectrum'},
            'observer_reports': [{'reading': 'synthetic'}]}).decode())] = wire(crown).decode()
        with self.assertRaisesRegex(s.Refusal, '^CONNECTION_RESULT$'):
            self.interpret(self.result(lines))

    def test_36_labelled_child_refusals_are_classified(self):
        for stderr, subject, layer in (
                (b'Delta E: SOURCE_MISMATCH: layers/DeltaE/sources.json\n', 'deltae_stitch', 'DeltaE'),
                (b'Crown 2: REVISION_MISMATCH: layers/Crown2\n', 'crown2_stitch', 'Crown2')):
            with self.subTest(stderr=stderr):
                got = self.interpret(self.result(lines=[], code=2, stderr=stderr))
                self.assertEqual((got['status'], got['code']), ('REFUSED', stderr.split(b': ')[1].split(b':')[0].decode()))
                self.assertEqual(got['subject'], subject)
                self.assertEqual(got['facts']['layers'][layer]['result'], 'REFUSED')

    def test_37_reported_source_mismatch_refuses_that_layer(self):
        lines = self.output()
        bad = json.loads(self.ncnc_json_line())
        bad['sources']['NCNC_SOURCE_SHA256']['core'] = '0'*64
        lines[lines.index(self.ncnc_json_line())] = wire(bad).decode()
        got = self.interpret(self.result(lines))
        self.assertEqual((got['status'], got['code']), ('REFUSED', 'SOURCE_MISMATCH'))
        self.assertEqual(got['subject'], 'ncnc_stitch')
        self.assertIn('NCNC_SOURCE_SHA256.core', got['diagnostic'])
        self.assertEqual(got['facts']['layers']['NCNC'],
                         {'stitch': 'ncnc_stitch', 'result': 'REFUSED', 'code': 'SOURCE_MISMATCH',
                          'bytes': got['facts']['layers']['NCNC']['bytes'],
                          'sha256': got['facts']['layers']['NCNC']['sha256']})
        self.assertEqual(got['facts']['layers']['DoubleFibre']['result'], 'VERIFIED')
        self.assertEqual(got['facts']['layers']['DeltaE']['result'], 'NOT_MEASURED')

    def launcher_transcript(self, stem):
        fixtures = Path(__file__).resolve().parent / 'fixtures'
        meta = json.loads((fixtures / (stem + '.meta.json')).read_bytes())
        packed = base64.b64decode((fixtures / (stem + '.stdout.txt')).read_bytes())
        self.assertEqual(hashlib.sha256(packed).hexdigest(), meta['stdout_gzip_sha256'])
        raw = gzip.decompress(packed)
        self.assertEqual(len(raw), meta['stdout_bytes'])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), meta['stdout_sha256'])
        return meta, raw, Path(meta['spectrum_root'])


    def test_31_real_launcher_transcript_reads_verified(self):
        # Drift canary: a transcript of a real, fully successful launch of the
        # thirteen-layer release-deltae-crown2 branch must read as VERIFIED with
        # all thirteen layers recorded separately. The bytes are checked in gzip+base64
        # ASCII with the measured snapshot in the metadata; the old refused
        # fixture was removed with the shallow-clone blocker it recorded.
        meta, raw, root = self.launcher_transcript('tectonica-release-deltae-crown2')
        result = subprocess.CompletedProcess(['tectonica'], 0, raw, b'')
        got = s.interpret(result, root, meta['snapshot'])
        self.assertEqual(got['status'], 'VERIFIED')
        self.assertEqual(got['code'], 'SUPPLIED_FIXTURES')
        self.assertEqual(tuple(got['facts']['layers']), s.LAYERS)
        for layer, entry in got['facts']['layers'].items():
            self.assertEqual(entry['result'], 'VERIFIED')
            if entry['stitch'] is None:
                # The Crown 2 source works: pinned and checked by the launcher,
                # cited by Crown 2, but no launcher child runs them.
                self.assertEqual(set(entry), {'stitch', 'result'})
            else:
                self.assertEqual(len(entry['sha256']), 64)
                self.assertGreater(entry['bytes'], 0)
        self.assertEqual(got['facts']['layers']['DeltaE']['stitch'], 'deltae_stitch')
        self.assertEqual(got['facts']['layers']['Crown2']['stitch'], 'crown2_stitch')
        self.assertEqual(len(meta['snapshot']['source_sha256']), len(set(meta['snapshot']['source_sha256'])))



if __name__ == '__main__': unittest.main(verbosity=2)
