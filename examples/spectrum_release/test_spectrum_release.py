"""Synthetic source-boundary tests; real local gateway and tiny Git fixtures.

The supplied observation output is synthetic, not evidence about Spectrum models.
Scratch is retained outside the package; no existing repository is modified.
"""
import base64
from contextlib import closing, contextmanager
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spectrum_release as s

MODULE_PATHS = dict(s.observation.MODULES)
LAUNCHER_PATHS = dict(s.observation.LAUNCHER_MODULES)
LAYER_PATHS = dict(s.observation.LAYER_MODULES)
ALL_PATHS = {**MODULE_PATHS, **LAUNCHER_PATHS, **LAYER_PATHS}
REV = {'spectrum': 'a'*40, 'XIV': 'b'*40, 'XV': 'c'*40, 'Identity': 'd'*40,
       'PoA': 'e'*40, 'Person': 'f'*40, 'ProbeVI': 'a'*40,
       'DoubleFibre': 'g'*40, 'NCNC': 'h'*40, 'DeltaE': 'i'*40, 'Crown2': 'a'*40,
       'Crown2-Mirrors': 'j'*40, 'Crown2-WarriorIII': 'k'*40, 'Crown2-BodyIV': 'l'*40}
LAYERS = ('XIV', 'XV', 'Identity', 'PoA', 'Person', 'DoubleFibre', 'NCNC',
          'DeltaE', 'Crown2-Mirrors', 'Crown2-WarriorIII', 'Crown2-BodyIV')
SCENARIOS = '''SIMPLE SELF_LOOP REPEATED_EDGE NU_NOT_BUDGET_RESPECTING ZERO_COST_MOTION
EXPLICIT_WINDOW_SELECTOR SEALED_CORE NO_ADMISSIBLE_MOTION SINGLETON_REJECTED PARALLEL_REFUSAL
INFINITE_CAPACITY_REFUSAL PAIRING_IS_NOT_GLOBAL_CLASS TREE_GLOBAL_CLASS_ZERO NONZERO_EXACT_CLASS_ZERO
NONZERO_PERIOD_CLASS'''.split()
CONTROLS = '''map_missing_state map_foreign_state map_not_monic missing_image_edge image_outside_K
wrong_Adm_mode nonpath_in_lower_Adm missing_admissible_window foreign_adapter_type extra_admissible_recombination
negative_lower_burden nonunit_nonnegative_burden unused_upper_structure_survives extra_lower_state extra_lower_edge
lower_does_not_exhaust count_distinct_edges_not_traversals upper_joint_exhaustion fractional_lower_capacity
burden_evaluator_never_crosses burden_evaluator_overshoots upstream_m_IE_wrong_value upstream_ie_verdict_wrong_value
foreign_cochain_edge inexact_cochain unrelated_crash_is_not_a_model_refusal shared_window_generator_omits_singleton
positive_controls_survive_mutations'''.split()


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def blob(raw):
    return hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()


def archive(entries, mode=0o100644):
    """Independent ZIP builder; accepts duplicate names for negative fixtures."""
    stream = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter('ignore', UserWarning)
        with zipfile.ZipFile(stream, 'w') as z:
            for name, raw in entries:
                info = zipfile.ZipInfo(name)
                info.create_system = 3
                info.external_attr = mode << 16
                z.writestr(info, raw)
    return stream.getvalue()


def repacked(raw):
    """The same members, bytes and modes in a different, still valid ZIP: stored instead of deflated."""
    stream = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw)) as src, zipfile.ZipFile(stream, 'w') as dst:
        for entry in src.infolist():
            info = zipfile.ZipInfo(entry.filename, entry.date_time)
            info.create_system, info.external_attr = entry.create_system, entry.external_attr
            info.compress_type = zipfile.ZIP_STORED
            dst.writestr(info, src.read(entry))
    return stream.getvalue()


class Fixture(unittest.TestCase):
    """Synthetic repositories, and the output their launcher would print."""

    def setUp(self):
        scratch = Path(os.environ.get('SPECTRUM_RELEASE_TEST_SCRATCH', tempfile.gettempdir())).resolve()
        if not scratch.is_dir() or scratch.is_relative_to(s.ROOT):
            raise RuntimeError('TEST_SCRATCH_OUTSIDE_PACKAGE_REQUIRED')
        self.folder = Path(tempfile.mkdtemp(prefix='spectrum-release-test-', dir=scratch))
        self.root = self.folder / 'source'
        self.root.mkdir()
        self.revision = REV['spectrum']
        self.members = {'README.md': b'Synthetic source fixture.\n',
                        'docs/unused.md': b'Not loaded by any observation module.\n',
                        'layers/ProbeVI/README.md': b'MIT companion tree pinned by the root commit.\n',
                        'layers/Crown2/crown2.py': b'Observer module pinned by the root commit.\n',
                        'layers/Crown2-Mirrors/Mirrors-of-Whole-Trajectories.md': b'Mirrors work document.\n',
                        'layers/Crown2-WarriorIII/README.md': b'Warrior III work document.\n',
                        'layers/Crown2-BodyIV/Body-IV-EN.md': b'Body IV work document.\n'}
        self.members.update({path: ('synthetic ' + name + '\n').encode() for name, path in ALL_PATHS.items()})
        self.snapshot = {'revisions': REV.copy(),
                         'source_sha256': {name: sha(self.members[path]) for name, path in ALL_PATHS.items()}}
        self.trees = {'spectrum': [], **{name: [] for name in LAYERS}}
        self.blobs = {}
        for full, raw in self.members.items():
            self.commit(full, raw)
        self.trees['spectrum'].extend(
            [('160000', 'commit', REV[name], 'layers/' + name) for name in LAYERS])
        self.batch_change = lambda raw: raw

    def commit(self, full, raw, mode='100644'):
        """Commit and check out one synthetic file, replacing a row at the same path; return its record."""
        # A folder below layers/ that is no submodule belongs to the root.
        if full.startswith('layers/') and full.split('/')[1] in self.trees:
            name, relative = full.split('/')[1], '/'.join(full.split('/')[2:])
        else:
            name, relative = 'spectrum', full
        rows = self.trees[name]
        index = next((i for i, row in enumerate(rows) if row[3] == relative), len(rows))
        rows[index:index+1] = [(mode, 'blob', blob(raw), relative)]
        self.blobs[blob(raw)] = raw
        file = self.root / full
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(raw)
        return {'path': full, 'mode': mode, 'git_blob': blob(raw), 'size': len(raw), 'sha256': sha(raw)}

    def git_bytes(self, root, *args, input=None):
        name = 'spectrum' if Path(root) == self.root else Path(root).name
        self.assertEqual(Path(root), self.root if name == 'spectrum' else self.root / 'layers' / name)
        self.assertIn(name, self.trees)
        if args == ('ls-tree', '-rz', '--full-tree', self.snapshot['revisions'][name]):
            self.assertIsNone(input)
            return b''.join((mode+' '+kind+' '+oid+'\t'+path+'\0').encode() for mode, kind, oid, path in self.trees[name])
        self.assertEqual(args, ('cat-file', '--batch'))
        expected = ''.join(oid+'\n' for mode, _, oid, _ in self.trees[name] if mode != '160000').encode()
        self.assertEqual(input, expected)
        result = b''.join(oid.encode()+b' blob '+str(len(self.blobs[oid])).encode()+b'\n'+self.blobs[oid]+b'\n'
                          for oid in input.decode().splitlines())
        return self.batch_change(result)

    def process_output(self):
        provenance = {name: {'path': str(self.root / path), 'sha256': self.snapshot['source_sha256'][name]}
                      for name, path in MODULE_PATHS.items()}
        transport = {'pairing_verdict': 'ANNIHILATING', 'global_class_zero': False,
                     'full_regime_w': 'NOT_EVALUATED', 'reason': 'Synthetic output contract only.'}
        lines = [layer + '_COMMIT ' + REV[layer] for layer in s.observation.LAYERS]
        lines += ['SOURCE_PROVENANCE ' + wire(provenance).decode()]
        lines += ['[PASS] ' + name for name in SCENARIOS] + ['xiv_stitch selftest: 15/15 OK']
        lines += ['[PASS] control ' + name for name in CONTROLS]
        lines += ['xiv_stitch mutation/control rows: 28/28 OK', 'TRANSPORT ' + wire(transport).decode(),
                  'xiv_stitch: PASS (finite supplied witnesses only)']
        contracts = s.observation.CONNECTION_CONTRACTS
        for name, _ in s.observation.CONNECTIONS[1:]:
            rows, teeth, marker = contracts[name]
            if rows is not None:
                prefix, ids = rows
                lines += [prefix + check_id for check_id in ids]
            if teeth is not None:
                lines.append(teeth)
            if name == 'ncnc_stitch':
                native = {child: self.snapshot['source_sha256'][snap]
                          for child, snap in s.observation.NCNC_NATIVE_KEYS}
                lines.append(wire({'catalogue': [], 'sources': {
                    'NCNC_SOURCE_SHA256': native,
                    'PoA_SOURCE_SHA256': self.snapshot['source_sha256']['poa_seam']}}).decode())
            elif name == 'deltae_stitch':
                lines.append(wire({'acting_mask': ['FAR'], 'selected': 'FAR'}).decode())
            elif name == 'crown2_stitch':
                lines.append(wire({'schema': 'spectrum.crown2.v1',
                                   'source_bindings': {k: v for k, v in REV.items() if k != 'spectrum'},
                                   'observer_reports': [{'reading': 'synthetic'}]}).decode())
            elif name != 'severance_stitch':
                expected = {'identity_stitch': s.observation.REPORT_EXPECTED['identity_stitch'],
                            'poa_stitch': s.observation.REPORT_EXPECTED['poa_stitch'],
                            'recomposition_stitch': s.observation.REPORT_EXPECTED['recomposition_stitch'],
                            'person_stitch': s.observation.REPORT_EXPECTED['person_stitch'],
                            'double_fibre_stitch': s.observation.REPORT_EXPECTED['double_fibre_stitch'],
                            'common_control_stitch': s.observation.REPORT_EXPECTED['common_control_stitch']}[name]
                prov = {key: {'path': '/synthetic/' + key,
                              'sha256': self.snapshot['source_sha256'][s.observation.PROVENANCE_MAP[key]]}
                        for key in expected}
                report = {'source_provenance': prov}
                if name == 'person_stitch':
                    report['person_source_sha256'] = self.snapshot['source_sha256']['person_harness']
                lines += json.dumps(report, indent=1, sort_keys=True).splitlines()
            if marker is not None:
                lines.append(marker)
        return subprocess.CompletedProcess(['synthetic-observation'], 0, ('\n'.join(lines)+'\n').encode(), b'')

    @contextmanager
    def synthetic(self):
        with patch.object(s.observation, 'source_snapshot', side_effect=lambda *a: copy.deepcopy(self.snapshot)), \
             patch.object(s, 'git_bytes', side_effect=self.git_bytes), \
             patch.object(s.observation, 'execute', side_effect=lambda *a: self.process_output()):
            yield

    def collect(self):
        return s.PreparedRelease(self.root, self.revision)

    def refused(self, code):
        return self.assertRaisesRegex(s.observation.Refusal, '^'+code+'$')


class Cases(Fixture):
    def test_01_git_exit_and_batch_command(self):
        good = subprocess.CompletedProcess([], 0, b'exact\0bytes', b'')
        with patch.object(s.subprocess, 'run', return_value=good) as run:
            self.assertEqual(s.git_bytes(self.root, 'cat-file', '--batch', input=b'abc\n'), b'exact\0bytes')
            run.assert_called_once_with(['git', '--no-optional-locks', '-C', str(self.root), 'cat-file', '--batch'],
                                        input=b'abc\n', capture_output=True, timeout=30)
        bad = subprocess.CompletedProcess([], 1, b'partial', b'failed')
        with patch.object(s.subprocess, 'run', return_value=bad), self.refused('SOURCE_GIT'):
            s.git_bytes(self.root, 'ls-tree', 'HEAD')

    def test_02_all_sources_include_unused_document(self):
        with self.synthetic():
            snapshot, inventory, members = s.source_files(self.root, self.revision)
        self.assertEqual(snapshot, self.snapshot)
        self.assertEqual(members, self.members)
        expected = [{'path': name, 'mode': '100644', 'git_blob': blob(raw), 'size': len(raw), 'sha256': sha(raw)}
                    for name, raw in sorted(self.members.items())]
        self.assertEqual(inventory, {'files': expected, 'excluded_files': [], 'pinned_layers_not_packaged': []})
        self.assertIn('docs/unused.md', members)
        self.assertIn('layers/ProbeVI/README.md', members)

    def test_03_all_layer_gitlinks_require_exact_pinned_layers(self):
        original = list(self.trees['spectrum'])
        for name in LAYERS:
            self.trees['spectrum'] = list(original)
            position = next(i for i, row in enumerate(self.trees['spectrum']) if row[3] == 'layers/' + name)
            self.trees['spectrum'][position] = ('160000', 'commit', '0'*40, 'layers/' + name)
            with self.subTest(layer=name), self.synthetic(), self.refused('SOURCE_GITLINK'):
                s.source_files(self.root, self.revision)

    def test_04_batch_identity_framing_and_trailing_bytes(self):
        variants = [(lambda raw: b'0'*40+raw[40:], 'SOURCE_BLOB'),
                    (lambda raw: raw.replace(b' blob ', b' tree ', 1), 'SOURCE_BLOB'),
                    (lambda raw: raw[:-1], 'SOURCE_BLOB'),
                    (lambda raw: raw+b'extra', 'SOURCE_BLOB_TRAILING')]
        for change, code in variants:
            with self.subTest(code=code):
                self.batch_change = change
                with self.synthetic(), self.refused(code): s.source_files(self.root, self.revision)

    def test_05_checkout_bytes_include_unused_document(self):
        (self.root/'docs/unused.md').write_bytes(b'Changed without changing a loaded module.\n')
        # Snapshot is held fixed here to isolate the blob/checkout guard from Git status.
        with self.synthetic(), self.refused('SOURCE_CHECKOUT_BYTES'):
            s.source_files(self.root, self.revision)

    def test_06_source_paths_types_and_case_collisions(self):
        original = copy.deepcopy(self.trees['spectrum'])
        for mode, kind, path, code in [('120000', 'blob', 'link', 'SOURCE_FILE_TYPE'),
                                     ('100644', 'blob', '../outside', 'SOURCE_PATH'),
                                     ('100644', 'blob', '.git/config', 'SOURCE_PATH'),
                                     ('100644', 'blob', 'docs/./notes.md', 'SOURCE_PATH'),
                                     ('100644', 'blob', 'docs//notes.md', 'SOURCE_PATH'),
                                     ('100644', 'blob', '/absolute', 'SOURCE_PATH'),
                                     ('100644', 'blob', 'Release/observation.json', 'SOURCE_PATH_COLLISION'),
                                     ('100644', 'blob', 'readme.MD', 'SOURCE_PATH_COLLISION')]:
            with self.subTest(path=path):
                self.trees['spectrum'] = original + [(mode, kind, original[0][2], path)]
                with self.synthetic(), self.refused(code): s.source_files(self.root, self.revision)
        self.trees['spectrum'] = original
        (self.root/'README.md').unlink()
        with self.subTest(code='SOURCE_FILE_PATH', probe='symlink'):
            try:
                (self.root/'README.md').symlink_to('docs/unused.md')
            except OSError:
                # Windows without the symlink privilege (WinError 1314): only
                # this sub-case is skipped, never the whole test.
                self.skipTest('symlink creation is not permitted on this system')
            with self.synthetic(), self.refused('SOURCE_FILE_PATH'):
                s.source_files(self.root, self.revision)

    def test_07_source_snapshot_rechecked_after_blob_read(self):
        changed = copy.deepcopy(self.snapshot); changed['revisions']['XV'] = 'd'*40
        with self.synthetic(), patch.object(s.observation, 'source_snapshot', side_effect=[self.snapshot, changed]), \
             self.refused('SOURCE_CHANGED'):
            s.source_files(self.root, self.revision)

    def test_08_observed_modules_bind_to_packaged_blobs(self):
        self.snapshot['source_sha256']['finite'] = '0'*64
        with self.synthetic(), self.refused('SOURCE_MODULE_BINDING'):
            s.source_files(self.root, self.revision)

    def test_09_launcher_and_layer_modules_bind_to_packaged_blobs(self):
        for name in ('runner', 'identity_stitch', 'ncnc_core'):
            changed = copy.deepcopy(self.snapshot)
            changed['source_sha256'][name] = '0'*64
            with self.subTest(module=name), self.synthetic(), \
                 patch.object(s.observation, 'source_snapshot', side_effect=lambda *a: changed), \
                 self.refused('SOURCE_MODULE_BINDING'):
                s.source_files(self.root, self.revision)

    def test_10_zip_complete_bytes_metadata_and_repeat(self):
        raw = s.zip_bytes(self.members, {'README.md': '100755'})
        self.assertEqual(raw, s.zip_bytes(dict(reversed(list(self.members.items()))), {'README.md': '100755'}))
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            self.assertEqual(z.namelist(), sorted(self.members))
            self.assertEqual({name: z.read(name) for name in z.namelist()}, self.members)
            self.assertEqual(z.getinfo('README.md').external_attr >> 16, 0o100755)
            self.assertTrue(all(e.date_time == (1980, 1, 1, 0, 0, 0) for e in z.infolist()))
        s.verify_archive(raw, self.members, {'README.md': '100755'})

    def test_11_archive_missing_extra_and_duplicate_members(self):
        entries = [('a', b'A'), ('b', b'B')]
        for changed in (entries[:1], entries+[('c', b'C')], entries+[entries[0]], [entries[0], entries[0]]):
            with self.subTest(entries=changed), self.refused('ARCHIVE_MEMBERS'):
                s.verify_archive(archive(changed), dict(entries))
        s.verify_archive(archive(entries), dict(entries))

    def test_12_archive_rejects_changed_member_bytes(self):
        for raw in (b'X', b'longer'):
            with self.subTest(raw=raw), self.refused('ARCHIVE_BYTES'):
                s.verify_archive(archive([('a', raw)]), {'a': b'A'})
        s.verify_archive(archive([('a', b'A')]), {'a': b'A'})

    def test_13_archive_size_format_and_regular_files(self):
        with self.refused('ARCHIVE_SIZE'): s.verify_archive(b'', {})
        with self.refused('ARCHIVE_SIZE'): s.verify_archive(bytearray(archive([('a', b'A')])), {'a': b'A'})
        with self.refused('ARCHIVE_FORMAT'): s.verify_archive(b'not a zip', {})
        with self.refused('ARCHIVE_FILE_TYPE'):
            s.verify_archive(archive([('a', b'A')], 0o120777), {'a': b'A'})
        with self.refused('ARCHIVE_FILE_MODE'):
            s.verify_archive(archive([('a', b'A')], 0o100755), {'a': b'A'})
        expected = {'a': b'A'}
        valid_zip = archive([('a', b'A')])
        s.verify_archive(valid_zip, expected)
        with (
            patch.object(zipfile.ZipFile, 'read', side_effect=zlib.error('decode failed')),
            self.refused('ARCHIVE_FORMAT'),
        ):
            s.verify_archive(valid_zip, expected)

    def test_14_nonverified_observation_cannot_prepare(self):
        for code, error in ((1, b'xiv_stitch: FAIL MAP_NOT_MONIC\n'), (2, b'unavailable')):
            output = subprocess.CompletedProcess([], code, b'', error)
            with self.synthetic(), patch.object(s.observation, 'execute', return_value=output), \
                 self.refused('OBSERVATION_NOT_VERIFIED'): self.collect()

    def test_15_received_report_source_must_match_collection(self):
        receive = s.observation.ObservationSession.receive
        def changed(instance, raw):
            report = receive(instance, raw)
            report['source']['revisions']['XV'] = 'd'*40
            return report
        with self.synthetic(), patch.object(s.observation.ObservationSession, 'receive', changed), \
             self.refused('OBSERVATION_SOURCE_BINDING'): self.collect()

    def test_16_all_source_records_rechecked_after_collect(self):
        files = s.source_files
        calls = []
        def changed(*args):
            result = files(*args); calls.append(True)
            if len(calls) > 1:
                for row in result[1]['files']:
                    if row['path'] == 'docs/unused.md': row['sha256'] = '0'*64
            return result
        with self.synthetic(), patch.object(s, 'source_files', side_effect=changed), \
             self.refused('RELEASE_SOURCE_CHANGED'): self.collect()

    def test_17_manifest_binds_complete_sources_and_report(self):
        with self.synthetic(): prepared = self.collect()
        files = [
            {'path': name, 'mode': '100644', 'git_blob': blob(raw),
             'size': len(raw), 'sha256': sha(raw)}
            for name, raw in sorted(self.members.items())
        ]
        expected = {'format': 'nc25ol-spectrum-source-release/v3',
                    'scope': 'COMMITTED_SOURCE_FILES_OF_SPECTRUM_ROOT_AND_ALL_THIRTEEN_PINNED_LAYERS',
                    'source': self.snapshot, 'files': files,
                    'excluded_files': [], 'pinned_layers_not_packaged': [],
                    'observation_sha256': sha(prepared.report_bytes),
                    'authority': 'SEPARATE_SYNTHETIC_OWNER_DECISION_REQUIRED'}
        self.assertEqual(prepared.manifest, expected)
        self.assertEqual(prepared.members, dict(self.members, **{'release/manifest.json': wire(expected),
                                                                 'release/observation.json': prepared.report_bytes}))
        self.assertEqual(json.loads(prepared.report_bytes), prepared.report)
        self.assertIs(prepared.report['executable'], False)
        self.assertEqual(prepared.report['admission'], 'NOT_REQUESTED')

    def test_18_release_registry_matches_observation_association(self):
        with self.synthetic():
            prepared = self.collect()
            prepared.report['association']['ledger_registry']['status'] = 'ACTIVE'
            with self.refused('RELEASE_CONTEXT_CHANGED'): prepared.open(self.folder/'release')

    def test_19_session_required_and_single_open(self):
        with self.synthetic():
            prepared = self.collect()
            with self.refused('RELEASE_SESSION_REQUIRED'): prepared.submit(prepared.archive)
            session = prepared.open(self.folder/'release')
            self.addCleanup(session.close)
            with self.refused('RELEASE_SESSION_EXISTS'): prepared.open(self.folder/'second')
            self.assertFalse((self.folder/'second').exists())

    def test_20_changed_package_refused_before_gateway(self):
        with self.synthetic():
            prepared = self.collect(); session = prepared.open(self.folder/'release')
            self.addCleanup(session.close)
            with patch.object(session, 'submit', return_value={'state': 'COMMITTED'}) as submit:
                # The bytearray first: its bytes equal the payload, so only the package check refuses it, and
                # without that check it reaches the gateway instead of being refused under another code.
                for bad in (bytearray(prepared.archive), prepared.archive+b'x'):
                    with self.refused('RELEASE_PACKAGE_CHANGED'): prepared.submit(bad)
                submit.assert_not_called()
                self.assertEqual(prepared.submit(prepared.archive), {'state': 'COMMITTED'})
                submit.assert_called_once_with()

    def test_21_changed_operation_target_refused_before_gateway(self):
        with self.synthetic():
            prepared = self.collect(); session = prepared.open(self.folder/'release')
            self.addCleanup(session.close)
            session.op['target_system_id'] = 'different-target'
            with patch.object(session, 'submit') as submit, self.refused('RELEASE_OPERATION_CHANGED'):
                prepared.submit(prepared.archive)
            submit.assert_not_called()

    def test_22_all_source_records_rechecked_before_submit(self):
        with self.synthetic():
            prepared = self.collect(); session = prepared.open(self.folder/'release')
            self.addCleanup(session.close)
            current = (copy.deepcopy(self.snapshot), copy.deepcopy(prepared.inventory), dict(self.members))
            for row in current[1]['files']:
                if row['path'] == 'docs/unused.md': row['sha256'] = '0'*64
            with patch.object(s, 'source_files', return_value=current), patch.object(session, 'submit') as submit, \
                 self.refused('RELEASE_SOURCE_CHANGED'): prepared.submit(prepared.archive)
            submit.assert_not_called()

    def test_23_release_attempt_is_not_reusable_after_success_or_error(self):
        with self.synthetic():
            for index, error in enumerate((None, RuntimeError('synthetic interruption'))):
                prepared = self.collect(); session = prepared.open(self.folder/('release-'+str(index)))
                self.addCleanup(session.close)
                with patch.object(session, 'submit', return_value={'state': 'COMMITTED'}, side_effect=error) as submit:
                    if error is None: prepared.submit(prepared.archive)
                    else:
                        with self.assertRaisesRegex(RuntimeError, '^synthetic interruption$'): prepared.submit(prepared.archive)
                    with self.refused('RELEASE_ALREADY_ATTEMPTED'): prepared.submit(prepared.archive)
                    self.assertEqual(submit.call_count, 1)

    def test_24_run_real_gateway_no_authority_then_recovery(self):
        sessions = []
        real = s.scenario.DocumentSession
        class Recorded(real):
            def __init__(inner, *args, **kwargs):
                super().__init__(*args, **kwargs); inner.results = []; sessions.append(inner)
                inner.readbacks = []

            def start(inner):
                super().start()
                call = inner.read_client.call

                def record(method, path, *args, **kwargs):
                    result = call(method, path, *args, **kwargs)
                    if method == 'GET' and path == '/documents/spectrum-source-release':
                        inner.readbacks.append(base64.b64decode(result['content_base64'], validate=True))
                    return result

                inner.read_client.call = record

            def reopen(inner):
                inner.recovery_before = (inner.target_counts(), inner.engine.structural_remaining,
                                         inner.engine.ledger.events_copy())
                super().reopen()

            def submit(inner):
                try:
                    result = super().submit()
                except s.ContractViolation as exc:
                    inner.results.append(({'code': exc.code}, inner.target_counts()))
                    raise
                inner.results.append((copy.deepcopy(result), inner.target_counts()))
                return result
        with self.synthetic(), patch.object(s.scenario, 'DocumentSession', Recorded):
            result = s.run(self.root, self.revision, self.folder/'delivery')
        session, = sessions
        denied, committed = session.results
        self.assertEqual(denied[0]['code'], 'DECLARATION_NOT_ACTIVE')
        self.assertEqual(denied[1], (0, 0))
        self.assertEqual(committed[0]['state'], 'COMMITTED')
        self.assertEqual(committed[1], (1, 1))
        self.assertEqual(result['target_receipt'], committed[0]['downstream'])
        self.assertEqual(result['ledger_receipt'], committed[0]['ledger_receipt'])
        self.assertEqual((result['target_documents'], result['target_receipts'], result['structural_remaining']), (1, 1, 360))
        self.assertEqual(result['recovery'], 'SAME_RECEIPT_ONE_EFFECT')
        self.assertEqual(result['before_activation'], 'DECLARATION_NOT_ACTIVE')
        self.assertEqual(result['source'], self.snapshot)
        self.assertEqual(result['source_file_count'], len(self.members))
        self.assertEqual((result['format'], result['excluded_file_count'], result['pinned_layers_not_packaged']),
                         ('nc25ol-spectrum-local-release-result/v3', 0, []))
        self.assertEqual(result['archive_limit_bytes'], s.scenario.dr.MAX_BODY // 2)
        self.assertEqual(result['archive_headroom_bytes'],
                         s.scenario.dr.MAX_BODY // 2 - result['archive_bytes'])
        self.assertEqual(result['full_regime_w'], 'NOT_EVALUATED')
        self.assertIs(result['publicly_published'], False)
        self.assertIs(result['live_witnesses_connected'], False)
        self.assertIsNone(session.process)
        self.assertEqual(json.loads((self.folder/'delivery/result.json').read_bytes()), result)
        raw = (self.folder/'delivery/spectrum-source-release.zip').read_bytes()
        self.assertEqual(session.readbacks, [raw, raw])
        self.assertEqual(session.recovery_before, (session.target_counts(), session.engine.structural_remaining,
                                                   session.engine.ledger.events_copy()))
        self.assertEqual(result['archive_sha256'], sha(raw))
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            manifest = json.loads(z.read('release/manifest.json'))
            self.assertEqual({name: z.read(name) for name in self.members}, self.members)
            self.assertEqual(manifest['source'], self.snapshot)
            self.assertEqual(manifest['observation_sha256'], sha(z.read('release/observation.json')))
        with closing(sqlite3.connect(self.folder/'delivery/target.sqlite')) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM documents').fetchone()[0], 1)
            self.assertEqual(db.execute('SELECT COUNT(*) FROM receipts').fetchone()[0], 1)

    def test_25_run_refuses_false_denial_changed_target_and_recovery(self):
        real = s.scenario.DocumentSession
        for index, (fault, code) in enumerate((('denial', 'UNACTIVATED_RELEASE'),
                                             ('wrong-denial', 'UNEXPECTED_ACTIVATION_REFUSAL'),
                                             ('denial-effect', 'UNACTIVATED_EFFECT'),
                                             ('target', 'TARGET_BYTES_CHANGED'),
                                             ('recovery', 'REPLAY_CHANGED_EFFECT'))):
            class Faulty(real):
                def submit(inner):
                    try:
                        return super().submit()
                    except s.ContractViolation:
                        if fault == 'denial': return {'status': 'NOT_ADMISSIBLE'}
                        if fault == 'wrong-denial': raise s.ContractViolation('UNRELATED_REFUSAL')
                        if fault == 'denial-effect': inner.engine.structural_remaining -= 1
                        raise
                def start(inner, *args, **kwargs):
                    super().start(*args, **kwargs)
                    if fault == 'target':
                        # A valid archive with the same members and bytes, packed differently: the direct
                        # byte comparison refuses it, and the archive checks after it would accept it.
                        call = inner.read_client.call
                        def altered(*a, **kw):
                            result = call(*a, **kw)
                            if 'content_base64' in result:
                                result['content_base64'] = base64.b64encode(
                                    repacked(base64.b64decode(result['content_base64']))).decode()
                            return result
                        inner.read_client.call = altered
                def reopen(inner):
                    super().reopen()
                    if fault == 'recovery':
                        recover = inner.gateway.recover
                        def altered(*a):
                            result = recover(*a)
                            return dict(result, state='PENDING')
                        inner.gateway.recover = altered
            with self.subTest(fault=fault), self.synthetic(), patch.object(s.scenario, 'DocumentSession', Faulty), self.refused(code):
                s.run(self.root, self.revision, self.folder/('bad-'+str(index)))
            self.assertFalse((self.folder/('bad-'+str(index))/'result.json').exists())

    def test_26_run_output_boundaries_precede_collection(self):
        with patch.object(s, 'PreparedRelease') as prepare:
            for target in (s.ROOT/'synthetic-forbidden-output', self.root/'out'):
                with self.refused('OUTPUT_OUTSIDE_SOURCES'): s.run(self.root, self.revision, target)
            with self.refused('RUN_DIRECTORY_EXISTS'): s.run(self.root, self.revision, self.folder)
            prepare.assert_not_called()

    def test_27_real_git_complete_sources_revision_and_unused_checkout(self):
        # The Spectrum root and its eleven gitlink repositories are created in this fixture.
        def git(folder, *args):
            fixture_env = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
            fixture_env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1')
            return subprocess.check_output(['git', '-C', str(folder), *args], stderr=subprocess.PIPE,
                                           env=fixture_env).decode().strip()
        revisions = {}
        for name in LAYERS:
            folder = self.root/'layers'/name
            git(folder, 'init', '--quiet', '--object-format=sha1')
            git(folder, 'config', 'core.autocrlf', 'false')
            git(folder, 'add', '--', '.')
            git(folder, '-c', 'user.name=Synthetic Fixture', '-c', 'user.email=fixture@example.invalid',
                '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Synthetic layer fixture')
            revisions[name] = git(folder, 'rev-parse', 'HEAD')
        root = self.root
        git(root, 'init', '--quiet', '--object-format=sha1')
        git(root, 'config', 'core.autocrlf', 'false')
        git(root, 'add', '--', 'docs/unused.md', 'layers/ProbeVI', 'layers/Crown2',
            *[k for k in self.members if not k.startswith('layers/') and k != 'docs/unused.md'])
        for name in LAYERS:
            git(root, 'update-index', '--add', '--cacheinfo', '160000,'+revisions[name]+',layers/'+name)
        git(root, '-c', 'user.name=Synthetic Fixture', '-c', 'user.email=fixture@example.invalid',
           '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'Synthetic source fixture')
        revisions['spectrum'] = git(root, 'rev-parse', 'HEAD')
        revisions['ProbeVI'] = revisions['spectrum']
        revisions['Crown2'] = revisions['spectrum']
        snapshot, inventory, members = s.source_files(self.root, revisions['spectrum'])
        self.assertEqual(snapshot['revisions'], revisions)
        self.assertEqual(members, self.members)
        self.assertEqual({row['path']: row['git_blob'] for row in inventory['files']},
                         {name: blob(raw) for name, raw in self.members.items()})
        self.assertEqual((inventory['excluded_files'], inventory['pinned_layers_not_packaged']), ([], []))
        with self.refused('SOURCE_REVISION'): s.source_files(self.root, '0'*40)
        (self.root/'docs/unused.md').write_bytes(b'unused but changed\n')
        with self.refused('SOURCE_DIRTY'): s.source_files(self.root, revisions['spectrum'])
        (self.root/'docs/unused.md').write_bytes(self.members['docs/unused.md'])
        (self.root/'docs/unused.md').write_bytes(b'unused but changed again\n')
        native_git = s.observation.git
        def hidden_status(folder, *args):
            return '' if args[:1] == ('status',) else native_git(folder, *args)
        with patch.object(s.observation, 'git', side_effect=hidden_status), \
             self.refused('SOURCE_CHECKOUT_BYTES'):
            s.source_files(self.root, revisions['spectrum'])

    def test_28_changed_archive_cannot_open_session(self):
        with self.synthetic():
            prepared = self.collect()
            prepared.archive = archive([('foreign.txt', b'different valid ZIP')])
            with patch.object(s.scenario, 'DocumentSession') as create, self.refused('RELEASE_PACKAGE_CHANGED'):
                prepared.open(self.folder/'release')
            create.assert_not_called()
            self.assertFalse((self.folder/'release').exists())

    def test_29_operation_payload_is_the_submitted_package(self):
        # Model a constructor forwarding different bytes before the operation is pinned.
        # The operation pin is honest about those different bytes; no private pin is edited.
        real = s.scenario.DocumentSession
        def wrong_payload(directory, raw, **kwargs):
            return real(directory, b'different constructor payload', **kwargs)
        with self.synthetic():
            prepared = self.collect()
            with patch.object(s.scenario, 'DocumentSession', side_effect=wrong_payload):
                session = prepared.open(self.folder/'release')
            self.addCleanup(session.close)
            with patch.object(session, 'submit') as submit, self.refused('RELEASE_PAYLOAD_CHANGED'):
                prepared.submit(prepared.archive)
            submit.assert_not_called()

    def test_30_unknown_root_gitlinks_are_named_by_pin_only(self):
        # The eight known layers are packaged; gitlinks the Ledger does not know
        # are recorded by path and commit only, sorted by path.
        self.trees['spectrum'] += [('160000', 'commit', 'f'*40, 'layers/Zulu'),
                                   ('160000', 'commit', 'e'*40, 'layers/FutureIX')]
        pinned = [{'path': 'layers/FutureIX', 'commit': 'e'*40}, {'path': 'layers/Zulu', 'commit': 'f'*40}]
        with self.synthetic():
            snapshot, inventory, members = s.source_files(self.root, self.revision)
            prepared = self.collect()
        self.assertEqual((snapshot, members, inventory['excluded_files']), (self.snapshot, self.members, []))
        self.assertEqual(inventory['pinned_layers_not_packaged'], pinned)
        self.assertEqual(prepared.manifest['pinned_layers_not_packaged'], pinned)
        self.assertEqual(set(prepared.members), set(self.members) | {'release/manifest.json', 'release/observation.json'})

    def test_31_binary_images_are_recorded_by_hash_not_packaged(self):
        images = {'zz/last.webp': b'RIFF synthetic WEBP', 'assets/layers.GIF': b'GIF89a synthetic',
                  'layers/XIV/figure.jpeg': b'\xff\xd8\xff synthetic JPEG', 'layers/XV/plot.JPG': b'\xff\xd8 plot',
                  'layers/XV/x.png': b'\x89PNG\r\n\x1a\n synthetic',
                  'layers/Identity/assets/cover.PNG': b'\x89PNG synthetic',
                  'layers/PoA/diagram.webp': b'RIFF synthetic',
                  'layers/Crown2-Mirrors/work.pdf': b'%PDF-1.4 synthetic',
                  'layers/PoA/paper.PDF': b'%PDF-1.4 synthetic',
                  'layers/Crown2-Mirrors/companion.zip': b'PK\x03\x04 synthetic',
                  'layers/XIV/bundle.ZIP': b'PK\x03\x04 synthetic'}
        recorded = {path: self.commit(path, raw, '100755' if path.endswith('.jpeg') else '100644')
                    for path, raw in images.items()}
        # Near misses stay packaged: no extension, a later extension, another format, a longer extension.
        texts = {'docs/png': b'No extension.\n', 'docs/figure.png.md': b'Text about a figure.\n',
                 'docs/diagram.svg': b'<svg xmlns="http://www.w3.org/2000/svg"/>\n', 'docs/page.webpage': b'Text.\n',
                 'docs/about.pdf.md': b'Text about a PDF.\n'}
        for path, raw in texts.items(): self.commit(path, raw)
        with self.synthetic():
            snapshot, inventory, members = s.source_files(self.root, self.revision)
            prepared = self.collect()
        # The collection visits the root before the layers; the record is sorted by path.
        excluded = [dict(recorded[path], reason='IMAGE_SUFFIX') for path in sorted(recorded)]
        packaged = dict(self.members, **texts)
        self.assertEqual(inventory['excluded_files'], excluded)
        self.assertEqual(prepared.manifest['excluded_files'], excluded)
        self.assertEqual(members, packaged)
        self.assertEqual(inventory['files'], [{'path': path, 'mode': '100644', 'git_blob': blob(raw), 'size': len(raw),
                                               'sha256': sha(raw)} for path, raw in sorted(packaged.items())])
        self.assertEqual(set(prepared.members), set(packaged) | {'release/manifest.json', 'release/observation.json'})

    def test_32_excluded_image_checkout_bytes_are_still_checked(self):
        raw = b'GIF89a synthetic image bytes'
        self.commit('assets/layers.gif', raw)
        (self.root/'assets/layers.gif').write_bytes(raw[:-1] + b'S')
        # Snapshot is held fixed here to isolate the blob/checkout guard from Git status.
        with self.synthetic(), self.refused('SOURCE_CHECKOUT_BYTES'):
            s.source_files(self.root, self.revision)

    def test_33_layer_checkout_bytes_mismatch_is_refused(self):
        (self.root/'layers/NCNC/harness/ncnc/core.py').write_bytes(b'changed layer module\n')
        # Snapshot is held fixed here to isolate the blob/checkout guard from Git status.
        with self.synthetic(), self.refused('SOURCE_CHECKOUT_BYTES'):
            s.source_files(self.root, self.revision)

    def test_34_archive_with_an_excluded_image_is_refused(self):
        raw = b'GIF89a synthetic image bytes'
        self.commit('assets/layers.gif', raw)
        with self.synthetic(): prepared = self.collect()
        self.assertNotIn('assets/layers.gif', prepared.members)
        s.verify_archive(prepared.archive, prepared.members)
        with self.refused('ARCHIVE_MEMBERS'):
            s.verify_archive(archive(list(prepared.members.items()) + [('assets/layers.gif', raw)]), prepared.members)

    def test_35_gitlink_inside_a_layer_is_refused(self):
        original = copy.deepcopy(self.trees)
        # A gitlink the root does not pin is refused wherever it appears; a path
        # that names a known layer is also refused on its pin.
        for name, path, commit in (('XIV', 'vendor/Dep', 'e'*40), ('NCNC', 'vendor/Dep', 'e'*40),
                                   ('XIV', 'layers/NCNC', 'e'*40)):
            self.trees = copy.deepcopy(original)
            self.trees[name].append(('160000', 'commit', commit, path))
            with self.subTest(layer=name, path=path), self.synthetic(), self.refused('SOURCE_GITLINK'):
                s.source_files(self.root, self.revision)

    def test_36_changed_excluded_image_refused_after_collection(self):
        self.commit('assets/layers.gif', b'GIF89a collected image')
        with self.synthetic():
            prepared = self.collect()
            # Snapshot is held fixed here to isolate the inventory comparison from Git status.
            self.commit('assets/layers.gif', b'GIF89a different image')
            with self.refused('RELEASE_SOURCE_CHANGED'): prepared.check_sources()

    def test_37_changed_pinned_only_gitlink_refused_after_collection(self):
        self.trees['spectrum'].append(('160000', 'commit', 'e'*40, 'layers/FutureIX'))
        with self.synthetic():
            prepared = self.collect()
            self.trees['spectrum'][-1] = ('160000', 'commit', 'f'*40, 'layers/FutureIX')
            with self.refused('RELEASE_SOURCE_CHANGED'): prepared.check_sources()

    def test_38_run_result_counts_excluded_files_and_names_pinned_layers(self):
        self.commit('assets/layers.gif', b'GIF89a synthetic image')
        self.commit('layers/XV/figure.png', b'\x89PNG synthetic image')
        self.trees['spectrum'].append(('160000', 'commit', 'e'*40, 'layers/FutureIX'))
        with self.synthetic():
            result = s.run(self.root, self.revision, self.folder/'delivery')
        self.assertEqual(result['format'], 'nc25ol-spectrum-local-release-result/v3')
        self.assertEqual((result['source_file_count'], result['excluded_file_count']), (len(self.members), 2))
        self.assertEqual(result['archive_limit_bytes'], s.scenario.dr.MAX_BODY // 2)
        self.assertEqual(result['archive_headroom_bytes'],
                         s.scenario.dr.MAX_BODY // 2 - result['archive_bytes'])
        self.assertEqual(result['pinned_layers_not_packaged'], [{'path': 'layers/FutureIX', 'commit': 'e'*40}])
        self.assertEqual(json.loads((self.folder/'delivery/result.json').read_bytes()), result)
        with zipfile.ZipFile(io.BytesIO((self.folder/'delivery/spectrum-source-release.zip').read_bytes())) as z:
            self.assertEqual(set(z.namelist()), set(self.members) | {'release/manifest.json', 'release/observation.json'})
            manifest = json.loads(z.read('release/manifest.json'))
        self.assertEqual([row['path'] for row in manifest['excluded_files']], ['assets/layers.gif', 'layers/XV/figure.png'])
        self.assertEqual(manifest['pinned_layers_not_packaged'], result['pinned_layers_not_packaged'])

    def test_39_archive_size_limit_is_inclusive_and_bounded_above(self):
        # A valid ZIP exactly at half the gateway body is accepted and one byte more is refused;
        # test 13 reaches only the empty and non-bytes cases, not the upper bound.
        limit = s.scenario.dr.MAX_BODY // 2
        overhead = len(archive([('a', b'')]))
        for extra, refused in ((0, False), (1, True)):
            members = {'a': b'x' * (limit - overhead + extra)}
            raw = archive(list(members.items()))
            self.assertEqual(len(raw), limit + extra)
            if refused:
                with self.refused('ARCHIVE_SIZE'): s.verify_archive(raw, members)
            else:
                s.verify_archive(raw, members)

    def test_40_probevi_tree_is_packaged_with_the_root(self):
        # ProbeVI is a tracked tree of the root commit: its files appear under
        # layers/ProbeVI/ with no separate repository or gitlink.
        with self.synthetic():
            snapshot, inventory, members = s.source_files(self.root, self.revision)
        self.assertIn('layers/ProbeVI/README.md', members)
        record = next(row for row in inventory['files'] if row['path'] == 'layers/ProbeVI/README.md')
        self.assertEqual(record, {'path': 'layers/ProbeVI/README.md', 'mode': '100644',
                                  'git_blob': blob(self.members['layers/ProbeVI/README.md']),
                                  'size': len(self.members['layers/ProbeVI/README.md']),
                                  'sha256': sha(self.members['layers/ProbeVI/README.md'])})
        self.assertEqual(snapshot['revisions']['ProbeVI'], self.revision)

    def test_41_layer_file_missing_from_checkout_is_refused(self):
        (self.root/'layers/Identity/harness/switch_transport.py').unlink()
        with self.synthetic(), self.refused('SOURCE_FILE_PATH'):
            s.source_files(self.root, self.revision)


class ContractCases(Fixture):
    """Single parts of the source, archive and recovery checks."""

    def test_git_that_does_not_answer_has_a_name(self):
        for error in (OSError('no git'), subprocess.TimeoutExpired('git', 30)):
            with self.subTest(error=type(error).__name__), patch.object(s.subprocess, 'run', side_effect=error), \
                 self.refused('SOURCE_UNAVAILABLE'):
                s.git_bytes(self.root, 'ls-tree', 'HEAD')

    def test_paths_no_other_platform_could_hold_are_refused(self):
        original = list(self.trees['spectrum'])
        for path in ('docs\\notes.md', 'C:notes.md', 'docs/a:stream'):
            self.trees['spectrum'] = original + [('100644', 'blob', original[0][2], path)]
            with self.subTest(path=path), self.synthetic(), self.refused('SOURCE_PATH'):
                s.source_files(self.root, self.revision)
        self.trees['spectrum'] = original
        def not_utf8(*args, **kwargs):
            return self.git_bytes(*args, **kwargs).replace(b'\tREADME.md\0', b'\tREAD\xff.md\0')
        with self.synthetic(), patch.object(s, 'git_bytes', side_effect=not_utf8), self.refused('SOURCE_PATH'):
            s.source_files(self.root, self.revision)

    def test_only_the_layers_folder_holds_the_known_layers(self):
        # A gitlink with a layer's name in another place is one the Ledger does not know.
        elsewhere = [('160000', 'commit', 'e'*40, 'NCNC'), ('160000', 'commit', 'f'*40, 'vendor/layers/XIV')]
        self.trees['spectrum'] += elsewhere
        with self.synthetic():
            _, inventory, members = s.source_files(self.root, self.revision)
        self.assertEqual(inventory['pinned_layers_not_packaged'],
                         [{'path': path, 'commit': commit} for _, _, commit, path in elsewhere])
        self.assertEqual(members, self.members)

    def test_objects_git_cannot_supply_are_refused_by_name(self):
        oid = self.trees['spectrum'][0][2].encode()
        for name, change in (('missing', lambda raw: oid + b' missing\n'), ('nothing', lambda raw: b''),
                             ('cut in the last blob', lambda raw: raw[:-3])):
            self.batch_change = change
            with self.subTest(name=name), self.synthetic(), self.refused('SOURCE_BLOB'):
                s.source_files(self.root, self.revision)

    def test_a_committed_file_of_sixteen_mebibytes_is_the_largest(self):
        for size, refused in ((16 * 1024 * 1024, False), (16 * 1024 * 1024 + 1, True)):
            self.commit('docs/large.bin', bytes(size))
            with self.subTest(size=size), self.synthetic():
                if refused:
                    with self.refused('SOURCE_BLOB'):
                        s.source_files(self.root, self.revision)
                else:
                    self.assertEqual(len(s.source_files(self.root, self.revision)[2]['docs/large.bin']), size)

    def test_a_checkout_folder_that_leads_outside_the_root_is_refused(self):
        outside = self.folder/'outside'
        (self.root/'docs').rename(outside)
        try:
            (self.root/'docs').symlink_to(outside, target_is_directory=True)
        except OSError:
            self.skipTest('symlink creation is not permitted on this system')
        with self.synthetic(), self.refused('SOURCE_FILE_PATH'):
            s.source_files(self.root, self.revision)

    def test_the_files_of_the_trajectory_observer_bind_to_packaged_blobs(self):
        observer = {**s.observation.TRAJECTORY_MODULES, 'layers/Trajectory/later.py': 'layers/Trajectory/later.py'}
        for name, path in observer.items():
            raw = ('synthetic ' + name + '\n').encode()
            self.commit(path, raw)
            self.snapshot['source_sha256'][name] = sha(raw)
        with self.synthetic():
            self.assertEqual(s.source_files(self.root, self.revision)[0], self.snapshot)
        for name in observer:
            changed = copy.deepcopy(self.snapshot)
            changed['source_sha256'][name] = '0'*64
            with self.synthetic(), patch.object(s.observation, 'source_snapshot', side_effect=lambda *a: changed), \
                 self.assertRaisesRegex(s.observation.Refusal, '^SOURCE_MODULE_BINDING$', msg='OBSERVER_FILE[' + name + ']'):
                s.source_files(self.root, self.revision)

    def test_a_measured_module_must_be_committed(self):
        path = s.observation.MODULES['finite']
        name, relative = path.split('/')[1], '/'.join(path.split('/')[2:])
        self.trees[name] = [row for row in self.trees[name] if row[3] != relative]
        with self.synthetic(), self.refused('SOURCE_MODULE_BINDING'):
            s.source_files(self.root, self.revision)

    def test_an_empty_module_must_be_committed_as_well(self):
        self.snapshot['source_sha256']['layers/Trajectory/__init__.py'] = sha(b'')
        with self.synthetic(), self.assertRaisesRegex(s.observation.Refusal, '^SOURCE_MODULE_BINDING$', msg='EMPTY[not committed]'):
            s.source_files(self.root, self.revision)
        self.commit('layers/Trajectory/__init__.py', b'')
        with self.synthetic():
            self.assertEqual(s.source_files(self.root, self.revision)[2]['layers/Trajectory/__init__.py'], b'')

    def test_the_archive_does_not_depend_on_the_platform(self):
        expected = s.zip_bytes(self.members, {})
        with patch.object(zipfile.sys, 'platform', 'win32'):
            self.assertEqual(s.zip_bytes(self.members, {}), expected)

    def test_archive_members_no_reader_could_open_are_refused(self):
        expected, raw = {'a': b'A'}, archive([('a', b'A')])
        central = raw.index(b'PK\x01\x02')
        def changed(offset, value):
            # The same two-byte field of the local header and of the central directory.
            data = bytearray(raw)
            data[offset:offset + 2] = data[central + offset + 2:central + offset + 4] = value
            return bytes(data)
        s.verify_archive(raw, expected)
        with self.subTest(case='encrypted'), self.refused('ARCHIVE_FILE_TYPE'):
            s.verify_archive(changed(6, b'\x01\x00'), expected)
        with self.subTest(case='unknown compression'), self.refused('ARCHIVE_FORMAT'):
            s.verify_archive(changed(8, b'\x63\x00'), expected)

    def test_an_archive_with_any_byte_changed_is_refused_by_name_or_holds_the_same_members(self):
        expected, raw, codes = {'a': b'A' * 40, 'b/c': b''}, archive([('a', b'A' * 40), ('b/c', b'')]), set()
        for at in range(len(raw)):
            for value in {0, 1, 0x7f, 0xff, raw[at] ^ 1} - {raw[at]}:
                with self.subTest(at=at, value=value), warnings.catch_warnings():
                    warnings.simplefilter('ignore', UserWarning)  # The reader warns of members that overlap.
                    try:
                        s.verify_archive(raw[:at] + bytes([value]) + raw[at + 1:], expected)
                    except s.observation.Refusal as refusal:
                        codes.add(str(refusal))
        self.assertEqual(codes, {'ARCHIVE_FORMAT', 'ARCHIVE_MEMBERS', 'ARCHIVE_FILE_TYPE', 'ARCHIVE_FILE_MODE', 'ARCHIVE_BYTES'})

    def test_a_member_of_another_size_is_refused_before_it_is_unpacked(self):
        raw = archive([('a', b'0' * 100000)])
        with patch.object(zipfile.ZipFile, 'read', side_effect=AssertionError('UNPACKED')), \
             self.refused('ARCHIVE_BYTES'):
            s.verify_archive(raw, {'a': b'A'})

    def test_an_archive_over_the_gateway_limit_is_not_prepared(self):
        with self.synthetic(), patch.object(s.scenario.dr, 'MAX_BODY', 2048), self.refused('ARCHIVE_SIZE'):
            self.collect()

    def test_a_changed_revision_with_unchanged_files_is_refused_before_submission(self):
        with self.synthetic():
            prepared = self.collect()
            self.snapshot['revisions']['ProbeVI'] = 'c'*40
            with self.refused('RELEASE_SOURCE_CHANGED'):
                prepared.check_sources()

    def test_only_the_prepared_bytes_open_a_session(self):
        with self.synthetic():
            prepared = self.collect()
        prepared.archive = bytearray(prepared.archive)
        with self.refused('RELEASE_PACKAGE_CHANGED'):
            prepared.open(self.folder/'release')
        self.assertFalse((self.folder/'release').exists())

    def test_run_refuses_each_part_of_a_changed_effect(self):
        real = s.scenario.DocumentSession
        codes = {'denial-rows': 'UNACTIVATED_EFFECT', 'not-committed': 'RELEASE_NOT_COMMITTED'}
        for fault in ('denial-rows', 'not-committed', 'rows-always', 'rows-after', 'budget-always', 'budget-after',
                      'events-after', 'bytes-after'):
            code = codes.get(fault, 'REPLAY_CHANGED_EFFECT')
            class Faulty(real):
                submitted = reopened = False
                def submit(inner):
                    result = super().submit()
                    inner.submitted = True
                    if fault == 'budget-always':
                        inner.engine.structural_remaining = 320
                    return {'status': 'NOT_ADMISSIBLE'} if fault == 'not-committed' else result
                def target_counts(inner):
                    counts = super().target_counts()
                    wrong = {'denial-rows': not inner.submitted, 'rows-always': inner.submitted,
                             'rows-after': inner.reopened}
                    return (2, 2) if wrong.get(fault) else counts
                def reopen(inner):
                    super().reopen()
                    inner.reopened = True
                    recover = inner.gateway.recover
                    def recovered(key):
                        row = recover(key)
                        if fault.startswith('budget'):
                            inner.engine.structural_remaining = 320
                        return row
                    inner.gateway.recover = recovered
                    if fault == 'events-after':
                        inner.engine.ledger.events_copy = lambda: []
                    if fault == 'bytes-after':
                        inner.read_client.call = lambda *args: {'content_base64': 'QQ=='}
            with self.subTest(fault=fault), self.synthetic(), patch.object(s.scenario, 'DocumentSession', Faulty), \
                 self.refused(code):
                s.run(self.root, self.revision, self.folder/fault)
            self.assertFalse((self.folder/fault/'result.json').exists())

    def test_the_command_refuses_an_unnamed_revision_and_writes_nothing(self):
        output = self.folder/'delivery'
        command = [sys.executable, '-B', str(Path(s.__file__).resolve()), '--spectrum-root', str(self.root),
                   '--spectrum-revision', 'HEAD', '--output', str(output)]
        done = subprocess.run(command, capture_output=True, encoding='utf-8', timeout=30,
                              env=dict(os.environ, NC25_LEDGER_ROOT=str(s.ROOT)))
        self.assertEqual((done.returncode, done.stderr.splitlines()[-1]),
                         (1, 'spectrum_observation.Refusal: REVISION_REQUIRED'))
        self.assertFalse(output.exists())


if __name__ == '__main__': unittest.main(verbosity=2)
