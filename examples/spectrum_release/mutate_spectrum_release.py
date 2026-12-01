"""Mutate copied release source; require the exact first failing unittest."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

HERE = Path(__file__).resolve().parent
LEDGER_ROOT = Path(os.environ.get('NC25_LEDGER_ROOT', HERE.parents[1])).resolve()
MODULE = 'spectrum_release'
TEST = 'test_spectrum_release'
EXPECTED_TESTS = 41
CASES = [
    ('git_exit_ignored', 1, 'result.returncode == 0', 'True'),
    ('unused_file_omitted', 2, 'members[full] = raw', 'if full != "docs/unused.md": members[full] = raw'),
    ('gitlink_pin_ignored', 3, 'oid == snapshot["revisions"][short]', 'True'),
    ('blob_identity_ignored', 4, 'actual_oid == oid and kind == "blob"', 'kind == "blob"'),
    ('blob_kind_ignored', 4, 'actual_oid == oid and kind == "blob"', 'actual_oid == oid'),
    ('blob_separator_ignored', 4, r'len(raw) == int(size) and data.read(1) == b"\n"', 'len(raw) == int(size) and bool(data.read(1) or True)'),
    ('blob_trailing_ignored', 4, 'require(not data.read(), "SOURCE_BLOB_TRAILING")', 'require(True, "SOURCE_BLOB_TRAILING")'),
    ('unused_checkout_mismatch_ignored', 5, 'file.read_bytes() == raw', 'True'),
    ('layer_checkout_mismatch_accepted', 33, 'file.read_bytes() == raw', 'file.read_bytes() == raw or full.startswith("layers/")'),
    ('source_type_ignored', 6, 'mode in {"100644", "100755"} and kind == "blob"', 'True'),
    ('source_parent_path_ignored', 6, 'all(p not in {"", ".", "..", ".git"} and ":" not in p for p in parts)', 'True'),
    ('source_path_normalized', 6, 'parts = relative.split("/")', 'parts = __import__("pathlib").PurePosixPath(relative).parts'),
    ('honest_path_parts_overrefused', 2, '":" not in p for p in parts', '":" not in p and "." not in p for p in parts'),
    ('release_namespace_case_sensitive', 6, 'not full.casefold().startswith("release/")', 'not full.startswith("release/")'),
    ('case_collision_ignored', 6, 'full.casefold() not in folded', 'True'),
    ('file_existence_ignored', 41, 'and file.is_file()', 'and True'),
    ('post_blob_snapshot_ignored', 7, 'observation.source_snapshot(root, revision) == snapshot', 'True'),
    ('module_binding_ignored', 8,
     'all(path in members and digest(members[path]) == snapshot["source_sha256"][name]\n                for name, path in files.items())', 'True'),
    ('launcher_and_layer_modules_not_required', 9,
     'files = dict(observation.MODULES, **observation.LAUNCHER_MODULES, **observation.LAYER_MODULES)',
     'files = dict(observation.MODULES)'),
    ('zip_drops_unused_file', 10, 'for name, raw in sorted(members.items()):',
     'for name, raw in sorted((k, v) for k, v in members.items() if k != "docs/unused.md"):'),
    ('zip_mode_lost', 10, 'int(modes.get(name, "100644"), 8) << 16', 'int("100644", 8) << 16'),
    ('zip_duplicate_count_ignored', 11, 'len(entries) == len(expected) and ', ''),
    ('zip_member_set_ignored', 11, ' and {e.filename for e in entries} == set(expected)', ''),
    ('zip_bytes_ignored', 12, 'entry.file_size == len(wanted) and archive.read(entry) == wanted', 'True'),
    ('zip_size_ignored', 13, 'type(raw) is bytes and 0 < len(raw) <= scenario.dr.MAX_BODY // 2', 'True'),
    ('zip_type_ignored', 13, 'and stat.S_ISREG(entry.external_attr >> 16)', 'and True'),
    ('zip_decoder_error_not_mapped', 13, ', RuntimeError, zlib.error) as exc:', ', RuntimeError) as exc:'),
    ('zip_upper_bound_ignored', 39, 'type(raw) is bytes and 0 < len(raw) <= scenario.dr.MAX_BODY // 2',
     'type(raw) is bytes and 0 < len(raw)'),
    ('nonverified_observation_accepted', 14, 'self.report["observation"]["status"] == "VERIFIED"', 'True'),
    ('observation_source_ignored', 15, 'self.report["source"] == self.source', 'True'),
    ('unused_records_ignored', 16, 'current == self.source and inventory == self.inventory', 'current == self.source'),
    ('post_collect_check_omitted', 16, 'self.check_sources()\n        self.manifest', 'self.manifest'),
    ('manifest_scope_reverts_to_eight_layers', 17,
     'COMMITTED_SOURCE_FILES_OF_SPECTRUM_ROOT_AND_ALL_THIRTEEN_PINNED_LAYERS',
     'COMMITTED_SOURCE_FILES_OF_SPECTRUM_ROOT_AND_ALL_EIGHT_PINNED_LAYERS'),
    ('manifest_observation_hash_wrong', 17, '"observation_sha256": digest(self.report_bytes)', '"observation_sha256": "0" * 64'),
    ('registry_association_ignored', 18, 'registry == self.report["association"]["ledger_registry"]', 'True'),
    ('session_required_ignored', 19, 'self._session is not None, "RELEASE_SESSION_REQUIRED"', 'True, "RELEASE_SESSION_REQUIRED"'),
    ('second_open_allowed', 19, 'self._session is None, "RELEASE_SESSION_EXISTS"', 'True, "RELEASE_SESSION_EXISTS"'),
    ('changed_package_allowed', 20, 'type(package) is bytes and digest(package) == self._archive_digest', 'True'),
    ('changed_target_allowed', 21, 'canonical_json(self._session.op) == self._operation', 'True'),
    ('submit_source_check_omitted', 22, 'self.check_sources()\n        self._attempted = True', 'self._attempted = True'),
    ('second_attempt_allowed', 23, 'not self._attempted, "RELEASE_ALREADY_ATTEMPTED"', 'True, "RELEASE_ALREADY_ATTEMPTED"'),
    ('authority_activation_omitted', 24, 'session.activate()  # Explicit synthetic owner decision, independent of Spectrum.', 'pass  # No activation.'),
    ('full_regime_overclaimed', 24, '"full_regime_w": "NOT_EVALUATED", "live_witnesses_connected": False',
     '"full_regime_w": "VERIFIED", "live_witnesses_connected": False'),
    ('wrong_denial_allowed', 25, 'exc.code == "DECLARATION_NOT_ACTIVE"', 'True'),
    ('denial_effect_ignored', 25, 'session.target_counts() == (0, 0) and session.engine.structural_remaining == 400', 'True'),
    ('changed_target_bytes_ignored', 25, 'received == prepared.archive, "TARGET_BYTES_CHANGED"', 'True, "TARGET_BYTES_CHANGED"'),
    ('changed_recovery_ignored', 25, 'replay == first and target_counts == (1, 1)', 'target_counts == (1, 1)'),
    ('post_recovery_read_omitted', 24, 'target_after = session.read_client.call("GET", "/documents/spectrum-source-release")',
     'target_after = target'),
    ('output_source_boundary_ignored', 26, 'not directory.is_relative_to(ROOT) and not directory.is_relative_to(Path(root).resolve())', 'True'),
    ('existing_output_allowed', 26, 'not directory.exists(), "RUN_DIRECTORY_EXISTS"', 'True, "RUN_DIRECTORY_EXISTS"'),
    ('changed_archive_open_allowed', 28, 'type(self.archive) is bytes and digest(self.archive) == self._archive_digest', 'True'),
    ('different_operation_payload_allowed', 29, 'scenario.dr.operation(self._session.op) == package', 'True'),
    ('other_root_gitlink_refused', 30, 'pinned.append({"path": relative, "commit": oid})', 'require(False, "SOURCE_GITLINK")'),
    ('other_root_gitlink_unrecorded', 30, 'pinned.append({"path": relative, "commit": oid})', 'pass'),
    ('pinned_layers_unsorted', 30, '"pinned_layers_not_packaged": sorted(pinned, key=lambda r: r["path"])',
     '"pinned_layers_not_packaged": pinned'),
    ('manifest_pinned_layers_dropped', 30, '**self.inventory,', '**dict(self.inventory, pinned_layers_not_packaged=[]),'),
    ('layer_gitlink_accepted', 35, 'require(name == "spectrum", "SOURCE_GITLINK")', 'pass'),
    ('excluded_files_not_rechecked', 36, 'inventory == self.inventory',
     'dict(inventory, excluded_files=None) == dict(self.inventory, excluded_files=None)'),
    ('pinned_layers_not_rechecked', 37, 'inventory == self.inventory',
     'dict(inventory, pinned_layers_not_packaged=None) == dict(self.inventory, pinned_layers_not_packaged=None)'),
    ('result_pinned_layers_dropped', 38, '"pinned_layers_not_packaged": prepared.inventory["pinned_layers_not_packaged"]',
     '"pinned_layers_not_packaged": []'),
    ('image_checkout_bytes_ignored', 32, 'file.read_bytes() == raw',
     'file.read_bytes() == raw or full.endswith(".gif")'),
    ('headroom_not_recorded', 24,
     '"archive_headroom_bytes": scenario.dr.MAX_BODY // 2 - len(received),', ''),
    ('archive_limit_faked', 24,
     '"archive_limit_bytes": scenario.dr.MAX_BODY // 2,', '"archive_limit_bytes": scenario.dr.MAX_BODY,'),
    ('images_packaged', 31, 'full.casefold().endswith(EXCLUDED_SUFFIXES)', 'False'),
    ('image_rule_case_sensitive', 31, 'full.casefold().endswith(EXCLUDED_SUFFIXES)', 'full.endswith(EXCLUDED_SUFFIXES)'),
    ('excluded_record_without_hashes', 31, 'dict(record, reason="IMAGE_SUFFIX")',
     '{"path": full, "mode": mode, "reason": "IMAGE_SUFFIX"}'),
    ('excluded_files_unsorted', 31, '"excluded_files": sorted(excluded, key=lambda r: r["path"])', '"excluded_files": excluded'),
    ('manifest_excluded_files_dropped', 31, '**self.inventory,', '**dict(self.inventory, excluded_files=[]),'),
    ('excluded_checkout_bytes_ignored', 32, 'file.read_bytes() == raw',
     'file.read_bytes() == raw or full.casefold().endswith(EXCLUDED_SUFFIXES)'),
    ('archive_ignores_image_members', 34, 'entries = archive.infolist()',
     'entries = [e for e in archive.infolist() if not e.filename.casefold().endswith(EXCLUDED_SUFFIXES)]'),
    ('result_excluded_count_dropped', 38, '"excluded_file_count": len(prepared.inventory["excluded_files"])',
     '"excluded_file_count": 0'),
    ('zip_filter_missing', 31,
     '".mp4", ".webm", ".mov", ".pdf", ".zip")', '".mp4", ".webm", ".mov", ".pdf")'),
    ('pdf_filter_missing', 31,
     '".mp4", ".webm", ".mov", ".pdf", ".zip")', '".mp4", ".webm", ".mov", ".zip")'),
    ('honest_text_files_excluded', 31, 'full.casefold().endswith(EXCLUDED_SUFFIXES)',
     'any(suffix in full.casefold() for suffix in EXCLUDED_SUFFIXES)'),
    ('honest_source_overrefused', 2, 'file.read_bytes() == raw', 'file.read_bytes() != raw'),
    ('honest_zip_size_overrefused', 10, '0 < len(raw) <= scenario.dr.MAX_BODY // 2', '0 < len(raw) < 10'),
    ('honest_zip_members_overrefused', 10, 'len(entries) == len(expected)', 'len(entries) != len(expected)'),
]


def child():
    import test_spectrum_release
    class Result(unittest.TestResult):
        def __init__(self):
            super().__init__(); self.first = None
        def addFailure(self, test, err):
            if self.first is None: self.first = test.id()
            super().addFailure(test, err)
        def addError(self, test, err):
            if self.first is None: self.first = test.id()
            super().addError(test, err)
        def addSubTest(self, test, subtest, err):
            if err is not None and self.first is None: self.first = test.id()
            super().addSubTest(test, subtest, err)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(test_spectrum_release.Cases)
    result = Result(); result.failfast = True; suite.run(result)
    print(json.dumps({'ok': result.wasSuccessful(), 'tests': result.testsRun, 'first': result.first,
                      'details': [text for _, text in result.failures + result.errors]}))
    return 0 if result.wasSuccessful() else 1


def detected(data, first):
    return (data.get('exit') == 1 and data.get('ok') is False and data.get('first') == first
            and bool(data.get('details')))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scratch', required=True, type=Path, help='Existing directory outside the package')
    scratch = parser.parse_args().scratch.resolve()
    if not scratch.is_dir() or scratch.is_relative_to(LEDGER_ROOT):
        parser.error('--scratch must exist outside the package')
    run = Path(tempfile.mkdtemp(prefix='spectrum-release-mutations-', dir=scratch))
    env = dict(os.environ, NC25_LEDGER_ROOT=str(LEDGER_ROOT), TEMP=str(run), TMP=str(run), TMPDIR=str(run),
               SPECTRUM_RELEASE_TEST_SCRATCH=str(run), PYTHONDONTWRITEBYTECODE='1')
    inputs = {HERE/(MODULE+'.py'): (HERE/(MODULE+'.py')).read_bytes(),
              HERE/(TEST+'.py'): (HERE/(TEST+'.py')).read_bytes(), Path(__file__): Path(__file__).read_bytes(),
              LEDGER_ROOT/'examples/local_release/scenario.py': (LEDGER_ROOT/'examples/local_release/scenario.py').read_bytes(),
              LEDGER_ROOT/'examples/spectrum_observation/spectrum_observation.py':
                  (LEDGER_ROOT/'examples/spectrum_observation/spectrum_observation.py').read_bytes()}
    source = inputs[HERE/(MODULE+'.py')].decode('utf-8-sig')
    tests = inputs[HERE/(TEST+'.py')]
    cls = next(n for n in ast.parse(tests).body if isinstance(n, ast.ClassDef) and n.name == 'Cases')
    names = {int(n.name[5:7]): TEST+'.Cases.'+n.name for n in cls.body
             if isinstance(n, ast.FunctionDef) and n.name.startswith('test_')}
    assert set(names) == set(range(1, EXPECTED_TESTS+1)), 'TEST_INVENTORY'
    assert {entry[1] for entry in CASES} == set(names)-{27, 40}, 'MUTATION_INVENTORY'
    # Case 27 independently uses real Git and twelve fixture repositories; its guards overlap
    # earlier unit cases and it makes no unique first-red claim. Case 40's ProbeVI
    # packaging assertions are fully covered by case 02's member-equality guard.
    results = []
    report = {'source_sha256': hashlib.sha256(inputs[HERE/(MODULE+'.py')]).hexdigest(),
              'test_sha256': hashlib.sha256(tests).hexdigest(), 'mutations': results,
              'scope': 'Exact first failure in the complete ordered local suite. Synthetic observation output. '
                       'Real local HTTP, Ledger, SQLite and disposable Git repositories. '
                       'Not a Spectrum model result; not every sub-assertion independently mutated.'}
    def save():
        (run/'result.json').write_text(json.dumps(report, indent=2)+'\n', encoding='utf-8')
    def execute(name, code):
        folder = run/name; folder.mkdir()
        (folder/(MODULE+'.py')).write_text(code, encoding='utf-8', newline='\n')
        (folder/(TEST+'.py')).write_bytes(tests)
        runner = folder/Path(__file__).name
        runner.write_bytes(inputs[Path(__file__)])
        start = time.monotonic()
        try:
            cp = subprocess.run([sys.executable, '-B', str(runner), '--child'], cwd=folder,
                                capture_output=True, encoding='utf-8', timeout=150, env=env)
        except subprocess.TimeoutExpired as exc:
            (folder/'stdout.txt').write_bytes(exc.stdout or b'')
            (folder/'stderr.txt').write_bytes(exc.stderr or b'')
            data = {'exit': None, 'ok': False, 'first': None, 'details': ['CHILD_TIMEOUT'], 'seconds': time.monotonic()-start}
        else:
            (folder/'stdout.txt').write_text(cp.stdout, encoding='utf-8')
            (folder/'stderr.txt').write_text(cp.stderr, encoding='utf-8')
            try: data = json.loads(cp.stdout)
            except ValueError: data = {'ok': False, 'first': None, 'details': ['CHILD_OUTPUT_NOT_JSON']}
            data.update(exit=cp.returncode, seconds=time.monotonic()-start)
        (folder/'result.json').write_text(json.dumps(data, indent=2)+'\n', encoding='utf-8')
        return data
    baseline = report['baseline'] = execute('baseline', source)
    save()
    if not (baseline.get('ok') is True and baseline.get('tests') == EXPECTED_TESTS and baseline['exit'] == 0):
        raise RuntimeError(('BASELINE', baseline, str(run)))
    assert not detected(baseline, names[1]), 'POSITIVE_CLASSIFIER_CONTROL'
    for name, number, before, after in CASES:
        if source.count(before) != 1:
            report['anchor_failure'] = {'mutation': name, 'count': source.count(before)}; save()
            raise RuntimeError(('ANCHOR', name, source.count(before)))
        code = source.replace(before, after)
        assert code != source, ('UNCHANGED_MUTATION', name)
        data = execute(name, code)
        first = names[number]
        passed = detected(data, first)
        if passed:
            assert not detected(dict(data, exit=0), first), 'EXIT_CLASSIFIER_CONTROL'
            assert not detected(dict(data, first='another.test'), first), 'FIRST_CLASSIFIER_CONTROL'
            assert not detected(dict(data, ok=True), first), 'STATUS_CLASSIFIER_CONTROL'
            assert not detected(dict(data, details=[]), first), 'DETAIL_CLASSIFIER_CONTROL'
        results.append({'mutation': name, 'expected_first': first, 'observed_first': data.get('first'),
                        'passed': passed, 'native_exit': data['exit'], 'seconds': data['seconds']})
        save(); print(name, passed, flush=True)
    restored = report['restored'] = execute('restored', source)
    report['inputs_unchanged'] = all(path.read_bytes() == raw for path, raw in inputs.items())
    report['input_sha256'] = {str(path): hashlib.sha256(raw).hexdigest() for path, raw in inputs.items()}
    ok = (all(row['passed'] for row in results) and report['inputs_unchanged']
          and restored.get('ok') is True and restored.get('tests') == EXPECTED_TESTS and restored['exit'] == 0)
    report['ok'] = ok; save()
    print(json.dumps({'ok': ok, 'mutations': len(results), 'report': str(run/'result.json')}))
    return 0 if ok else 1


if __name__ == '__main__': raise SystemExit(child() if '--child' in sys.argv else main())
