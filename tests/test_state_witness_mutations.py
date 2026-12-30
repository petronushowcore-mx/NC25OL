"""Causal mutations of the state witness, with a baseline for every copied fixture.

Only a named contract assertion in the test body counts as detection. Import,
setup, teardown, unexpected exceptions, missing results and timeouts are errors
of the check. Results travel in a separate JSON file, never through log matching.
This is a test protocol, not protection against malicious replacement of tests.
"""
from pathlib import Path
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import traceback
import unittest

ROOT = Path(__file__).resolve().parents[1]
PARTS = ('sdk', 'tests', 'profiles', 'core', 'protocol', 'examples')
# name / test suffix / old model code / replacement model code
MUTATIONS = (
 ('no_time_left','an_answer_is_refused_when_exactly_nothing_is_left_of_its_time',"if remaining <= 0:","if remaining < 0:"),
 ('time_of_each_address','the_addresses_of_a_name_share_one_time',"left() / (after + 1), source)","_timeout, source)"),
 ('write_interleaving','later_writer_cannot_be_overwritten_after_pending_commit',"if committed['head'] != _head(value['head']['sequence'] + 1, sha256_hex(bundle)):","if False:"),
 ('commit_binding','malformed_response_and_wrong_commit_are_refused',"if confirmed != target:","if False:"),
 ('terminal_fact_rollback','non_event_key_revocation_cannot_be_rolled_back',"elif latest != value['head']:","elif False:"),
 ('cold_rollback','cold_rollback_after_consumption_is_refused',"elif latest != value['head']:","elif False:"),
 ('warm_rollback','every_operation_rechecks_current_head',"elif latest != value['head']:","elif False:"),
 ('fresh_response','signed_response_must_be_fresh_and_from_pinned_key',"if answer['connector'] != self.connector_id or answer['nonce'] != body['nonce'] or answer['request_digest'] != sha256_hex(body):","if False:"),
 ('pinned_server_key','signed_response_must_be_fresh_and_from_pinned_key',"if not self.verifier.verify(signed, response['signature']):","if False:"),
 ('pending_authentication','pending_tamper_is_not_sent_to_witness',"or not hmac.compare_digest(mac, self._mac(text))","or False"),
 ('client_identity','other_client_cannot_advance_registered_identity',"if not verifier.verify(canonical_json(body), envelope['signature']):","if False:"),
 ('cas_conflict','witness_cas_and_replay',"if current != expected:","if False:"),
 ('changed_replay','witness_cas_and_replay',"if prior[0] != request_digest:","if False:"),
 ('operation_identity','identical_digest_is_not_another_operations_receipt',"confirmed = self.witness.advance(pending['operation_id'], value['head'], target['digest'])","confirmed = target if latest == target else self.witness.advance(pending['operation_id'], value['head'], target['digest'])"),
 ('post_replay_head','old_replay_receipt_does_not_hide_a_later_head',"            latest = self.witness.read()\n            if latest != target:\n                raise IntegrityViolation(\"WITNESS_STATE_MISMATCH\")","            pass  # no current-head check after replay"),
 ('durable_intent','pending_recovers_before_and_after_remote_commit',"db.commit()  # durable intent BEFORE the independent witness\n                        db.execute('BEGIN IMMEDIATE')","pass  # retain uncommitted intent across remote call"),
 ('bundle_restore','lineage_and_state_fail_atomically_before_pending',"self._restore(engine, before)","pass  # no pre-call state restoration"),
 ('cleanup_bypass','cleanup_failure_never_leaves_nested_bypass',"            finally:\n                self.in_call = False","            finally:\n                pass"),
 ('false_refusal','restoring_the_current_copy_at_another_path_is_allowed',"elif latest != value['head']:","elif True:"),
 ('refused_report_witnessed','a_refused_report_is_kept_by_the_witnessed_state',"bundle['states'][engine.declaration_hash] = engine._snapshot_state()","bundle['states'][engine.declaration_hash] = dict(engine._snapshot_state(), ledger_events=[event for event in engine.ledger.events_copy() if event['event_type'] != 'EXECUTION_REPORT_REFUSED'])"),
 ('technical_failure','witness_failure_after_otcs_effect_stays_recoverable','raise IntegrityViolation("WITNESS_UNAVAILABLE") from exc','raise ContractViolation("WITNESS_UNAVAILABLE") from exc'),
 ('unreadable_answer','an_answer_nobody_can_read_after_the_otcs_effect_stays_recoverable','raise IntegrityViolation("WITNESS_RESPONSE") from exc','raise ContractViolation("WITNESS_RESPONSE") from exc'),
 ('broken_answer','a_broken_answer_is_a_failure_of_the_witness',"except (OSError, ValueError, RecursionError, http.client.HTTPException) as exc:","except (OSError, ValueError) as exc:"),
 ('driver_errors','a_store_another_process_holds_is_named_and_the_stored_intent_stands','raise IntegrityViolation("PROTECTED_STATE_UNAVAILABLE") from exc','raise'),
 ('read_writes','a_read_neither_writes_the_store_nor_advances_the_witness',"            if write:\n","            if True:\n"),
)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ScenarioResult(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.failfast = True
        self.events = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.events.append({'test': test.id(), 'kind': 'success'})

    def record(self, test, error, kind):
        frames = traceback.extract_tb(error[2])
        names = {frame.name for frame in frames}
        phase = ('setup' if '_callSetUp' in names else 'teardown' if '_callTearDown' in names
                 else 'cleanup' if '_callCleanup' in names else 'test')
        # A model raising AssertionError is not a unittest contract assertion.
        assertion = (kind == 'failure' and phase == 'test' and frames
                     and Path(frames[-1].filename).resolve() == Path(unittest.case.__file__).resolve())
        markers = re.findall(r'\[CONTRACT:([a-z_]+)\]', str(error[1])) if assertion else []
        self.events.append({'test': test.id(), 'kind': kind, 'phase': phase,
                            'contract': markers[0] if len(markers) == 1 else None,
                            'exception': type(error[1]).__name__,
                            'traceback': ''.join(traceback.format_exception(*error))})

    def addFailure(self, test, err):
        self.record(test, err, 'failure')
        super().addFailure(test, err)

    def addError(self, test, err):
        self.record(test, err, 'error')
        super().addError(test, err)

    def addSubTest(self, test, subtest, err):
        if err is not None:
            self.record(test, err, 'failure' if issubclass(err[0], test.failureException) else 'error')
        super().addSubTest(test, subtest, err)

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.events.append({'test': test.id(), 'kind': 'skip', 'reason': reason})

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self.events.append({'test': test.id(), 'kind': 'expected_failure'})

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self.events.append({'test': test.id(), 'kind': 'unexpected_success'})


def scenario(test, output):
    sys.path.insert(0, str(ROOT / 'tests'))
    result = ScenarioResult()
    unittest.defaultTestLoader.loadTestsFromName(test).run(result)
    payload = {'test': test, 'count': result.testsRun, 'events': result.events,
               'optimize': sys.flags.optimize,
               'subject_sha256': digest(ROOT / 'sdk/python/nc25_state_witness.py')}
    output.write_text(json.dumps(payload, indent=2) + '\n', encoding='utf-8', newline='\n')
    return 0 if result.wasSuccessful() and not result.skipped else 1


def classify(payload, returncode, test, subject_hash, contract):
    if (not isinstance(payload, dict) or payload.get('test') != test
            or payload.get('count') != 1 or payload.get('subject_sha256') != subject_hash
            or payload.get('optimize') != sys.flags.optimize):
        return 'CHECK_ERROR'
    events = payload.get('events')
    if not isinstance(events, list) or len(events) != 1 or events[0].get('test') != test:
        return 'CHECK_ERROR'
    event = events[0]
    if returncode == 0 and event.get('kind') == 'success':
        return 'PASS'
    if (returncode == 1 and event.get('kind') == 'failure' and event.get('phase') == 'test'
            and event.get('contract') == contract):
        return 'DETECTED'
    return 'CHECK_ERROR'


def run_scenario(root, test, contract, *, timeout=45):
    output = root / 'scenario-result.json'
    if output.exists():
        output.unlink()
    command = [sys.executable, '-B']
    if sys.flags.optimize:
        command.append('-' + 'O' * sys.flags.optimize)
    command += [str(root / 'tests/test_state_witness_mutations.py'), '--scenario', test,
                '--result', str(output)]
    try:
        process = subprocess.run(command, cwd=root, env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1'),
                                 capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=timeout)
    except subprocess.TimeoutExpired:
        return {'status': 'CHECK_ERROR', 'reason': 'TIMEOUT'}
    try:
        payload = json.loads(output.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        return {'status': 'CHECK_ERROR', 'reason': 'RESULT_UNAVAILABLE',
                'exit': process.returncode, 'stdout': process.stdout, 'stderr': process.stderr,
                'error': str(exc)}
    return {'status': classify(payload, process.returncode, test,
                               digest(root / 'sdk/python/nc25_state_witness.py'), contract),
            'exit': process.returncode, 'payload': payload,
            'stdout': process.stdout, 'stderr': process.stderr}


def fixture(root):
    for part in PARTS:
        shutil.copytree(ROOT / part, root / part, ignore=shutil.ignore_patterns('__pycache__'))


def harness_controls():
    """Exercise actual child results; malformed checks cannot raise the mutation score."""
    with tempfile.TemporaryDirectory(prefix='nc25-witness-controls-') as directory:
        root = Path(directory)
        fixture(root)
        test = 'test_state_witness.ProtectedStateTests.test_cold_rollback_after_consumption_is_refused'
        cases = []
        cases.append(('complete_fixture', run_scenario(root, test, 'cold_rollback'), 'PASS'))
        (root / 'examples').rename(root / 'saved-examples')
        cases.append(('missing_fixture', run_scenario(root, test, 'cold_rollback'), 'CHECK_ERROR'))
        (root / 'saved-examples').rename(root / 'examples')
        blocker = root / 'tests/cryptography.py'
        blocker.write_text('raise ImportError("synthetic missing dependency")\n', encoding='utf-8', newline='\n')
        cases.append(('missing_dependency', run_scenario(root, test, 'cold_rollback'), 'CHECK_ERROR'))
        blocker.unlink()
        control = root / 'tests/temporary_controls.py'
        control.write_text('''import unittest
class Controls(unittest.TestCase):
    def test_contract(self): self.assertEqual(1, 2, '[CONTRACT:control]')
    def test_unrelated(self): self.assertEqual(1, 2)
    def test_model_assertion(self): raise AssertionError('[CONTRACT:control]')
    def test_error(self): raise RuntimeError('[CONTRACT:control]')
    def test_skip(self): self.skipTest('synthetic')
    def test_timeout(self):
        import time
        time.sleep(10)
''', encoding='utf-8', newline='\n')
        for suffix, expected in (('contract', 'DETECTED'), ('unrelated', 'CHECK_ERROR'),
                                  ('model_assertion', 'CHECK_ERROR'), ('error', 'CHECK_ERROR'),
                                  ('skip', 'CHECK_ERROR')):
            cases.append((suffix, run_scenario(root, 'temporary_controls.Controls.test_' + suffix, 'control'), expected))
        cases.append(('import_error', run_scenario(root, 'absent_test_module.Controls.test_missing', 'control'), 'CHECK_ERROR'))
        cases.append(('timeout', run_scenario(root, 'temporary_controls.Controls.test_timeout', 'control', timeout=1), 'CHECK_ERROR'))
        for name, result, expected in cases:
            if result['status'] != expected:
                print(json.dumps(result, indent=2))
                raise SystemExit('HARNESS_CONTROL_FAIL ' + name)
        print(f'HARNESS_CONTROLS={len(cases)}/{len(cases)} PASS', flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--scenario')
    parser.add_argument('--result', type=Path)
    parser.add_argument('--controls-only', action='store_true')
    args = parser.parse_args()
    if args.scenario:
        if args.result is None:
            parser.error('--scenario requires --result')
        return scenario(args.scenario, args.result)
    harness_controls()
    if args.controls_only:
        return 0
    for name, suffix, old, new in MUTATIONS:
        with tempfile.TemporaryDirectory(prefix='nc25-witness-mutation-') as directory:
            root = Path(directory)
            fixture(root)
            subject = root / 'sdk/python/nc25_state_witness.py'
            source = subject.read_text(encoding='utf-8')
            if source.count(old) != 1 or old == new:
                raise SystemExit('MUTATION_ANCHOR ' + name)
            changed = source.replace(old, new)
            compile(changed, str(subject), 'exec')
            test = 'test_state_witness.ProtectedStateTests.test_' + suffix
            baseline = run_scenario(root, test, name)
            if baseline['status'] != 'PASS':
                print(json.dumps(baseline, indent=2))
                raise SystemExit('MUTATION_BASELINE_ERROR ' + name)
            subject.write_text(changed, encoding='utf-8', newline='\n')
            result = run_scenario(root, test, name)
            if result['status'] != 'DETECTED':
                print(json.dumps(result, indent=2))
                raise SystemExit('MUTATION_' + result['status'] + ' ' + name)
            print('PASS WITNESS_MUTATION ' + name, flush=True)
    print(f'STATE_WITNESS_MUTATIONS={len(MUTATIONS)}/{len(MUTATIONS)} PASS', flush=True)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
