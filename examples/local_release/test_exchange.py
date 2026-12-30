"""Synthetic exchange contract tests; no live witnesses or publication."""
import copy
import hashlib
import hmac
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(os.environ.get('NC25_LEDGER_ROOT', Path(__file__).resolve().parents[2])).resolve()
sys.path.insert(0, str(ROOT / 'sdk' / 'python'))
import exchange as x


def wire(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')


def digest(value):
    return hashlib.sha256(wire(value)).hexdigest().upper()


class ExchangeCases(unittest.TestCase):
    def setUp(self):
        self.raw = json.loads((ROOT/'profiles/document-release/reference-connection.json').read_text(encoding='utf-8'))
        self.d = self.raw['declaration']; self.p = self.raw['profile']
        self.keys = {'reader-a': b'A' * 32, 'reader-b': b'B' * 32}
        self.view = x.export_projection(self.d, self.p)

    def objection(self, author='reader-a'):
        return x.make_objection(self.view, author, 'objection-1', 'SCOPE_QUESTION',
                                'The scope needs a check, see § 2.', self.keys[author])

    def test_01_export_is_leaf_whitelist_and_hashes_full_source(self):
        d = copy.deepcopy(self.d)
        d['private_note'] = 'SECRET_CANARY'
        d['instance_scope']['private_field'] = 'SECRET_CANARY'
        d['governance']['private_field'] = 'SECRET_CANARY'
        result = x.export_projection(d, self.p)
        self.assertNotIn(b'SECRET_CANARY', wire(result))
        self.assertEqual(set(result['conditions']), {'action_ids','effect_class_ids','target_system_ids',
                'action_target_bindings','effective_from','expires_at'})
        self.assertEqual(result['conditions']['action_target_bindings'], d['instance_scope']['action_target_bindings'])
        self.assertEqual(result['binding']['declaration_hash'], digest(d))
        self.assertEqual(result['binding']['profile_hash'], digest(self.p))
        body = {k:v for k,v in result.items() if k != 'projection_hash'}
        self.assertEqual(result['projection_hash'], digest(body))
        result['conditions']['action_ids'].append('NEW_ACTION')
        self.assertNotIn('NEW_ACTION',d['instance_scope']['action_ids'])

    def test_02_projection_pinning_rejects_rehash_and_old_version(self):
        self.assertEqual(x.read_projection(wire(self.view), self.view), self.view)
        reverse = json.dumps(self.view, ensure_ascii=False, indent=3).encode('utf-8')
        self.assertEqual(x.read_projection(reverse, self.view), self.view)
        for field in self.view['binding']:
            wrong = copy.deepcopy(self.view)
            old = wrong['binding'][field]
            wrong['binding'][field] = ('0' * 64 if field.endswith('_hash') else ('1.9.0' if field.endswith('_version') else old + '-new'))
            wrong['projection_hash'] = digest({k:v for k,v in wrong.items() if k != 'projection_hash'})
            with self.subTest(field=field), self.assertRaises(ValueError):
                x.read_projection(wire(wrong), self.view)
        wrong = copy.deepcopy(self.view)
        wrong['conditions']['expires_at'] = '2028-07-27T00:00:00Z'
        wrong['projection_hash'] = digest({k:v for k,v in wrong.items() if k != 'projection_hash'})
        with self.assertRaises(ValueError): x.read_projection(wire(wrong), self.view)
        invalid_pin = copy.deepcopy(self.view); invalid_pin['projection_hash'] = '0' * 64
        with self.assertRaises(ValueError): x.read_projection(wire(invalid_pin), invalid_pin)

    def test_03_two_reader_authentication_and_tampering(self):
        for author in self.keys:
            obj = self.objection(author)
            got = x.read_objection(wire(obj), self.view, self.keys)
            self.assertEqual(got['objection']['author_id'], author)
            self.assertEqual(got['objection']['text'], 'The scope needs a check, see § 2.')
        obj = self.objection()
        body = {k:v for k,v in obj.items() if k != 'mac'}
        # Independent writer fixes the byte-domain, not the module's constant.
        mac = hmac.new(self.keys['reader-a'], b'NC25OL-PROJECTION-OBJECTION-v1\x00'+wire(body), hashlib.sha256).hexdigest().upper()
        self.assertEqual(obj['mac'], mac)
        fixed = {**body, 'mac': mac}
        self.assertEqual(x.read_objection(wire(fixed), self.view, self.keys)['objection'], body)
        for field, value in [('author_id','reader-b'), ('text','changed'), ('code','OTHER'), ('objection_id','other')]:
            wrong = copy.deepcopy(obj); wrong[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                x.read_objection(wire(wrong), self.view, self.keys)
        with self.assertRaises(ValueError): x.read_objection(wire(obj), self.view, {'reader-a': b'C'*32})
        with self.assertRaises(ValueError): x.read_objection(wire(obj), self.view, {})
        for key in (b'', b'A'*31):
            with self.assertRaises(ValueError):
                x.make_objection(self.view,'reader-a','id','CODE','text',key)

    def test_04_objection_cannot_migrate_to_another_projection(self):
        obj = self.objection()
        newer = copy.deepcopy(self.d); newer['declaration_version'] = '1.3.0'
        changed = x.export_projection(newer, self.p)
        with self.assertRaises(ValueError): x.read_objection(wire(obj), changed, self.keys)
        for field in ('projection_hash', *self.view['binding']):
            wrong=copy.deepcopy(obj)
            target=wrong if field=='projection_hash' else wrong['binding']
            target[field]=('0'*64 if field.endswith('hash') else ('9.0.0' if field.endswith('version') else target[field]+'-changed'))
            body={k:v for k,v in wrong.items() if k!='mac'}
            wrong['mac']=hmac.new(self.keys['reader-a'],b'NC25OL-PROJECTION-OBJECTION-v1\x00'+wire(body),hashlib.sha256).hexdigest().upper()
            with self.subTest(field=field), self.assertRaisesRegex(ValueError,'^OBJECTION_BINDING_MISMATCH$'):
                x.read_objection(wire(wrong),self.view,self.keys)

    def test_05_types_unknown_fields_and_json_rejected(self):
        obj = self.objection()
        bad_views = []
        for field,value in [('message_type','execution_permit'),('schema_version','2.0.0'),('unexpected',True)]:
            wrong=copy.deepcopy(self.view); wrong[field]=value; bad_views.append(wrong)
        wrong=copy.deepcopy(self.view); wrong['conditions']['action_ids']=[True]; bad_views.append(wrong)
        wrong=copy.deepcopy(self.view); wrong['binding']['extra']='hidden'; bad_views.append(wrong)
        for value in bad_views:
            # Rehash and pin the malformed object too: a pin mismatch must not
            # stand in for the shape/type contract this case claims to test.
            value['projection_hash'] = digest({k:v for k,v in value.items() if k != 'projection_hash'})
            with self.assertRaises(ValueError): x.read_projection(wire(value), value)
        for value in (self.view, {**obj,'message_type':'execution_permit'}, {**obj,'key':'injected'}, {**obj,'text':True}):
            with self.assertRaises(ValueError): x.read_objection(wire(value), self.view, self.keys)
        with self.assertRaises(ValueError): x.read_projection(wire(obj), self.view)

    def test_06_verified_objection_stays_non_executable(self):
        obj=self.objection()
        before=wire((self.view,obj,self.raw))
        first=x.read_objection(wire(obj),self.view,self.keys)
        again=x.read_objection(wire(obj),self.view,self.keys)
        self.assertEqual(first,again)
        self.assertEqual(set(first), {'verdict','executable','objection'})
        self.assertEqual(first['verdict'],'attributed_objection')
        self.assertIs(first['executable'],False)
        self.assertNotIn('mac',first['objection'])
        self.assertEqual(wire((self.view,obj,self.raw)), before)
        first['objection']['binding']['declaration_id']='edited-result'
        self.assertEqual(wire((self.view,obj,self.raw)), before)

    def test_07_profile_binding_is_checked(self):
        for field in ('profile_id','profile_version','profile_hash'):
            wrong=copy.deepcopy(self.d)
            wrong['profile_binding'][field]='0'*64 if field.endswith('hash') else ('9.0.0' if field.endswith('version') else 'other')
            with self.subTest(field=field),self.assertRaises(ValueError): x.export_projection(wrong,self.p)

    def test_08_parser_limits_have_named_failures(self):
        valid=wire(self.view)
        duplicate=valid[:-1]+b',"message_type":"declaration_projection"}'
        cases=[(duplicate,'JSON_DUPLICATE_KEY'),
               (b'{"x":NaN}','JSON_NONFINITE'),
               (b'\xff','JSON_UTF8'),
               (b'['*17+b'"leaf"'+b']'*17,'JSON_DEPTH'),
               (valid+b' '*(65537-len(valid)),'JSON_BYTES'),
               (b'{"x":"\\ud800"}','JSON_STRING'),
               (b'{"x":'+b'1'*5000+b'}','JSON_TYPE'),
               (b'{"x":1.5}','JSON_TYPE')]
        for raw,code in cases:
            with self.subTest(code=code), self.assertRaisesRegex(ValueError,'^'+code+'$'):
                x.read_projection(raw,self.view)
        # Exact byte ceiling accepts legal JSON whitespace; this is not a length
        # imported from the implementation whose regression we want to detect.
        self.assertEqual(x.read_projection(valid+b' '*(65536-len(valid)),self.view),self.view)


class ContractCases(unittest.TestCase):
    """Every refusal of the exchange by its own code, and the values at both sides of each limit."""

    def setUp(self):
        raw = json.loads((ROOT/'profiles/document-release/reference-connection.json').read_text(encoding='utf-8'))
        self.declaration, self.profile = raw['declaration'], raw['profile']
        self.view = x.export_projection(self.declaration, self.profile)
        self.keys = {'reader-a': b'A' * 32}

    def refused(self, code):
        return self.assertRaisesRegex(ValueError, '^' + code + '$')

    @staticmethod
    def rehashed(view):
        view['projection_hash'] = digest({k: v for k, v in view.items() if k != 'projection_hash'})
        return view

    def pinned(self, path, value):
        """The view with one value replaced and its own hash recomputed, so that only the value can refuse it."""
        view = copy.deepcopy(self.view)
        target = view
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        return self.rehashed(view)

    def signed(self, **changed):
        body = {'message_type': 'projection_objection', 'schema_version': '1.0.0', 'binding': self.view['binding'],
                'projection_hash': self.view['projection_hash'], 'author_id': 'reader-a', 'objection_id': 'objection-1',
                'code': 'SCOPE_QUESTION', 'text': 'Please review.', **changed}
        mac = hmac.new(self.keys['reader-a'], b'NC25OL-PROJECTION-OBJECTION-v1\x00' + wire(body), hashlib.sha256)
        return {**body, 'mac': mac.hexdigest().upper()}

    def test_projection_values_are_refused_by_their_own_code(self):
        action = self.view['conditions']['action_ids'][0]
        many = ['id-%d' % n for n in range(65)]
        cases = [(('message_type',), 'execution_permit', 'PROJECTION_KIND'),
                 (('schema_version',), '1.0.1', 'PROJECTION_KIND'),
                 (('semantics',), 'full_authorisation', 'PROJECTION_KIND'),
                 (('unexpected',), 'x', 'PROJECTION_FIELDS'),
                 (('binding',), 'text', 'BINDING_FIELDS'),
                 (('binding', 'extra'), 'x', 'BINDING_FIELDS'),
                 (('binding', 'declaration_id'), 'bad id', 'IDENTIFIER'),
                 (('binding', 'declaration_id'), 'i' * 129, 'IDENTIFIER'),
                 (('binding', 'declaration_id'), None, 'IDENTIFIER'),
                 (('binding', 'profile_id'), '-leading', 'IDENTIFIER'),
                 (('binding', 'declaration_version'), '1.2', 'VERSION'),
                 (('binding', 'declaration_version'), None, 'VERSION'),
                 (('binding', 'profile_version'), '01.2.3', 'VERSION'),
                 (('binding', 'profile_version'), '1' * 29 + '.0.0', 'VERSION'),
                 (('binding', 'declaration_hash'), 'a' * 64, 'DIGEST'),
                 (('binding', 'profile_hash'), None, 'DIGEST'),
                 (('conditions',), ['action_ids'], 'CONDITION_FIELDS'),
                 (('conditions', 'extra'), 'x', 'CONDITION_FIELDS'),
                 (('conditions', 'action_ids'), {action: True}, 'IDENTIFIER_LIST'),
                 (('conditions', 'action_ids'), [], 'IDENTIFIER_LIST'),
                 (('conditions', 'effect_class_ids'), many, 'IDENTIFIER_LIST'),
                 (('conditions', 'effect_class_ids'), ['A', 'A'], 'IDENTIFIER_LIST_DUPLICATE'),
                 (('conditions', 'target_system_ids'), ['bad id'], 'IDENTIFIER'),
                 (('conditions', 'action_target_bindings', 'OTHER_ACTION'), ['t'], 'ACTION_TARGET_FIELDS'),
                 (('conditions', 'action_target_bindings', action), ['unlisted-target'], 'ACTION_TARGET_UNKNOWN'),
                 (('conditions', 'effective_from'), '2026-07-27', 'TIMESTAMP'),
                 (('conditions', 'effective_from'), '2026-07-27T00:00Z', 'TIMESTAMP'),
                 (('conditions', 'effective_from'), '2026-02-30T00:00:00Z', 'TIMESTAMP'),
                 (('conditions', 'expires_at'), None, 'TIMESTAMP'),
                 (('conditions', 'expires_at'), self.view['conditions']['effective_from'], 'TIME_ORDER'),
                 # The subset has no numbers, and a number in a pinned view is refused like one on the wire.
                 (('conditions', 'expires_at'), 1, 'JSON_TYPE'),
                 (('binding', 'profile_id'), 1.5, 'JSON_TYPE')]
        for path, value, code in cases:
            view = self.pinned(path, value)
            with self.subTest(path=path, value=str(value)[:40]), self.refused(code):
                x.read_projection(wire(self.view), view)
        for path, value in [(('binding', 'declaration_id'), 'i' * 128),
                            (('binding', 'declaration_version'), '1' * 28 + '.0.0'),
                            (('conditions', 'effect_class_ids'), many[:64]),
                            (('conditions', 'effective_from'), '2026-07-27T00:00:00.123456Z')]:
            view = self.pinned(path, value)
            with self.subTest(accepted=path):
                self.assertEqual(x.read_projection(wire(view), view), view)

    def test_a_view_that_is_no_json_text_is_refused_by_name(self):
        for value, code in [({1: 'x', **self.view}, 'JSON_KEY'), ({'\ud800': 'x', **self.view}, 'JSON_STRING'),
                            ({**self.view, 'semantics': '\ud800'}, 'JSON_STRING'), ([], 'PROJECTION_FIELDS'),
                            (None, 'PROJECTION_FIELDS')]:
            with self.subTest(code=code), self.refused(code):
                x.read_projection(wire(self.view), value)
        for changed, code in [('0' * 64, 'PROJECTION_HASH'), ('a' * 64, 'DIGEST')]:
            with self.subTest(projection_hash=changed[0]), self.refused(code):
                x.read_projection(wire(self.view), {**self.view, 'projection_hash': changed})

    def test_a_pinned_view_holds_the_byte_limit_of_the_wire(self):
        ids = [f'{n:02}' + 'i' * 126 for n in range(64)]
        actions = ids[:6]
        view = copy.deepcopy(self.view)
        view['conditions'].update(action_ids=actions, effect_class_ids=['E'], target_system_ids=ids,
                                  action_target_bindings={action: list(ids) for action in actions})
        spare = 65536 - len(wire(self.rehashed(view)))
        # Further identifiers of 96 to 128 characters fill the view up to the literal published limit.
        count, rest = divmod(spare, 99)
        fill = [f'{n:02}' + 'e' * (94 + rest // count + (n < rest % count)) for n in range(count)]
        view['conditions']['effect_class_ids'] += fill
        self.assertEqual(len(wire(self.rehashed(view))), 65536)
        self.assertEqual(x.read_projection(wire(view), view), view)
        view['binding']['declaration_id'] += 'x'
        with self.refused('JSON_BYTES'):
            x.read_projection(wire(self.view), self.rehashed(view))

    def test_wire_bytes_are_bounded_text(self):
        cases = [('text', 'JSON_BYTES'), (bytearray(wire(self.view)), 'JSON_BYTES'), (b'', 'JSON_BYTES'),
                 (b'{"x":}', 'JSON_SYNTAX'),
                 # Closed, so that the answer is the same where the parser meets its own limit and where it
                 # reads the whole text. How deep it can read depends on the interpreter and on its stack.
                 (b'[' * 30000 + b']' * 30000, 'JSON_DEPTH'),
                 # A leaf at the sixteenth level is still read and only then refused as no projection.
                 (b'[' * 16 + b'"leaf"' + b']' * 16, 'PROJECTION_FIELDS')]
        for raw, code in cases:
            with self.subTest(code=code, size=len(raw)), self.refused(code):
                x.read_projection(raw, self.view)

    def test_export_names_what_is_wrong_with_the_source(self):
        action = self.declaration['instance_scope']['action_ids'][0]
        def changed(path, value):
            declaration = copy.deepcopy(self.declaration)
            target = declaration
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            return declaration
        incomplete = copy.deepcopy(self.declaration)
        del incomplete['effective_from']
        cases = [([self.declaration], self.profile, 'SOURCE_OBJECT'),
                 (self.declaration, [self.profile], 'SOURCE_OBJECT'),
                 (incomplete, self.profile, 'SOURCE_INVALID'),
                 (changed(('private_note',), float('nan')), self.profile, 'SOURCE_INVALID'),
                 (changed(('profile_binding',), []), self.profile, 'SOURCE_PROFILE_BINDING'),
                 (changed(('profile_binding', 'extra'), 'x'), self.profile, 'SOURCE_PROFILE_BINDING'),
                 (changed(('instance_scope',), ['action_ids']), self.profile, 'SOURCE_SCOPE'),
                 # An action the scope does not list is refused, not silently left out of the view.
                 (changed(('instance_scope', 'action_target_bindings', 'OTHER'), ['t']), self.profile,
                  'ACTION_TARGET_FIELDS'),
                 (changed(('instance_scope', 'action_target_bindings', action), ['unlisted']), self.profile,
                  'ACTION_TARGET_UNKNOWN')]
        for field in ('profile_id', 'profile_version'):
            cases.append((changed(('profile_binding', field), '9.0.0'), self.profile, 'SOURCE_PROFILE_MISMATCH'))
        for declaration, profile, code in cases:
            with self.subTest(code=code), self.refused(code):
                x.export_projection(declaration, profile)

    def test_objection_values_are_refused_by_their_own_code(self):
        cases = [({'message_type': 'execution_request'}, 'OBJECTION_KIND'),
                 ({'schema_version': '1.0.1'}, 'OBJECTION_KIND'),
                 ({'extra': 'x'}, 'OBJECTION_FIELDS'), ({'binding': []}, 'BINDING_FIELDS'),
                 ({'projection_hash': 'a' * 64}, 'DIGEST'), ({'author_id': 'bad id'}, 'IDENTIFIER'),
                 ({'objection_id': None}, 'IDENTIFIER'), ({'code': ''}, 'IDENTIFIER'),
                 ({'text': ''}, 'OBJECTION_TEXT'), ({'text': 'x' * 4097}, 'OBJECTION_TEXT'),
                 ({'text': ['x']}, 'OBJECTION_TEXT')]
        for changed, code in cases:
            with self.subTest(changed=str(changed)[:40]), self.refused(code):
                x.read_objection(wire(self.signed(**changed)), self.view, self.keys)
        for mac in ('\u00e9' * 64, None):
            with self.subTest(mac=mac), self.refused('DIGEST'):
                x.read_objection(wire({**self.signed(), 'mac': mac}), self.view, self.keys)
        deep = b'[' * 17 + b'"leaf"' + b']' * 17
        with self.refused('JSON_DEPTH'):
            x.read_objection(wire(self.signed(text='TEXT')).replace(b'"TEXT"', deep), self.view, self.keys)
        longest = self.signed(text='\u20ac' * 4096)
        self.assertEqual(x.read_objection(wire(longest), self.view, self.keys)['objection']['text'], '\u20ac' * 4096)

    def test_only_a_configured_author_with_a_long_enough_key_is_heard(self):
        raw = wire(self.signed())
        for authors, code in [({}, 'OBJECTION_AUTHOR_UNKNOWN'), (['reader-a'], 'OBJECTION_AUTHOR_UNKNOWN'),
                              ({'reader-a': 'A' * 32}, 'AUTHOR_KEY'), ({'reader-a': b'A' * 31}, 'AUTHOR_KEY'),
                              ({'reader-a': b'B' * 32}, 'OBJECTION_MAC')]:
            with self.subTest(code=code), self.refused(code):
                x.read_objection(raw, self.view, authors)

    def test_an_objection_is_checked_before_it_is_signed(self):
        good = ('reader-a', 'objection-1', 'SCOPE_QUESTION', 'Please review.', self.keys['reader-a'])
        self.assertEqual(x.make_objection(self.view, *good), self.signed())
        for index, value, code in [(0, 'bad id', 'IDENTIFIER'), (1, None, 'IDENTIFIER'), (2, '', 'IDENTIFIER'),
                                   (3, '', 'OBJECTION_TEXT'), (3, 'x' * 4097, 'OBJECTION_TEXT'),
                                   (3, '\ud800', 'OBJECTION_TEXT'), (4, 'A' * 32, 'AUTHOR_KEY')]:
            with self.subTest(index=index, code=code), self.refused(code):
                x.make_objection(self.view, *good[:index], value, *good[index + 1:])
        with self.refused('PROJECTION_HASH'):
            x.make_objection({**self.view, 'projection_hash': '0' * 64}, *good)

    def test_the_sdk_folder_is_named_by_an_absolute_path_only(self):
        # The child has no Ledger on its import path, so it imports only what the variable names.
        code = 'import sys; sys.path[:0] = [sys.argv[1]]; import exchange; print("IMPORTED")'
        def child(sdk):
            environment = {k: v for k, v in os.environ.items() if k != 'PYTHONPATH'}
            environment.update(NC25_LEDGER_SDK=sdk, PYTHONDONTWRITEBYTECODE='1')
            return subprocess.run([sys.executable, '-B', '-c', code, str(Path(x.__file__).resolve().parent)],
                                  cwd=ROOT/'sdk', env=environment, capture_output=True, encoding='utf-8', timeout=30)
        absolute = child(str(ROOT/'sdk'/'python'))
        self.assertEqual((absolute.returncode, absolute.stdout), (0, 'IMPORTED\n'), absolute.stderr)
        relative = child('python')
        self.assertEqual(relative.returncode, 1)
        self.assertEqual(relative.stderr.splitlines()[-1], 'ValueError: SDK_PATH_MUST_BE_ABSOLUTE')


if __name__=='__main__': unittest.main(verbosity=2)
