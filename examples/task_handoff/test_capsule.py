"""Contract checks for the task handoff example using a fixed UTC clock."""
import copy
import hashlib
import json
import unittest
from datetime import datetime, timezone

if __package__:
    from . import capsule as C
else:
    import capsule as C

NOW = datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc)
HEAD = "a" * 64
OTHER = "b" * 64
OPEN = {"kind": "task_opening", "schema": 1, "task_id": "t1", "horizon": 12,
        "issued_at": "2026-12-05T09:00:00Z", "expires_at": "2026-12-06T09:00:00Z", "body": "Review a report"}
CTX = {"now": NOW, "head": HEAD, "task_id": "t1", "parent": None, "parent_record": OPEN, "parent_used": 0,
       "issuer": "root", "holder": "root", "registered": {}, "in_flight": False}


def capsule(**changes):
    """Build a valid first-level capsule with optional field replacements."""
    base = {"kind": "task_capsule", "schema": 1, "task_id": "t1", "revision": 1, "goal": "g",
            "bounds": {"horizon": 4, "issued_at": "2026-12-05T09:30:00Z", "expires_at": "2026-12-05T12:00:00Z"},
            "acceptance": [{"id": "a1", "kind": "battery_green", "spec": "s"}],
            "state_ref": {"head": HEAD}, "provenance": {"issuer": "root", "parent": None}}
    base.update(copy.deepcopy(changes))
    return base


def bounds(**changes):
    return dict({"horizon": 4, "issued_at": "2026-12-05T09:30:00Z", "expires_at": "2026-12-05T12:00:00Z"}, **changes)


def delegate(cap, **ctx):
    return C.delegation_reason(cap, **dict(CTX, **ctx))


def record(kind="result_record", **changes):
    return dict({"kind": kind, "schema": 1, "task_id": "t1", "capsule": HEAD, "body": "done"}, **changes)


def own_digest(obj):
    """Compute the expected digest apart from the capsule wrapper, with the same JSON options."""
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=False).encode("utf-8")).hexdigest()


def sized(target, filler):
    """Construct an exact encoded size with single- or double-byte text."""
    cap = capsule(acceptance=[{"id": "a%d" % i, "kind": "battery_green", "spec": "s"} for i in range(8)])
    slots = [(cap, "goal")] + [(item, "spec") for item in cap["acceptance"]] + [(item, "id") for item in cap["acceptance"]]
    width = len(filler.encode("utf-8"))
    for holder, key in slots:
        while True:
            room = target - size(cap)
            if room <= 0:
                return cap
            free = 600 - len(holder[key])
            if free <= 0:
                break
            count = min(room // width, free)
            holder[key] += filler * count if count else "x"
    raise AssertionError(f"Could not create a {target}-byte capsule")


def size(cap):
    return len(json.dumps(cap, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


class CapsuleContractTests(unittest.TestCase):
    def test_valid_records_pass_every_check(self):
        """Each valid document kind passes its applicable checks."""
        got = (C.opening_reason(OPEN), delegate(capsule()),
               C.record_reason(record("result_record"), "result_record", task_id="t1", top=HEAD),
               C.record_reason(record("escalation_record"), "escalation_record", task_id="t1", top=HEAD))
        self.assertEqual(got, (None, None, None, None))

    def test_digest_is_canonical_sha256_and_ignores_key_order(self):
        cap = capsule(goal="café")
        shuffled = dict(reversed(list(cap.items())))
        self.assertEqual(C.digest(cap), own_digest(cap))
        self.assertEqual(C.digest(shuffled), C.digest(cap))
        # A fixed vector: literal UTF-8 bytes for the accented letter, independent of any JSON encoder.
        fixed = b'{"goal":"caf\xc3\xa9"}'
        self.assertEqual(C.canonical({"goal": "café"}), fixed)
        self.assertEqual(C.digest({"goal": "café"}), hashlib.sha256(fixed).hexdigest())

    def test_extra_or_missing_field_is_shape(self):
        extra = dict(capsule(), note="x")
        missing = capsule()
        del missing["goal"]
        got = (C.capsule_shape(extra), C.capsule_shape(missing))
        self.assertEqual(got, ("CAPSULE_SHAPE", "CAPSULE_SHAPE"))

    def test_text_bound_is_600_utf16_units(self):
        """A supplementary character occupies two UTF-16 units."""
        got = (C.capsule_shape(capsule(goal="x" * 600)), C.capsule_shape(capsule(goal="x" * 601)),
               C.capsule_shape(capsule(goal="\U0001F600" * 301)))
        self.assertEqual(got, (None, "CAPSULE_SHAPE", "CAPSULE_SHAPE"))

    def test_non_printable_or_blank_text_is_shape(self):
        got = (C.capsule_shape(capsule(goal="g\x07")), C.capsule_shape(capsule(goal="   ")))
        self.assertEqual(got, ("CAPSULE_SHAPE", "CAPSULE_SHAPE"))

    def test_criterion_kind_outside_set_or_repeated_id_is_shape(self):
        odd = capsule(acceptance=[{"id": "a1", "kind": "vibes", "spec": "s"}])
        twice = capsule(acceptance=[{"id": "a1", "kind": "battery_green", "spec": "s"},
                                    {"id": "a1", "kind": "file_digest", "spec": "s"}])
        got = (C.capsule_shape(odd), C.capsule_shape(twice))
        self.assertEqual(got, ("CAPSULE_SHAPE", "CAPSULE_SHAPE"))

    def test_criteria_count_is_one_to_eight(self):
        nine = capsule(acceptance=[{"id": "a%d" % i, "kind": "battery_green", "spec": "s"} for i in range(9)])
        got = (C.capsule_shape(capsule(acceptance=[])), C.capsule_shape(nine))
        self.assertEqual(got, ("CAPSULE_SHAPE", "CAPSULE_SHAPE"))

    def test_head_must_be_hex64_and_time_must_end_in_z(self):
        got = (C.capsule_shape(capsule(state_ref={"head": "a" * 63})),
               C.capsule_shape(capsule(bounds=bounds(issued_at="2026-12-05T09:30:00"))))
        self.assertEqual(got, ("CAPSULE_SHAPE", "CAPSULE_SHAPE"))

    def test_window_start_must_precede_end(self):
        same = bounds(issued_at="2026-12-05T11:00:00Z", expires_at="2026-12-05T11:00:00Z")
        got = C.capsule_shape(capsule(bounds=same))
        self.assertEqual(got, "CAPSULE_SHAPE")

    def test_capsule_horizon_is_two_to_sixteen(self):
        got = tuple(C.capsule_shape(capsule(bounds=bounds(horizon=value))) for value in (1, 2, 16, 17))
        self.assertEqual(got, ("CAPSULE_SHAPE", None, None, "CAPSULE_SHAPE"))

    def test_task_id_is_lowercase_identifier_of_one_to_32(self):
        longest = "t" + "1" * 31
        got = (C.capsule_shape(capsule(task_id=longest)), C.capsule_shape(capsule(task_id=longest + "1")),
               C.capsule_shape(capsule(task_id="tT1")), C.capsule_shape(capsule(task_id="t 1")))
        self.assertEqual(got, (None, "CAPSULE_SHAPE", "CAPSULE_SHAPE", "CAPSULE_SHAPE"))

    def test_canonical_bytes_are_capped_at_6144(self):
        """Exercise the byte limit with both ASCII and multibyte text."""
        caps = [sized(6144, "x"), sized(6145, "x"), sized(6144, "é"), sized(6145, "é")]
        sizes = [size(cap) for cap in caps]
        got = [C.capsule_shape(cap) for cap in caps]
        self.assertEqual(sizes, [6144, 6145, 6144, 6145])
        self.assertEqual(got, [None, "CAPSULE_SHAPE", None, "CAPSULE_SHAPE"])

    def test_window_holds_start_inclusive_end_exclusive(self):
        """Delegation starts at issuance and stops at expiry."""
        late_start = capsule(bounds=bounds(issued_at="2026-12-05T10:00:01Z"))
        ends_now = capsule(bounds=bounds(expires_at="2026-12-05T10:00:00Z"))
        starts_now = capsule(bounds=bounds(issued_at="2026-12-05T10:00:00Z"))
        got = (delegate(late_start), delegate(ends_now), delegate(starts_now))
        self.assertEqual(got, ("CAPSULE_WINDOW", "CAPSULE_WINDOW", None))

    def test_stale_head_is_refused(self):
        got = delegate(capsule(state_ref={"head": OTHER}))
        self.assertEqual(got, "CAPSULE_STALE_HEAD")

    def test_provenance_comes_from_the_registry(self):
        """Check the task, parent, issuer and current holder against the registry."""
        got = (delegate(capsule(task_id="t2")), delegate(capsule(provenance={"issuer": "root", "parent": OTHER})),
               delegate(capsule(provenance={"issuer": "coordinator", "parent": None})), delegate(capsule(), holder="coordinator"))
        self.assertEqual(got, ("CAPSULE_PROVENANCE",) * 4)

    def test_child_window_and_horizon_narrow_within_parent(self):
        early = capsule(bounds=bounds(issued_at="2026-12-05T08:59:59Z"))
        late = capsule(bounds=bounds(expires_at="2026-12-06T09:00:01Z"))
        got = (delegate(early), delegate(late), delegate(capsule(bounds=bounds(horizon=12))),
               delegate(capsule(bounds=bounds(horizon=11))), delegate(capsule(bounds=bounds(horizon=7)), parent_used=5))
        self.assertEqual(got, ("CAPSULE_WIDENS", "CAPSULE_WIDENS", "CAPSULE_WIDENS", None, "CAPSULE_WIDENS"))

    def test_revision_rule_follows_registered_attempts(self):
        cap = capsule()
        same = C.digest(cap)
        got = (delegate(cap, registered={1: OTHER}), delegate(cap, registered={2: OTHER}),
               delegate(cap, registered={1: same}, in_flight=True), delegate(cap, registered={1: same}),
               delegate(capsule(revision=2), registered={1: OTHER}))
        self.assertEqual(got, ("CAPSULE_REVISION", "CAPSULE_REVISION", "CAPSULE_REVISION", None, None))

    def test_first_failing_check_wins_in_declared_order(self):
        """Each pair of faults must report the earlier refusal."""
        window_and_head = capsule(bounds=bounds(issued_at="2026-12-05T10:00:01Z"), state_ref={"head": OTHER})
        head_and_origin = capsule(state_ref={"head": OTHER}, task_id="t2")
        origin_and_wide = capsule(task_id="t2", bounds=bounds(horizon=12))
        wide_and_revision = capsule(bounds=bounds(horizon=12))
        got = (delegate(window_and_head), delegate(head_and_origin), delegate(origin_and_wide),
               delegate(wide_and_revision, registered={1: OTHER}))
        self.assertEqual(got, ("CAPSULE_WINDOW", "CAPSULE_STALE_HEAD", "CAPSULE_PROVENANCE", "CAPSULE_WIDENS"))

    def test_record_checks_kind_task_and_closed_capsule(self):
        got = (C.record_reason(record("escalation_record"), "result_record", task_id="t1", top=HEAD),
               C.record_reason(record(task_id="t2"), "result_record", task_id="t1", top=HEAD),
               C.record_reason(record(), "result_record", task_id="t1", top=OTHER),
               C.record_reason(record(), "result_record", task_id="t1", top=None))
        self.assertEqual(got, ("RECORD_SHAPE", "RECORD_CAPSULE", "RECORD_CAPSULE", "RECORD_CAPSULE"))

    def test_opening_checks_id_horizon_and_window(self):
        got = (C.opening_reason(dict(OPEN, task_id="T1")), C.opening_reason(dict(OPEN, horizon=2)),
               C.opening_reason(dict(OPEN, horizon=65)),
               C.opening_reason(dict(OPEN, issued_at="2026-12-06T09:00:00Z", expires_at="2026-12-05T09:00:00Z")))
        self.assertEqual(got, ("TASK_ID", "TASK_SHAPE", "TASK_SHAPE", "TASK_SHAPE"))

    def test_an_opening_with_one_wrong_field_is_refused(self):
        for change in ({"note": "x"}, {"kind": "task_capsule"}, {"schema": 2}, {"schema": True}, {"schema": "1"},
                       {"horizon": 12.0}, {"horizon": "12"}, {"issued_at": 7}, {"expires_at": 7},
                       {"expires_at": "2026-02-30T09:00:00Z"}, {"body": ""}, {"body": 7}):
            with self.subTest(change=change):
                self.assertEqual(C.opening_reason(dict(OPEN, **change)), "TASK_SHAPE")

    def test_a_capsule_with_one_wrong_field_is_refused(self):
        item, origin = capsule()["acceptance"][0], {"issuer": "root", "parent": None}
        for change in (
            {"kind": "task_opening"}, {"schema": 2}, {"schema": True}, {"revision": 1.0}, {"goal": 7},
            {"bounds": sorted(C.BOUNDS_FIELDS)}, {"bounds": bounds(note="x")}, {"bounds": bounds(expires_at=None)},
            {"acceptance": 7}, {"acceptance": (item,)}, {"acceptance": [sorted(C.CRITERION_FIELDS)]},
            {"acceptance": [dict(item, note="x")]}, {"acceptance": [dict(item, id="")]},
            {"acceptance": [dict(item, spec="")]},
            {"state_ref": ["head"]}, {"state_ref": {"head": HEAD, "note": "x"}}, {"state_ref": {"head": 7}},
            {"provenance": ["issuer", "parent"]}, {"provenance": dict(origin, note="x")},
            {"provenance": dict(origin, issuer="stranger")}, {"provenance": dict(origin, parent="a" * 63)},
            {"provenance": dict(origin, parent=7)},
        ):
            with self.subTest(change=change):
                self.assertEqual(C.capsule_shape(capsule(**change)), "CAPSULE_SHAPE")
        self.assertIsNone(C.capsule_shape(capsule(provenance=dict(origin, parent=OTHER))))

    def test_a_record_with_one_wrong_field_is_refused(self):
        self.assertEqual(C.record_shape(sorted(C.RECORD_FIELDS), "result_record"), "RECORD_SHAPE")
        for change in ({"note": "x"}, {"schema": 2}, {"schema": True}, {"task_id": "T1"}, {"task_id": 7},
                       {"capsule": "a" * 63}, {"capsule": 7}, {"body": " "}, {"body": 7}):
            with self.subTest(change=change):
                self.assertEqual(C.record_shape(record(**change), "result_record"), "RECORD_SHAPE")

    def test_the_names_of_the_fields_alone_are_no_document(self):
        self.assertEqual((C.opening_reason(sorted(OPEN)), C.capsule_shape(sorted(capsule()))), ("TASK_ID", "CAPSULE_SHAPE"))

    def test_ids_hashes_and_times_match_the_whole_string(self):
        """Reject trailing newlines and fractional capsule timestamps."""
        got = (C.capsule_shape(capsule(task_id="t1\n")), C.capsule_shape(capsule(state_ref={"head": HEAD + "\n"})),
               C.capsule_shape(capsule(bounds=bounds(issued_at="2026-12-05T09:30:00Z\n"))),
               C.opening_reason(dict(OPEN, task_id="t1\n")),
               C.capsule_shape(capsule(bounds=bounds(issued_at="2026-12-05T09:30:00.5Z"))))
        self.assertEqual(got, ("CAPSULE_SHAPE",) * 3 + ("TASK_ID", "CAPSULE_SHAPE"))

    def test_revision_is_one_to_2_31(self):
        """The largest supported revision is inclusive."""
        got = (C.capsule_shape(capsule(revision=2 ** 31)), C.capsule_shape(capsule(revision=2 ** 31 + 1)),
               C.capsule_shape(capsule(revision=0)))
        self.assertEqual(got, (None, "CAPSULE_SHAPE", "CAPSULE_SHAPE"))
        # With no revision registered yet, the first one is above zero.
        self.assertEqual((C.revision_reason({}, 0, HEAD, False), C.revision_reason({}, 1, HEAD, False)),
                         ("CAPSULE_REVISION", None))


if __name__ == "__main__":
    unittest.main()
