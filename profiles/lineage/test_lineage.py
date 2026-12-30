"""Hold each check of the journal to a case that this check refuses.

Run it from this directory with `python -B test_lineage.py`. Several cases change stored rows behind the
journal's back, since the journal holds the rows of its store to one another.
"""

from base64 import b64encode
from contextlib import closing, contextmanager, suppress
from functools import partial
import json
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lineage import MAX_DEPTH, MAX_NESTING, Lineage, Rejected, _kept, canonical, fingerprint, sha256


OWNER, WORKER, BODY = "owner", "worker", b"the result"
NATIVE = "lineage.ledger.v1"
# The digests of the definitions that a store made by 01.13.03 holds. It keeps them when a later version opens it.
KEPT_LAYOUT = {
    "step": "875f9aa20e90a55dfc0e8ac09f3e7c373036bca914a49c7cc560fadc49210fb2",
    "attempt": "5068cc0bcbf327fd376b7d207b22e4e306455a095b3689a9da438d3435d8868d",
    "attempt_grants": "c3deb41f5c25f3c87bd4c3c3e288b8b26a1c94336a99ee2f2108eda2ce85ebee",
    "activation": "87dfe0b14965dd84a7595b07b0ded28bba8365298d436bd3d23c8a4c57d6db64",
    "artifact": "c698ba5fea72bd5115da0a500dfef796daab1695efb07f8458b88a88239acd40",
    "acceptance": "9350a625e3f840e2751cb644992234f79e0a90095d2c4b6ec1085095346245a4",
    "return_proof": "4895d676df1879cf0e937ea0ae7c38852d890e18adc75a9d28142ad162e79b62",
    "criterion_verdict": "b83da4abf412a19316264548e7abdd735704b74657f5685eefb2220f38769ddd",
    "event": "3ff9fd1505020311e2e68bb370912b709f9578d6e7a39000844fdcecd9a17de8",
    "withdrawn_activation": "b127eedfcc48166340fb0a8286c825ea4a82aae58c60c37edc7a1a30b93858c3",
    "withdrawn_stays_inactive": "0702605d3b25164c1197e08f5d2cea338f8a1e8ad8c08f497a2b55d5b476a416",
    "events_by_step": "daac2895afcb1332420bd1d24ae9881e936a28bafc2630da345f1fa7ab96ab02",
}


def delivered(binding):
    digest = fingerprint(binding)
    return ({"id": "courier-" + digest, "status": "STORED", "binding_sha256": digest, "attempt_id": "courier-1"},
            {"id": "ledger-" + digest, "status": "COMMITTED", "binding_sha256": digest,
             "transport_id": "courier-" + digest})


def natively(binding):
    transport, ledger = delivered(binding)
    return transport, {**ledger, "profile": NATIVE}


def ready(binding):
    choice = binding["activation"]
    return {"id": "runner-1", "status": "READY", "binding_sha256": fingerprint(binding), "actor": binding["actor"],
            "model": choice["model"], "model_version": choice["model_version"]}


def sealed(grant, **changed):
    """The grant with these fields, under the id they give it."""
    fields = {key: value for key, value in {**grant, **changed}.items() if key != "id"}
    return {**fields, "id": fingerprint(fields)}


class JournalTests(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="lineage-test-")
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "lineage.sqlite"

    def journal(self, **options):
        journal = Lineage(self.path, **options)
        self.addCleanup(journal.db.close)
        return journal

    def fresh(self, **options):
        """A journal of its own for one case of a table."""
        self.doCleanups()
        self.setUp()
        return self.journal(**options)

    def refused(self, code, call, *args, **options):
        with self.assertRaises(Rejected) as raised:
            call(*args, **options)
        self.assertEqual(str(raised.exception), code)
        return raised.exception

    def tamper(self, statement, *values):
        with closing(sqlite3.connect(self.path)) as store, store:
            self.assertGreater(store.execute(statement, values).rowcount, 0, "the case changed nothing")

    def assigned(self, journal, children=("B",), expected=BODY, **options):
        root = journal.root(OWNER, "assemble", b"all", children, 2)
        return root, journal.delegate(root, OWNER, children[0], WORKER, "produce", expected, **options)

    def attempted(self, journal, prove=delivered, **options):
        root, step = self.assigned(journal, **options)
        return root, step, journal.dispatch(step, OWNER, prove)

    def enabled(self, journal, step, issuer, **choice):
        attempt = journal.select_activation(step, issuer, **choice)
        journal.deliver_activation(attempt, delivered)
        journal.confirm_readiness(attempt, ready)
        journal.enable_activation(attempt)
        return attempt

    # ---- the store --------------------------------------------------------------
    def test_a_task_has_a_plain_name(self):
        for name in (7, None, "", "a/b", "a b", "\u0430"):
            with self.subTest(name=name):
                self.refused("TASK_ID_INVALID", Lineage, self.path, task_id=name)

    def test_a_store_that_cannot_be_used_is_refused_by_name(self):
        self.refused("STORE_UNAVAILABLE", Lineage, self.path.parent / "absent" / "lineage.sqlite")
        self.path.write_bytes(b"not a database, and long enough to be read as the header of one" * 40)
        self.refused("STORE_UNAVAILABLE", Lineage, self.path)
        self.path.unlink()
        with patch.object(Lineage, "_legacy_attempt_table", side_effect=KeyError("not a fault of the store")):
            with self.assertRaises(KeyError):
                Lineage(self.path)

    def test_a_store_is_closed_when_it_was_refused_and_when_its_block_ends(self):
        real, opened = sqlite3.connect, []

        def connect(*arguments, **options):
            opened.append(real(*arguments, **options))
            return opened[-1]

        self.path.write_bytes(b"not a database, and long enough to be read as the header of one" * 40)
        with patch("lineage.sqlite3.connect", side_effect=connect):
            self.refused("STORE_UNAVAILABLE", Lineage, self.path)
        self.path.unlink()
        with Lineage(self.path) as journal:
            root, _step = self.assigned(journal)
        self.refused("STORE_UNAVAILABLE", journal.branch, root)
        for connection in (*opened, journal.db):
            with self.assertRaisesRegex(sqlite3.ProgrammingError, "closed"):
                connection.execute("SELECT 1")

    def test_every_call_names_a_store_that_was_damaged_or_closed_meanwhile(self):
        for way in ("damaged", "closed"):
            with self.subTest(way=way):
                self.every_call_names_its_store(way)

    def every_call_names_its_store(self, way):
        journal = self.fresh()
        root, step, attempt = self.attempted(journal)
        artifact = journal.save_result(attempt, WORKER, BODY)
        binding, row = journal.attempt_binding(attempt), journal._latest_attempt(step)
        if way == "closed":
            journal.db.close()
        else:
            self.path.write_bytes(b"not a database, and long enough to be read as the header of one" * 40)
        calls = {
            "root": (OWNER, "act", b"", (), 0), "delegate": (root, OWNER, "B", WORKER, "produce", BODY),
            "dispatch_grants": (attempt,), "transport_authority": (binding, "TASK_DELEGATE"),
            "dispatch": (step, OWNER, delivered), "select_activation": (step, OWNER),
            "withdraw_activation": (attempt, OWNER), "abandon_attempt": (attempt, OWNER),
            "deliver_activation": (attempt, delivered), "readiness_binding": (attempt,),
            "confirm_readiness": (attempt, ready), "enable_activation": (attempt,), "activation": (attempt,),
            "attempt_binding": (attempt,), "recover_return": (attempt,), "save_result": (attempt, WORKER, BODY),
            "accept": (attempt, OWNER), "branch": (step,), "follow": (["B"],), "trace_result": (artifact,),
        }
        public = {name for name, value in vars(Lineage).items() if callable(value) and not name.startswith("_")}
        self.assertEqual({*calls, "retry", "bind_return_reader"}, public)
        for name, arguments in calls.items():
            with self.subTest(call=name):
                self.refused("STORE_UNAVAILABLE", getattr(journal, name), *arguments)
        self.refused("STORE_UNAVAILABLE", journal.retry, step, OWNER, delivered, after_attempt=attempt)
        # The delivery is read once more after the transaction that reserved it, and a readiness call reads twice.
        self.refused("STORE_UNAVAILABLE", journal._confirm_dispatch, row, delivered, False)
        with patch.object(journal, "readiness_binding", return_value=binding):
            self.refused("STORE_UNAVAILABLE", journal.confirm_readiness, attempt, ready)

    def test_a_busy_store_is_refused_by_name_after_the_wait(self):
        real, waits = sqlite3.connect, []

        def connect(path, **options):
            waits.append(options.get("timeout"))
            return real(path, **{**options, "timeout": 0})

        with patch("lineage.sqlite3.connect", side_effect=connect):
            journal = self.journal()
            with closing(real(self.path, isolation_level=None)) as other:
                other.execute("BEGIN EXCLUSIVE")
                self.refused("STORE_UNAVAILABLE", journal.root, OWNER, "act", b"", (), 0)
                self.refused("STORE_UNAVAILABLE", Lineage, self.path)
                other.execute("ROLLBACK")
                _root, step = self.assigned(journal)

                def then_locked(binding):
                    other.execute("BEGIN IMMEDIATE")
                    return delivered(binding)

                # The delivery is made and its record is not, so the caller learns that the outcome is open.
                self.refused("DISPATCH_OUTCOME_UNKNOWN", journal.dispatch, step, OWNER, then_locked)
                other.execute("ROLLBACK")
            then_locked.reconcile = delivered
            self.assertEqual(journal.dispatch(step, OWNER, then_locked), journal.branch(step)["active_attempt"]["id"])
        self.assertEqual(set(waits), {30})

    def test_a_store_of_the_first_layout_is_rebuilt_once_or_left_alone(self):
        journal = self.journal()
        _root, step, attempt = self.attempted(journal)
        artifact = journal.save_result(attempt, WORKER, b"wrong")
        self.refused("RESULT_CRITERION_MISMATCH", journal.accept, attempt, OWNER, artifact)
        with closing(sqlite3.connect(self.path)) as store:
            store.executescript("""
                CREATE TABLE attempt_v0 (id TEXT PRIMARY KEY, step TEXT NOT NULL UNIQUE REFERENCES step(id),
                    binding TEXT NOT NULL, transport TEXT NOT NULL, ledger TEXT NOT NULL);
                INSERT INTO attempt_v0 SELECT id, step, binding, transport, ledger FROM attempt;
                DROP TABLE attempt; ALTER TABLE attempt_v0 RENAME TO attempt;
                DELETE FROM attempt_grants;
            """)
        old = self.path.read_bytes()
        for label, changes in (
            ("an attempt of no step", ("DELETE FROM criterion_verdict", "DELETE FROM artifact", "UPDATE attempt SET step = 'gone'")),
            ("a result of no attempt", ("UPDATE artifact SET attempt = 'gone'",)),
        ):
            with self.subTest(damaged=label):
                self.path.write_bytes(old)
                for change in changes:
                    self.tamper(change)
                damaged = self.path.read_bytes()
                self.refused("ATTEMPT_MIGRATION_FOREIGN_KEY", Lineage, self.path)
                self.assertEqual(self.path.read_bytes(), damaged)
        self.path.write_bytes(old)
        # Another process rebuilds the table between this one's look and its write, and goes on working.
        look, rivals = Lineage._legacy_attempt_table, []

        def rival_first(journal):
            legacy = look(journal)
            if legacy and not rivals:
                rivals.append(self.path)
                with patch.object(Lineage, "_legacy_attempt_table", look), Lineage(self.path) as rival:
                    rival.retry(step, OWNER, delivered, after_attempt=attempt, actor="x")
            return legacy

        with patch.object(Lineage, "_legacy_attempt_table", rival_first):
            again = self.journal()
        self.assertEqual(len(rivals), 1)
        self.assertEqual(again.trace_result(artifact)["manifest"]["binding"]["attempt_id"], attempt)
        active = again.branch(step)["active_attempt"]
        self.assertEqual((active["ordinal"], active["actor"]), (2, "x"))
        self.keeps_references(again)

    def keeps_references(self, journal):
        """The store takes no row that names a row it does not hold."""
        for statement in ("INSERT INTO event(step, kind, ref) VALUES ('gone', 'assigned', 'x')",
                          "INSERT INTO activation(attempt) VALUES ('gone')"):
            with self.subTest(statement=statement), self.assertRaises(sqlite3.IntegrityError), journal.db:
                journal.db.execute(statement)

    def test_a_store_takes_no_row_about_a_step_or_an_attempt_it_does_not_hold(self):
        self.keeps_references(self.journal())

    def test_what_a_store_can_keep_reads_back_as_the_same_form(self):
        def nested(levels, around=lambda value: [value]):
            value = 1
            for _ in range(levels):
                value = around(value)
            return value

        class Changing(dict):
            def items(self):
                raise RuntimeError("dictionary changed size during iteration")

        circle = []
        circle.append(circle)
        for label, value in {"an object": object(), "bytes": {"body": b""}, "keys of two kinds": {1: 1, "a": 1},
                             "text without a UTF-8 form": "\ud800", "a circle": circle, "too deep": nested(1_000_000),
                             "keys in the order of numbers": {2: "a", 10: "b"}, "no number": {"at": float("nan")},
                             "no end": [float("inf")], "a mapping that changes": Changing(a=1)}.items():
            with self.subTest(value=label):
                self.assertIsNone(_kept(value))
        for value in (None, {}, {"a": ["\u0430", 1, None, 0.5]}, ({"a": 1}, {"b": 2}), {1: "a", 2: "b"}):
            with self.subTest(value=value):
                self.assertEqual(canonical(_kept(value)), canonical([value]))
        # The limit is the journal's own, so a process with a large stack keeps nothing that another one cannot read.
        self.assertEqual(MAX_NESTING, 64)
        for label, around in {"lists": lambda value: [value], "objects": lambda value: {"a": value},
                              "one place of many": lambda value: [1, value, "a"]}.items():
            with self.subTest(nested=label):
                self.assertEqual(_kept(nested(64, around)), [nested(64, around)])
                self.assertIsNone(_kept(nested(65, around)))

    def test_a_store_of_the_release_before_has_the_layout_of_a_new_one(self):
        layout = {name: sha256(sql.encode("utf-8")) for name, sql in self.journal().db.execute(
            "SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL")}
        for name, digest in KEPT_LAYOUT.items():
            with self.subTest(name=name):
                self.assertEqual(layout.pop(name), digest, "an older store keeps the older definition unless it is rebuilt")
        self.assertEqual(list(layout), ["abandoned_attempt"], "what is new since 01.13.03, and made when a store is opened")
        old = self.fresh()
        _root, step, attempt = self.attempted(old)
        with old.db:
            old.db.execute("DROP INDEX abandoned_attempt")
        again = self.journal()
        again.abandon_attempt(attempt, OWNER)
        self.assertTrue(again.branch(step)["active_attempt"]["abandoned"])
        with self.assertRaises(sqlite3.IntegrityError), again.db:
            again._event(step, "attempt_abandoned", attempt)

    def test_a_deep_return_that_the_release_before_stored_is_still_read(self):
        deep = 1
        for _ in range(MAX_NESTING + 1):
            deep = [deep]
        journal = self.journal()
        _root, _step, attempt = self.attempted(journal, prove=natively)
        journal.bind_return_reader(lambda binding: {
            "profile": NATIVE, "body_sha256": sha256(BODY), "binding_sha256": fingerprint(binding),
            "dispatch_transition_id": "ledger-" + fingerprint(binding),
            "detail": {"payload": {"body_b64": b64encode(BODY).decode()}, "deep": deep}})
        self.refused("RETURN_PROOF_MISMATCH", journal.recover_return, attempt)
        with patch("lineage.MAX_NESTING", MAX_DEPTH):  # 01.13.03 had no limit
            artifact = journal.recover_return(attempt)["artifact_id"]
        self.assertEqual(journal.recover_return(attempt)["artifact_id"], artifact)
        self.assertEqual(journal.trace_result(artifact)["manifest"]["binding"]["attempt_id"], attempt)
        self.assertEqual(journal.accept(attempt, OWNER, artifact)["status"], "ACCEPTED")

    def test_a_damaged_row_is_refused_by_name(self):
        journal = self.journal()
        root, step, top = self.branch_of_two(journal)
        first = journal.dispatch(step, OWNER, natively)
        binding = journal.attempt_binding(first)
        proof = {"profile": NATIVE, "body_sha256": sha256(BODY + b"!"), "binding_sha256": fingerprint(binding),
                 "dispatch_transition_id": "ledger-" + fingerprint(binding)}
        journal.bind_return_reader(lambda _binding: proof)
        artifact = journal.save_result(first, WORKER, BODY + b"!", return_proof=proof)
        self.refused("RESULT_CRITERION_MISMATCH", journal.accept, first, OWNER, artifact)
        choice = journal.select_activation(step, OWNER, actor="x", after_attempt=first)
        journal.deliver_activation(choice, delivered)
        journal.confirm_readiness(choice, ready)
        chosen = journal.activation(choice)["binding"]
        calls = {
            "branch": (step,), "follow": (["B"],), "trace_result": (artifact,), "attempt_binding": (first,),
            "activation": (choice,), "readiness_binding": (choice,), "dispatch_grants": (first,),
            "transport_authority": (binding, "RESULT_RETURN"), "recover_return": (first,),
            "confirm_readiness": (choice, ready), "accept": (first, OWNER, artifact),
            "save_result": (first, WORKER, BODY + b"!"), "delegate": (root, OWNER, "C", WORKER, "produce", BODY),
            "dispatch": (step, OWNER, natively), "deliver_activation": (choice, delivered),
            "abandon_attempt": (first, OWNER), "withdraw_activation": (top, OWNER), "enable_activation": (choice,),
            "select_activation": (root, OWNER),
        }
        clean = self.path.read_bytes()
        texts = [("step", '"grant"'), ("attempt", '"grant"'), ("attempt", "binding"), ("attempt", "transport"),
                 ("attempt", "ledger"), ("attempt_grants", "snapshots"), ("activation", "readiness"),
                 ("artifact", "manifest"), ("return_proof", "proof"), ("criterion_verdict", "criterion")]
        for table, column in texts:
            for damage in ("{", "7", "null", "[]", '{"id": "x"}', '{"a": "\\ud800"}', b"\xff", "[" * 100_000 + "]" * 100_000):
                with self.subTest(table=table, column=column, damage=damage[:12]):
                    self.path.write_bytes(clean)
                    self.tamper(f"UPDATE {table} SET {column} = ? WHERE {column} IS NOT NULL", damage)
                    named = set()
                    with Lineage(self.path) as damaged:
                        damaged.bind_return_reader(lambda _binding: proof)
                        for name, arguments in calls.items():
                            try:
                                getattr(damaged, name)(*arguments)
                            except Rejected as refusal:
                                named.add(str(refusal))
                        try:
                            damaged.transport_authority(chosen, "TASK_DELEGATE")
                            damaged.retry(step, OWNER, natively, after_attempt=first)
                        except Rejected as refusal:
                            named.add(str(refusal))
                    self.assertTrue(named & {
                        "GRANT_SNAPSHOT_MISMATCH", "ATTEMPT_BINDING_MISMATCH", "TRANSPORT_UNVERIFIED",
                        "LEDGER_TRANSITION_UNVERIFIED", "READINESS_BINDING_MISMATCH", "RESULT_BINDING_MISMATCH",
                        "RETURN_PROOF_MISMATCH", "CRITERION_VERDICT_MISMATCH"}, "no call has noticed the damage")

    def test_a_value_of_another_type_is_refused_by_name(self):
        """Every column of every table holds a text, bytes, a number or nothing in turn, wherever the store lets it."""
        ran, raw = [], []
        for finished in (False, True):
            journal = self.fresh()
            root, step, top = self.branch_of_two(journal)
            first = journal.dispatch(step, OWNER, natively)
            binding = journal.attempt_binding(first)
            body = BODY if finished else BODY + b"!"
            proof = {"profile": NATIVE, "body_sha256": sha256(body), "binding_sha256": fingerprint(binding),
                     "dispatch_transition_id": "ledger-" + fingerprint(binding)}
            journal.bind_return_reader(lambda _binding: proof)
            artifact = journal.save_result(first, WORKER, body, return_proof=proof)
            calls = {"branch": (step,), "follow": (["B"],), "trace_result": (artifact,), "attempt_binding": (first,), "activation": (top,),
                     "readiness_binding": (top,), "dispatch_grants": (first,), "transport_authority": (binding, "RESULT_RETURN"),
                     "recover_return": (first,), "accept": (first, OWNER), "save_result": (first, WORKER, body), "dispatch": (step, OWNER, natively),
                     "delegate": (root, OWNER, "C", WORKER, "produce", BODY), "abandon_attempt": (first, OWNER)}
            if finished:
                journal.accept(first, OWNER)
                whole = journal.save_result(top, OWNER, b"all")
                calls |= {"accept_whole": (top, OWNER, whole)}
            else:
                self.refused("RESULT_CRITERION_MISMATCH", journal.accept, first, OWNER)
                choice = journal.select_activation(step, OWNER, actor="x", after_attempt=first)
                journal.deliver_activation(choice, delivered)
                journal.confirm_readiness(choice, ready)
                calls |= {"confirm_readiness": (choice, ready), "deliver_activation": (choice, delivered), "enable_activation": (choice,),
                          "select_activation": (root, OWNER), "withdraw_activation": (choice, OWNER)}
            clean = self.path.read_bytes()
            columns = [(table["name"], column["name"])
                       for table in journal.db.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
                       for column in journal.db.execute(f"PRAGMA table_info({table['name']})").fetchall()]
            for table, column in columns:
                for damage in ("text", b"bytes", 7, 1.5, None):
                    self.path.write_bytes(clean)
                    with closing(sqlite3.connect(self.path)) as store:
                        try:
                            with store:
                                store.execute(f'UPDATE {table} SET "{column}" = ? WHERE rowid = (SELECT max(rowid) FROM {table})', (damage,))
                        except sqlite3.IntegrityError:
                            continue  # the store itself does not take this value
                    ran.append((table, column))
                    with Lineage(self.path) as damaged:
                        damaged.bind_return_reader(lambda _binding: proof)
                        for name, arguments in calls.items():
                            try:
                                getattr(damaged, name.removesuffix("_whole"))(*arguments)
                            except Rejected:
                                pass
                            except Exception as error:  # noqa: BLE001  whatever comes out is the finding
                                raw.append((table, column, damage, name, repr(error)[:90]))
        self.assertEqual(sorted({(t, c, type(d).__name__, n, e) for t, c, d, n, e in raw}), [])
        self.assertGreater(len(set(ran)), 25, "the sweep reached fewer columns than the store has")

    def test_a_step_is_read_only_in_its_task_and_under_its_parent(self):
        journal = self.journal()
        root, step = self.assigned(journal)
        for name in (7, None, "other", "roots/B", "rootB", "root/\ud800"):
            with self.subTest(step=name):
                self.refused("STEP_OUTSIDE_TASK", journal.branch, name)
        self.refused("STEP_UNKNOWN", journal.branch, "root/A")
        for parent in (step, None):
            with self.subTest(parent=parent):
                self.tamper("UPDATE step SET parent = ? WHERE id = ?", parent, step)
                self.refused("STEP_PARENT_MISMATCH", journal.branch, step)
        self.tamper("UPDATE step SET parent = ? WHERE id = ?", root, step)
        own = canonical(journal.branch(step)["grant"])
        self.tamper('UPDATE step SET "grant" = ? WHERE id = ?', canonical(journal.branch(root)["grant"]), step)
        self.refused("GRANT_SNAPSHOT_MISMATCH", journal.branch, step)
        self.tamper('UPDATE step SET "grant" = ? WHERE id = ?', own, step)
        self.tamper("UPDATE step SET parent = ? WHERE id = ?", step, root)
        self.refused("STEP_PARENT_MISMATCH", journal.branch, root)

    # ---- assignments -------------------------------------------------------------
    def test_an_assignment_takes_only_what_it_can_carry(self):
        journal = self.journal()
        root = journal.root(OWNER, "assemble", b"all", ("B", "C", "D"), MAX_DEPTH)
        call = {"parent": root, "issuer": OWNER, "name": "B", "actor": WORKER, "action": "produce", "expected": BODY}
        reference = {"id": "criterion", "version": "1"}
        cases = [("STEP_NAME_INVALID", "name", value) for value in (7, None, "", "a/b", "a b", "\u0430")]
        cases += [("STEP_NAME_INVALID", "children", value) for value in ("XY", None, (7,), ("a b",), {"X": 1})]
        cases += [("EXECUTOR_INVALID", "actor", value) for value in (None, 7, "", " ", "\ud800")]
        cases += [("ACTION_INVALID", "action", value) for value in (None, 7, "", " ", "\ud800", float("nan"), b"act")]
        cases += [("DELEGATION_DEPTH", "depth", value) for value in ("0", True, None, -1, MAX_DEPTH, 10 ** 5000)]
        cases += [("CRITERION_REFERENCE_INVALID", "expected", value) for value in (
            "text", None, 7, {}, {"id": "criterion"}, {**reference, "more": "1"}, {**reference, "id": 7},
            {**reference, "id": " "}, {**reference, "version": ""})]
        cases += [("CHILD_DECLARED_TWICE", "children", ("X", "X")), ("DELEGATION_DEPTH", "children", ("X",)),
                  ("DELEGATOR_MISMATCH", "issuer", WORKER), ("DELEGATION_SCOPE", "name", "E")]
        before = journal.branch(root)
        for code, field, value in cases:
            with self.subTest(field=field, value="a huge integer" if value == 10 ** 5000 else value):
                self.refused(code, journal.delegate, **{**call, field: value})
        for depth in (-1, MAX_DEPTH + 1, "0", True, None, 1.0):
            with self.subTest(root_depth=depth):
                self.refused("DELEGATION_DEPTH", self.journal(task_id="other").root, OWNER, "act", b"", (), depth)
        self.assertEqual(journal.branch(root), before)
        journal.delegate(**call)
        self.refused("STEP_ALREADY_ASSIGNED", journal.delegate, **call)
        self.refused("STEP_ALREADY_ASSIGNED", journal.root, OWNER, "again", b"", (), 0)
        step = journal.delegate(**{**call, "name": "C", "expected": reference})
        self.assertEqual(journal.branch(step)["grant"]["criterion"], reference)

    def test_a_closed_step_is_delegated_no_further(self):
        journal = self.journal()
        root = journal.root(OWNER, "assemble", BODY, (), 1)
        attempt = journal.dispatch(root, OWNER, delivered)
        journal.accept(attempt, OWNER, journal.save_result(attempt, OWNER, BODY))
        self.refused("PARENT_CLOSED", journal.delegate, root, OWNER, "B", WORKER, "produce", BODY)

    # ---- grants --------------------------------------------------------------------
    def test_a_chain_of_grants_is_held_link_by_link(self):
        journal = self.journal()
        root = journal.root(OWNER, "assemble", b"all", ("B",), 3)
        middle = journal.delegate(root, OWNER, "B", "coordinator", "coordinate", b"b", ("C",), 2)
        step = journal.delegate(middle, "coordinator", "C", WORKER, "produce", BODY)
        attempt = journal.dispatch(step, "coordinator", delivered)
        first, second, leaf = chain = journal.dispatch_grants(attempt)
        verify = Lineage._verify_grant_chain
        verify(chain, leaf)

        top = sealed(first, root_id="other")
        foreign = [top, sealed(second, parent_grant_id=top["id"])]
        broken = {
            "no list": (tuple(chain), leaf), "no grants": ([], leaf), "another leaf": (chain[:2], leaf),
            "no object": ([7, leaf], leaf), "a field missing": ([{"root_id": "root"}, leaf], leaf),
            "a step that is no text": ([first, sealed(second, step_id=7)], sealed(second, step_id=7)),
            "text nobody can store": ([sealed(first, action="x"), {**second, "action": "\ud800"}], {**second, "action": "\ud800"}),
            "another task": (foreign, foreign[-1]),
            "a negative depth": ([sealed(first, depth=-1)], sealed(first, depth=-1)),
            "another seal": ([{**first, "action": "other"}], {**first, "action": "other"}),
            "a first link below the root": ([sealed(first, step_id="root/B")], sealed(first, step_id="root/B")),
            "a root with a parent": ([sealed(first, parent_grant_id="p")], sealed(first, parent_grant_id="p")),
            "a step elsewhere": ([first, sealed(second, step_id="root/X/B")], sealed(second, step_id="root/X/B")),
            "a step nobody asked for": ([first, sealed(second, step_id="root/X")], sealed(second, step_id="root/X")),
            "another parent": ([first, sealed(second, parent_grant_id="p")], sealed(second, parent_grant_id="p")),
            "another issuer": ([first, sealed(second, issuer="x")], sealed(second, issuer="x")),
            "no less depth": ([first, sealed(second, depth=3)], sealed(second, depth=3)),
        }
        for label, (grants, end) in broken.items():
            with self.subTest(chain=label):
                self.refused("GRANT_SNAPSHOT_MISMATCH", verify, grants, end)

        self.refused("ATTEMPT_UNKNOWN", journal.dispatch_grants, "none")
        self.refused("ATTEMPT_UNKNOWN", journal.dispatch_grants, [attempt])
        for snapshots in ("{", canonical([first, leaf]), canonical({"no": "list"})):
            with self.subTest(snapshots=snapshots[:10]):
                self.tamper("UPDATE attempt_grants SET snapshots = ?", snapshots)
                self.refused("GRANT_SNAPSHOT_MISMATCH", journal.dispatch_grants, attempt)
        # A store from before the snapshots answers with the chain of its steps.
        self.tamper("DELETE FROM attempt_grants")
        self.assertEqual(journal.dispatch_grants(attempt), chain)
        self.tamper('UPDATE step SET "grant" = ? WHERE id = ?', canonical({**second, "action": "other"}), middle)
        self.refused("GRANT_SNAPSHOT_MISMATCH", journal.dispatch_grants, attempt)

    def test_an_attempt_is_reserved_only_under_a_whole_chain_of_grants(self):
        journal = self.journal()
        root, step = self.assigned(journal)
        self.tamper('UPDATE step SET "grant" = ? WHERE id = ?',
                    canonical({**journal.branch(root)["grant"], "action": "other"}), root)
        before = journal.branch(step)
        self.refused("GRANT_SNAPSHOT_MISMATCH", journal.dispatch, step, OWNER, self.fail)
        self.assertEqual(journal.branch(step), before)

    def test_an_attempt_row_is_held_to_its_step(self):
        journal = self.journal()
        _root, step, attempt = self.attempted(journal)
        row = dict(journal.db.execute("SELECT * FROM attempt").fetchone())
        grant = json.loads(row["grant"])
        other_issuer = sealed(grant, issuer="x")
        cases = {
            "another binding": {"binding": canonical({**json.loads(row["binding"]), "actor": "x"})},
            "another id": {"id": "x"},
            "a grant under a foreign seal": {"grant": canonical({**grant, "previous_grant_id": "p"})},
            "a grant of another issuer": {
                "grant": canonical(other_issuer), "binding": canonical(Lineage._binding(other_issuer, 1)),
                "id": Lineage._binding(other_issuer, 1)["attempt_id"]},
        }
        for label, changed in cases.items():
            with self.subTest(row=label):
                now = {**row, **changed}
                self.tamper('UPDATE attempt SET id = ?, "grant" = ?, binding = ?', now["id"], now["grant"], now["binding"])
                self.refused("ATTEMPT_BINDING_MISMATCH", journal.attempt_binding, now["id"])
        self.tamper('UPDATE attempt SET id = ?, "grant" = ?, binding = ?', row["id"], row["grant"], row["binding"])
        self.assertEqual(journal.attempt_binding(attempt), json.loads(row["binding"]))
        self.tamper("UPDATE attempt SET transport = ?", canonical({**json.loads(row["transport"]), "status": "SENT"}))
        self.refused("TRANSPORT_UNVERIFIED", journal.attempt_binding, attempt)

    # ---- deliveries ------------------------------------------------------------------
    def test_a_proof_of_delivery_is_held_field_by_field(self):
        binding = {"attempt_id": "a"}
        transport, ledger = delivered(binding)
        Lineage._check_proof(binding, transport, ledger)
        unnamed = tuple({"id": value} for value in ("", " ", None, 7, ["x"], "\ud800"))
        for code, side, changes in (
            ("TRANSPORT_UNVERIFIED", 0, ({"status": "SENT"}, {"binding_sha256": "x"}, *unnamed)),
            ("LEDGER_TRANSITION_UNVERIFIED", 1,
             ({"status": "FAILED"}, {"binding_sha256": "x"}, {"transport_id": "x"}, *unnamed)),
        ):
            for change in changes + (None,):
                with self.subTest(side=side, change=change):
                    proof = [transport, ledger]
                    proof[side] = ["no object"] if change is None else {**proof[side], **change}
                    self.refused(code, Lineage._check_proof, binding, *proof)

    def test_a_dispatch_is_made_once_and_then_read(self):
        journal = self.journal()
        root, step = self.assigned(journal)
        self.refused("ISSUER_MISMATCH", journal.dispatch, step, WORKER, delivered)
        self.refused("PROVER_INVALID", journal.dispatch, step, OWNER, None)
        self.assertIsNone(journal.branch(step)["active_attempt"], "a prover nobody can call was given the attempt")
        failure = OSError("the courier went away")

        def fails(_binding):
            raise failure

        self.assertIs(self.refused("DISPATCH_OUTCOME_UNKNOWN", journal.dispatch, step, OWNER, fails).__cause__, failure)
        attempt = journal.branch(step)["active_attempt"]["id"]
        self.refused("DISPATCH_OUTCOME_UNKNOWN", journal.attempt_binding, attempt)
        silent = self.refused("DISPATCH_OUTCOME_UNKNOWN", journal.dispatch, step, OWNER, delivered)
        self.assertIsNone(silent.__cause__, "a prover that cannot reconcile was not asked, so nothing failed")
        transport, ledger = delivered(Lineage._binding(journal.branch(step)["grant"], 1))
        for observed, code in ((None, "DISPATCH_OUTCOME_UNKNOWN"), ({"a": 1, "b": 2}, "DISPATCH_PROOF_FORMAT"),
                               ([1, 2, 3], "DISPATCH_PROOF_FORMAT"),
                               (({**transport, "more": object()}, ledger), "DISPATCH_PROOF_FORMAT"),
                               (({**transport, "more": {2: "a", 10: "b"}}, ledger), "DISPATCH_PROOF_FORMAT"),
                               ((transport, {**ledger, "more": "\ud800"}), "DISPATCH_PROOF_FORMAT")):
            with self.subTest(observed=repr(observed)):
                fails.reconcile = lambda _binding: observed
                self.refused(code, journal.dispatch, step, OWNER, fails)
        fails.reconcile = lambda binding: ({**delivered(binding)[0], "status": "SENT"}, delivered(binding)[1])
        self.refused("TRANSPORT_UNVERIFIED", journal.dispatch, step, OWNER, fails)
        self.assertFalse(journal.branch(step)["active_attempt"]["confirmed"], "a proof that was refused was stored")
        fails.reconcile = lambda binding: list(delivered(binding))
        self.assertEqual(journal.dispatch(step, OWNER, fails), attempt)
        self.assertEqual(journal.dispatch(step, OWNER, None), attempt, "a delivery that is recorded was asked about")
        self.tamper("UPDATE attempt SET transport = ?", canonical({**transport, "status": "SENT"}))
        self.refused("TRANSPORT_UNVERIFIED", journal.dispatch, step, OWNER, fails)
        self.refused("ATTEMPT_UNKNOWN", journal.attempt_binding, "none")
        self.refused("ATTEMPT_UNKNOWN", journal.attempt_binding, None)
        self.refused("ATTEMPT_UNKNOWN", journal.attempt_binding, "\ud800")

    def test_a_record_that_moves_on_is_stored_as_it_was_checked(self):
        # The courier and the runner go on with their own records while the journal waits for its store.
        journal = self.journal()
        root, step = self.assigned(journal)
        records, write = [], journal._write

        def late(*options):
            for record in records:
                record.update(status="MOVED ON")
            return write(*options)

        def prove(binding):
            records[:] = delivered(binding)
            return tuple(records)

        with patch.object(journal, "_write", late):
            attempt = journal.dispatch(step, OWNER, prove)
        self.assertEqual([record["status"] for record in records], ["MOVED ON"] * 2)
        self.assertEqual(journal.attempt_binding(attempt)["attempt_id"], attempt, "THE_STORED_PROOF_IS_THE_CHECKED_ONE")
        chosen = journal.select_activation(root, OWNER)
        journal.deliver_activation(chosen, delivered)

        def answer(binding):
            records[:] = [ready(binding)]
            return records[0]

        with patch.object(journal, "_write", late):
            readiness = journal.confirm_readiness(chosen, answer)
        self.assertEqual(records[0]["status"], "MOVED ON")
        self.assertEqual(journal.confirm_readiness(chosen, answer), readiness, "THE_STORED_ANSWER_IS_THE_CHECKED_ONE")

    def test_a_delivery_that_was_begun_needs_only_a_reader(self):
        reader = SimpleNamespace(reconcile=delivered)
        journal = self.journal()
        root, step = self.assigned(journal)
        self.refused("PROVER_INVALID", journal.dispatch, step, OWNER, reader)
        self.refused("DISPATCH_OUTCOME_UNKNOWN", journal.dispatch, step, OWNER, lambda _binding: None)
        self.assertEqual(journal.dispatch(step, OWNER, reader), journal.branch(step)["active_attempt"]["id"])
        chosen = journal.select_activation(root, OWNER)
        self.refused("PROVER_INVALID", journal.deliver_activation, chosen, reader)
        self.refused("DISPATCH_OUTCOME_UNKNOWN", journal.deliver_activation, chosen, lambda _binding: None)
        self.assertEqual(journal.deliver_activation(chosen, reader), chosen)

    def test_a_lost_answer_is_still_read_beside_a_later_choice(self):
        reader = SimpleNamespace(reconcile=delivered)
        for withdrawn in (False, True):
            with self.subTest(withdrawn=withdrawn):
                app = self.fresh()
                _, step, _ = self.branch_of_two(app)
                first = app.dispatch(step, OWNER, delivered)
                self.refused("RESULT_CRITERION_MISMATCH", app.accept, first, OWNER, app.save_result(first, WORKER, b"wrong"))
                self.refused("DISPATCH_OUTCOME_UNKNOWN", app.retry, step, OWNER, lambda _binding: None, after_attempt=first)
                second = app.branch(step)["active_attempt"]["id"]
                choice = app.select_activation(step, OWNER, actor="other", after_attempt=second)
                if withdrawn:
                    app.withdraw_activation(choice, OWNER)
                # The retry that was made is read again. Another one, or one after the attempt the choice follows, is not.
                self.refused("RETRY_TARGET_MISMATCH", app.retry, step, OWNER, reader, after_attempt=first, actor="x")
                self.assertEqual(app.retry(step, OWNER, reader, after_attempt=first), second)
                self.assertEqual(app.dispatch(step, OWNER, reader), second)
                self.assertTrue(app.branch(step)["active_attempt"]["confirmed"])
                self.refused("RESULT_CRITERION_MISMATCH", app.accept, second, OWNER,
                             app.save_result(second, WORKER, b"wrong"))
                self.refused("ACTIVATION_SELECTION_REQUIRED", app.retry, step, OWNER, reader, after_attempt=second)

    def test_two_readers_of_one_delivery_record_it_once(self):
        journal = self.journal()
        _root, step = self.assigned(journal)

        def prove(binding):
            transport, ledger = delivered(binding)
            proof = ({**transport, "hops": ("a", "b"), "marks": {1: True}}, ledger)
            silent = lambda _binding: None
            silent.reconcile = lambda _binding: proof
            with Lineage(self.path) as rival:
                rival.dispatch(step, OWNER, silent)
            return proof

        attempt = journal.dispatch(step, OWNER, prove)
        found = journal.branch(step)
        self.assertEqual((found["active_attempt"]["id"], found["active_attempt"]["confirmed"]), (attempt, True))
        self.assertEqual([event["kind"] for event in found["history"]].count("transport_stored"), 1)

    def test_an_attempt_that_changed_during_its_delivery_takes_no_proof(self):
        for label, code, change in (
            ("gone", "ATTEMPT_BINDING_MISMATCH", "DELETE FROM attempt"),
            ("another", "ATTEMPT_BINDING_MISMATCH", None),
            ("proved otherwise", "DISPATCH_PROOF_CONFLICT", "proof"),
        ):
            with self.subTest(attempt=label):
                journal = self.fresh()
                _root, step = self.assigned(journal)

                def prove(binding):
                    if change == "proof":
                        transport, ledger = delivered(binding)
                        self.tamper("UPDATE attempt SET transport = ?, ledger = ?", canonical(transport),
                                    canonical({**ledger, "id": "another transition"}))
                    elif change:
                        self.tamper("DELETE FROM attempt_grants")
                        self.tamper(change)
                    else:
                        grant = sealed(journal.branch(step)["grant"], actor="x")
                        self.tamper('UPDATE attempt SET "grant" = ?, binding = ?', canonical(grant),
                                    canonical({**Lineage._binding(grant, 1), "attempt_id": binding["attempt_id"]}))
                    return delivered(binding)

                self.refused(code, journal.dispatch, step, OWNER, prove)

    def test_a_retry_follows_one_recorded_rejection(self):
        journal = self.journal()
        root = journal.root(OWNER, "assemble", b"all", ("B", "C"), 2)
        step = journal.delegate(root, OWNER, "B", WORKER, "produce", BODY)
        other = journal.delegate(root, OWNER, "C", WORKER, "produce", BODY, ("D",), 1)
        attempts = {name: journal.dispatch(name, OWNER, delivered) for name in (step, other)}
        retry = {"step_id": step, "issuer": OWNER, "prove": delivered, "after_attempt": attempts[step]}
        self.refused("ISSUER_MISMATCH", journal.retry, **{**retry, "issuer": WORKER})
        self.refused("RETRY_REJECTION_REQUIRED", journal.retry, **retry)
        for name, attempt in attempts.items():
            wrong = journal.save_result(attempt, WORKER, b"wrong")
            self.refused("RESULT_CRITERION_MISMATCH", journal.accept, attempt, OWNER, wrong)
        for after in ("none", None, attempts[other]):
            with self.subTest(after=after):
                self.refused("RETRY_REJECTION_REQUIRED", journal.retry, **{**retry, "after_attempt": after})
        for actor in (7, " ", "\ud800"):
            with self.subTest(actor=actor):
                self.refused("EXECUTOR_INVALID", journal.retry, **retry, actor=actor)
        self.refused("PROVER_INVALID", journal.retry, **{**retry, "prove": None})
        self.refused("DELEGATION_TRANSFER_REQUIRED", journal.retry, other, OWNER, delivered,
                     after_attempt=attempts[other], actor="x")
        self.tamper("UPDATE criterion_verdict SET passed = 1")
        self.refused("RETRY_REJECTION_REQUIRED", journal.retry, **retry)
        self.tamper("UPDATE criterion_verdict SET passed = 0")
        second = journal.retry(**retry, actor="x")
        self.assertEqual(journal.retry(**retry, actor="x"), second)
        self.refused("RETRY_TARGET_MISMATCH", journal.retry, **retry, actor="y")
        self.refused("ATTEMPT_SUPERSEDED", journal.save_result, attempts[step], WORKER, BODY)
        self.refused("ATTEMPT_SUPERSEDED", journal.accept, attempts[step], OWNER)
        wrong = journal.save_result(second, "x", b"wrong again")
        self.refused("RESULT_CRITERION_MISMATCH", journal.accept, second, OWNER, wrong)
        third = journal.retry(**{**retry, "after_attempt": second})
        self.refused("RETRY_TARGET_MISMATCH", journal.retry, **retry, actor="x")
        journal.accept(third, OWNER, journal.save_result(third, "x", BODY))
        self.refused("STEP_CLOSED", journal.retry, **{**retry, "after_attempt": third})
        # The verdict of the first attempt is held to the criterion it was judged by.
        self.tamper("UPDATE criterion_verdict SET criterion = 'another'")
        self.refused("CRITERION_VERDICT_MISMATCH", journal._criterion_rejected, attempts[other])

    def test_a_retry_by_the_same_executor_keeps_the_grant_and_its_children(self):
        journal = self.journal()
        root = journal.root(OWNER, "assemble", b"all", ("B",), 1)
        first = journal.dispatch(root, OWNER, delivered)
        wrong = journal.save_result(first, OWNER, b"wrong")
        self.refused("RESULT_CRITERION_MISMATCH", journal.accept, first, OWNER, wrong)
        second = journal.retry(root, OWNER, delivered, after_attempt=first)
        self.assertEqual(journal.dispatch_grants(second), journal.dispatch_grants(first))

    def test_a_rejection_counts_only_for_the_result_that_was_judged(self):
        journal = self.journal()
        _root, step, attempt = self.attempted(journal)
        wrong = journal.save_result(attempt, WORKER, b"wrong")
        self.refused("RESULT_CRITERION_MISMATCH", journal.accept, attempt, OWNER, wrong)
        self.tamper("UPDATE artifact SET body = ?", BODY)
        self.refused("RESULT_INTEGRITY_MISMATCH", journal.retry, step, OWNER, self.fail, after_attempt=attempt)
        self.assertEqual(journal.branch(step)["active_attempt"]["ordinal"], 1)

    def test_the_authority_of_a_transport_is_that_of_the_exact_attempt(self):
        journal = self.journal()
        _root, step, first = self.attempted(journal)
        binding = journal.attempt_binding(first)
        ask = journal.transport_authority
        self.refused("TRANSPORT_ACTION_UNKNOWN", ask, binding, "OTHER")
        for unknown in (None, {}, {"attempt_id": "none"}, {"attempt_id": 7}):
            with self.subTest(binding=unknown):
                self.refused("ATTEMPT_UNKNOWN", ask, unknown, "TASK_DELEGATE")
        self.refused("ATTEMPT_BINDING_MISMATCH", ask, {**binding, "actor": "x"}, "TASK_DELEGATE")
        for action in ("TASK_DELEGATE", "RESULT_RETURN"):
            self.assertEqual(ask(binding, action), {"closed": False, "current": True})
        wrong = journal.save_result(first, WORKER, b"wrong")
        self.refused("RESULT_CRITERION_MISMATCH", journal.accept, first, OWNER, wrong)
        second = journal.retry(step, OWNER, delivered, after_attempt=first)
        for action in ("TASK_DELEGATE", "RESULT_RETURN"):
            self.assertEqual(ask(binding, action), {"closed": False, "current": False})
        journal.accept(second, OWNER, journal.save_result(second, WORKER, BODY))
        self.assertEqual(ask(journal.attempt_binding(second), "RESULT_RETURN"), {"closed": True, "current": True})

    # ---- results -----------------------------------------------------------------------
    def test_a_result_is_stored_once_for_its_attempt(self):
        journal = self.journal()
        _root, step, attempt = self.attempted(journal)
        self.refused("RESULT_BODY_INVALID", journal.save_result, attempt, WORKER, "text")
        self.refused("EXECUTOR_MISMATCH", journal.save_result, attempt, OWNER, BODY)
        self.refused("RESULT_UNKNOWN", journal.trace_result, "none")
        self.refused("RESULT_UNKNOWN", journal.trace_result, [1])
        self.refused("RESULT_OTHER_ATTEMPT", journal.accept, attempt, OWNER, "none")
        self.assertEqual(journal.accept(attempt, OWNER), {"status": "UNKNOWN", "reason": "RESULT_UNOBSERVED"})
        self.refused("ACCEPTOR_MISMATCH", journal.accept, attempt, WORKER)
        artifact = journal.save_result(attempt, WORKER, BODY)
        self.assertEqual(journal.save_result(attempt, WORKER, BODY), artifact)
        self.refused("RESULT_ALREADY_RECORDED", journal.save_result, attempt, WORKER, b"another")
        self.refused("RESULT_OTHER_ATTEMPT", journal.accept, attempt, OWNER, "none")
        self.tamper("UPDATE artifact SET body = ?", b"other bytes")
        self.refused("RESULT_ALREADY_RECORDED", journal.save_result, attempt, WORKER, BODY)
        self.refused("RESULT_INTEGRITY_MISMATCH", journal.trace_result, artifact)
        self.refused("RESULT_INTEGRITY_MISMATCH", journal.accept, attempt, OWNER, artifact)
        self.tamper("UPDATE artifact SET body = ?", BODY)
        self.assertIsNone(journal.trace_result(artifact)["criterion_verdict"], "bytes of another result were judged")
        accepted = journal.accept(attempt, OWNER, artifact)
        self.assertEqual(journal.accept(attempt, OWNER), {"status": "ALREADY_ACCEPTED", "id": accepted["id"]})
        journal.db.execute("PRAGMA foreign_keys = OFF")
        self.tamper("UPDATE acceptance SET artifact = 'another'")
        self.refused("RESULT_OTHER_ATTEMPT", journal.accept, attempt, OWNER)

    def test_a_stored_result_is_held_to_its_manifest(self):
        journal = self.journal()
        _root, _step, attempt = self.attempted(journal)
        artifact = journal.save_result(attempt, WORKER, BODY)
        manifest = json.loads(journal.db.execute("SELECT manifest FROM artifact").fetchone()[0])
        for label, changed, resealed in (
            ("another binding", {"binding": {"attempt_id": attempt}}, True),
            ("another transition", {"ledger_transition_id": "x"}, True),
            ("another seal", {"more": 1}, False),
        ):
            with self.subTest(manifest=label):
                now = {**manifest, **changed}
                name = fingerprint(now) if resealed else artifact
                self.tamper("UPDATE artifact SET id = ?, manifest = ?", name, canonical(now))
                self.refused("RESULT_BINDING_MISMATCH", journal.trace_result, name)

    def test_a_criterion_answers_yes_or_no(self):
        reference = {"id": "criterion", "version": "1"}

        def fails(_body):
            raise OSError("no such reader")

        for label, criteria, code in (
            ("absent", {}, "CRITERION_UNAVAILABLE"),
            ("of another version", {("criterion", "2"): bool}, "CRITERION_UNAVAILABLE"),
            ("failing", {("criterion", "1"): fails}, "CRITERION_EVALUATION_FAILED"),
            ("no verdict", {("criterion", "1"): len}, "CRITERION_VERDICT_INVALID"),
            ("no", {("criterion", "1"): lambda body: False}, "RESULT_CRITERION_MISMATCH"),
        ):
            with self.subTest(criterion=label):
                journal = self.fresh(criteria=criteria)
                _root, step, attempt = self.attempted(journal, expected=reference)
                artifact = journal.save_result(attempt, WORKER, BODY)
                self.refused(code, journal.accept, attempt, OWNER, artifact)
                recorded = journal.db.execute("SELECT count(*) FROM criterion_verdict").fetchone()[0]
                self.assertEqual((recorded, journal._criterion_rejected(attempt)), (int(label == "no"), label == "no"))
        # The recorded verdict is what counts from then on, and it names the criterion.
        self.refused("RESULT_CRITERION_MISMATCH", journal.accept, attempt, OWNER, artifact)
        self.assertEqual([event["kind"] for event in journal.branch(step)["history"]].count("result_rejected"), 1)
        self.tamper("UPDATE criterion_verdict SET criterion = 'another', passed = 1")
        self.refused("CRITERION_VERDICT_MISMATCH", journal.accept, attempt, OWNER, artifact)

    def test_a_parent_closes_after_its_children(self):
        journal = self.journal()
        root, step, attempt = self.attempted(journal)
        whole = journal.dispatch(root, OWNER, delivered)
        artifact = journal.save_result(whole, OWNER, b"all")
        self.refused("REQUIRED_CHILD_PENDING", journal.accept, whole, OWNER, artifact)
        journal.accept(attempt, OWNER, journal.save_result(attempt, WORKER, BODY))
        self.assertEqual(journal.accept(whole, OWNER, artifact)["status"], "ACCEPTED")

    def test_a_verdict_is_kept_while_a_child_is_pending(self):
        answers = [ValueError("the criterion is busy"), True]

        def judges(_body):
            answer = answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer

        journal = self.journal(criteria={("criterion", "1"): judges})
        root = journal.root(OWNER, "assemble", {"id": "criterion", "version": "1"}, ("B",), 2)
        step = journal.delegate(root, OWNER, "B", WORKER, "produce", BODY)
        whole = journal.dispatch(root, OWNER, delivered)
        journal.save_result(whole, OWNER, b"all")
        self.refused("CRITERION_EVALUATION_FAILED", journal.accept, whole, OWNER)
        self.refused("REQUIRED_CHILD_PENDING", journal.accept, whole, OWNER)
        # It could not be judged once and has passed since, so the word of the issuer does not free the step any more.
        journal.abandon_attempt(whole, OWNER)
        self.refused("RETRY_REJECTION_REQUIRED", journal.retry, root, OWNER, self.fail, after_attempt=whole)
        self.refused("REQUIRED_CHILD_PENDING", journal.accept, whole, OWNER)
        child = journal.dispatch(step, OWNER, delivered)
        journal.accept(child, OWNER, journal.save_result(child, WORKER, BODY))
        self.assertEqual(journal.accept(whole, OWNER)["status"], "ACCEPTED")
        self.assertEqual(answers, [], "the criterion judges a result once")

    # ---- native returns ------------------------------------------------------------------
    def test_a_native_result_needs_its_native_return(self):
        journal = self.journal()
        _root, _step, attempt = self.attempted(journal, prove=natively)
        binding = journal.attempt_binding(attempt)
        dispatch = "ledger-" + fingerprint(binding)
        proof = {"profile": NATIVE, "body_sha256": sha256(BODY), "binding_sha256": fingerprint(binding),
                 "dispatch_transition_id": dispatch}
        save = lambda returned: journal.save_result(attempt, WORKER, BODY, return_proof=returned)
        self.refused("RETURN_READER_REQUIRED", save, proof)
        self.refused("RETURN_READER_REQUIRED", journal.recover_return, attempt)
        for given in ((None,), (lambda _binding: None, None)):
            self.refused("RETURN_READER_INVALID", journal.bind_return_reader, *given)
        failure = RuntimeError("the reader went away")

        def fails(_binding):
            raise failure

        journal.bind_return_reader(fails)
        for call in (lambda: save(proof), lambda: journal.recover_return(attempt)):
            self.assertIs(self.refused("RETURN_UNCONFIRMED", call).__cause__, failure)
        journal.bind_return_reader(lambda _binding: proof)
        self.refused("RETURN_PROOF_REQUIRED", journal.save_result, attempt, WORKER, BODY)
        self.refused("RETURN_PROOF_MISMATCH", save, {**proof, "more": object()})
        for change in ({"profile": "x"}, {"body_sha256": "x"}, {"binding_sha256": "x"}, {"dispatch_transition_id": "x"}, None):
            with self.subTest(proof=change):
                # The reader says the same as the caller, and it is still the proof of something else.
                agreed = ["no object"] if change is None else {**proof, **change}
                journal.bind_return_reader(lambda _binding: agreed)
                self.refused("RETURN_PROOF_MISMATCH", save, agreed)
        unsteady = {**proof, "more": {2: "a", 10: "b"}}
        journal.bind_return_reader(lambda _binding: unsteady)
        self.refused("RETURN_PROOF_MISMATCH", save, unsteady)
        journal.bind_return_reader(lambda _binding: None)
        self.refused("RETURN_UNCONFIRMED", save, proof)
        self.assertEqual(journal.recover_return(attempt), {"status": "UNKNOWN", "reason": "RESULT_UNOBSERVED"})
        for more in (1, object()):
            journal.bind_return_reader(lambda _binding: {**proof, "more": more})
            self.refused("RETURN_PROOF_MISMATCH", save, proof)
        for returned in ({}, "text", *({"detail": {"payload": {"body_b64": value}}} for value in ("*", "\u0430", 7))):
            with self.subTest(returned=returned):
                journal.bind_return_reader(lambda _binding: returned)
                self.refused("RETURN_PROOF_MISMATCH", journal.recover_return, attempt)
        given = dict(proof)
        journal.bind_return_reader(lambda _binding: (given.update(more="later"), proof)[1])
        artifact = save(given)
        self.assertEqual(given["more"], "later")
        journal.bind_return_reader(lambda _binding: proof)
        self.assertEqual(journal.trace_result(artifact)["return_proof"], proof)
        self.refused("RESULT_ALREADY_RECORDED", save, None)
        for reader in (lambda _binding: None, fails):
            journal.bind_return_reader(reader)
            self.refused("RETURN_UNCONFIRMED", journal.trace_result, artifact)
        journal.bind_return_reader(lambda _binding: proof)
        journal.db.execute("PRAGMA foreign_keys = OFF")
        name = journal.db.execute("SELECT id FROM return_proof").fetchone()[0]
        for label, statement, value in (
            ("another id", "UPDATE return_proof SET id = ?", "x"),
            ("no JSON", "UPDATE return_proof SET proof = ?", "{"),
            ("no text", "UPDATE return_proof SET proof = ?", b"\xff"),
            ("another proof", "UPDATE return_proof SET proof = ?", canonical({**proof, "more": 1})),
        ):
            with self.subTest(stored=label):
                self.tamper(statement, value)
                journal.bind_return_reader(lambda _binding: {**proof, "more": 1} if label == "another proof" else proof)
                self.refused("RETURN_PROOF_MISMATCH", journal.trace_result, artifact)
                self.tamper("UPDATE return_proof SET id = ?, proof = ?", name, canonical(proof))
        journal.bind_return_reader(lambda _binding: proof)
        self.tamper("UPDATE return_proof SET attempt = 'another'")
        self.refused("RETURN_PROOF_MISMATCH", journal.trace_result, artifact)
        self.tamper("UPDATE return_proof SET attempt = ?", attempt)
        manifest = {key: value for key, value in journal.trace_result(artifact)["manifest"].items() if key != "return_proof_id"}
        self.tamper("UPDATE artifact SET id = ?, manifest = ?", fingerprint(manifest), canonical(manifest))
        self.refused("RETURN_PROOF_MISMATCH", journal.trace_result, fingerprint(manifest))
        self.tamper("DELETE FROM return_proof")
        self.refused("RETURN_PROOF_REQUIRED", journal.trace_result, fingerprint(manifest))

    def test_an_ordinary_result_has_no_native_return(self):
        journal = self.journal()
        _root, _step, attempt = self.attempted(journal)
        self.refused("RETURN_PROFILE_REQUIRED", journal.recover_return, attempt)
        # A dispatch that carried a capsule has its result returned by one.
        journal = self.fresh()
        _root, _step, attempt = self.attempted(
            journal, prove=lambda binding: (delivered(binding)[0], {**delivered(binding)[1], "capsule_sha256": "c" * 64}))
        self.refused("RETURN_PROOF_REQUIRED", journal.save_result, attempt, WORKER, BODY)

    def test_a_return_by_capsule_is_held_field_by_field(self):
        dispatch = {"id": "AB" * 32, "capsule_sha256": "c" * 64}
        transport = {"attempt_id": "courier-1"}
        check = partial(self.journal()._check_return, stored=False)

        def returned(doc=(), permit=(), seed=(), courier=(), proof=()):
            document = {"kind": "result_record", "schema": 1, "capsule": dispatch["capsule_sha256"], "task_id": "t",
                        "body": BODY.decode(), **dict(doc)}
            permission = {"action_id": "RESULT_RETURN", "state_anchor_hash": dispatch["id"].lower(), **dict(permit)}
            entry = {"permit_hash": fingerprint(permission).upper(), "outcome": "COMMITTED", "ledger_event_hash": "e" * 64,
                     **dict(seed)}
            return {"doc": document, "body": document["body"], "payload_sha256": fingerprint(document),
                    "attempt_id": "return-1", "transport_receipt": {"attempt_id": "return-1", "status": "STORED", **dict(courier)},
                    "ledger_permit": permission, "permit": fingerprint(permission).upper(),
                    "ledger_receipt": {**entry, "receipt_hash": fingerprint(entry).upper()},
                    "event_hash": "e" * 64, "receipt_hash": fingerprint(entry).upper(), **dict(proof)}

        check(returned(), BODY, transport, dispatch, {})
        check(returned(), BODY, {"coura_attempt_id": "courier-1"}, dispatch, {})
        other = fingerprint("other")
        spoiled_receipt = {**returned()["ledger_receipt"], "receipt_hash": other}
        for label, change in {
            "kind": {"doc": {"kind": "x"}}, "schema": {"doc": {"schema": 2}}, "capsule": {"doc": {"capsule": "x"}},
            "no task": {"doc": {"task_id": ""}}, "a task that is no text": {"doc": {"task_id": 7}},
            "body": {"proof": {"body": "x"}}, "payload hash": {"proof": {"payload_sha256": other}},
            "no attempt": {"proof": {"attempt_id": ""}, "courier": {"attempt_id": ""}},
            "an attempt that is no text": {"proof": {"attempt_id": 7}, "courier": {"attempt_id": 7}},
            "the attempt of the assignment": {"proof": {"attempt_id": "courier-1"}, "courier": {"attempt_id": "courier-1"}},
            "another courier attempt": {"courier": {"attempt_id": "x"}}, "not stored": {"courier": {"status": "SENT"}},
            "another action": {"permit": {"action_id": "x"}}, "another assignment": {"permit": {"state_anchor_hash": "x"}},
            "another permit": {"proof": {"permit": other}}, "a receipt of another permit": {"seed": {"permit_hash": other}},
            "not committed": {"seed": {"outcome": "FAILED"}}, "another event": {"proof": {"event_hash": "x"}},
            "another receipt": {"proof": {"receipt_hash": other}}, "a receipt under another seal": {
                "proof": {"ledger_receipt": spoiled_receipt, "receipt_hash": other}},
            "a field missing": {"proof": {"doc": {}}}, "no object": {"proof": {"doc": 7}},
            "a permit that is no text": {"proof": {"permit": 7}},
            "a part nobody can store": {"proof": {"more": object()}},
            "a body nobody can store": {
                "doc": {"body": "x"}, "proof": {"doc": {**returned()["doc"], "body": "\ud800"}, "body": "\ud800"}},
        }.items():
            with self.subTest(returned=label):
                self.refused("RETURN_PROOF_MISMATCH", check, returned(**change), BODY, transport, dispatch, {})
        self.refused("RETURN_PROOF_MISMATCH", check, returned(), b"other bytes", transport, dispatch, {})

    # ---- activations -----------------------------------------------------------------------
    def branch_of_two(self, journal):
        """An enabled root over one step, both chosen by activation."""
        root, step = self.assigned(journal)
        return root, step, self.enabled(journal, root, OWNER)

    def test_a_choice_names_a_model_whole_and_an_executor_that_is_text(self):
        journal = self.journal()
        root, step, _top = self.branch_of_two(journal)
        select = journal.select_activation
        for model, version in (("m", None), (None, "1"), ("m", " "), (" ", "1"), (7, "1"), ("m", 7), ("\ud800", "1")):
            with self.subTest(model=model, version=version):
                self.refused("ACTIVATION_MODEL_INVALID", select, step, OWNER, model=model, model_version=version)
        for actor in (7, " ", "\ud800"):
            with self.subTest(actor=actor):
                self.refused("EXECUTOR_INVALID", select, step, OWNER, actor=actor)
        self.refused("ISSUER_MISMATCH", select, step, WORKER)
        self.refused("ACTIVATION_PREDECESSOR_MISMATCH", select, step, OWNER, after_attempt="none")
        self.refused("DELEGATION_TRANSFER_REQUIRED", self.fresh_root().select_activation, "root", OWNER, actor="x")

    def fresh_root(self):
        journal = self.fresh()
        self.assigned(journal)
        return journal

    def test_a_choice_is_one_transition(self):
        journal = self.journal()
        root, step, _top = self.branch_of_two(journal)
        select = journal.select_activation
        first = select(step, OWNER, model="m", model_version="1")
        self.assertEqual(select(step, OWNER, model="m", model_version="1"), first)
        for changed in ({"model": "n"}, {"model_version": "2"}, {"actor": "x"}):
            with self.subTest(choice=changed):
                self.refused("ACTIVATION_CHOICE_CONFLICT", select, step, OWNER,
                             **{"model": "m", "model_version": "1", **changed})
        self.refused("ACTIVATION_PREDECESSOR_PENDING", select, step, OWNER, model="n", model_version="1", after_attempt=first)
        self.refused("PROVER_INVALID", journal.deliver_activation, first, None)
        self.refused("ACTIVATION_DELIVERY_UNCONFIRMED", journal.readiness_binding, first)
        self.refused("ACTIVATION_DELIVERY_REQUIRED", journal.dispatch, step, OWNER, delivered)
        journal.deliver_activation(first, delivered)
        self.refused("ACTIVATION_READINESS_REQUIRED", journal.enable_activation, first)
        readiness = journal.confirm_readiness(first, ready)
        self.assertEqual(journal.confirm_readiness(first, lambda _binding: None), readiness)
        enabled = journal.enable_activation(first)
        self.assertEqual(journal.enable_activation(first), enabled)
        kinds = [event["kind"] for event in journal.branch(step)["history"]]
        self.assertEqual((kinds.count("activation_ready"), kinds.count("activation_enabled")), (1, 1))
        self.refused("ACTIVATION_DELIVERY_REQUIRED", journal.dispatch, step, OWNER, delivered)
        self.refused("ACTIVATION_TARGET_UNCHANGED", select, step, OWNER, model="m", model_version="1", after_attempt=first)
        select(step, OWNER, model="n", model_version="1", after_attempt=first)
        self.refused("ACTIVATION_CHOICE_CONFLICT", select, step, OWNER, model="m", model_version="1", after_attempt=first)
        self.refused("ACTIVATION_DELIVERY_REQUIRED", journal.dispatch, step, OWNER, delivered)
        for unknown in ("none", None, [first]):
            with self.subTest(attempt=unknown):
                self.refused("ACTIVATION_UNKNOWN", journal.readiness_binding, unknown)
        # The enabled choice works like any attempt, except that its successor is chosen and not retried.
        wrong = journal.save_result(first, WORKER, b"wrong")
        self.refused("RESULT_CRITERION_MISMATCH", journal.accept, first, OWNER, wrong)
        self.refused("ACTIVATION_SELECTION_REQUIRED", journal.retry, step, OWNER, delivered, after_attempt=first)
        second = journal.branch(step)["activation_attempt"]["id"]
        journal.deliver_activation(second, delivered)
        journal.confirm_readiness(second, ready)
        journal.enable_activation(second)
        result = journal.save_result(second, WORKER, BODY)
        self.assertEqual(journal.accept(second, OWNER, result)["status"], "ACCEPTED")
        plain = self.fresh()
        _root, step, attempt = self.attempted(plain)
        self.refused("ACTIVATION_UNKNOWN", plain.readiness_binding, attempt)
        self.refused("ATTEMPT_UNKNOWN", plain._attempt_actor, "none")

    def test_only_the_issuer_withdraws_and_only_before_enablement(self):
        app = self.journal()
        root, step, top = self.branch_of_two(app)
        choice = app.select_activation(step, OWNER)
        self.refused("ACTIVATION_UNKNOWN", app.withdraw_activation, "missing", OWNER)
        self.refused("ISSUER_MISMATCH", app.withdraw_activation, choice, WORKER)
        self.refused("STEP_OUTSIDE_TASK", self.journal(task_id="other").withdraw_activation, choice, OWNER)
        app.deliver_activation(choice, delivered)
        app.confirm_readiness(choice, ready)
        self.refused("ISSUER_MISMATCH", app.withdraw_activation, choice, WORKER)
        app.enable_activation(choice)
        self.refused("ACTIVATION_ALREADY_ENABLED", self.journal().withdraw_activation, choice, OWNER)
        self.assertFalse(app.activation(choice)["withdrawn"])
        self.assertEqual(app.branch(root)["active_attempt"]["id"], top)

    def test_withdrawing_before_delivery_survives_reopen_and_replay(self):
        app = self.journal()
        root, step, _ = self.branch_of_two(app)
        old = app.select_activation(step, OWNER)
        self.assertEqual(app.withdraw_activation(old, OWNER), old)
        app = self.journal()
        self.assertTrue(app.branch(step)["activation_attempt"]["withdrawn"])
        self.assertTrue(app.branch(step)["waiting"])
        self.refused("ACTIVATION_WITHDRAWN", app.select_activation, step, OWNER)
        calls = []

        def send(binding):
            calls.append(binding)
            return delivered(binding)

        self.refused("ACTIVATION_WITHDRAWN", app.deliver_activation, old, send)
        self.assertEqual(calls, [], "a withdrawn choice reached the transport")
        self.refused("ACTIVATION_WITHDRAWN", app.readiness_binding, old)
        self.refused("ACTIVATION_WITHDRAWN", app.enable_activation, old)
        self.assertFalse(app.transport_authority(app.activation(old)["binding"], "TASK_DELEGATE")["current"])
        replacement = app.select_activation(step, OWNER, actor="other", after_attempt=old)
        self.assertEqual(app.select_activation(step, OWNER, actor="other", after_attempt=old), replacement)
        self.refused("ACTIVATION_CHOICE_CONFLICT", app.select_activation, step, OWNER, actor="third", after_attempt=old)
        self.assertEqual(app.withdraw_activation(old, OWNER), old)
        self.refused("ISSUER_MISMATCH", app.withdraw_activation, old, "other")
        self.assertFalse(app.activation(replacement)["withdrawn"])
        self.assertEqual([e["ref"] for e in app.branch(step)["history"] if e["kind"] == "activation_withdrawn"], [old])
        app.withdraw_activation(replacement, OWNER)
        last = self.enabled(app, step, OWNER, actor=WORKER, after_attempt=replacement)
        self.assertNotEqual(app.activation(last)["grant"]["id"], app.activation(old)["grant"]["id"])
        self.assertEqual(app.branch(step)["active_attempt"]["ordinal"], 3)
        self.assertEqual(app.activation(last)["binding"]["activation"]["replaces_withdrawn"], replacement)
        self.assertIsNone(app.activation(last)["binding"]["activation"]["previous_attempt"])
        self.assertNotIn("previous_grant_id", app.activation(last)["grant"])

    def test_withdrawal_wins_while_a_runner_response_is_in_flight(self):
        app = self.journal()
        _, step, _ = self.branch_of_two(app)
        old = app.select_activation(step, OWNER)
        app.deliver_activation(old, delivered)
        original = app.readiness_binding(old)
        peer = self.journal()

        def delayed(binding):
            peer.withdraw_activation(old, OWNER)
            peer.select_activation(step, OWNER, actor="other", after_attempt=old)
            return ready(binding)

        self.refused("ACTIVATION_WITHDRAWN", app.confirm_readiness, old, delayed)
        self.assertIsNone(app.activation(old)["readiness_id"])
        self.assertIsNotNone(app.activation(old)["transport"])
        self.refused("ACTIVATION_WITHDRAWN", app.deliver_activation, old, None)
        self.refused("ACTIVATION_WITHDRAWN", app.confirm_readiness, old, ready)
        self.refused("ACTIVATION_WITHDRAWN", app.enable_activation, old)
        self.refused("ACTIVATION_NOT_ENABLED", app.save_result, old, WORKER, BODY)
        self.assertFalse(app.transport_authority(original, "RESULT_RETURN")["current"])
        # A writer using the layout from before withdrawal can neither send it nor store a late receipt.
        for statement, values in (("delivery_started=1", ()), ("enabled_id=?", ("x",)),
                                  ("readiness=?, readiness_id=?", (canonical(ready(original)), fingerprint(ready(original))))):
            with self.subTest(older_writer=statement):
                with self.assertRaisesRegex(sqlite3.IntegrityError, "ACTIVATION_WITHDRAWN"), app.db:
                    app.db.execute(f"UPDATE activation SET {statement} WHERE attempt=?", (*values, old))
        new = app.branch(step)["activation_attempt"]["id"]
        app.deliver_activation(new, delivered)
        self.refused("READINESS_BINDING_MISMATCH", app.confirm_readiness, new, lambda _: ready(original))
        app.confirm_readiness(new, ready)
        app.enable_activation(new)
        self.assertEqual(app.accept(new, OWNER, app.save_result(new, "other", BODY))["status"], "ACCEPTED")

    def test_a_late_delivery_cannot_revive_a_withdrawn_attempt(self):
        app, peer = self.journal(), self.journal()
        _, step, _ = self.branch_of_two(app)
        old = app.select_activation(step, OWNER)

        def late(binding):
            peer.withdraw_activation(old, OWNER)
            return delivered(binding)

        self.refused("ACTIVATION_WITHDRAWN", app.deliver_activation, old, late)
        self.assertIsNone(app.activation(old)["transport"])
        self.assertEqual(app.branch(step)["latest"]["kind"], "activation_withdrawn")
        self.enabled(app, step, OWNER, actor="other", after_attempt=old)

    def test_a_replacement_cannot_skip_a_running_attempt(self):
        app = self.journal()
        _, step, _ = self.branch_of_two(app)
        active = self.enabled(app, step, OWNER)
        pending = app.select_activation(step, OWNER, actor="silent", after_attempt=active)
        app.withdraw_activation(pending, OWNER)
        new = app.select_activation(step, OWNER, actor="other", after_attempt=pending)
        self.assertEqual(app.activation(new)["binding"]["activation"]["previous_attempt"], active)
        self.assertEqual(app.activation(new)["grant"]["previous_grant_id"], app.activation(active)["grant"]["id"])
        app.deliver_activation(new, delivered)
        app.confirm_readiness(new, ready)
        self.refused("PREVIOUS_OUTCOME_UNRESOLVED", app.enable_activation, new)
        self.assertEqual(app.branch(step)["active_attempt"]["id"], active)
        bad = app.save_result(active, WORKER, b"wrong")
        self.refused("RESULT_CRITERION_MISMATCH", app.accept, active, OWNER, bad)
        app.enable_activation(new)
        self.assertEqual(app.branch(step)["active_attempt"]["id"], new)

    def test_a_late_success_closes_the_step_without_reviving_the_withdrawn_choice(self):
        app = self.journal()
        _, step, _ = self.branch_of_two(app)
        active = self.enabled(app, step, OWNER)
        pending = app.select_activation(step, OWNER, actor="silent", after_attempt=active)
        stale = app.activation(pending)["binding"]
        app.withdraw_activation(pending, OWNER)
        self.assertEqual(app.accept(active, OWNER, app.save_result(active, WORKER, BODY))["status"], "ACCEPTED")
        for action in ("TASK_DELEGATE", "RESULT_RETURN"):
            self.assertEqual(app.transport_authority(stale, action), {"closed": True, "current": False})
        self.refused("STEP_CLOSED", app.select_activation, step, OWNER, actor="other", after_attempt=pending)
        self.assertEqual(app.withdraw_activation(pending, OWNER), pending)
        self.assertFalse(app.branch(step)["waiting"])
        # A choice that was still open when the step closed has nothing left to give back.
        app = self.fresh()
        _, step, _ = self.branch_of_two(app)
        active = self.enabled(app, step, OWNER)
        pending = app.select_activation(step, OWNER, actor="silent", after_attempt=active)
        app.accept(active, OWNER, app.save_result(active, WORKER, BODY))
        self.refused("STEP_CLOSED", app.withdraw_activation, pending, OWNER)

    def test_a_replacement_without_a_name_goes_to_the_executor_it_replaces(self):
        app = self.journal()
        _, step, _ = self.branch_of_two(app)
        silent = app.select_activation(step, OWNER, actor="other", model="m", model_version="1")
        app.withdraw_activation(silent, OWNER)
        choice = {"model": "m", "model_version": "2", "after_attempt": silent}
        again = app.select_activation(step, OWNER, **choice)
        self.assertEqual(app.branch(step)["activation_attempt"]["actor"], "other")
        self.assertEqual(app.select_activation(step, OWNER, **choice), again)

    def test_a_changed_parent_does_not_trap_a_silent_choice(self):
        app = self.journal()
        root, step, top = self.branch_of_two(app)
        pending = app.select_activation(step, OWNER)
        app.deliver_activation(pending, delivered)
        self.refused("RESULT_CRITERION_MISMATCH", app.accept, top, OWNER, app.save_result(top, OWNER, b"wrong"))
        parent = self.enabled(app, root, OWNER, model="m", model_version="2", after_attempt=top)
        self.refused("ACTIVATION_PARENT_CHANGED", app.confirm_readiness, pending, ready)
        app.withdraw_activation(pending, OWNER)
        new = self.enabled(app, step, OWNER, actor="other", after_attempt=pending)
        self.assertEqual(app.activation(new)["binding"]["activation"]["parent_attempt"], parent)

    def test_a_ready_choice_can_be_withdrawn_after_its_parent_changes(self):
        app = self.journal()
        root, step, top = self.branch_of_two(app)
        old = app.select_activation(step, OWNER)
        app.deliver_activation(old, delivered)
        receipt = app.confirm_readiness(old, ready)
        self.refused("RESULT_CRITERION_MISMATCH", app.accept, top, OWNER, app.save_result(top, OWNER, b"wrong"))
        parent = self.enabled(app, root, OWNER, model="m", model_version="2", after_attempt=top)
        self.refused("ACTIVATION_PARENT_CHANGED", app.enable_activation, old)
        self.journal().withdraw_activation(old, OWNER)
        reopened = self.journal()
        state = reopened.activation(old)
        self.assertEqual((state["withdrawn"], state["readiness_id"], state["enabled_id"]), (True, receipt, None))
        self.refused("ACTIVATION_WITHDRAWN", app.enable_activation, old)
        self.refused("ACTIVATION_WITHDRAWN", app.confirm_readiness, old, ready)
        new = self.enabled(reopened, step, OWNER, actor="other", after_attempt=old)
        self.assertEqual(reopened.activation(new)["binding"]["activation"]["parent_attempt"], parent)
        self.assertEqual(reopened.accept(new, OWNER, reopened.save_result(new, "other", BODY))["status"], "ACCEPTED")

    def test_a_ready_choice_withdrawn_during_confirmation_cannot_replay_readiness(self):
        app, peer = self.journal(), self.journal()
        _, step, _ = self.branch_of_two(app)
        pending = app.select_activation(step, OWNER)
        app.deliver_activation(pending, delivered)

        def delayed(binding):
            peer.confirm_readiness(pending, ready)
            peer.withdraw_activation(pending, OWNER)
            return ready(binding)

        self.refused("ACTIVATION_WITHDRAWN", app.confirm_readiness, pending, delayed)
        self.refused("ACTIVATION_WITHDRAWN", app.enable_activation, pending)
        self.assertIsNone(app.branch(step)["active_attempt"])
        later = app.select_activation(step, OWNER, actor="other", after_attempt=pending)
        app.deliver_activation(later, delivered)
        app.confirm_readiness(later, ready)
        # A concurrent withdrawal between the initial read and a cached response must also win.
        original = app.readiness_binding

        def read_then_withdraw(attempt):
            binding = original(attempt)
            peer.withdraw_activation(attempt, OWNER)
            return binding

        with patch.object(app, "readiness_binding", side_effect=read_then_withdraw):
            self.refused("ACTIVATION_WITHDRAWN", app.confirm_readiness, later, ready)
        self.assertIsNone(peer.activation(later)["enabled_id"])

    def test_a_withdrawal_allows_a_return_to_the_previous_worker_without_a_model(self):
        app = self.journal()
        _, step, _ = self.branch_of_two(app)
        first = app.dispatch(step, OWNER, delivered)
        self.refused("RESULT_CRITERION_MISMATCH", app.accept, first, OWNER, app.save_result(first, WORKER, b"wrong"))
        self.refused("ACTIVATION_TARGET_UNCHANGED", app.select_activation, step, OWNER,
                     actor=WORKER, after_attempt=first)
        silent = app.select_activation(step, OWNER, actor="silent", after_attempt=first)
        app.withdraw_activation(silent, OWNER)
        new = self.enabled(app, step, OWNER, actor=WORKER, after_attempt=silent)
        binding = app.activation(new)["binding"]
        self.assertEqual((binding["actor"], binding["activation"]["model"], binding["activation"]["model_version"]),
                         (WORKER, None, None))
        self.assertEqual(binding["activation"]["previous_attempt"], first)
        self.assertEqual(binding["activation"]["replaces_withdrawn"], silent)
        self.assertEqual(len({first, silent, new}), 3)
        self.assertEqual(app.accept(new, OWNER, app.save_result(new, WORKER, BODY))["status"], "ACCEPTED")

    def test_a_choice_names_what_it_stands_on(self):
        journal = self.journal()
        root, step, _top = self.branch_of_two(journal)
        leaf = lambda attempt: journal.dispatch_grants(attempt)[-1]
        first = leaf(journal.select_activation(step, OWNER))
        self.assertEqual(first["activation"]["anchor"], journal.branch(step)["grant"]["id"])
        self.assertNotIn("previous_grant_id", first)
        for label, prove in (("delivered", delivered), ("not confirmed", lambda _binding: None)):
            with self.subTest(predecessor=label):
                journal = self.fresh()
                root, step, _top = self.branch_of_two(journal)
                if prove is delivered:
                    plain = journal.dispatch(step, OWNER, prove)
                    anchor = "ledger-" + fingerprint(journal.attempt_binding(plain))
                else:
                    self.refused("DISPATCH_OUTCOME_UNKNOWN", journal.dispatch, step, OWNER, prove)
                    plain = journal.branch(step)["active_attempt"]["id"]
                    anchor = leaf(plain)["id"]
                chosen = leaf(journal.select_activation(step, OWNER, actor="x", after_attempt=plain))
                self.assertEqual(chosen["activation"]["anchor"], anchor)
                self.assertEqual(chosen["activation"]["previous_attempt"], plain)
                # The Ledger may never have seen the grant of an attempt whose delivery is not confirmed.
                self.assertEqual(chosen.get("previous_grant_id"), leaf(plain)["id"] if prove is delivered else None)

    # ---- giving up ---------------------------------------------------------------------------
    def silent(self, journal, step, after=None):
        """The attempt of a dispatch, or of a retry after another one, that nobody has confirmed. The Ledger has no return of it."""
        journal.bind_return_reader(lambda _binding: None)
        call = (lambda prove: journal.dispatch(step, OWNER, prove)) if after is None else (
            lambda prove: journal.retry(step, OWNER, prove, **after))
        self.refused("DISPATCH_OUTCOME_UNKNOWN", call, lambda _binding: None)
        return journal.branch(step)["active_attempt"]["id"]

    def test_only_the_issuer_gives_up_and_only_the_attempt_it_waits_for(self):
        journal = self.journal()
        root, step, top = self.branch_of_two(journal)
        for unknown in ("none", None, [top]):
            with self.subTest(attempt=unknown):
                self.refused("ATTEMPT_UNKNOWN", journal.abandon_attempt, unknown, OWNER)
        choice = journal.select_activation(step, OWNER)
        self.refused("ISSUER_MISMATCH", journal.abandon_attempt, choice, WORKER)
        self.refused("STEP_OUTSIDE_TASK", self.journal(task_id="other").abandon_attempt, choice, OWNER)
        self.refused("ACTIVATION_NOT_ENABLED", journal.abandon_attempt, choice, OWNER)
        journal.withdraw_activation(choice, OWNER)
        self.refused("ACTIVATION_WITHDRAWN", journal.abandon_attempt, choice, OWNER)
        running = self.enabled(journal, step, OWNER, after_attempt=choice)
        self.assertNotIn("abandoned", journal.branch(step)["active_attempt"])
        for app in (journal, journal, self.journal()):
            self.assertEqual(app.abandon_attempt(running, OWNER), running)
        self.refused("ISSUER_MISMATCH", journal.abandon_attempt, running, WORKER)
        self.assertEqual([event["ref"] for event in journal.branch(step)["history"]
                          if event["kind"] == "attempt_abandoned"], [running])
        self.assertIs(self.journal().branch(step)["active_attempt"]["abandoned"], True)
        later = self.enabled(journal, step, OWNER, actor="x", after_attempt=running)
        self.assertEqual(journal.abandon_attempt(running, OWNER), running)
        self.assertNotIn("abandoned", journal.branch(step)["active_attempt"])
        journal.accept(later, OWNER, journal.save_result(later, "x", BODY))
        self.refused("STEP_CLOSED", journal.abandon_attempt, later, OWNER)
        journal = self.fresh()
        _root, step, first = self.attempted(journal)
        self.refused("RESULT_CRITERION_MISMATCH", journal.accept, first, OWNER, journal.save_result(first, WORKER, b"wrong"))
        journal.retry(step, OWNER, delivered, after_attempt=first)
        self.refused("ATTEMPT_SUPERSEDED", journal.abandon_attempt, first, OWNER)

    def test_a_successor_starts_once_the_silent_executor_is_given_up(self):
        for again in ({"actor": "x"}, {"model": "m", "model_version": "2"}, {"model": "m", "model_version": "1"}):
            with self.subTest(successor=again):
                journal = self.fresh()
                _root, step, _top = self.branch_of_two(journal)
                running = self.enabled(journal, step, OWNER, model="m", model_version="1")
                same = again == {"model": "m", "model_version": "1"}
                if same:
                    self.refused("ACTIVATION_TARGET_UNCHANGED", journal.select_activation, step, OWNER, **again, after_attempt=running)
                    journal.abandon_attempt(running, OWNER)
                chosen = journal.select_activation(step, OWNER, **again, after_attempt=running)
                self.assertEqual(journal.select_activation(step, OWNER, **again, after_attempt=running), chosen)
                journal.deliver_activation(chosen, delivered)
                journal.confirm_readiness(chosen, ready)
                if not same:
                    self.refused("PREVIOUS_OUTCOME_UNRESOLVED", journal.enable_activation, chosen)
                    self.journal().abandon_attempt(running, OWNER)
                self.assertEqual(journal.branch(step)["active_attempt"]["id"], running)
                journal.enable_activation(chosen)
                self.assertEqual(journal.branch(step)["active_attempt"]["id"], chosen)
                self.refused("ATTEMPT_SUPERSEDED", journal.save_result, running, WORKER, BODY)
                actor = again.get("actor", WORKER)
                self.assertEqual(journal.accept(chosen, OWNER, journal.save_result(chosen, actor, BODY))["status"], "ACCEPTED")

    def test_a_late_result_counts_until_a_successor_starts(self):
        journal = self.journal()
        _root, step, _top = self.branch_of_two(journal)
        running = self.enabled(journal, step, OWNER)
        journal.abandon_attempt(running, OWNER)
        binding = journal.attempt_binding(running)
        self.assertEqual(journal.transport_authority(binding, "RESULT_RETURN"), {"closed": False, "current": True})
        chosen = journal.select_activation(step, OWNER, actor="x", after_attempt=running)
        journal.deliver_activation(chosen, delivered)
        journal.confirm_readiness(chosen, ready)
        self.assertEqual(journal.accept(running, OWNER, journal.save_result(running, WORKER, BODY))["status"], "ACCEPTED")
        self.refused("STEP_CLOSED", journal.enable_activation, chosen)
        self.assertFalse(journal.branch(step)["waiting"])

    def test_a_result_that_came_back_is_judged_before_a_successor_starts(self):
        for body in (BODY, b"wrong"):
            for way in ("a choice", "a retry"):
                with self.subTest(result=body, successor=way):
                    journal = self.fresh()
                    if way == "a choice":
                        _root, step, _top = self.branch_of_two(journal)
                        first = self.enabled(journal, step, OWNER)
                        chosen = journal.select_activation(step, OWNER, actor="x", after_attempt=first)
                        journal.deliver_activation(chosen, delivered)
                        journal.confirm_readiness(chosen, ready)
                        start, code = (lambda: journal.enable_activation(chosen)), "PREVIOUS_OUTCOME_UNRESOLVED"
                    else:
                        _root, step, first = self.attempted(journal)
                        start = lambda: journal.retry(step, OWNER, delivered, after_attempt=first)
                        code = "RETRY_REJECTION_REQUIRED"
                    journal.abandon_attempt(first, OWNER)
                    journal.save_result(first, WORKER, body)
                    self.refused(code, start)
                    if body == BODY:
                        self.assertEqual(journal.accept(first, OWNER)["status"], "ACCEPTED")
                        self.refused("STEP_CLOSED", start)
                    else:
                        self.refused("RESULT_CRITERION_MISMATCH", journal.accept, first, OWNER)
                        start()
                        self.assertNotEqual(journal.branch(step)["active_attempt"]["id"], first)
        # What passed waits for the children of its step, and no other attempt does the work again.
        journal = self.fresh()
        root, _step = self.assigned(journal)
        whole = journal.dispatch(root, OWNER, delivered)
        journal.save_result(whole, OWNER, b"all")
        journal.abandon_attempt(whole, OWNER)
        self.refused("REQUIRED_CHILD_PENDING", journal.accept, whole, OWNER)
        self.refused("RETRY_REJECTION_REQUIRED", journal.retry, root, OWNER, self.fail, after_attempt=whole)

    def test_a_result_that_no_criterion_can_judge_holds_the_step_no_longer_than_its_issuer_wants(self):
        def breaks(_body):
            raise ValueError("no form that this criterion reads")

        for criterion, code in ((breaks, "CRITERION_EVALUATION_FAILED"), (len, "CRITERION_VERDICT_INVALID")):
            for first in ("the criterion", "the issuer"):
                with self.subTest(refusal=code, first=first):
                    journal = self.fresh(criteria={("criterion", "1"): criterion})
                    _root, step, attempt = self.attempted(journal, expected={"id": "criterion", "version": "1"})
                    artifact = journal.save_result(attempt, WORKER, b"wrong")
                    acts = [lambda: [self.refused(code, journal.accept, attempt, OWNER) for _ in range(2)],
                            lambda: journal.abandon_attempt(attempt, OWNER)]
                    for act in acts if first == "the criterion" else reversed(acts):
                        self.refused("RETRY_REJECTION_REQUIRED", journal.retry, step, OWNER, self.fail, after_attempt=attempt)
                        act()
                    second = journal.retry(step, OWNER, delivered, after_attempt=attempt)
                    self.assertEqual(journal.branch(step)["active_attempt"]["id"], second)
                    self.assertEqual([event["ref"] for event in journal.branch(step)["history"]
                                      if event["kind"] == "criterion_failed"], [artifact])

    def test_the_start_of_a_successor_asks_for_a_return_that_the_journal_has_not_seen(self):
        def returned(binding, body=b"late"):
            return {"profile": NATIVE, "body_sha256": sha256(body), "binding_sha256": fingerprint(binding),
                    "dispatch_transition_id": "ledger-" + fingerprint(binding),
                    "detail": {"payload": {"body_b64": b64encode(body).decode()}}}

        def fails(_binding):
            raise RuntimeError("the reader went away")

        def store_is_locked():
            with closing(sqlite3.connect(self.path, timeout=0)) as other:
                try:
                    other.execute("BEGIN IMMEDIATE")
                except sqlite3.OperationalError:
                    return True
                return False

        for way in ("a choice", "a retry"):
            with self.subTest(successor=way):
                journal, asked, answers = self.fresh(), [], {"reader": returned}

                def reader(binding):
                    asked.append((binding["attempt_id"], store_is_locked()))
                    return answers["reader"](binding)

                journal.bind_return_reader(reader)
                if way == "a choice":
                    _root, step, _top = self.branch_of_two(journal)
                    first = journal.select_activation(step, OWNER)
                    journal.deliver_activation(first, natively)
                    journal.confirm_readiness(first, ready)
                    journal.enable_activation(first)
                    chosen = journal.select_activation(step, OWNER, actor="x", after_attempt=first)
                    journal.deliver_activation(chosen, natively)
                    journal.confirm_readiness(chosen, ready)
                    start, code = (lambda: journal.enable_activation(chosen)), "PREVIOUS_OUTCOME_UNRESOLVED"
                else:
                    root, step, first = self.attempted(journal, prove=natively)
                    start = lambda: journal.retry(step, OWNER, natively, after_attempt=first)
                    code = "RETRY_REJECTION_REQUIRED"
                self.refused(code, start)
                self.assertEqual(asked, [], "an attempt that still works is not asked about")
                journal.abandon_attempt(first, OWNER)
                self.refused("RETURN_UNREAD", start)
                self.assertEqual(asked, [(first, True)], "the reader is asked once, with the store locked")
                answers["reader"] = fails
                self.refused("RETURN_UNCONFIRMED", start)
                answers["reader"] = returned
                self.assertEqual(journal.recover_return(first)["status"], "RESULT_STORED")
                self.refused(code, start)
                self.refused("RESULT_CRITERION_MISMATCH", journal.accept, first, OWNER)
                start()
                now = journal.branch(step)["active_attempt"]["id"]
                self.assertNotEqual(now, first)
                start()
                self.assertEqual(journal.branch(step)["active_attempt"]["id"], now)
                # One that returned nothing makes way. What comes after the start is late, and nobody asks for it.
                journal.abandon_attempt(now, OWNER)
                answers["reader"] = lambda binding: None
                if way == "a choice":
                    later = self.enabled(journal, step, OWNER, actor="y", after_attempt=now)
                else:
                    later = journal.retry(step, OWNER, delivered, after_attempt=now)
                    answers["reader"] = returned
                    self.assertEqual(journal.retry(step, OWNER, delivered, after_attempt=now), later)
                    self.enabled(journal, root, OWNER)
                # A result without a native return comes to this journal alone, so there is nobody to ask.
                answers["reader"] = returned
                asked.clear()
                journal.abandon_attempt(later, OWNER)
                self.enabled(journal, step, OWNER, actor="z", after_attempt=later)
                self.assertEqual(asked, [])

    def test_a_start_asks_a_reader_unless_the_delivery_is_known_to_have_gone_another_way(self):
        for way in ("a choice", "a retry"):
            for sent, prove, code in (("through the Ledger", natively, "RETURN_READER_REQUIRED"), ("another way", delivered, None),
                                      ("nobody knows how", None, "RETURN_READER_REQUIRED")):
                with self.subTest(successor=way, sent=sent):
                    journal = self.fresh()
                    root, step = self.assigned(journal)
                    first = self.silent(journal, step) if prove is None else journal.dispatch(step, OWNER, prove)
                    # Another process on the same store, which nobody gave a reader.
                    peer = self.journal()
                    peer.abandon_attempt(first, OWNER)
                    if way == "a choice":
                        self.enabled(journal, root, OWNER)
                        chosen = journal.select_activation(step, OWNER, actor="x", after_attempt=first)
                        journal.deliver_activation(chosen, delivered)
                        journal.confirm_readiness(chosen, ready)
                        start = lambda: peer.enable_activation(chosen)
                    else:
                        start = lambda: peer.retry(step, OWNER, delivered, after_attempt=first)
                    if code is not None:
                        self.refused(code, start)
                        self.assertEqual(journal.branch(step)["active_attempt"]["id"], first)
                        peer.bind_return_reader(lambda _binding: None)
                    start()
                    self.assertNotEqual(journal.branch(step)["active_attempt"]["id"], first)

    def test_a_return_waits_for_the_delivery_that_the_journal_never_learned_of(self):
        body = b"late"
        returned = lambda binding: {
            "profile": NATIVE, "body_sha256": sha256(body), "binding_sha256": fingerprint(binding),
            "dispatch_transition_id": "ledger-" + fingerprint(binding), "detail": {"payload": {"body_b64": b64encode(body).decode()}}}
        for way in ("a choice", "a retry"):
            with self.subTest(successor=way):
                journal = self.fresh()
                root, step = self.assigned(journal)
                first = self.silent(journal, step)
                journal.abandon_attempt(first, OWNER)
                if way == "a choice":
                    self.enabled(journal, root, OWNER)
                    chosen = journal.select_activation(step, OWNER, actor="x", after_attempt=first)
                    journal.deliver_activation(chosen, natively)
                    journal.confirm_readiness(chosen, ready)
                    start, code = (lambda: journal.enable_activation(chosen)), "PREVIOUS_OUTCOME_UNRESOLVED"
                else:
                    start = lambda: journal.retry(step, OWNER, natively, after_attempt=first)
                    code = "RETRY_REJECTION_REQUIRED"
                journal.bind_return_reader(returned)
                self.refused("RETURN_UNREAD", start)
                self.refused("DISPATCH_OUTCOME_UNKNOWN", journal.recover_return, first)
                self.assertEqual(journal.dispatch(step, OWNER, SimpleNamespace(reconcile=natively)), first)
                self.assertEqual(journal.recover_return(first)["status"], "RESULT_STORED")
                self.refused(code, start)
                self.refused("RESULT_CRITERION_MISMATCH", journal.accept, first, OWNER)
                start()
                self.assertNotEqual(journal.branch(step)["active_attempt"]["id"], first)
        # Nothing holds the step when the reader has seen no return.
        journal = self.fresh()
        _root, step = self.assigned(journal)
        first = self.silent(journal, step)
        journal.abandon_attempt(first, OWNER)
        journal.bind_return_reader(lambda _binding: None)
        self.assertNotEqual(journal.retry(step, OWNER, natively, after_attempt=first), first)

    def test_an_assignment_that_was_given_up_is_not_sent_late(self):
        journal = self.journal()
        _root, step = self.assigned(journal)
        ask, seen = journal.transport_authority, []

        def slow(binding):
            seen.append(ask(binding, "TASK_DELEGATE"))
            self.journal().abandon_attempt(binding["attempt_id"], OWNER)
            seen.extend(ask(binding, action) for action in ("TASK_DELEGATE", "RESULT_RETURN"))
            raise OSError("the authority to send was gone")

        self.refused("DISPATCH_OUTCOME_UNKNOWN", journal.dispatch, step, OWNER, slow)
        self.assertEqual(seen, [{"closed": False, "current": True}, {"closed": False, "current": False},
                                {"closed": False, "current": True}])
        # What was delivered before that is still read, and it changes nothing about the abandonment.
        reader = SimpleNamespace(reconcile=delivered)
        attempt = journal.dispatch(step, OWNER, reader)
        self.assertEqual(journal.branch(step)["active_attempt"], {
            "id": attempt, "ordinal": 1, "actor": WORKER, "confirmed": True, "abandoned": True})

    def test_an_assignment_that_was_taken_back_is_not_handed_to_its_prover(self):
        """Its issuer can take it back after the attempt is reserved and before the prover is called."""
        for way in ("a plain assignment", "a retry", "a choice"):
            with self.subTest(way=way):
                journal = self.fresh()
                root, step = self.assigned(journal)
                call = partial(journal.dispatch, step, OWNER)
                if way == "a retry":
                    first = self.silent(journal, step)
                    journal.abandon_attempt(first, OWNER)
                    call = partial(journal.retry, step, OWNER, after_attempt=first)
                elif way == "a choice":
                    self.enabled(journal, root, OWNER)
                    call = partial(journal.deliver_activation, journal.select_activation(step, OWNER))
                hand_on = journal._confirm_dispatch

                def taken_back(row, *arguments):
                    peer = self.journal()
                    (peer.withdraw_activation if way == "a choice" else peer.abandon_attempt)(row["id"], OWNER)
                    return hand_on(row, *arguments)

                with patch.object(journal, "_confirm_dispatch", taken_back):
                    self.refused("TRANSPORT_AUTHORITY_STALE", call, self.fail)

    def test_an_authority_is_taken_back_while_no_envelope_is_stored(self):
        """An address asks the journal and then stores. No envelope is stored from the check on until the change can be read,
        and the connectors do not wait as well while the store is waited for."""
        def store():
            """What another process reads in the store, and whether it could write there."""
            with closing(sqlite3.connect(self.path, timeout=0)) as other:
                rows = sum(other.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in ("attempt", "event"))
                try:
                    other.execute("BEGIN IMMEDIATE")
                except sqlite3.OperationalError:
                    return rows, "locked"
                return rows, "free"

        for call in ("give up", "withdraw", "start a choice", "start a retry"):
            with self.subTest(call=call):
                journal = self.fresh()
                _root, step, _top = self.branch_of_two(journal)
                first = journal.dispatch(step, OWNER, delivered)
                act = partial(journal.abandon_attempt, first, OWNER)
                if call != "give up":
                    act()
                    act = partial(journal.retry, step, OWNER, delivered, after_attempt=first)
                if call in ("withdraw", "start a choice"):
                    chosen = journal.select_activation(step, OWNER, actor="x", after_attempt=first)
                    act = partial(journal.withdraw_activation, chosen, OWNER)
                if call == "start a choice":
                    journal.deliver_activation(chosen, delivered)
                    journal.confirm_readiness(chosen, ready)
                    act = partial(journal.enable_activation, chosen)
                before, seen, failure = store()[0], [], OSError("the index of the connector is away")

                @contextmanager
                def hold():
                    seen.append(store())
                    yield
                    seen.append(store())

                def fails():
                    raise failure

                journal.bind_return_reader(lambda _binding: None, fails)
                self.assertIs(self.refused("STORE_UNAVAILABLE", act).__cause__, failure)
                journal.bind_return_reader(lambda _binding: None, hold)
                act()
                self.assertEqual(seen[0], (before, "locked"), "a connector waits only for a start that has the store")
                self.assertGreater(seen[1], (before, "locked"), "the envelopes are held until the change is recorded")

    def test_what_a_call_asks_cannot_end_its_transaction(self):
        """A criterion, a reader of returns and a hold run inside the transaction of the journal that asks them."""
        for asked in ("a criterion", "a reader", "a hold"):
            with self.subTest(asked=asked):
                inside = []

                def calls_back(given=None):
                    self.refused("STORE_UNAVAILABLE", journal.abandon_attempt, first, OWNER)
                    inside.append(journal.db.in_transaction)
                    return True if given == BODY else None

                @contextmanager
                def hold():
                    if asked == "a hold":
                        calls_back()
                    yield

                journal = self.fresh(criteria={("c", "1"): calls_back})
                step = journal.root(OWNER, "assemble", {"id": "c", "version": "1"}, (), 0)
                if asked == "a criterion":
                    first = journal.dispatch(step, OWNER, delivered)
                    journal.save_result(first, OWNER, BODY)
                    self.assertEqual(journal.accept(first, OWNER)["status"], "ACCEPTED")
                else:
                    first = self.silent(journal, step)
                    journal.abandon_attempt(first, OWNER)
                    journal.bind_return_reader(calls_back if asked == "a reader" else lambda _binding: None, hold)
                    journal.retry(step, OWNER, delivered, after_attempt=first)
                    self.assertEqual(journal.branch(step)["active_attempt"]["ordinal"], 2)
                self.assertEqual(inside, [True])

    def test_a_transaction_that_somebody_else_left_open_is_not_ended(self):
        journal = self.journal()
        journal.db.execute("CREATE TABLE note (text TEXT)")
        journal.db.execute("INSERT INTO note VALUES ('kept')")
        self.refused("STORE_UNAVAILABLE", self.assigned, journal)
        journal.db.commit()
        self.assigned(journal)
        self.assertEqual([row["text"] for row in journal.db.execute("SELECT text FROM note")], ["kept"])

    def test_a_call_whose_transaction_ended_inside_records_nothing(self):
        """SQLite ends a transaction itself when its disk fails, for example under a read of a criterion that then goes on."""
        def criterion(_body):
            if not asked:
                asked.append("once")
                raise ValueError("no verdict")
            journal.db.rollback()
            for each in (journal, self.journal()):
                try:
                    each.retry(step, OWNER, delivered, after_attempt=first)
                except Rejected as refusal:
                    asked.append(str(refusal))
            return True

        asked, journal = [], self.journal(criteria={("c", "1"): criterion})
        step = journal.root(OWNER, "assemble", {"id": "c", "version": "1"}, (), 0)
        first = journal.dispatch(step, OWNER, delivered)
        journal.save_result(first, OWNER, BODY)
        self.refused("CRITERION_EVALUATION_FAILED", journal.accept, first, OWNER)
        journal.abandon_attempt(first, OWNER)
        self.refused("STORE_UNAVAILABLE", journal.accept, first, OWNER)
        self.assertEqual(asked, ["once", "STORE_UNAVAILABLE"], "the call around it is still under way, and only another journal goes on")
        branch = journal.branch(step)
        self.assertEqual((branch["waiting"], branch["active_attempt"]["ordinal"]), (True, 2))
        self.assertNotIn("result_accepted", [event["kind"] for event in branch["history"]])

    def test_a_connector_that_does_not_let_go_changes_no_answer_of_the_journal(self):
        journal, failure = self.journal(), OSError("the index of the connector is away")
        _root, step = self.assigned(journal)
        first = self.silent(journal, step)
        journal.abandon_attempt(first, OWNER)

        @contextmanager
        def fails():
            yield
            raise failure

        @contextmanager
        def swallows():
            with suppress(Rejected):
                yield

        start = partial(journal.retry, step, OWNER, self.fail, after_attempt=first)
        for hold in (fails, swallows):
            journal.bind_return_reader(lambda _binding: None, hold)
            self.refused("EXECUTOR_INVALID", start, actor=7)
        journal.bind_return_reader(lambda _binding: None, fails)
        self.assertIs(self.refused("ENVELOPES_STILL_HELD", start).__cause__, failure)
        self.assertEqual(journal.branch(step)["active_attempt"]["ordinal"], 2, "the start is recorded")

    def test_a_lost_assignment_is_followed_by_a_retry_that_says_so(self):
        journal = self.journal()
        _root, step = self.assigned(journal)
        leaf = lambda attempt: journal.dispatch_grants(attempt)[-1]
        first = self.silent(journal, step)
        self.refused("RETRY_REJECTION_REQUIRED", journal.retry, step, OWNER, self.fail, after_attempt=first)
        journal.abandon_attempt(first, OWNER)
        again = {"after_attempt": first}
        second = self.silent(journal, step, again)
        self.assertEqual((leaf(second), journal.branch(step)["active_attempt"]["ordinal"]), (leaf(first), 2),
                         "the same executor works under the same grant")
        journal.abandon_attempt(second, OWNER)
        third = self.silent(journal, step, {"after_attempt": second, "actor": "x"})
        self.assertEqual({key: value for key, value in leaf(third).items() if key != "id"},
                         {**{key: value for key, value in leaf(first).items() if key != "id"},
                          "actor": "x", "replaces_unconfirmed": second})
        journal.abandon_attempt(third, OWNER)
        fourth = journal.retry(step, OWNER, delivered, after_attempt=third, actor="y")
        self.assertEqual(leaf(fourth)["replaces_unconfirmed"], third)
        journal.abandon_attempt(fourth, OWNER)
        fifth = self.silent(journal, step, {"after_attempt": fourth, "actor": "z"})
        self.assertEqual(leaf(fifth)["previous_grant_id"], leaf(fourth)["id"])
        self.assertNotIn("replaces_unconfirmed", leaf(fifth), "the grant of a confirmed attempt is named itself")
        # The last grant that was confirmed stays the predecessor, over a lost retry and for a choice alike.
        journal.abandon_attempt(fifth, OWNER)
        sixth = journal.retry(step, OWNER, delivered, after_attempt=fifth, actor="w")
        self.assertEqual((leaf(sixth)["previous_grant_id"], leaf(sixth)["replaces_unconfirmed"]), (leaf(fourth)["id"], fifth))
        self.assertEqual(journal.accept(sixth, OWNER, journal.save_result(sixth, "w", BODY))["status"], "ACCEPTED")
        journal = self.fresh()
        _root, step, _top = self.branch_of_two(journal)
        first = journal.dispatch(step, OWNER, delivered)
        journal.abandon_attempt(first, OWNER)
        lost = self.silent(journal, step, {"after_attempt": first, "actor": "x"})
        journal.abandon_attempt(lost, OWNER)
        chosen = self.enabled(journal, step, OWNER, actor="x", after_attempt=lost)
        self.assertEqual(leaf(chosen)["previous_grant_id"], leaf(first)["id"])
        self.assertEqual(leaf(chosen)["activation"]["previous_attempt"], lost)
        self.assertNotIn("replaces_unconfirmed", leaf(chosen))

    def test_a_grant_that_an_earlier_attempt_brought_to_the_ledger_stays_the_predecessor(self):
        for way in ("a choice", "a retry"):
            with self.subTest(successor=way):
                journal = self.fresh()
                leaf = lambda attempt: journal.dispatch_grants(attempt)[-1]
                root, step, first = self.attempted(journal)
                journal.abandon_attempt(first, OWNER)
                again = self.silent(journal, step, {"after_attempt": first})
                self.assertEqual(leaf(again), leaf(first), "the same executor works under the same grant")
                journal.abandon_attempt(again, OWNER)
                if way == "a retry":
                    later = journal.retry(step, OWNER, delivered, after_attempt=again, actor="x")
                    self.assertEqual(leaf(later)["replaces_unconfirmed"], again)
                else:
                    self.enabled(journal, root, OWNER)
                    later = journal.select_activation(step, OWNER, actor="x", after_attempt=again)
                self.assertEqual(leaf(later)["previous_grant_id"], leaf(first)["id"])

    def test_a_step_with_children_is_given_up_and_keeps_its_actor(self):
        journal = self.journal()
        root = journal.root(OWNER, "assemble", b"all", ("B",), 1)
        first = self.silent(journal, root)
        journal.abandon_attempt(first, OWNER)
        self.refused("DELEGATION_TRANSFER_REQUIRED", journal.retry, root, OWNER, self.fail, after_attempt=first, actor="x")
        second = journal.retry(root, OWNER, delivered, after_attempt=first)
        self.assertEqual(journal.dispatch_grants(second), journal.dispatch_grants(first))

    def test_a_choice_without_an_executor_keeps_the_one_of_its_predecessor(self):
        journal = self.journal()
        _root, step, _top = self.branch_of_two(journal)
        first = journal.dispatch(step, OWNER, delivered)
        wrong = journal.save_result(first, WORKER, b"wrong")
        self.refused("RESULT_CRITERION_MISMATCH", journal.accept, first, OWNER, wrong)
        second = journal.retry(step, OWNER, delivered, after_attempt=first, actor="x")
        choice = {"model": "m", "model_version": "1", "after_attempt": second}
        chosen = journal.select_activation(step, OWNER, **choice)
        self.assertEqual(journal.branch(step)["activation_attempt"]["actor"], "x")
        self.assertEqual(journal.select_activation(step, OWNER, **choice), chosen)
        self.assertEqual(journal.select_activation(step, OWNER, actor="x", **choice), chosen)
        self.refused("ACTIVATION_CHOICE_CONFLICT", journal.select_activation, step, OWNER, actor=WORKER, **choice)

    def test_the_authority_of_a_choice_ends_with_its_successor_and_not_with_its_parent(self):
        journal = self.journal()
        root, step, top = self.branch_of_two(journal)
        ask = journal.transport_authority
        select = lambda name, version, after=None: journal.select_activation(
            name, OWNER, model="m", model_version=version, after_attempt=after)

        def enable(attempt):
            journal.deliver_activation(attempt, delivered)
            journal.confirm_readiness(attempt, ready)
            journal.enable_activation(attempt)

        def reject(attempt, actor):
            wrong = journal.save_result(attempt, actor, b"wrong")
            self.refused("RESULT_CRITERION_MISMATCH", journal.accept, attempt, OWNER, wrong)

        first = select(step, "1")
        pending = journal._activation_state(first)["binding"]
        self.assertEqual(ask(pending, "RESULT_RETURN"), {"closed": False, "current": False})
        enable(first)
        binding = journal.attempt_binding(first)
        reject(top, OWNER)
        enable(select(root, "2", top))
        # The executor that was enabled goes on under the choice it was given, and nobody is assigned under it any more.
        self.assertEqual(ask(binding, "RESULT_RETURN"), {"closed": False, "current": True})
        self.refused("ACTIVATION_PARENT_CHANGED", ask, binding, "TASK_DELEGATE")
        self.assertEqual(journal.deliver_activation(first, None), first, "a recorded delivery is only read")
        reject(first, WORKER)
        enable(select(step, "2", first))
        for action in ("TASK_DELEGATE", "RESULT_RETURN"):
            with self.subTest(superseded=action):
                self.assertEqual(ask(binding, action), {"closed": False, "current": False})

    def test_a_plain_attempt_goes_on_while_its_successor_is_chosen(self):
        journal = self.journal()
        root, step = self.assigned(journal)
        self.enabled(journal, root, OWNER)
        plain = journal.dispatch(step, OWNER, delivered)
        chosen = journal.select_activation(step, OWNER, actor="x", after_attempt=plain)
        self.assertEqual(journal.dispatch(step, OWNER, delivered), plain)
        binding = {**journal.attempt_binding(plain)}
        self.assertEqual(journal.transport_authority(binding, "RESULT_RETURN"), {"closed": False, "current": True})
        self.assertEqual(journal.transport_authority(binding, "TASK_DELEGATE"), {"closed": False, "current": False})
        choice = json.loads(journal.db.execute("SELECT binding FROM attempt WHERE id = ?", (chosen,)).fetchone()[0])
        self.assertEqual(journal.transport_authority(choice, "TASK_DELEGATE"), {"closed": False, "current": True})
        self.assertEqual(journal.transport_authority(choice, "RESULT_RETURN"), {"closed": False, "current": False})
        journal.deliver_activation(chosen, delivered)
        self.refused("ACTIVATION_NOT_ENABLED", journal.save_result, chosen, "x", BODY)
        journal.confirm_readiness(chosen, ready)
        self.refused("PREVIOUS_OUTCOME_UNRESOLVED", journal.enable_activation, chosen)
        journal.accept(plain, OWNER, journal.save_result(plain, WORKER, BODY))
        self.assertEqual(journal.transport_authority(choice, "TASK_DELEGATE"), {"closed": True, "current": True})
        for label, call in (("enable", lambda: journal.enable_activation(chosen)),
                            ("choose", lambda: journal.select_activation(step, OWNER, after_attempt="none"))):
            with self.subTest(closed=label):
                self.refused("STEP_CLOSED", call)

    def test_a_choice_stands_on_the_enablement_of_its_parent(self):
        journal = self.journal()
        root, step = self.assigned(journal)
        select = journal.select_activation
        self.refused("ACTIVATION_PARENT_NOT_ENABLED", select, step, OWNER)
        journal.dispatch(root, OWNER, delivered)
        self.refused("ACTIVATION_PARENT_NOT_ENABLED", select, step, OWNER)
        journal = self.fresh()
        root, step, top = self.branch_of_two(journal)
        chosen = journal.select_activation(step, OWNER)
        journal._parent_enablement(root, OWNER)
        self.refused("ACTIVATION_PARENT_NOT_ENABLED", journal._parent_enablement, root, WORKER)
        binding, grant = journal._activation_rows(chosen)[2:]
        for field in ("parent_attempt", "parent_enablement"):
            with self.subTest(changed=field):
                changed = {**binding, "activation": {**binding["activation"], field: "x"}}
                self.refused("ACTIVATION_PARENT_CHANGED", journal._require_open_activation, changed, grant)
        self.assertEqual(journal.transport_authority(binding, "TASK_DELEGATE"), {"closed": False, "current": True})
        journal.db.execute("PRAGMA foreign_keys = OFF")
        self.tamper("INSERT INTO acceptance VALUES (?, 'x', 'x')", root)
        self.refused("ACTIVATION_PARENT_NOT_ENABLED", journal.transport_authority, binding, "TASK_DELEGATE")
        self.refused("ACTIVATION_PARENT_NOT_ENABLED", journal.deliver_activation, chosen, delivered)
        self.tamper("DELETE FROM acceptance")
        with patch.object(journal, "_active_attempt", return_value=journal._find("attempt", top)):
            self.tamper("UPDATE activation SET enabled_id = NULL WHERE attempt = ?", top)
            self.refused("ACTIVATION_PARENT_NOT_ENABLED", journal._parent_enablement, root, OWNER)

    def test_a_readiness_is_held_field_by_field(self):
        journal = self.journal()
        root, _step = self.assigned(journal)
        attempt = journal.select_activation(root, OWNER, model="m", model_version="1")
        journal.deliver_activation(attempt, delivered)
        proof = ready(journal.readiness_binding(attempt))
        without = lambda name: {key: value for key, value in proof.items() if key != name}
        for label, observed in {
            "no object": ["READY"], "an id that is no text": {**proof, "id": 7}, "an empty id": {**proof, "id": " "},
            "no id": without("id"), "another status": {**proof, "status": "BUSY"}, "another binding": {**proof, "binding_sha256": "x"},
            "another executor": {**proof, "actor": "x"}, "another model": {**proof, "model": "n"},
            "another version": {**proof, "model_version": "2"}, "no model": without("model"), "no version": without("model_version"),
            "a part nobody can store": {**proof, "more": object()}, "an id nobody can store": {**proof, "id": "\ud800"},
            "a part that reads back otherwise": {**proof, "more": {2: "a", 10: "b"}},
        }.items():
            with self.subTest(readiness=label):
                self.refused("READINESS_BINDING_MISMATCH", journal.confirm_readiness, attempt, lambda _binding: observed)
        failure = OSError("the runner went away")

        def fails(_binding):
            raise failure

        self.assertIs(self.refused("READINESS_UNOBSERVED", journal.confirm_readiness, attempt, fails).__cause__, failure)
        self.refused("READINESS_UNOBSERVED", journal.confirm_readiness, attempt, lambda _binding: None)

        def another_first(binding):
            with Lineage(self.path) as rival:
                rival.confirm_readiness(attempt, lambda _binding: {**proof, "id": "runner-2"})
            return proof

        self.refused("READINESS_BINDING_MISMATCH", journal.confirm_readiness, attempt, another_first)
        # Two callers that read the same answer record it once.
        journal = self.fresh()
        root, _step = self.assigned(journal)
        attempt = journal.select_activation(root, OWNER)
        journal.deliver_activation(attempt, delivered)
        answers = []

        def same_first(binding):
            with Lineage(self.path) as rival:
                answers.append(rival.confirm_readiness(attempt, ready))
            return ready(binding)

        self.assertEqual([journal.confirm_readiness(attempt, same_first)], answers)
        self.assertEqual([event["kind"] for event in journal.branch(root)["history"]].count("activation_ready"), 1)
        # A step that is closed asks no runner, and one that closes while the runner answers records nothing.
        again = self.fresh()
        root, _step = self.assigned(again)
        attempt = again.select_activation(root, OWNER)
        again.deliver_activation(attempt, delivered)
        again.db.execute("PRAGMA foreign_keys = OFF")
        asked = []

        def closes(binding):
            asked.append(binding)
            self.tamper("INSERT INTO acceptance VALUES (?, 'x', 'x')", root)
            return ready(binding)

        self.refused("STEP_CLOSED", again.confirm_readiness, attempt, closes)
        self.refused("STEP_CLOSED", again.confirm_readiness, attempt, closes)
        self.assertEqual((len(asked), again.activation(attempt)["readiness_id"]), (1, None))
        again = self.fresh()
        root, _step = self.assigned(again)
        attempt = again.select_activation(root, OWNER)
        again.deliver_activation(attempt, delivered)
        unnamed = ready(again.readiness_binding(attempt))
        for field in ("model", "model_version"):
            with self.subTest(silent=field):
                self.refused("READINESS_BINDING_MISMATCH", again.confirm_readiness, attempt,
                             lambda _binding: {key: value for key, value in unnamed.items() if key != field})

    def test_a_stored_activation_is_held_to_its_proofs(self):
        journal = self.journal()
        root, step, top = self.branch_of_two(journal)
        row = dict(journal.db.execute("SELECT * FROM activation").fetchone())
        other = canonical({**json.loads(row["readiness"]), "id": "runner-2"})
        for label, column, value, code in (
            ("no JSON", "readiness", "{", "READINESS_BINDING_MISMATCH"),
            ("no text", "readiness", b"\xff", "READINESS_BINDING_MISMATCH"),
            ("another readiness", "readiness", other, "READINESS_BINDING_MISMATCH"),
            ("another readiness id", "readiness_id", "x", "READINESS_BINDING_MISMATCH"),
            ("another enablement", "enabled_id", "x", "ENABLEMENT_BINDING_MISMATCH"),
        ):
            with self.subTest(stored=label):
                self.tamper(f"UPDATE activation SET {column} = ?", value)
                self.refused(code, journal.activation, top)
                self.refused(code, journal.select_activation, root, OWNER)
                self.refused(code, journal.transport_authority, json.loads(journal._find("attempt", top)["binding"]),
                             "RESULT_RETURN")
                self.tamper(f"UPDATE activation SET {column} = ?", row[column])
        self.tamper("UPDATE attempt SET transport = NULL, ledger = NULL WHERE id = ?", top)
        self.refused("READINESS_BINDING_MISMATCH", journal.activation, top)
        # An activation row beside a plain attempt.
        plain = self.fresh()
        _root, _step, attempt = self.attempted(plain)
        with closing(sqlite3.connect(self.path)) as store, store:
            store.execute("INSERT INTO activation(attempt) VALUES (?)", (attempt,))
        self.refused("ACTIVATION_BINDING_MISMATCH", plain.readiness_binding, attempt)

    def test_the_path_of_an_activation_is_held_link_by_link(self):
        journal = self.journal()
        root, step, top = self.branch_of_two(journal)
        chosen = journal.select_activation(step, OWNER)
        self.assertEqual([node["binding"]["step_id"] for node in journal.activation(chosen)["path"]], [root, step])
        states = {name: journal._activation_state(name) for name in (top, chosen)}

        def read(known):
            """These states by name, for a walk that ends within ten of them."""
            names = []

            def state(name):
                names.append(name)
                self.assertLessEqual(len(names), 10, "the walk does not end")
                return known[name]
            return state

        def shown(name, **changed):
            """The state of one attempt with these parts of its binding, choice, grant or enablement."""
            state = states[name]
            choice = {**state["binding"]["activation"], **changed.pop("choice", {})}
            return {**state, "binding": {**state["binding"], "activation": choice, **changed.pop("binding", {})}, **changed}

        for label, below, above in (
            ("no parent of a step that has one", shown(chosen, choice={"parent_attempt": None, "parent_enablement": None}), None),
            ("an enablement of no parent", None, shown(top, choice={"parent_enablement": "x"})),
            ("a circle", None, shown(top, choice={"parent_attempt": chosen})),
            ("a parent of another step", None, shown(top, binding={"step_id": step})),
            ("a parent of another task", None, shown(top, binding={"root_id": "other"})),
            ("a parent not enabled", None, shown(top, enabled_id=None)),
            ("another enablement", None, shown(top, enabled_id="x")),
            ("a parent of another executor", None, shown(top, binding={"actor": "x"})),
        ):
            with self.subTest(path=label):
                known = {chosen: below or states[chosen], top: above or states[top]}
                with patch.object(journal, "_activation_state", side_effect=read(known)):
                    self.refused("ACTIVATION_PARENT_MISMATCH", journal.activation, chosen)
        silent = {chosen: shown(chosen, choice={"parent_enablement": None}), top: shown(top, enabled_id=None)}
        with patch.object(journal, "_activation_state", side_effect=silent.__getitem__):
            self.refused("ACTIVATION_PARENT_MISMATCH", journal.activation, chosen)
        # The enabled root stands for a step that is not its child.
        journal = self.fresh()
        root = journal.root(OWNER, "assemble", b"all", ("B",), 3)
        middle = journal.delegate(root, OWNER, "B", OWNER, "coordinate", b"b", ("C",), 2)
        step = journal.delegate(middle, OWNER, "C", WORKER, "produce", BODY)
        top = self.enabled(journal, root, OWNER)
        self.enabled(journal, middle, OWNER)
        chosen = journal.select_activation(step, OWNER)
        states = {name: journal._activation_state(name) for name in (top, chosen)}
        skipped = {**states, chosen: shown(chosen, choice={"parent_attempt": top, "parent_enablement": states[top]["enabled_id"]})}
        with patch.object(journal, "_activation_state", side_effect=skipped.__getitem__):
            self.refused("ACTIVATION_PARENT_MISMATCH", journal.activation, chosen)

    def test_an_activation_is_enabled_after_the_attempt_it_names(self):
        journal = self.journal()
        root, step, _top = self.branch_of_two(journal)
        chosen = journal.select_activation(step, OWNER)
        journal.deliver_activation(chosen, delivered)
        journal.confirm_readiness(chosen, ready)
        with patch.object(journal, "_active_attempt", side_effect=lambda name: {"id": "another", "grant": "{}"}
                          if name == step else Lineage._active_attempt(journal, name)):
            self.refused("ACTIVATION_PREDECESSOR_MISMATCH", journal.enable_activation, chosen)
        self.refused("ATTEMPT_SUPERSEDED", self.superseded)

    def superseded(self):
        journal = self.fresh()
        _root, _step, attempt = self.attempted(journal)
        with patch.object(journal, "_active_attempt", return_value=None):
            journal.save_result(attempt, WORKER, BODY)

    # ---- reads -------------------------------------------------------------------------------
    def test_the_history_of_a_step_names_each_transition_once_and_in_order(self):
        journal = self.journal()
        root, step, _top = self.branch_of_two(journal)
        first = journal.dispatch(step, OWNER, delivered)
        journal.dispatch(step, OWNER, delivered)
        wrong = journal.save_result(first, WORKER, b"wrong")
        journal.save_result(first, WORKER, b"wrong")
        self.assertIsNone(journal.trace_result(wrong)["criterion_verdict"])
        for _ in range(2):
            self.refused("RESULT_CRITERION_MISMATCH", journal.accept, first, OWNER, wrong)
        second = journal.select_activation(step, OWNER, actor="x", after_attempt=first)
        journal.select_activation(step, OWNER, actor="x", after_attempt=first)
        self.assertIsNone(journal.branch(step)["activation_attempt"]["delivery_id"])
        for _ in range(2):
            journal.deliver_activation(second, delivered)
            readiness = journal.confirm_readiness(second, ready)
            enabled = journal.enable_activation(second)
        right = journal.save_result(second, "x", BODY)
        accepted = journal.accept(second, OWNER, right)["id"]
        journal.accept(second, OWNER, right)
        sent = {name: fingerprint(journal.attempt_binding(name)) for name in (first, second)}
        branch = journal.branch(step)
        self.assertEqual([(event["kind"], event["ref"]) for event in branch["history"]], [
            ("assigned", branch["grant"]["id"]),
            ("dispatch_intent_recorded", first), ("transport_stored", "courier-" + sent[first]),
            ("ledger_committed", "ledger-" + sent[first]), ("result_stored", wrong), ("result_rejected", wrong),
            ("dispatch_intent_recorded", second), ("activation_selected", second),
            ("transport_stored", "courier-" + sent[second]), ("ledger_committed", "ledger-" + sent[second]),
            ("activation_ready", readiness), ("activation_enabled", enabled),
            ("result_stored", right), ("result_accepted", accepted)])
        places = [event["seq"] for event in branch["history"]]
        self.assertEqual((places, branch["latest"]), (sorted(set(places)), branch["history"][-1]))
        self.assertEqual((branch["waiting"], journal.branch(root)["waiting"]), (False, True))
        self.assertEqual(branch["active_attempt"], {"id": second, "ordinal": 2, "actor": "x", "confirmed": True})
        self.assertEqual(branch["activation_attempt"], {
            "id": second, "actor": "x", "delivery_id": "courier-" + sent[second], "readiness_id": readiness,
            "enabled_id": enabled})
        for artifact, attempt, passed in ((wrong, first, False), (right, second, True)):
            with self.subTest(passed=passed):
                transport, ledger = delivered(journal.attempt_binding(attempt))
                trace = journal.trace_result(artifact)
                self.assertEqual(trace["path"], [branch, journal.branch(root)])
                self.assertEqual((trace["transport"], trace["ledger"]), (transport, ledger))
                self.assertIsNone(trace["return_proof"])
                self.assertEqual(trace["criterion_verdict"], {
                    "criterion": {"id": "expected-sha256", "version": "1"}, "passed": passed})

    def test_a_route_is_a_list_of_names(self):
        journal = self.journal()
        root, step = self.assigned(journal)
        self.assertEqual([branch["id"] for branch in journal.follow(["B"])], [root, step])
        for names in ("B", None, {"B": 1}):
            with self.subTest(names=names):
                self.refused("STEP_NAME_INVALID", journal.follow, names)
        self.refused("STEP_NAME_INVALID", journal.follow, ("a b",))


if __name__ == "__main__":
    unittest.main()
