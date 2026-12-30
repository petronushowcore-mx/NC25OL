"""Hold each check of the Ledger profile to a case that this check refuses.

The cases give the profile grant chains and authority answers of their own, so that one fact is wrong at a time.
Several cases change stored rows behind the profile's back, since the profile holds the rows of its attempt index,
the delivered bytes and the Ledger's records to one another. Most cases run in the demonstration mode.
"""

import argparse
from array import array
from contextlib import ExitStack, closing, contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import lineage_profile
from lineage_profile import ASSIGN, RETURN, LedgerProfile, ProfileRefused, actor_id, canonical, digest, sha
from test_profile import Lineage, Rejected, local_witness


DEPS = WORK = None
ROOT, A, B, OUTSIDER = "chief", "worker-a", "worker-b", "outsider"
VALID_FROM, VALID_UNTIL = "2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z"
BODY = b"the result"
PACKAGED = ("sdk/python/nc25_universal_ledger.py", "sdk/python/nc25_state_witness.py", "sdk/python/nc25ol_reader.py")


class Clock:
    def __init__(self):
        self.time = datetime(2026, 12, 15, 11, tzinfo=timezone.utc)

    def now(self):
        return self.time


class CountedTransport:
    """The configured transport with a list of the keys it was asked to send."""

    def __init__(self, inner):
        self.inner, self.sent, self.failure = inner, [], None

    def send_data(self, recipient, key, carrier, **options):
        self.sent.append(key)
        if self.failure is not None:
            raise self.failure
        return self.inner.send_data(recipient, key, carrier, **options)


class ProcessEnded(BaseException):
    """Stands for the end of a process at the step that raises it."""


def sealed(grant, **changed):
    """The grant with these fields, under the id they give it."""
    fields = {key: value for key, value in {**grant, **changed}.items() if key != "id"}
    return {**fields, "id": digest(fields)}


def root_grant(**changed):
    return sealed({"root_id": "root", "step_id": "root", "parent_grant_id": None, "issuer": ROOT, "actor": ROOT,
                   "action": "coordinate", "required_children": ["A", "B"], "depth": 2,
                   "criterion_sha256": sha(BODY)}, **changed)


def child_grant(parent, name="A", actor=A, **changed):
    return sealed({"root_id": "root", "step_id": parent["step_id"] + "/" + name, "parent_grant_id": parent["id"],
                   "issuer": parent["actor"], "actor": actor, "action": "work", "required_children": [], "depth": 0,
                   "criterion_sha256": sha(BODY)}, **changed)


def choice(attempt=None, enablement=None):
    return {"parent_attempt": attempt, "parent_enablement": enablement, "model": "alpha", "model_version": "1"}


class ProfileCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="profile-checks-", dir=WORK)
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.clock = Clock()
        self.chains, self.activations = {}, {}
        self.status = {"closed": False, "current": True}

    def fresh(self, **options):
        """A profile on a work folder of its own, for one case of a table."""
        self.doCleanups()
        self.setUp()
        return self.connect(**options)

    def connect(self, **changed):
        options = {"read_grants": lambda attempt: self.chains[attempt], "key_loader": lambda: b"k" * 32,
                   "root_actor": ROOT, "participants": (ROOT, A, B), "valid_from": VALID_FROM,
                   "valid_until": VALID_UNTIL, "clock": self.clock, "runtime_mode": "demonstration",
                   "read_activation": lambda attempt: self.activations[attempt],
                   "read_authority": lambda binding, action: dict(self.status), **changed}
        profile = LedgerProfile(DEPS, self.folder / "native", **options)
        profile.transport = CountedTransport(profile.transport)
        return profile

    def give(self, *chain, attempt="attempt-1", **changed):
        """Reserve an attempt for the last grant of this chain and return its binding."""
        self.chains[attempt] = list(chain)
        leaf = chain[-1]
        binding = {"root_id": leaf["root_id"], "step_id": leaf["step_id"], "grant_id": leaf["id"],
                   "attempt_id": attempt, "actor": leaf["actor"]}
        if "activation" in leaf:
            binding["activation"] = leaf["activation"]
        return {**binding, **changed}

    def leaf(self, **changed):
        """An attempt of worker A under the root."""
        root = root_grant()
        return self.give(root, child_grant(root), **changed)

    def refused(self, code, action, *args, **options):
        with self.assertRaises(ProfileRefused) as raised:
            action(*args, **options)
        self.assertEqual(str(raised.exception), code)

    @staticmethod
    def before(target, name, step):
        """Run a step once, right before the named call goes on."""
        call, steps = getattr(target, name), [step]

        def stepped(*args, **options):
            if steps:
                steps.pop()()
            return call(*args, **options)
        return patch.object(target, name, side_effect=stepped)

    def refused_by_ledger(self, profile, code, action, *args):
        with self.assertRaises(profile.sdk.ContractViolation) as raised:
            action(*args)
        self.assertEqual(raised.exception.code, code)

    def rows(self, profile, sql, *args):
        with closing(sqlite3.connect(profile.index)) as db, db:
            return db.execute(sql, args).fetchall()

    def permit(self, profile, binding):
        """The permit saved with the assignment."""
        (permit,), = self.rows(profile, "SELECT permit FROM phase WHERE attempt = ? AND action = ?",
                               binding["attempt_id"], ASSIGN)
        return permit

    def rewrite(self, profile, binding, change):
        """Change the saved record of the assignment in place."""
        (saved,), = self.rows(profile, "SELECT record FROM phase WHERE attempt = ? AND action = ?",
                              binding["attempt_id"], ASSIGN)
        record = json.loads(saved)
        change(record)
        self.rows(profile, "UPDATE phase SET record = ? WHERE attempt = ? AND action = ?",
                  canonical(record), binding["attempt_id"], ASSIGN)
        return record

    def saved_without_permit(self, profile, binding):
        """Leave the phase as a process does that ended before the Ledger answered."""
        with patch.object(profile.engine, "evaluate_intent", side_effect=ProcessEnded), \
                self.assertRaises(ProcessEnded):
            profile.prove(binding)
        self.assertIsNone(self.permit(profile, binding))

    def sent_without_answer(self, profile, binding):
        """Leave the phase with its permit and without a delivery."""
        profile.transport.failure = OSError("transport unavailable")
        with self.assertRaises(OSError):
            profile.prove(binding)
        profile.transport.failure = None
        self.assertIsNotNone(self.permit(profile, binding))


class ConfigurationTests(ProfileCase):
    def test_the_working_mode_is_the_default_and_needs_a_witness(self):
        self.refused("PROFILE_WITNESS_REQUIRED", self.connect, runtime_mode="working")
        options = {"read_grants": None, "key_loader": lambda: b"k" * 32, "root_actor": ROOT, "participants": (ROOT,),
                   "valid_from": VALID_FROM, "valid_until": VALID_UNTIL, "read_authority": lambda *_: None}
        self.refused("PROFILE_WITNESS_REQUIRED", LedgerProfile, DEPS, self.folder / "default", **options)

    def test_the_trust_key_is_at_least_32_bytes(self):
        for key in (b"k" * 31, b"", bytearray(b"k" * 32), "k" * 32, None):
            with self.subTest(key=key):
                self.refused("TRUST_KEY_REQUIRED", self.connect, key_loader=lambda: key)
        self.assertEqual(self.connect(key_loader=lambda: b"k" * 32).engine.status, "ACTIVE")

    def test_the_transport_authority_is_a_reader(self):
        for reader in (None, {"closed": False, "current": True}):
            with self.subTest(reader=reader):
                self.refused("TRANSPORT_AUTHORITY_REQUIRED", self.connect, read_authority=reader)

    def test_participants_are_named_and_hold_the_root(self):
        for people in ((A, B), (ROOT, ""), (ROOT, 7), (ROOT, "\ud800"), (), None, 7, (ROOT, [A])):
            with self.subTest(participants=people):
                self.refused("PARTICIPANTS_INVALID", self.connect, participants=people)
        self.refused("PARTICIPANTS_INVALID", self.connect, root_actor=[ROOT])

    def test_without_a_clock_of_its_own_the_profile_reads_that_of_the_system(self):
        before = datetime.now(timezone.utc).replace(microsecond=0)
        window = {"valid_from": before - timedelta(days=1), "valid_until": before + timedelta(days=1)}
        profile = self.connect(clock=None, **{key: time.strftime("%Y-%m-%dT%H:%M:%SZ") for key, time in window.items()})
        self.assertEqual(profile.prove(self.leaf())[1]["status"], "COMMITTED")
        (saved,), = self.rows(profile, "SELECT record FROM phase")
        received = datetime.fromisoformat(json.loads(saved)["intent"]["received_at"].replace("Z", "+00:00"))
        self.assertTrue(before <= received <= datetime.now(timezone.utc))

    def test_a_draft_declaration_is_activated_on_named_evidence(self):
        for evidence in ("", 7):
            with self.subTest(evidence=evidence):
                self.refused("PROFILE_ACTIVATION_EVIDENCE_REQUIRED", self.connect, activation_evidence=evidence)

    def test_the_working_mode_is_activated_on_evidence_its_owner_supplies(self):
        with ExitStack() as resources:
            witness = local_witness(self.folder, resources)
            working = {"runtime_mode": "working", "state_witness": witness}
            self.refused("PROFILE_ACTIVATION_EVIDENCE_REQUIRED", self.connect, **working)
            opened = self.connect(activation_evidence="evidence://lineage/approval", **working)
            self.assertEqual(opened.engine.status, "ACTIVE")
            self.assertEqual(self.connect(**working).engine.status, "ACTIVE")

    def test_an_attempt_index_that_cannot_be_used_is_a_coded_refusal(self):
        profile, binding = self.connect(), self.leaf()
        index = profile.index
        profile.index = self.folder / "missing" / "attempt-index.sqlite"
        self.refused("ATTEMPT_INDEX_UNAVAILABLE", profile.reconcile, binding)
        profile.index = index
        index.write_bytes(b"not a database, and long enough to be read as the header of one" * 40)
        self.refused("ATTEMPT_INDEX_UNAVAILABLE", profile.reconcile, binding)
        self.refused("ATTEMPT_INDEX_UNAVAILABLE", self.connect)


class PackageTests(ProfileCase):
    """Where the profile takes its SDK from, on copies of its own folder."""

    def setUp(self):
        super().setUp()
        modules = patch.dict(sys.modules)
        modules.start()
        self.addCleanup(modules.stop)
        ledger, _, _ = lineage_profile.dependencies(Path(DEPS).resolve())
        self.sdk = Path(ledger.__file__).parent
        self.deps = self.folder / "deps"
        for name in PACKAGED:
            self.lay(self.deps / "nc25ol" / name, (self.sdk / Path(name).name).read_bytes())
        self.lay(self.deps / "coura/courier.py", (Path(DEPS) / "coura/courier.py").read_bytes())

    @staticmethod
    def lay(path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def copy(self, *listed, sdk=False):
        """A copy of the profile in a folder tree of its own, with a manifest of these paths when any is named."""
        root = Path(tempfile.mkdtemp(prefix="copy-", dir=self.folder))
        home = root / "profiles/lineage/ledger_profile"
        here = Path(lineage_profile.__file__).resolve().parent
        pins = json.loads((here / "dependency-pins.json").read_bytes())
        # The pins of a copy name the SDK laid out for it.
        for spec in pins["nc25ol"]["modules"].values():
            spec["sha256"] = sha((self.deps / "nc25ol" / spec["file"]).read_bytes())
        self.lay(home / "dependency-pins.json", canonical(pins))
        for name in ("lineage_profile.py", "connection.json"):
            shutil.copyfile(here / name, home / name)
        if sdk:
            for name in PACKAGED:
                self.lay(root / name, (self.sdk / Path(name).name).read_bytes())
        if listed:
            files = [{"path": name, "sha256": hashlib.sha256((root / name).read_bytes()).hexdigest().upper()
                      if (root / name).exists() else "0" * 64} for name in listed]
            self.lay(root / "PACKAGE-MANIFEST.json", canonical({"files": files}))
        spec = importlib.util.spec_from_file_location("copied_lineage_profile", home / "lineage_profile.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return root, module

    def documents(self, module):
        return module.export_connection(self.deps, participants=(ROOT, A), valid_from=VALID_FROM,
                                        valid_until=VALID_UNTIL)

    def source_of_sdk(self, module):
        return Path(module.dependencies(self.deps.resolve())[0].__file__)

    def test_a_separate_copy_takes_the_sdk_from_its_dependencies(self):
        expected = lineage_profile.export_connection(DEPS, participants=(ROOT, A), valid_from=VALID_FROM,
                                                     valid_until=VALID_UNTIL)
        for case, listed in (("no manifest", ()), ("the manifest of another package", ("README.md",))):
            with self.subTest(case=case):
                _, module = self.copy(*listed)
                self.assertIsNone(module.containing_package())
                self.assertEqual(self.source_of_sdk(module), (self.deps / "nc25ol" / PACKAGED[0]).resolve())
                self.assertEqual(self.documents(module), expected)

    def test_a_copy_near_the_root_of_the_file_system_is_a_separate_copy(self):
        _, module = self.copy()
        for home in ("ledger_profile", "lineage/ledger_profile", "profiles/lineage/ledger_profile"):
            with self.subTest(home=home):
                module.HERE = Path(self.folder.resolve().anchor) / home
                self.assertIsNone(module.containing_package())

    def test_inside_a_package_the_sdk_is_the_one_its_manifest_lists(self):
        own = "profiles/lineage/ledger_profile/lineage_profile.py"
        root, module = self.copy(own, *PACKAGED, sdk=True)
        self.assertEqual(self.source_of_sdk(module), (root / PACKAGED[0]).resolve())
        for missing in PACKAGED:
            with self.subTest(missing=missing):
                _, module = self.copy(own, *(name for name in PACKAGED if name != missing), sdk=True)
                self.refused_by_copy(module, "PACKAGE_MANIFEST_MODULE_MISSING")

    def test_a_dependency_of_other_bytes_is_not_loaded(self):
        own = "profiles/lineage/ledger_profile/lineage_profile.py"
        root, module = self.copy(own, *PACKAGED, sdk=True)
        for name in PACKAGED:
            with self.subTest(package=name):
                path = root / name
                data = path.read_bytes()
                path.write_bytes(data + b"\n# another file\n")
                self.refused_by_copy(module, "DEPENDENCY_PIN_MISMATCH")
                path.write_bytes(data)
        _, module = self.copy()
        for path in (self.deps / "coura/courier.py", self.deps / "nc25ol" / PACKAGED[0]):
            with self.subTest(separate=path.name):
                data = path.read_bytes()
                path.write_bytes(data + b"\n# another file\n")
                self.refused_by_copy(module, "DEPENDENCY_PIN_MISMATCH")
                path.write_bytes(data)
        self.documents(module)

    def test_a_module_name_stands_for_the_file_loaded_last_and_never_for_one_that_failed(self):
        name = "lineage_checks_module"

        def load(file):
            return lineage_profile.load_pinned(self.folder, name, file, sha((self.folder / file).read_bytes()))

        for file, source in (("one.py", b"VALUE = 1\n"), ("two.py", b"VALUE = 2\n"),
                             ("broken.py", b"VALUE = 3\nraise LookupError(VALUE)\n")):
            self.lay(self.folder / file, source)
        for _ in range(2):
            self.assertRaises(LookupError, load, "broken.py")
            self.assertNotIn(name, sys.modules)
        one = load("one.py")
        self.assertRaises(LookupError, load, "broken.py")
        self.assertIs(sys.modules[name], one)
        self.assertEqual((load("two.py").VALUE, sys.modules[name].VALUE), (2, 2))
        self.assertIs(load("one.py"), one)
        self.assertIs(sys.modules[name], one)

    def refused_by_copy(self, module, code):
        with self.assertRaises(module.ProfileRefused) as raised:
            self.documents(module)
        self.assertEqual(str(raised.exception), code)


class GrantTreeTests(ProfileCase):
    def refused_chains(self, code, cases):
        """Each of these chains is refused, and nothing is recorded or sent for it."""
        profile = self.connect()
        for case, chain in cases.items():
            with self.subTest(case=case):
                self.refused(code, profile.prove, self.give(*chain))
                self.assertEqual(self.rows(profile, "SELECT * FROM grant_record"), [])
                self.assertEqual(self.rows(profile, "SELECT * FROM phase"), [])
                self.assertEqual(profile.transport.sent, [])

    def test_a_well_formed_chain_is_delivered(self):
        profile = self.connect()
        root = root_grant()
        middle = child_grant(root, depth=1, required_children=["C"])
        for number, chain in enumerate(((root,), (root, middle), (root, middle, child_grant(middle, "C", B)))):
            binding = self.give(*chain, attempt=f"attempt-{number}")
            transport, ledger = profile.prove(binding)
            self.assertEqual((transport["status"], ledger["status"]), ("STORED", "COMMITTED"))
            read = profile.read(binding, ASSIGN, binding["actor"])
            self.assertEqual(read["payload"]["grant_chain"], [grant["id"] for grant in chain])
        self.assertEqual(len(profile.transport.sent), 3)

    def test_a_chain_is_a_list_of_grants(self):
        profile, binding = self.connect(), self.leaf()
        chain = self.chains["attempt-1"]
        for value in ([], None, tuple(chain)):
            with self.subTest(chain=type(value).__name__):
                self.chains["attempt-1"] = value
                self.refused("GRANT_CHAIN_EMPTY", profile.prove, binding)

    def test_a_binding_names_the_last_grant_of_its_chain(self):
        profile, binding = self.connect(), self.leaf()
        for key, value in (("root_id", "another"), ("step_id", "root/B"), ("grant_id", "0" * 64), ("actor", B)):
            with self.subTest(key=key):
                self.refused("ATTEMPT_GRANT_MISMATCH", profile.prove, {**binding, key: value})

    def test_a_grant_id_is_the_digest_of_its_fields(self):
        root = root_grant()
        self.refused_chains("GRANT_ID_MISMATCH", {
            "leaf": (root, {**child_grant(root), "action": "another work"}),
            "root": ({**root, "action": "another work"}, child_grant(root)),
        })

    def test_every_grant_belongs_to_the_root_and_to_participants(self):
        other = root_grant(root_id="another")
        root, stranger = root_grant(), root_grant(issuer=OUTSIDER)
        self.refused_chains("GRANT_ROOT_OR_ACTOR_MISMATCH", {
            "root": (other, child_grant(other)),
            "actor": (root, child_grant(root, actor=OUTSIDER)),
            "issuer": (stranger, child_grant(stranger)),
        })

    def test_a_depth_is_a_number_that_covers_the_children(self):
        root = root_grant()
        self.refused_chains("GRANT_DEPTH", {
            "negative": (root, child_grant(root, depth=-1)),
            "boolean": (root, child_grant(root, depth=True)),
            "fraction": (root, child_grant(root, depth=1.0)),
            "children without depth": (root, child_grant(root, required_children=["C"])),
        })

    def test_a_chain_begins_with_the_grant_of_the_root(self):
        root = root_grant()
        self.refused_chains("ROOT_GRANT_MISMATCH", {
            "another step": (child_grant(root, actor=ROOT, parent_grant_id=None),),
            "a parent": (root_grant(parent_grant_id=root["id"]),),
            "another issuer": (root_grant(issuer=A),),
        })

    def test_the_root_belongs_to_its_owner_unless_a_replacement_or_a_choice_names_another(self):
        self.refused_chains("ROOT_ACTOR_MISMATCH", {"plain": (root_grant(actor=A),), **{
            f"{name} {value!r}": (root_grant(actor=A, **{name: value}),)
            for name, value in (("previous_grant_id", None), ("previous_grant_id", ""), ("activation", None),
                                ("activation", {}), ("replaces_unconfirmed", None), ("replaces_unconfirmed", ""))}})
        profile = self.connect()
        first = self.give(root_grant(required_children=[]))
        profile.prove(first)
        replaced = sealed(self.chains["attempt-1"][0], actor=A, previous_grant_id=first["grant_id"])
        chosen = root_grant(actor=B, activation=choice())
        unseen = root_grant(required_children=[], actor=B, replaces_unconfirmed="an attempt nobody has confirmed")
        for number, grant in enumerate((replaced, chosen, unseen), 2):
            binding = self.give(grant, attempt=f"attempt-{number}")
            self.assertEqual(profile.prove(binding)[0]["recipient"], grant["actor"])

    def test_a_grant_stays_within_the_grant_above_it(self):
        root, unnamed = root_grant(), root_grant(root_id="", step_id="")
        self.refused_chains("DELEGATION_SCOPE_MISMATCH", {
            "a step without a parent": (root, child_grant(root, step_id="A")),
            "a step without a path": (unnamed, child_grant(unnamed, root_id="", step_id="A")),
            "a step of another parent": (root, child_grant(root, step_id="root/B/A")),
            "another parent grant": (root, child_grant(root, parent_grant_id="0" * 64)),
            "another issuer": (root, child_grant(root, issuer=B)),
            "an undeclared child": (root, child_grant(root, name="C")),
            "the depth of its parent": (root, child_grant(root, depth=2)),
            "more depth than its parent": (root, child_grant(root, depth=3)),
        })


class ReplacementTests(ProfileCase):
    def replaced(self, first=(), above=None, **changed):
        """A profile that delivered worker A's grant, and the binding of its successor with these fields."""
        profile, root = self.fresh(), root_grant()
        prior = child_grant(root, **dict(first))
        profile.prove(self.give(root, prior))
        successor = sealed(prior, **{"previous_grant_id": prior["id"], "actor": B, **changed})
        return profile, self.give(above or root, successor, attempt="attempt-2")

    def test_a_replacement_follows_a_grant_this_profile_recorded(self):
        profile, binding = self.replaced()
        self.assertEqual(profile.prove(binding)[0]["recipient"], B)
        profile, binding = self.replaced(previous_grant_id="0" * 64)
        self.refused("GRANT_PREDECESSOR_UNOBSERVED", profile.prove, binding)

    def test_a_recorded_predecessor_is_held_to_its_id(self):
        for case in ({"note": "added"}, {"id": "0" * 64}):
            with self.subTest(case=case):
                profile, binding = self.replaced()
                prior = self.chains["attempt-1"][-1]
                self.rows(profile, "UPDATE grant_record SET body = ? WHERE id = ?",
                          canonical({**prior, **case}), prior["id"])
                self.refused("GRANT_PREDECESSOR_INTEGRITY", profile.prove, binding)

    def test_a_replacement_changes_nothing_but_the_actor(self):
        # Each case changes one field, and the chain around the changed grant is a valid one.
        taller = root_grant(depth=3)
        for around, changed in (({}, {"action": "another work"}), ({}, {"depth": 1}), ({}, {"step_id": "root/B"}),
                                ({"above": taller}, {"parent_grant_id": taller["id"]}),
                                ({"first": {"depth": 1}}, {"required_children": ["C"]}),
                                ({}, {"criterion_sha256": sha(b"another result")}),
                                ({}, {"criterion": {"id": "check", "version": "1"}})):
            with self.subTest(changed=changed):
                profile, binding = self.replaced(**around, **changed)
                self.refused("GRANT_REPLACEMENT_SCOPE", profile.prove, binding)
        # A folder opened for another owner of the root names that owner as the issuer of the root's grant.
        first = self.give(root_grant(required_children=[]), attempt="attempt-3")
        profile = self.connect()
        profile.prove(first)
        successor = sealed(self.chains["attempt-3"][0], issuer=A, actor=B, previous_grant_id=first["grant_id"])
        another = self.connect(root_actor=A)
        self.refused("GRANT_REPLACEMENT_SCOPE", another.prove, self.give(successor, attempt="attempt-4"))

    def test_a_step_with_children_keeps_its_actor(self):
        profile, first = self.connect(), self.give(root_grant())
        profile.prove(first)
        for actor, attempt in ((ROOT, "attempt-2"), (A, "attempt-3")):
            grant = sealed(self.chains["attempt-1"][0], actor=actor, previous_grant_id=first["grant_id"])
            binding = self.give(grant, attempt=attempt)
            if actor == ROOT:
                self.assertEqual(profile.prove(binding)[0]["recipient"], ROOT)
            else:
                self.refused("GRANT_DELEGATION_TRANSFER_REQUIRED", profile.prove, binding)


class ActivationTests(ProfileCase):
    def below_enabled_root(self):
        """A profile whose root activation is delivered and enabled, and the binding of a choice under it."""
        profile = self.fresh()
        root = root_grant(activation=choice())
        above = self.give(root, attempt="above")
        _, ledger = profile.prove(above)
        self.activations["above"] = {"binding": above, "enabled_id": "enabled-1", "ledger": ledger}
        return profile, self.give(root, child_grant(root, activation=choice("above", "enabled-1")))

    def test_a_choice_carries_the_enablement_it_stands_under(self):
        profile, binding = self.below_enabled_root()
        profile.prove(binding)
        above = self.activations["above"]
        self.assertEqual(profile.read(binding, ASSIGN, A)["payload"]["activation_parent"],
                         {"attempt_id": "above", "grant_id": above["binding"]["grant_id"], "enablement_id": "enabled-1",
                          "transition_id": above["ledger"]["id"]})
        self.assertIsNone(profile.read(above["binding"], ASSIGN, ROOT)["payload"]["activation_parent"])

    def test_a_binding_names_the_choice_of_its_grant(self):
        profile, binding = self.below_enabled_root()
        for value in (choice("above", "enabled-2"), choice(), None):
            with self.subTest(activation=value):
                self.refused("ACTIVATION_GRANT_MISMATCH", profile.prove, {**binding, "activation": value})
        silent = {key: value for key, value in binding.items() if key != "activation"}
        self.refused("ACTIVATION_GRANT_MISMATCH", profile.prove, silent)
        plain = self.leaf(attempt="attempt-2")
        for value in (choice(), None):
            with self.subTest(plain=value):
                self.refused("ACTIVATION_GRANT_MISMATCH", profile.prove, {**plain, "activation": value})
        root = root_grant()
        for value in (None, {}):
            with self.subTest(both=value):
                empty = self.give(root, child_grant(root, activation=value), attempt="attempt-3")
                self.refused("ACTIVATION_GRANT_MISMATCH", profile.prove, empty)
        self.assertEqual(len(profile.transport.sent), 1)

    def test_a_choice_for_the_root_names_no_parent(self):
        profile = self.connect()
        for parent in (choice("above"), choice(None, "enabled-1")):
            with self.subTest(parent=parent):
                self.refused("ACTIVATION_ROOT_HAS_PARENT", profile.prove, self.give(root_grant(activation=parent)))

    def test_a_choice_below_the_root_needs_a_parent_that_can_be_read(self):
        profile, binding = self.below_enabled_root()
        silent = self.connect(read_activation=None)
        self.refused("ACTIVATION_PARENT_UNOBSERVED", silent.prove, binding)
        root = self.chains["above"][0]
        orphan = self.give(root, child_grant(root, activation=choice(None, "enabled-1")))
        with patch.object(profile, "read_activation", side_effect=self.fail):  # nobody is asked about no attempt
            self.refused("ACTIVATION_PARENT_UNOBSERVED", profile.prove, orphan)
        # A parent that is not enabled and a choice that names no enablement do not agree on one.
        self.activations["above"]["enabled_id"] = None
        unnamed = self.give(root, child_grant(root, activation=choice("above")))
        self.refused("ACTIVATION_PARENT_UNOBSERVED", profile.prove, unnamed)

    def test_the_parent_of_a_choice_is_delivered_enabled_and_the_issuer_of_its_step(self):
        for case in ("attempt", "enablement", "absent enablement", "transition", "undelivered", "actor", "step",
                     "root"):
            with self.subTest(case=case):
                profile, binding = self.below_enabled_root()
                above, root = self.activations["above"], self.chains["above"][0]
                if case == "attempt":
                    # The record of another attempt, which fits in everything else.
                    other = self.give(root, attempt="other")
                    above.update(binding=other, ledger=profile.prove(other)[1])
                elif case == "enablement":
                    above["enabled_id"] = "enabled-2"
                elif case == "absent enablement":
                    above["enabled_id"] = None
                elif case == "transition":
                    above["ledger"] = {"id": "0" * 64}
                else:
                    # The choice names an attempt that cannot stand above it.
                    chain = (root, child_grant(root, activation=choice("other", "enabled-1")))
                    if case == "undelivered":
                        other = self.give(root, attempt="other")
                    elif case == "actor":
                        other = self.give(root_grant(actor=B, activation=choice()), attempt="other")
                    elif case == "step":
                        other = self.give(root, child_grant(root, "B", ROOT), attempt="other")
                    else:
                        middle = child_grant(root, actor=ROOT, depth=1, required_children=["C"])
                        chain = (root, middle, child_grant(middle, "C", activation=choice("other", "enabled-1")))
                        other = self.give(root_grant(root_id="root/A", step_id="root/A"), attempt="other")
                    ledger = above["ledger"] if case == "undelivered" else profile.prove(other)[1]
                    self.activations["other"] = {"binding": other, "enabled_id": "enabled-1", "ledger": ledger}
                    binding = self.give(*chain)
                self.refused("ACTIVATION_PARENT_UNOBSERVED", profile.prove, binding)


class RequestTests(ProfileCase):
    """What the profile answers when the Ledger asks it for the controls and the evidence of a request."""

    def prepared(self, action=ASSIGN):
        profile, binding = self.fresh(), self.leaf()
        if action == RETURN:
            profile.prove(binding)
            return profile, profile._prepare(binding, RETURN, A, BODY)
        return profile, profile._prepare(binding, ASSIGN)

    def test_only_the_request_in_hand_is_answered(self):
        profile, record = self.prepared()
        self.refused("INTENT_NOT_PREPARED", profile._controls, record["intent"], None)
        profile.intent = record
        self.assertEqual(profile._controls(record["intent"], None)["prerequisite_results"],
                         {"CAPSULE_BOUND": True, "CHAIN_CONTINUOUS": True})
        self.refused("INTENT_NOT_PREPARED", profile._controls, {**record["intent"], "intent_id": "i-other"}, None)

    def test_a_request_describes_the_phase_in_hand(self):
        profile, record = self.prepared()
        profile.intent = record
        for key, value in (("scope", {"from_slot": A, "to_slot": ROOT}), ("action_id", RETURN),
                           ("authority_grant_id", "g-other"), ("payload_hash", "0" * 64)):
            with self.subTest(key=key):
                self.refused("INTENT_PHASE_MISMATCH", profile._controls, {**record["intent"], key: value}, None)

    def test_a_phase_goes_from_one_side_of_its_grant_to_the_other(self):
        for action, ends in ((ASSIGN, (ROOT, B)), (ASSIGN, (A, ROOT)), (RETURN, (A, B)), (RETURN, (ROOT, A))):
            with self.subTest(action=action, ends=ends):
                profile, record = self.prepared(action)
                phase = record["payload"]
                phase.update(sender=ends[0], recipient=ends[1])
                record["intent"].update(scope={"from_slot": ends[0], "to_slot": ends[1]}, payload_hash=digest(phase))
                profile.intent = record
                self.refused("PHASE_RECIPIENT_MISMATCH", profile._controls, record["intent"], None)

    def test_a_return_names_the_assignment_that_was_read_for_it(self):
        for position in (0, 1):
            with self.subTest(position=position):
                profile, record = self.prepared(RETURN)
                profile.intent = record
                self.assertTrue(profile._controls(record["intent"], None))
                record["predecessor"][position] = "0" * 64
                self.refused("RETURN_ASSIGNMENT_MISMATCH", profile._controls, record["intent"], None)

    def test_the_evidence_is_the_one_prepared_with_the_request(self):
        profile, record = self.prepared()
        profile.intent = record
        self.assertEqual(profile._evidence(record["intent"], record["evidence"], None), record["evidence"])
        changed = {**record["evidence"], "items": record["evidence"]["items"][:1]}
        self.refused("INTENT_EVIDENCE_MISMATCH", profile._evidence, record["intent"], changed, None)

    def test_the_evidence_names_the_phase_and_what_it_follows(self):
        profile, root = self.connect(), root_grant()
        leaf = self.give(root, child_grant(root), attempt="attempt-2")
        profile.prove(leaf)
        for case, record, kinds, predecessor in (
            ("the root", profile._prepare(self.give(root), ASSIGN), ("TASK_CAPSULE", "HOLDER_RECEIPT"), root["id"]),
            ("a step below it", profile._prepare(leaf, ASSIGN), ("TASK_CAPSULE", "HOLDER_RECEIPT"), root["id"]),
            ("a return", profile._prepare(leaf, RETURN, A, BODY), ("RESULT_RECORD", "DELEGATION_RECEIPT"),
             profile.read(leaf, ASSIGN, A)["payload_sha256"]),
        ):
            with self.subTest(case=case):
                self.assertEqual([(item["evidence_type"], item["sha256"], item["status"])
                                  for item in record["evidence"]["items"]],
                                 [(kinds[0], digest(record["payload"]), "VALID"), (kinds[1], predecessor, "VALID")])

    def test_a_request_is_answered_only_while_the_ledger_decides_it(self):
        profile, binding = self.connect(), self.leaf()
        profile.prove(binding)
        (saved,), = self.rows(profile, "SELECT record FROM phase")
        intent = json.loads(saved)["intent"]
        self.refused("INTENT_NOT_PREPARED", profile._controls, intent, None)
        other = self.leaf(attempt="attempt-2")
        self.saved_without_permit(profile, other)
        (saved,), = self.rows(profile, "SELECT record FROM phase WHERE attempt = 'attempt-2'")
        self.refused("INTENT_NOT_PREPARED", profile._controls, json.loads(saved)["intent"], None)

    def test_two_threads_of_one_connector_take_turns(self):
        profile, first = self.connect(), self.leaf()
        root = root_grant()
        second = self.give(root, child_grant(root, "B", B), attempt="attempt-2")
        decide, started = profile.engine.evaluate_intent, []

        def decided(*args):
            if not started:
                started.append(threading.Thread(target=profile.prove, args=(second,)))
                started[0].start()
                started[0].join(0.5)  # it waits for its turn, so this ends at the limit
            return decide(*args)

        with patch.object(profile.engine, "evaluate_intent", side_effect=decided):
            self.assertEqual(profile.prove(first)[1]["status"], "COMMITTED")
            started[0].join(60)
        self.assertEqual(profile.reconcile(second)[1]["status"], "COMMITTED")
        self.assertEqual(len(profile.transport.sent), 2)

    def test_a_request_the_profile_does_not_recognise_is_refused_and_not_sent(self):
        profile, binding = self.connect(), self.leaf()
        self.saved_without_permit(profile, binding)
        self.rewrite(profile, binding, lambda record: record["payload"].update(recipient=B))
        self.refused("NATIVE_AUTHORITY_REFUSED", profile.prove, binding)
        self.assertEqual(profile.transport.sent, [])
        self.assertIsNone(profile.reconcile(binding))


class AuthorityTests(ProfileCase):
    def test_an_authority_answer_is_two_named_flags(self):
        profile, binding = self.connect(), self.leaf()
        for status in (None, [False, True], {"current": True}, {"closed": False, "current": True, "more": True},
                       {"closed": 0, "current": True}, {"closed": False, "current": 1},
                       {"closed": None, "current": True}):
            with self.subTest(status=status):
                profile.read_authority = lambda *_: status
                self.refused("TRANSPORT_AUTHORITY_UNOBSERVED", profile.prove, binding)

    def test_a_closed_or_superseded_attempt_is_not_prepared(self):
        profile, binding = self.connect(), self.leaf()
        for status in ({"closed": True, "current": True}, {"closed": False, "current": False}):
            with self.subTest(status=status):
                self.status = status
                self.refused("TRANSPORT_AUTHORITY_STALE", profile.prove, binding)
                self.assertEqual(self.rows(profile, "SELECT * FROM phase"), [])

    def test_an_attempt_that_closes_before_the_ledger_decides_is_refused_by_the_ledger(self):
        for late in ({"closed": True, "current": True}, {"closed": False, "current": False}):
            with self.subTest(late=late):
                profile, binding = self.fresh(), self.leaf()
                answers = [dict(self.status), late]
                profile.read_authority = lambda *_: answers.pop(0)
                self.refused("NATIVE_AUTHORITY_REFUSED", profile.prove, binding)
                self.assertEqual((answers, profile.transport.sent), ([], []))
                self.assertIsNone(self.permit(profile, binding))

    def test_an_attempt_that_closes_before_the_delivery_is_not_stored(self):
        for late in ({"closed": True, "current": True}, {"closed": False, "current": False}):
            with self.subTest(late=late):
                profile, binding = self.fresh(), self.leaf()
                answers = [dict(self.status), dict(self.status), late]
                profile.read_authority = lambda *_: answers.pop(0)
                self.refused("NATIVE_TRANSPORT_UNCONFIRMED", profile.prove, binding)
                self.assertEqual(answers, [])
                self.assertEqual(self.rows(profile, "SELECT * FROM delivery"), [])
                self.assertIsNone(profile.reconcile(binding))


class DeliveryTests(ProfileCase):
    def test_the_prover_sends_once_and_its_reader_sends_nothing(self):
        profile, binding = self.connect(), self.leaf()
        self.assertIsNone(profile.prover.reconcile(binding))
        self.assertEqual(profile.transport.sent, [])
        proof = profile.prover(binding)
        self.assertEqual(proof[1]["status"], "COMMITTED")
        self.assertEqual(profile.prover.reconcile(binding), proof)
        self.assertEqual(len(profile.transport.sent), 1)

    def receive(self, profile, binding, *, recipient=A, kind="lineage", requested=lambda: None, **changed):
        (saved,), = self.rows(profile, "SELECT record FROM phase WHERE attempt = ?", binding["attempt_id"])
        carrier = canonical({**json.loads(saved)["payload"], **changed})
        target = profile.coura.Address(kind, actor_id(recipient))
        return profile._receive(target, carrier, requested, "0" * 32)

    def test_a_payload_is_stored_at_the_address_it_names(self):
        profile, binding = self.connect(), self.leaf()
        self.sent_without_answer(profile, binding)
        for address in ({"recipient": B}, {"kind": "another"}):
            with self.subTest(address=address):
                self.refused("COURA_RECIPIENT_MISMATCH", self.receive, profile, binding, **address)
                self.assertEqual(self.rows(profile, "SELECT * FROM delivery"), [])
        self.assertEqual(self.receive(profile, binding).status, "STORED")

    def test_only_the_exact_bytes_of_a_permitted_phase_are_stored(self):
        profile, binding = self.connect(), self.leaf()
        self.saved_without_permit(profile, binding)
        self.refused("COURA_PHASE_MISMATCH", self.receive, profile, binding)
        self.sent_without_answer(profile, binding)
        self.refused("COURA_PHASE_MISMATCH", self.receive, profile, binding, sender=B)
        self.assertEqual(self.rows(profile, "SELECT * FROM delivery"), [])

    def test_a_phase_is_stored_once(self):
        profile, binding = self.connect(), self.leaf()
        self.sent_without_answer(profile, binding)
        self.receive(profile, binding)
        stored = self.rows(profile, "SELECT * FROM delivery")
        self.refused("COURA_PHASE_REPEATED", self.receive, profile, binding)
        self.assertEqual(self.rows(profile, "SELECT * FROM delivery"), stored)

    def test_a_closed_or_superseded_attempt_receives_nothing(self):
        profile, binding = self.connect(), self.leaf()
        self.sent_without_answer(profile, binding)
        for status in ({"closed": True, "current": True}, {"closed": False, "current": False}):
            with self.subTest(status=status):
                self.status = status
                self.refused("TRANSPORT_AUTHORITY_STALE", self.receive, profile, binding)
        self.assertEqual(self.rows(profile, "SELECT * FROM delivery"), [])

    def test_a_permit_that_ends_on_the_way_stores_nothing(self):
        for action in (ASSIGN, RETURN):
            for ended in ("expired", "withdrawn"):
                with self.subTest(action=action, permit=ended):
                    profile, binding = self.fresh(), self.leaf()
                    if action == RETURN:
                        profile.prove(binding)

                    def end():
                        if ended == "expired":
                            self.clock.time += timedelta(seconds=300)
                        else:
                            (saved,), = self.rows(profile, "SELECT record FROM phase WHERE action = ?", action)
                            profile.engine.revoke_grant({
                                "message_type": "authority_revocation", "reason_code": "NO_LONGER_WANTED",
                                "grant_id": json.loads(saved)["intent"]["authority_grant_id"],
                                "declaration_hash": profile.engine.declaration_hash,
                                "revoked_at": profile.sdk.utc_text(self.clock.now()),
                                "revoked_by": profile.engine.declaration["governance"]["authority_issuer_id"],
                                "evidence_ref": "evidence://lineage/withdrawal"}, actor_scope=lineage_profile.GOVERNOR)

                    stored = self.rows(profile, "SELECT * FROM delivery")
                    call = (lambda: profile.prove(binding)) if action == ASSIGN else (
                        lambda: profile.return_result(binding, A, BODY))
                    with self.before(profile.transport, "send_data", end):
                        self.refused("NATIVE_TRANSPORT_UNCONFIRMED", call)
                    self.assertEqual(self.rows(profile, "SELECT * FROM delivery"), stored)

    def test_the_address_asks_directly_before_it_stores(self):
        def pass_time():
            self.clock.time += timedelta(seconds=300)

        def supersede():
            self.status = {"closed": False, "current": False}

        for moment, code, meanwhile in (
            ("the lock of the index", "PERMIT_EXPIRED", pass_time), ("the lock of the index", "TRANSPORT_AUTHORITY_STALE", supersede),
            ("the record of the courier", "PERMIT_EXPIRED", pass_time), ("the record of the courier", "TRANSPORT_AUTHORITY_STALE", supersede),
            ("the check of the permit", "TRANSPORT_AUTHORITY_STALE", supersede),
        ):
            with self.subTest(waits_for=moment, code=code):
                profile, binding = self.fresh(), self.leaf()
                self.sent_without_answer(profile, binding)
                index, verify = profile._index, profile.engine.architect_permit_verification

                @contextmanager
                def waited_for():
                    """The index, whose lock another process holds until this has happened."""
                    with index() as db:
                        def execute(sql, *args):
                            if sql == "BEGIN IMMEDIATE":
                                meanwhile()
                            return db.execute(sql, *args)
                        yield SimpleNamespace(execute=execute)

                def slowly(*args, **options):
                    answer = verify(*args, **options)
                    meanwhile()
                    return answer

                with ExitStack() as waits:
                    if moment == "the lock of the index":
                        waits.enter_context(patch.object(profile, "_index", waited_for))
                    elif moment == "the check of the permit":
                        waits.enter_context(patch.object(profile.engine, "architect_permit_verification", slowly))
                    self.refused(code, self.receive, profile, binding,
                                 requested=meanwhile if moment == "the record of the courier" else lambda: None)
                self.assertEqual(self.rows(profile, "SELECT * FROM delivery"), [])

    def test_a_phase_fits_the_transport(self):
        profile = self.connect()

        def named(length, attempt):
            """An attempt whose step has a name of this length, which is part of its payload."""
            root = root_grant(required_children=["A" * length])
            return self.give(root, child_grant(root, "A" * length), attempt=attempt)

        limit = profile.coura.MAX_DATA
        length = 1 + limit - len(canonical(profile._prepare(named(1, "attempt-1"), ASSIGN)["payload"]))
        largest = named(length, "attempt-2")
        profile.prove(largest)
        self.assertEqual(len(canonical(profile.read(largest, ASSIGN, A)["payload"])), limit)
        self.refused("COURA_PHASE_TOO_LARGE", profile.prove, named(length + 1, "attempt-3"))
        self.assertEqual(self.rows(profile, "SELECT attempt FROM phase"), [("attempt-2",)])

    def test_a_send_without_a_stored_receipt_is_not_committed(self):
        profile, binding = self.connect(), self.leaf()
        self.rows(profile, "CREATE TRIGGER full BEFORE INSERT ON delivery BEGIN SELECT RAISE(ABORT, 'no room'); END")
        self.refused("NATIVE_TRANSPORT_UNCONFIRMED", profile.prove, binding)
        self.assertIsNone(profile.reconcile(binding))
        self.assertIsNone(profile.prove(binding))
        self.assertEqual(len(profile.transport.sent), 1)


class ReadTests(ProfileCase):
    def delivered(self):
        profile, binding = self.fresh(), self.leaf()
        profile.prove(binding)
        return profile, binding

    def test_a_phase_is_read_under_the_binding_it_was_saved_with(self):
        profile, binding = self.delivered()
        self.refused("PHASE_ATTEMPT_MISMATCH", profile.reconcile, {**binding, "actor": B})
        self.saved_without_permit(profile, self.leaf(attempt="attempt-2"))
        self.refused("PHASE_ATTEMPT_MISMATCH", profile.reconcile, {**binding, "attempt_id": "attempt-2", "actor": B})

    def test_a_phase_without_a_recorded_execution_is_waiting(self):
        profile, binding = self.connect(), self.leaf()
        self.assertIsNone(profile.reconcile(binding))
        self.assertIsNone(profile.resolve_return(binding))
        self.saved_without_permit(profile, binding)
        self.assertIsNone(profile.reconcile(binding))
        self.sent_without_answer(profile, binding)
        self.assertIsNone(profile.reconcile(binding))
        self.assertIsNone(profile.prove(binding))
        self.assertEqual(len(profile.transport.sent), 1)

    def test_a_refusal_of_the_ledger_reaches_the_reader(self):
        profile, binding = self.delivered()
        self.rows(profile, "UPDATE phase SET permit = ?", "0" * 64)
        self.refused_by_ledger(profile, "PERMIT_UNKNOWN", profile.reconcile, binding)

    def test_a_saved_phase_names_its_chain_and_its_authority(self):
        for case, change in (("chain", lambda record: record["payload"].update(grant_chain=["0" * 64])),
                             ("authority", lambda record: record["intent"].update(authority_grant_id="g-other"))):
            with self.subTest(case=case):
                profile, binding = self.delivered()
                self.rewrite(profile, binding, change)
                self.refused("NATIVE_GRANT_CHAIN_MISMATCH", profile.reconcile, binding)

    def test_the_stored_delivery_is_the_saved_phase_at_its_recipient(self):
        for sql, args in (("DELETE FROM delivery", ()), ("UPDATE delivery SET carrier = ?", (b"{}",)),
                          ("UPDATE delivery SET recipient = ?", (actor_id(B),))):
            with self.subTest(sql=sql):
                profile, binding = self.delivered()
                self.rows(profile, sql, *args)
                self.refused("COURA_DETAIL_MISMATCH", profile.reconcile, binding)

    def test_the_permit_and_its_decision_belong_to_the_saved_request(self):
        profile, binding = self.delivered()
        root = root_grant()
        other = self.give(root, child_grant(root, "B", B), attempt="attempt-2")
        profile.prove(other)
        self.rows(profile, "UPDATE phase SET permit = ? WHERE attempt = 'attempt-1'", self.permit(profile, other))
        self.refused("NATIVE_DETAIL_BINDING_MISMATCH", profile.reconcile, binding)

        # The same change in the saved phase and in the stored bytes leaves only the digest in the request.
        profile, binding = self.delivered()
        record = self.rewrite(profile, binding, lambda record: record["payload"].update(note="added"))
        self.rows(profile, "UPDATE delivery SET carrier = ?", canonical(record["payload"]))
        self.refused("NATIVE_DETAIL_BINDING_MISMATCH", profile.reconcile, binding)

    @contextmanager
    def answers(self, profile, binding, *, body=None, decision=None, execution=None, seed=None):
        """Let the Ledger answer with these fields, under a permit hash that fits the permit body."""
        engine, sdk, permit = profile.engine, profile.sdk, self.permit(profile, binding)
        native = engine.architect_permit(permit, lineage_profile.ARCHITECT)
        native["permit_body"].update(body or {})
        fitting = sdk.sha256_hex(native["permit_body"])
        recorded = {**engine.architect_execution(permit, lineage_profile.ARCHITECT), **(execution or {})}
        recorded["event"]["payload"]["receipt_seed"].update({"permit_hash": fitting, **(seed or {})})

        def decided(request, _role):
            return {"request_hash": request, "permit_hash": fitting, "disposition": "ALLOW", **(decision or {})}

        self.rows(profile, "UPDATE phase SET permit = ?", fitting)
        try:
            with patch.multiple(engine, architect_permit=lambda *_: native, architect_decision=decided,
                                architect_execution=lambda *_: recorded):
                yield
        finally:
            self.rows(profile, "UPDATE phase SET permit = ?", permit)

    def test_the_answers_of_the_ledger_agree_with_one_another(self):
        profile, binding = self.delivered()
        with self.answers(profile, binding):
            self.assertIsNotNone(profile.reconcile(binding))
        for changed in ({"decision": {"request_hash": "0" * 64}}, {"decision": {"permit_hash": "0" * 64}},
                        {"decision": {"disposition": "REFUSAL"}}, {"body": {"action_id": RETURN}},
                        {"body": {"authority_grant_id": "g-other"}}, {"body": {"intent_id": "i-other"}},
                        {"seed": {"intent_id": "i-other"}}, {"execution": {"request_hash": "0" * 64}}):
            with self.subTest(changed=changed), self.answers(profile, binding, **changed):
                self.refused("NATIVE_DETAIL_BINDING_MISMATCH", profile.reconcile, binding)
        native = profile.engine.architect_permit(self.permit(profile, binding), lineage_profile.ARCHITECT)
        native["permit_body"]["structural_cost"] += 1
        with patch.object(profile.engine, "architect_permit", return_value=native):
            self.refused("NATIVE_DETAIL_BINDING_MISMATCH", profile.reconcile, binding)
        self.rewrite(profile, binding, lambda record: record["intent"]["scope"].update(from_slot=B))
        with self.answers(profile, binding):
            self.refused("NATIVE_DETAIL_BINDING_MISMATCH", profile.reconcile, binding)

    def test_the_recorded_execution_names_the_stored_receipt(self):
        profile, binding = self.delivered()
        (saved,), = self.rows(profile, "SELECT receipt FROM delivery")
        for changed in ({"status": "QUEUED"}, {"recipient_kind": "another"}, {"recipient_id": actor_id(B)},
                        {"attempt_id": ""}):
            receipt = {**json.loads(saved), **changed}
            self.rows(profile, "UPDATE delivery SET receipt = ?", canonical(receipt))
            with self.subTest(changed=changed), \
                    self.answers(profile, binding, seed={"downstream_receipt_hash": digest(receipt)}):
                self.refused("NATIVE_DETAIL_RECEIPT_MISMATCH", profile.reconcile, binding)
        self.rows(profile, "UPDATE delivery SET receipt = ?", saved)
        for changed in ({"permit_hash": "0" * 64}, {"outcome": "FAILED"}, {"downstream_receipt_hash": "0" * 64}):
            with self.subTest(changed=changed), self.answers(profile, binding, seed=changed):
                self.refused("NATIVE_DETAIL_RECEIPT_MISMATCH", profile.reconcile, binding)

    def test_a_participant_reads_the_phase_addressed_to_it(self):
        profile, binding = self.delivered()
        profile.return_result(binding, A, BODY)
        self.assertEqual(profile.read(binding, ASSIGN, A)["payload"]["recipient"], A)
        self.assertEqual(profile.read(binding, RETURN, ROOT)["payload"]["recipient"], ROOT)
        for action, actor in ((ASSIGN, ROOT), (RETURN, A), (ASSIGN, None)):
            with self.subTest(action=action, actor=actor):
                self.refused("DETAIL_RECIPIENT_MISMATCH", profile.read, binding, action, actor)
        self.refused("DETAIL_RECIPIENT_MISMATCH", profile.read, self.leaf(attempt="attempt-2"), ASSIGN, A)
        for action in ("NO_EFFECT_FALLBACK", None):
            with self.subTest(action=action):
                self.refused("PHASE_UNKNOWN", profile.read, binding, action, A)


class ReturnTests(ProfileCase):
    def assigned(self):
        profile, binding = self.fresh(), self.leaf()
        profile.prove(binding)
        return profile, binding

    def test_a_return_comes_from_the_executor_as_bytes(self):
        profile, binding = self.assigned()
        for actor, body in ((ROOT, BODY), (None, BODY), (A, bytearray(BODY)), (A, "text"), (A, None)):
            with self.subTest(actor=actor, body=body):
                self.refused("RETURN_AUTHOR_MISMATCH", profile.return_result, binding, actor, body)
        self.assertEqual(profile.return_result(binding, A, BODY)["body_sha256"], sha(BODY))

    def test_a_return_follows_a_confirmed_assignment(self):
        profile, binding = self.connect(), self.leaf()
        self.refused("RETURN_ASSIGNMENT_UNOBSERVED", profile.return_result, binding, A, BODY)
        self.sent_without_answer(profile, binding)
        self.refused("RETURN_ASSIGNMENT_UNOBSERVED", profile.return_result, binding, A, BODY)

    def test_a_repeated_return_is_the_first_one(self):
        profile, binding = self.assigned()
        first = profile.return_result(binding, A, BODY)
        self.assertEqual(profile.return_result(binding, A, BODY), first)
        for actor, body in ((ROOT, BODY), (A, b"another result"), (A, bytearray(BODY)), (A, None)):
            with self.subTest(actor=actor, body=body):
                self.refused("RETURN_REPLAY_MISMATCH", profile.return_result, binding, actor, body)
        self.assertEqual(len(profile.transport.sent), 2)

    def test_a_return_is_read_with_the_assignment_it_answers(self):
        profile, binding = self.assigned()
        profile.return_result(binding, A, BODY)
        assignment, result = profile._read(binding, ASSIGN), profile._read(binding, RETURN)
        cases = [(ASSIGN, {"payload_sha256": "0" * 64}), (ASSIGN, {"receipt": {"receipt_hash": "0" * 64}}),
                 (ASSIGN, {"payload": {"sender": ROOT, "recipient": B}}),
                 (ASSIGN, {"payload": {"sender": B, "recipient": A}}), (ASSIGN, {"transport": result["transport"]}),
                 (RETURN, {"payload": {**result["payload"], "body_sha256": "0" * 64}})]
        for phase, changed in cases:
            answer = {ASSIGN: assignment, RETURN: result}
            answer[phase] = {**answer[phase], **changed}
            with self.subTest(phase=phase, changed=changed), \
                    patch.object(profile, "_read", side_effect=lambda named, action: answer[action]):
                self.refused("RETURN_DETAIL_BINDING_MISMATCH", profile.resolve_return, binding)
        self.rows(profile, "DELETE FROM phase WHERE action = ?", ASSIGN)
        self.refused("RETURN_DETAIL_BINDING_MISMATCH", profile.resolve_return, binding)


class SharedFolderTests(ProfileCase):
    """Two connectors over one work folder, and a connector that opens a folder another one left."""

    def carry(self, profile, binding, action):
        return profile.prove(binding) if action == ASSIGN else profile.return_result(binding, A, BODY)

    def pair(self, action):
        first, binding = self.fresh(), self.leaf()
        if action == RETURN:
            first.prove(binding)
            first.transport.sent.clear()
        return first, self.connect(), binding

    def test_two_connectors_that_open_a_new_folder_together_both_open_it(self):
        engine, opened = lineage_profile.dependencies(Path(DEPS).resolve())[0].UniversalConnectionLedger, []
        activate = engine.activate

        def second_first(this, *args, **options):
            if not opened:
                opened.append(None)
                opened[0] = self.connect()
            return activate(this, *args, **options)

        with patch.object(engine, "activate", second_first):
            first = self.connect()
        for number, profile in enumerate((first, opened[0]), 1):
            binding = self.leaf(attempt=f"attempt-{number}")
            self.assertEqual(profile.prove(binding)[1]["status"], "COMMITTED")
        with patch.object(engine, "activate", side_effect=self.sdk_refusal("ACTIVATION_ACTOR_UNAUTHORIZED")):
            self.doCleanups()
            self.setUp()
            with self.assertRaises(RuntimeError) as raised:
                self.connect()
        self.assertEqual(raised.exception.code, "ACTIVATION_ACTOR_UNAUTHORIZED")

    @staticmethod
    def sdk_refusal(code):
        return lineage_profile.dependencies(Path(DEPS).resolve())[0].ContractViolation(code)

    def stands(self, profile):
        """The places where a connector can stand while another one works."""
        return {"after the first look": (profile, "_prepare"),
                "after the record is prepared": (profile.engine, "ledger_head"),
                "after the record is saved": (profile.engine, "evaluate_intent"),
                "before the permit is written": (profile.engine, "architect_permit_verification")}

    def test_a_phase_another_connector_carries_through_meanwhile_is_sent_once(self):
        for action in (ASSIGN, RETURN):
            for place in ("after the first look", "after the record is prepared", "after the record is saved",
                          "before the permit is written"):
                with self.subTest(action=action, place=place):
                    first, second, binding = self.pair(action)
                    answers = []
                    with self.before(*self.stands(first)[place],
                                     lambda: answers.append(self.carry(second, binding, action))):
                        answers.append(self.carry(first, binding, action))
                    self.assertEqual((len(first.transport.sent), len(second.transport.sent)), (0, 1))
                    self.assertIsNotNone(answers[0])
                    self.assertEqual(answers[0], answers[1])
                    self.assertEqual(self.carry(self.connect(), binding, action), answers[0])

    def test_a_connector_that_took_the_permit_alone_sends(self):
        for action in (ASSIGN, RETURN):
            with self.subTest(action=action):
                first, second, binding = self.pair(action)
                answers = []
                with self.before(first.transport, "send_data",
                                 lambda: answers.append(self.carry(second, binding, action))):
                    answers.append(self.carry(first, binding, action))
                self.assertEqual((len(first.transport.sent), len(second.transport.sent)), (1, 0))
                self.assertIsNone(answers[0])
                self.assertEqual(self.carry(second, binding, action), answers[1])

    def test_a_connector_that_failed_to_send_leaves_the_other_waiting(self):
        first, second, binding = self.pair(ASSIGN)
        second.transport.failure = OSError("transport unavailable")

        def fails():
            with self.assertRaises(OSError):
                second.prove(binding)

        with self.before(first.engine, "architect_permit_verification", fails):
            self.assertIsNone(first.prove(binding))
        self.assertEqual((len(first.transport.sent), len(second.transport.sent)), (0, 1))
        self.assertIsNone(first.reconcile(binding))

    def asked(self, profile, binding, action):
        return profile.reconcile(binding) if action == ASSIGN else profile.resolve_return(binding)

    def stopped_before_its_report(self, action):
        """Another connector and the binding of a phase whose envelope is stored, while its connector ended before it reported."""
        first, second, binding = self.pair(action)
        with patch.object(first.engine, "commit_execution", side_effect=ProcessEnded), self.assertRaises(ProcessEnded):
            self.carry(first, binding, action)
        return second, binding

    def reports_refused(self, profile):
        return [event["payload"]["refusal_code"] for event in profile.engine.ledger.events_copy()
                if event["event_type"] == "EXECUTION_REPORT_REFUSED"]

    def test_a_stored_envelope_is_reported_by_the_next_question_about_it(self):
        """Its bytes are at their address, so a second attempt would do the same work twice."""
        for action, asks in ((ASSIGN, "reconcile"), (ASSIGN, "prove"), (RETURN, "resolve_return"), (RETURN, "return_result")):
            with self.subTest(action=action, asks=asks):
                second, binding = self.stopped_before_its_report(action)
                answer = getattr(second, asks)(binding, *(A, BODY) if asks == "return_result" else ())
                self.assertIsNotNone(answer, "A_STORED_ENVELOPE_IS_REPORTED")
                self.assertEqual(second.transport.sent, [])
                self.assertEqual(self.asked(self.connect(), binding, action), answer)

    def test_a_result_follows_an_assignment_that_was_stored_and_not_reported(self):
        second, binding = self.stopped_before_its_report(ASSIGN)
        self.assertEqual(second.return_result(binding, A, BODY)["body_sha256"], sha(BODY))

    def test_a_report_after_the_end_of_its_permit_leaves_the_phase_waiting(self):
        for action in (ASSIGN, RETURN):
            with self.subTest(action=action):
                second, binding = self.stopped_before_its_report(action)
                self.clock.time += timedelta(seconds=300)
                for _ in range(2):
                    if action == ASSIGN:
                        self.assertIsNone(second.reconcile(binding), "NO_REPORT_IS_TAKEN_ANY_MORE")
                    else:
                        self.refused("RETURN_UNRECORDED", second.resolve_return, binding)
                self.assertEqual(self.reports_refused(second), ["PERMIT_EXPIRED"])

    def test_a_return_that_the_ledger_records_no_more_is_given_to_its_issuer(self):
        profile, binding = self.connect(), self.leaf()
        profile.prove(binding)
        self.refused("RETURN_NOT_DELIVERED", profile.take_unrecorded_return, binding, ROOT)
        profile.transport.failure = OSError("transport unavailable")
        with self.assertRaises(OSError):
            profile.return_result(binding, A, BODY)
        self.refused("RETURN_NOT_DELIVERED", profile.take_unrecorded_return, binding, ROOT)
        self.assertIsNone(profile.resolve_return(binding))
        second, binding = self.stopped_before_its_report(RETURN)
        self.refused("RETURN_RECORDED", second.take_unrecorded_return, binding, ROOT)  # its permit lives, so it is reported now
        second, binding = self.stopped_before_its_report(RETURN)
        self.clock.time += timedelta(seconds=300)
        self.refused("DETAIL_RECIPIENT_MISMATCH", second.take_unrecorded_return, binding, A)
        for _ in range(2):  # an issuer that stopped before it had stored them asks again
            self.assertEqual(second.take_unrecorded_return(binding, ROOT), BODY)
            for other in (memoryview(array("H", list(BODY))), b"", BODY + b" ", BODY.decode()):
                self.refused("RETURN_BODY_MISMATCH", second.take_unrecorded_return, binding, ROOT, other)
            self.refused("RETURN_UNRECORDED", self.connect().resolve_return, binding)
        self.refused("DETAIL_RECIPIENT_MISMATCH", second.take_unrecorded_return, binding, A, BODY)
        self.assertEqual([second.take_unrecorded_return(binding, ROOT, BODY) for _ in range(2)], [BODY, BODY])
        self.assertIsNone(self.connect().resolve_return(binding), "IT_HOLDS_NOBODY_UP_ANY_MORE")

    def test_a_return_that_is_recorded_meanwhile_is_not_called_unrecorded(self):
        """Another connector carries the return through once the Ledger has been asked about it."""
        for ask in ("resolve_return", "take_unrecorded_return"):
            with self.subTest(ask=ask):
                first, second, binding = self.pair(RETURN)
                with patch.object(first.engine, "evaluate_intent", side_effect=ProcessEnded), self.assertRaises(ProcessEnded):
                    first.return_result(binding, A, BODY)
                settled, carried = second._settled, []

                def meanwhile(*args):
                    answer = settled(*args)
                    if not carried:
                        carried.append(first.return_result(binding, A, BODY))
                    return answer

                with patch.object(second, "_settled", meanwhile):
                    if ask == "resolve_return":
                        self.assertIsNone(second.resolve_return(binding), "nothing had come when it was asked")
                        self.assertEqual(second.resolve_return(binding), carried[0])
                    else:
                        self.refused("RETURN_NOT_DELIVERED", second.take_unrecorded_return, binding, ROOT, BODY)
                self.assertEqual(self.rows(second, "SELECT * FROM taken_return"), [])

    def test_a_request_keeps_its_record_when_its_clock_asks_for_another_one(self):
        """The engine asks the clock of the connector in the middle of a request, and refuses a change that comes from there."""
        profile, inside, now = self.connect(), [], self.clock.now
        bindings = [self.leaf(attempt=f"attempt-{number}") for number in (1, 2)]
        for binding in bindings:
            profile.prove(binding)
        with patch.object(profile.engine, "evaluate_intent", side_effect=ProcessEnded), self.assertRaises(ProcessEnded):
            profile.return_result(bindings[1], A, BODY)

        def calls_back():
            if profile.intent is not None and not inside:
                inside.append("asked")
                self.refused_by_ledger(profile, "ENGINE_CALL_NESTED", profile.return_result, bindings[1], A, BODY)
            return now()

        with patch.object(self.clock, "now", calls_back):
            self.assertEqual(profile.return_result(bindings[0], A, BODY)["body_sha256"], sha(BODY))
        self.assertEqual(inside, ["asked"])
        self.assertEqual(profile.return_result(bindings[1], A, BODY)["body_sha256"], sha(BODY))

    def test_no_connector_stores_an_envelope_while_they_are_held(self):
        first, second, binding = self.pair(ASSIGN)
        with first.envelopes_held():
            with closing(sqlite3.connect(first.index, timeout=0)) as other, \
                    self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                other.execute("BEGIN IMMEDIATE")
            self.assertIsNone(second.resolve_return(binding))  # what is stored can be read meanwhile
        self.assertEqual(second.prove(binding)[1]["status"], "COMMITTED")

    def test_a_report_that_can_still_be_taken_is_not_read_as_silence(self):
        second, binding = self.stopped_before_its_report(RETURN)
        self.clock.time -= timedelta(seconds=10)
        self.refused_by_ledger(second, "EXECUTION_TIME_PRECEDES_PERMIT", second.resolve_return, binding)
        with patch.object(self.clock, "now", lambda: None):
            self.refused_by_ledger(second, "CLOCK_VALUE", second.resolve_return, binding)
        self.clock.time += timedelta(seconds=10)
        self.assertEqual(second.resolve_return(binding)["body_sha256"], sha(BODY))
        self.assertEqual(self.reports_refused(second), [])

    def test_two_reports_of_one_envelope_leave_one_execution(self):
        for action in (ASSIGN, RETURN):
            with self.subTest(action=action):
                first, second, binding = self.pair(action)
                answers = []

                def another():
                    self.clock.time += timedelta(seconds=1)  # so its report is another request
                    answers.append(self.asked(second, binding, action))

                with self.before(first.engine, "commit_execution", another):
                    answers.append(self.carry(first, binding, action))
                self.assertIsNotNone(answers[0])
                self.assertEqual(answers[0], answers[1])

    def test_only_the_stored_envelope_of_a_phase_is_reported(self):
        for column, value, code in (("carrier", b"{}", "COURA_DETAIL_MISMATCH"), ("recipient", actor_id(B), "COURA_DETAIL_MISMATCH"),
                                    ("receipt", canonical({"status": "QUEUED"}), "NATIVE_DETAIL_RECEIPT_MISMATCH")):
            with self.subTest(changed=column):
                second, binding = self.stopped_before_its_report(ASSIGN)
                self.rows(second, f"UPDATE delivery SET {column} = ?", value)
                self.refused(code, second.reconcile, binding)
                self.refused_by_ledger(second, "EXECUTION_UNKNOWN", second.engine.architect_execution,
                                       self.permit(second, binding), lineage_profile.ARCHITECT)

    def test_two_results_for_one_attempt_leave_the_first(self):
        first, second, binding = self.pair(RETURN)
        with self.before(first, "_prepare", lambda: second.return_result(binding, A, b"another result")):
            self.refused("RETURN_REPLAY_MISMATCH", first.return_result, binding, A, BODY)
        self.assertEqual((len(first.transport.sent), len(second.transport.sent)), (0, 1))
        self.assertEqual(first.resolve_return(binding)["body_sha256"], sha(b"another result"))

    def test_a_phase_saved_without_a_permit_is_asked_about_again_and_sent_once(self):
        for ended in ("before the decision", "after the decision"):
            with self.subTest(ended=ended):
                first, binding = self.fresh(), self.leaf()
                decide = first.engine.evaluate_intent

                def end(*args):
                    if ended == "after the decision":
                        decide(*args)
                    raise ProcessEnded

                with patch.object(first.engine, "evaluate_intent", side_effect=end), self.assertRaises(ProcessEnded):
                    first.prove(binding)
                (saved,), = self.rows(first, "SELECT record FROM phase")
                # The journal moves on before the phase is taken up again.
                root = root_grant()
                first.prove(self.give(root, child_grant(root, "B", B), attempt="attempt-2"))
                second = self.connect()
                self.assertIsNone(second.reconcile(binding))
                proof = second.prove(binding)
                self.assertEqual(proof[1]["status"], "COMMITTED")
                self.assertEqual((second.prove(binding), first.prove(binding)), (proof, proof))
                self.assertEqual((len(first.transport.sent), len(second.transport.sent)), (1, 1))
                self.assertEqual(self.rows(first, "SELECT record FROM phase WHERE attempt = 'attempt-1'"), [(saved,)])

    def test_a_request_that_was_allowed_is_sent_only_while_its_permit_lives(self):
        for action in (ASSIGN, RETURN):
            for seconds in (299, 300):
                with self.subTest(action=action, seconds=seconds):
                    first, second, binding = self.pair(action)
                    decide = first.engine.evaluate_intent

                    def end(*args):
                        decide(*args)
                        raise ProcessEnded

                    with patch.object(first.engine, "evaluate_intent", side_effect=end), self.assertRaises(ProcessEnded):
                        self.carry(first, binding, action)
                    self.clock.time += timedelta(seconds=seconds)
                    if seconds == 299:
                        self.assertIsNotNone(self.carry(second, binding, action))
                    else:
                        for _ in range(2):
                            self.refused_by_ledger(second, "PERMIT_EXPIRED", self.carry, second, binding, action)
                    self.assertEqual(len(second.transport.sent), seconds == 299)

    def test_a_refusal_of_the_ledger_about_a_saved_phase_reaches_the_caller(self):
        profile, binding = self.connect(), self.leaf()
        self.saved_without_permit(profile, binding)
        self.clock.time = datetime(2027, 1, 2, tzinfo=timezone.utc)
        self.refused_by_ledger(profile, "DECLARATION_OUTSIDE_VALIDITY", profile.prove, binding)
        self.assertEqual(profile.transport.sent, [])

    def test_a_delivered_phase_is_answered_after_the_window_of_the_declaration(self):
        profile, binding = self.connect(), self.leaf()
        proof = profile.prove(binding)
        self.clock.time = datetime(2027, 1, 2, tzinfo=timezone.utc)
        self.assertEqual(profile.prove(binding), proof)


class JournalTests(ProfileCase):
    """The profile beside the journal whose attempts it carries."""

    def connected(self, app):
        profile = self.connect(read_grants=app.dispatch_grants, read_activation=app.activation, read_authority=app.transport_authority)
        app.bind_return_reader(profile.resolve_return, profile.envelopes_held)
        return profile

    def begun(self):
        """A journal with a connector, and a step for worker A."""
        app = Lineage(self.folder / "lineage.sqlite")
        self.addCleanup(app.db.close)
        root = app.root(ROOT, "coordinate", b"", ("A",), 1)
        return app, self.connected(app), app.delegate(root, ROOT, "A", A, "work", BODY)

    @contextmanager
    def meanwhile(self, profile, act):
        """Another process does this while the address of the next envelope stands between its last question and the store.
        What it gets is in the list that this gives."""
        answers, moment, ask = [], threading.Event(), profile.read_authority

        def another_process():
            try:
                with Lineage(self.folder / "lineage.sqlite") as peer:
                    connector = self.connected(peer)

                    def hold():
                        moment.set()  # from here on it waits for the address
                        return connector.envelopes_held()

                    peer.bind_return_reader(connector.resolve_return, hold)
                    try:
                        answers.append(act(peer))
                    except Rejected as refusal:
                        answers.append(str(refusal))
            finally:
                moment.set()

        process = threading.Thread(target=another_process)

        def asked(binding, action):
            profile.read_authority = ask
            answer = ask(binding, action)
            process.start()
            moment.wait()
            return answer

        with self.before(profile.transport, "send_data", lambda: setattr(profile, "read_authority", asked)):
            yield answers
        process.join()

    def test_a_return_is_stored_before_a_successor_starts_or_not_at_all(self):
        app, profile, step = self.begun()
        first = app.dispatch(step, ROOT, profile.prover)
        app.abandon_attempt(first, ROOT)
        with self.meanwhile(profile, lambda journal: journal.retry(step, ROOT, lambda _binding: None, after_attempt=first)) as answers:
            profile.return_result(app.attempt_binding(first), A, BODY)
        self.assertEqual(answers, ["RETURN_UNREAD"], "A_RETURN_IS_SEEN_BY_THE_START_BESIDE_IT")
        self.assertEqual(app.accept(first, ROOT, app.recover_return(first)["artifact_id"])["status"], "ACCEPTED")

    def test_an_assignment_is_given_up_before_its_envelope_is_stored_or_after_that(self):
        app, profile, step = self.begun()

        def give_up(journal):
            attempt = journal.abandon_attempt(journal.branch(step)["active_attempt"]["id"], ROOT)
            return self.rows(profile, "SELECT count(*) FROM delivery WHERE attempt = ?", attempt)

        with self.meanwhile(profile, give_up) as answers:
            app.dispatch(step, ROOT, profile.prover)
        self.assertEqual(answers, [[(1,)]], "NO_ASSIGNMENT_IS_STORED_AFTER_IT_WAS_GIVEN_UP")

    def test_a_return_that_the_ledger_records_no_more_is_taken_before_a_successor_starts(self):
        app, profile, step = self.begun()
        first = app.dispatch(step, ROOT, profile.prover)
        binding = app.attempt_binding(first)
        with patch.object(profile.engine, "commit_execution", side_effect=ProcessEnded), self.assertRaises(ProcessEnded):
            profile.return_result(binding, A, BODY)
        self.clock.time += timedelta(seconds=300)
        app.abandon_attempt(first, ROOT)

        def start():
            return app.retry(step, ROOT, profile.prover, after_attempt=first, actor=B)

        def held_up():
            for call in (start, lambda: app.recover_return(first)):
                with self.assertRaises(Rejected) as raised:
                    call()
                self.assertEqual((str(raised.exception), str(raised.exception.__cause__)), ("RETURN_UNCONFIRMED", "RETURN_UNRECORDED"))

        held_up()
        done = profile.take_unrecorded_return(binding, ROOT)
        held_up()  # its issuer can have stopped before it stored them
        profile.take_unrecorded_return(binding, ROOT, kept=done)
        second = start()
        proof = profile.return_result(app.attempt_binding(second), B, done)
        self.assertEqual(app.accept(second, ROOT, app.save_result(second, B, done, return_proof=proof))["status"], "ACCEPTED")


def main():
    global DEPS, WORK
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    DEPS, WORK = args.deps, args.work
    suite = unittest.TestLoader().loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(stream=sys.stdout).run(suite)
    red = [str(case) for case, _ in result.failures + result.errors]
    if red or not result.testsRun:
        print(f"PROFILE_CHECKS FAIL {len(red)} cases of {result.testsRun} tests, first {red[0] if red else 'none'}")
        return 1
    print(f"PROFILE_CHECKS PASS {result.testsRun} tests")
    return 0


if __name__ == "__main__":
    sys.exit(main())
