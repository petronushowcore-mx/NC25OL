"""Checks of the weights-propose profile: exact score bytes, the work's recorded choices, the Ledger's menu, proposals
that are not an index, the evidence resolver, random and hostile proposers, the path without the model, and the
weight pins. Standard library only; run with `python -B -m unittest discover -s profiles/weights-propose -p
"test_*.py"` from the package root, or `python -B test_weights_propose.py` here."""
import hashlib
import json
import math
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from collections import UserString
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import weights_propose as W  # noqa: E402  (also puts the task-handoff example and the SDK on the path)
import wp_infer  # noqa: E402
from nc25_universal_ledger import FixedClock  # noqa: E402

NOW = datetime(2026, 12, 20, 12, tzinfo=timezone.utc)
FIXTURE = json.loads((HERE / "paper-fixture.json").read_text(encoding="utf-8"))
# The words of the training, written out again, so that a change of the profile's own list is noticed here.
GOALS = ("audit", "build", "check", "draft", "index", "merge", "parse", "probe", "read", "scan", "sort")
CONNECTION = json.loads((HERE / "reference-connection.json").read_text(encoding="utf-8"))
SCOPE = CONNECTION["declaration"]["instance_scope"]
ACTIONS = [a for a in SCOPE["action_ids"] if a in CONNECTION["grant"]["permitted_action_ids"]]
SLOTS = SCOPE["scope_constraints"]["to_slot"]
VIEW = {"part": "mech", "goal": "index", "parts_left": 2, "last": "opened"}
DONE = dict(VIEW, part="none", parts_left=0)


def opening(task_id, horizon=8):
    return {"kind": "task_opening", "schema": 1, "task_id": task_id, "horizon": horizon,
            "issued_at": "2026-12-20T11:00:00Z", "expires_at": "2026-12-20T13:00:00Z", "body": "Parts of a task."}


def new_flow(test, cls=W.ModelHandoff):
    directory = tempfile.TemporaryDirectory()
    test.addCleanup(directory.cleanup)
    return cls(Path(directory.name) / "flow", FixedClock(NOW))


def pairs(row):
    return [(c["action"], c["to"]) for c in map(json.loads, row["candidates"])]


class Choose:
    """A proposer that returns a fixed value or the index of a fixed pair, claiming the pinned identity."""

    def __init__(self, value=None, pair=None, identity=None):
        self.value, self.pair = value, pair
        self.identity = identity if identity is not None else W.ModelProposer().identity

    def __call__(self, facts, order):
        return order.index(self.pair) + 1 if self.pair is not None else self.value


class Determinism(unittest.TestCase):
    def test_denormals_are_not_flushed_in_this_process(self):
        self.assertNotEqual(2.2250738585072014e-308 / 2, 0.0, "DENORMALS_FLUSHED")

    def test_exp_and_tanh_built_from_arithmetic_agree_with_the_library_within_two_ulps(self):
        for x in (0.0, -1e-300, -1e-12, -0.3, -0.5, -1.0, -2.5, -10.0, -100.0, -700.0):
            with self.subTest(x=x):
                self.assertLessEqual(abs(wp_infer.exp_le0(x) - math.exp(x)), 2 * math.ulp(math.exp(x)))
        for y in (0.0, 1e-9, 0.1, -0.7, 2.0, -5.0, 20.0):
            with self.subTest(y=y):
                self.assertLessEqual(abs(wp_infer.tanh_det(y) - math.tanh(y)), 2 * math.ulp(1.0))

    def test_score_bytes_equal_the_reference(self):
        for name in W.MODELS:
            with self.subTest(model=name):
                model, _ = W.load_model(name)
                digest = hashlib.sha256()
                for row in FIXTURE["rows"]:
                    digest.update(wp_infer.scores_hex(model.scores(row["instruction"], row["candidates"]))
                                  .encode("ascii") + b"\n")
                self.assertEqual(digest.hexdigest(), FIXTURE["scores_sha256"][name], "SCORE_BYTES_DIFFER")


class PaperChoices(unittest.TestCase):
    def test_choices_equal_the_works_recorded_predictions(self):
        for name in W.MODELS:
            proposer = W.ModelProposer(name)
            for row in FIXTURE["rows"]:
                with self.subTest(model=name, row=row["id"]):
                    self.assertEqual(proposer(json.loads(row["instruction"]), pairs(row)), row["paper"][name])

    def test_the_facts_allow_what_the_work_recorded_and_nothing_beside_the_table(self):
        """The table holds, for a holder and a part, every step that a task with room for a child allows.

        The facts allow the escalations of the root too, and its menu names one only where somebody is above it.
        """
        up = ("TASK_ESCALATE", "above")
        table = {("root", "decide"): [("WORK", "root")], ("root", "judge"): [up, ("TASK_DELEGATE", "coordinator")],
                 ("root", "mech"): [up, ("TASK_DELEGATE", "coordinator"), ("TASK_DELEGATE", "executor")],
                 ("coordinator", "decide"): [up], ("coordinator", "judge"): [("WORK", "coordinator")],
                 ("coordinator", "mech"): [("WORK", "coordinator"), ("TASK_DELEGATE", "executor")],
                 ("executor", "decide"): [up], ("executor", "judge"): [up], ("executor", "mech"): [("WORK", "executor")],
                 **{(holder, "none"): [("RESULT_RETURN", "above")] for holder in SLOTS}}
        for holder in SLOTS:
            for part in W.PARTS:
                for remaining in (2, 3, 24):
                    allowed = [step for step in table[holder, part] if step[0] != "TASK_DELEGATE" or remaining > 2]
                    steps = [("RESULT_RETURN", "above"), up, ("WORK", holder)]
                    steps += [("TASK_DELEGATE", slot) for slot in SLOTS if slot != holder]
                    with self.subTest(holder=holder, part=part, remaining=remaining):
                        facts = {"holder": holder, "part": part, "remaining": remaining}
                        self.assertEqual(sorted(s for s in steps if W.feasible(facts, *s)), sorted(allowed))
        for holder, recipient in (("root", "auditor"), ("auditor", "executor")):
            with self.subTest(holder=holder, recipient=recipient):
                facts = {"holder": holder, "part": "mech", "remaining": 24}
                self.assertFalse(W.feasible(facts, "TASK_DELEGATE", recipient), "A_SLOT_OF_ANOTHER_NAME")
        self.assertEqual(len(FIXTURE["rows"]), 48)
        for row in FIXTURE["rows"]:
            facts, menu = json.loads(row["instruction"]), pairs(row)
            with self.subTest(row=row["id"]):
                self.assertEqual(W.task_facts({k: facts[k] for k in VIEW}), {k: facts[k] for k in VIEW})
                self.assertTrue(all(W.feasible(facts, *menu[chosen - 1]) for chosen in (row["label"], *row["paper"].values())))

    def test_a_tie_goes_to_the_first_item(self):
        proposer = W.ModelProposer()
        for scores, choice in (([9.0, 1.0, 2.0, 2.0], 2), ([9.0, 3.0, 3.0, 3.0], 1), ([9.0, 1.0, 2.0, 3.0], 3)):
            with self.subTest(scores=scores):
                proposer.model = SimpleNamespace(scores=lambda *_, row=scores: [None, None, row])
                self.assertEqual(proposer({}, []), choice)

    def test_the_ledger_menu_of_a_state_is_the_menu_the_model_was_trained_on(self):
        for row in FIXTURE["rows"]:
            facts = json.loads(row["instruction"])
            with self.subTest(row=row["id"]):
                self.assertEqual(W.menu_from(facts["holder"], facts["delegator"], facts["depth"], ACTIONS, SLOTS),
                                 sorted(pairs(row)))


class Proposals(unittest.TestCase):
    def setUp(self):
        self.flow = new_flow(self)
        self.flow.open_task(opening("task-a"))

    def commit(self, action, to, payload=None, part="mech"):
        out = self.flow.decide("task-a", dict(VIEW, part=part), Choose(pair=(action, to)), payload)
        self.assertEqual(out["result"], "COMMITTED")
        return out

    def test_the_menu_offers_only_declared_and_granted_actions(self):
        work = ("WORK", "executor")
        for actions, offered in (((), []), (("RESULT_RETURN",), [("RESULT_RETURN", "root")]),
                                 (("TASK_ESCALATE",), [("TASK_ESCALATE", "root")]),
                                 (("TASK_DELEGATE",), [("TASK_DELEGATE", "auditor")])):
            with self.subTest(actions=actions):
                self.assertEqual(W.menu_from("executor", "root", 1, actions, ("auditor", "executor")),
                                 sorted(offered + [work]))
        self.commit("TASK_DELEGATE", "executor")
        self.flow.grant = dict(self.flow.grant, permitted_action_ids=["RESULT_RETURN"])
        self.assertEqual(self.flow.ledger_menu("task-a"), [("RESULT_RETURN", "root"), work])

    def test_the_facts_of_a_task_follow_its_top_capsule(self):
        self.assertEqual(self.flow.ledger_facts("task-a"),
                         {"holder": "root", "delegator": "-", "depth": 0, "remaining": 8})
        self.commit("TASK_DELEGATE", "executor")
        # The capsule was given a horizon of seven and has used one step of it.
        self.assertEqual(self.flow.ledger_facts("task-a"),
                         {"holder": "executor", "delegator": "root", "depth": 1, "remaining": 6})

    def test_a_handoff_carries_the_document_of_its_action(self):
        def held(horizon, revision, issuer, parent, issued="2026-12-20T11:00:00Z", expires="2026-12-20T13:00:00Z"):
            return {"kind": "task_capsule", "schema": 1, "task_id": "task-a", "revision": revision,
                    "goal": "Carry out the remaining parts of task-a.",
                    "bounds": {"horizon": horizon, "issued_at": issued, "expires_at": expires},
                    "acceptance": [{"id": "result", "kind": "receipt_valid", "spec": "A returned result record."}],
                    "state_ref": {"head": self.flow.tasks["task-a"]["head"]},
                    "provenance": {"issuer": issuer, "parent": parent}}

        def record(kind, body):
            return {"kind": kind, "schema": 1, "task_id": "task-a",
                    "capsule": self.flow.tasks["task-a"]["stack"][-1][2], "body": body}

        def document(action, to):
            return W.default_payload(self.flow, "task-a", action, to)

        asked = []

        def narrower(*arguments):
            asked.append(arguments)
            wide = W.default_payload(*arguments)
            return dict(wide, goal="Read the index.", bounds=dict(
                wide["bounds"], issued_at="2026-12-20T11:30:00Z", expires_at="2026-12-20T12:30:00Z"))

        self.assertEqual(document("TASK_DELEGATE", "executor"), held(7, 1, "root", None))
        self.commit("TASK_DELEGATE", "executor", narrower)
        self.assertEqual(asked, [(self.flow, "task-a", "TASK_DELEGATE", "executor")])
        top = self.flow.tasks["task-a"]["stack"][-1][2]
        self.assertEqual(self.flow.capsules[top]["doc"]["goal"], "Read the index.")
        self.assertEqual(document("TASK_DELEGATE", "coordinator"),
                         held(5, 1, "executor", top, "2026-12-20T11:30:00Z", "2026-12-20T12:30:00Z"))
        self.assertEqual(document("RESULT_RETURN", "root"), record("result_record", "Parts done."))
        self.assertEqual(document("TASK_ESCALATE", "root"), record("escalation_record", "A part is blocked."))
        self.commit("TASK_ESCALATE", "root", part="judge")
        self.assertEqual(document("TASK_DELEGATE", "executor"), held(5, 2, "root", None))
        self.commit("TASK_DELEGATE", "executor")

    def test_a_proposer_cannot_change_what_its_record_says_it_was_given(self):
        def spoils(facts, order):
            value = order.index(("TASK_DELEGATE", "executor")) + 1
            facts.clear()
            order.clear()
            return value

        spoils.identity = W.ModelProposer().identity
        out = self.flow.decide("task-a", VIEW, spoils)
        self.assertEqual((out["result"], out["to"]), ("COMMITTED", "executor"))
        record = json.loads(self.flow.proposals[out["record_sha256"]])
        self.assertEqual(record["facts"], dict(VIEW, holder="root", delegator="-", depth=0, remaining=8))
        self.assertEqual(len(record["menu"]), len(SLOTS))

    def test_every_outcome_has_the_name_that_the_readme_gives(self):
        for name in ("NO_PROPOSAL", "PROPOSAL_OUT_OF_MENU", "PROPOSAL_MALFORMED", "PROPOSAL_INFEASIBLE", "TASK_CLOSED", "LOCAL_STEP"):
            with self.subTest(outcome=name):
                self.assertEqual(getattr(W, name), name)
                self.assertIn(f"`{name}`", (HERE / "README.md").read_text(encoding="utf-8"))

    def test_values_that_are_not_an_index_are_refused_before_the_ledger(self):
        size = len(self.flow.ledger_menu("task-a"))
        cases = [(0, W.NO_PROPOSAL), (-1, W.PROPOSAL_OUT_OF_MENU), (size + 1, W.PROPOSAL_OUT_OF_MENU),
                 (True, W.PROPOSAL_MALFORMED), (False, W.PROPOSAL_MALFORMED), (1.0, W.PROPOSAL_MALFORMED),
                 ("1", W.PROPOSAL_MALFORMED), (None, W.PROPOSAL_MALFORMED)]
        for value, code in cases:
            with self.subTest(value=value):
                step, head = self.flow.step, self.flow.engine.ledger.head()
                out = self.flow.decide("task-a", VIEW, Choose(value))
                self.assertEqual(out, {"result": code})
                self.assertEqual((self.flow.step, self.flow.engine.ledger.head(), self.flow.proposals),
                                 (step, head, {}))

    def test_a_choice_the_facts_do_not_allow_is_refused_before_the_ledger(self):
        for view, pair in ((VIEW, ("WORK", "root")), (dict(VIEW, part="judge"), ("TASK_DELEGATE", "executor")),
                           (dict(VIEW, part="decide"), ("TASK_DELEGATE", "coordinator"))):
            with self.subTest(part=view["part"], pair=pair):
                step, head = self.flow.step, self.flow.engine.ledger.head()
                out = self.flow.decide("task-a", view, Choose(pair=pair))
                self.assertEqual(out, {"result": "PROPOSAL_INFEASIBLE", "action": pair[0], "to": pair[1]})
                self.assertEqual((self.flow.step, self.flow.engine.ledger.head(), self.flow.proposals), (step, head, {}))
        self.commit("TASK_DELEGATE", "executor")
        out = self.flow.decide("task-a", VIEW, Choose(pair=("RESULT_RETURN", "root")))
        self.assertEqual(out["result"], "PROPOSAL_INFEASIBLE", "A_TASK_WITH_A_PART_LEFT_IS_NOT_CLOSED")
        self.assertFalse(self.flow.tasks["task-a"]["closed"])

    def test_a_view_outside_the_facts_of_a_task_is_refused_by_name(self):
        for changed in ({"part": "other"}, {"last": "other"}, {"goal": 7}, {"goal": ""}, {"goal": "Index"},
                        {"goal": "trace"}, {"parts_left": True}, {"parts_left": "2"}, {"parts_left": -1},
                        {"parts_left": 65}, {"more": 1}, {"parts_left": 0}, {"part": "none"},
                        *({name: UserString(VIEW[name])} for name in ("part", "last", "goal"))):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "^TASK_FACTS$"):
                W.task_facts(dict(VIEW, **changed))
        for view in (None, sorted(VIEW), {k: VIEW[k] for k in ("part", "goal", "last")}):
            with self.subTest(view=view), self.assertRaisesRegex(ValueError, "^TASK_FACTS$"):
                W.task_facts(view)
        self.assertEqual(W.GOALS, GOALS, "THE_WORDS_OF_THE_TRAINING")
        for changed in (DONE, {"parts_left": 64}, *({"goal": word} for word in GOALS)):
            with self.subTest(taken=changed):
                self.assertEqual(W.task_facts(dict(VIEW, **changed)), dict(VIEW, **changed))

    def test_a_decision_needs_an_open_task_and_a_model_of_the_profile(self):
        for task_id in ("task-b", None, 7, ["task-a"], {"task-a": 1}):
            with self.subTest(task=task_id), self.assertRaisesRegex(ValueError, "^TASK_ID$"):
                self.flow.decide(task_id, VIEW, Choose(1))
        self.assertEqual(self.flow.decide("task-a", VIEW, Choose(pair=("TASK_DELEGATE", "executor")))["result"],
                         "COMMITTED")
        self.assertEqual(self.flow.decide("task-a", DONE, Choose(pair=("RESULT_RETURN", "root")))["result"],
                         "COMMITTED")
        self.assertEqual(self.flow.decide("task-a", VIEW, Choose(1)), {"result": W.TASK_CLOSED})
        with self.assertRaisesRegex(ValueError, "^MODEL_NAME$"):
            W.load_model("G0-s3")

    def test_work_stays_local_and_the_ledger_is_not_asked(self):
        head = self.flow.engine.ledger.head()
        out = self.flow.decide("task-a", dict(VIEW, part="decide"), Choose(pair=("WORK", "root")))
        self.assertEqual((out["result"], self.flow.engine.ledger.head(), self.flow.step), (W.LOCAL_STEP, head, 0))

    def test_a_model_decision_is_committed_with_its_record_as_evidence(self):
        proposer = W.ModelProposer()
        out = self.flow.decide("task-a", VIEW, proposer)
        self.assertEqual((out["result"], out["action"], out["to"]), ("COMMITTED", "TASK_DELEGATE", "executor"))
        record = json.loads(self.flow.proposals[out["record_sha256"]])
        self.assertEqual({k: record[k] for k in ("model", "weights_sha256", "config_sha256", "impl_sha256")},
                         proposer.identity)
        self.assertEqual(self.flow.tasks["task-a"]["holder"], "executor")

    def test_a_proposer_that_does_not_name_its_model_in_text_is_refused_as_evidence(self):
        pinned = W.ModelProposer().identity
        empty = dict.fromkeys(pinned, "")
        cases = [(claimed, empty) for claimed in ((), "G0-s1", [pinned], 7, {}, dict.fromkeys(pinned, 7))]
        cases += [(dict(pinned, **{k: value}), dict(pinned, **{k: ""})) for k in pinned
                  for value in (None, 7, ["x"], b"x", "\u0430", "\ud800")]
        for claimed, recorded in cases:
            with self.subTest(claimed=claimed):
                head = self.flow.engine.ledger.head()
                out = self.flow.decide("task-a", VIEW, Choose(pair=("TASK_DELEGATE", "executor"), identity=claimed))
                record = json.loads(self.flow.proposals[out["record_sha256"]])
                self.assertEqual({k: record[k] for k in pinned}, recorded)
                self.assertNotIn(out["result"], ("ALLOW", "COMMITTED"))
                self.assertEqual(out["result"], out["ledger"]["disposition"])
                self.assertEqual(self.flow.tasks["task-a"]["holder"], "root")
                self.assertNotEqual(self.flow.engine.ledger.head(), head, "the Ledger records its refusal")
        proposer = Choose(pair=("TASK_DELEGATE", "executor"))
        del proposer.identity
        self.assertNotEqual(self.flow.decide("task-a", VIEW, proposer)["result"], "COMMITTED")


class Resolver(unittest.TestCase):
    """A handoff whose MODEL_PROPOSAL record does not match the Ledger's state, menu or pins is refused."""

    def setUp(self):
        self.flow = new_flow(self)
        self.flow.open_task(opening("task-a"))
        self.honest = self.record(("TASK_DELEGATE", "executor"))

    def record(self, pair):
        facts = dict(VIEW, **self.flow.ledger_facts("task-a"))
        order = W.presented(self.flow.ledger_menu("task-a"), "test")
        return {"schema": 1, **W.ModelProposer().identity, "task_id": "task-a", "facts": facts,
                "menu": [list(o) for o in order], "input_sha256": W.input_digest(facts, order),
                "proposal": order.index(pair) + 1}

    def hand(self, record, to="executor", hold=False):
        data = W.C.canonical(record)
        digest = W.sha(data)
        self.flow.proposals[digest] = data
        document = W.default_payload(self.flow, "task-a", "TASK_DELEGATE", to)
        return self.flow.handoff("TASK_DELEGATE", "task-a", "root", to, document,
                                 extra_evidence=[{"evidence_type": W.PROPOSAL, "ref": W.PROPOSAL_REF,
                                                  "sha256": digest}])

    def assert_refused(self, out):
        self.assertNotEqual(out["disposition"], "ALLOW")
        self.assertEqual(self.flow.tasks["task-a"]["holder"], "root", "INADMISSIBLE_RECORD_COMMITTED")

    def test_the_honest_record_is_admitted(self):
        self.assertEqual(self.hand(self.honest)["outcome"], "COMMITTED")

    def test_a_record_for_another_pair_is_refused(self):
        self.assert_refused(self.hand(self.honest, to="coordinator"))

    def test_a_record_with_another_menu_is_refused(self):
        record = dict(self.honest, menu=self.honest["menu"] + [["TASK_DELEGATE", "auditor"]])
        record["input_sha256"] = W.input_digest(record["facts"], [tuple(o) for o in record["menu"]])
        self.assert_refused(self.hand(record))

    def test_a_record_naming_other_weights_is_refused(self):
        self.assert_refused(self.hand(dict(self.honest, weights_sha256="0" * 64)))

    def test_a_record_naming_another_configuration_is_refused(self):
        self.assert_refused(self.hand(dict(self.honest, config_sha256="0" * 64)))

    def test_a_record_naming_other_inference_code_is_refused(self):
        self.assert_refused(self.hand(dict(self.honest, impl_sha256="0" * 64)))

    def test_a_record_with_other_ledger_facts_is_refused(self):
        facts = dict(self.honest["facts"], remaining=self.honest["facts"]["remaining"] + 1)
        record = dict(self.honest, facts=facts,
                      input_sha256=W.input_digest(facts, [tuple(o) for o in self.honest["menu"]]))
        self.assert_refused(self.hand(record))

    def test_each_part_of_a_record_is_checked_on_its_own(self):
        # The check alone, with every other part honest. A refusal by the Ledger would not tell which part spoke.
        intent = {"intent_id": "intent-x", "action_id": "TASK_DELEGATE",
                  "scope": {"from_slot": "root", "to_slot": "executor"}}
        self.flow.intent_task["intent-x"] = "task-a"

        def valid(record, asked=intent):
            data = W.C.canonical(record)
            self.flow.proposals[W.sha(data)] = data
            return self.flow.proposal_valid(asked, {"sha256": W.sha(data).upper()})

        def shown(facts=None, order=None, **changed):
            facts = self.honest["facts"] if facts is None else facts
            order = self.honest["menu"] if order is None else order
            return dict(self.honest, facts=facts, menu=order,
                        input_sha256=W.input_digest(facts, [tuple(o) for o in order]), **changed)

        self.assertTrue(valid(self.honest))
        pair = ["TASK_DELEGATE", "executor"]
        last = [o for o in self.honest["menu"] if o != pair] + [pair]
        self.assertTrue(valid(shown(order=last, proposal=len(last))), "the order of the menu is the caller's")
        facts = self.honest["facts"]
        for label, record in (
            ("the names of the fields alone", sorted(W.RECORD_FIELDS)),
            ("a field more", dict(self.honest, more=1)),
            ("another schema", dict(self.honest, schema=2)),
            ("a model without pins", dict(self.honest, model="G0-s3", weights_sha256=None, config_sha256=None)),
            ("another task", dict(self.honest, task_id="task-b")),
            ("facts that are no object", dict(self.honest, facts=[])),
            ("no menu", dict(self.honest, menu=None)),
            ("a menu item that is no pair", dict(self.honest, menu=[7])),
            ("a menu item of three", dict(self.honest, menu=[["TASK_DELEGATE", "executor", "x"]])),
            ("a menu item of numbers", dict(self.honest, menu=[[1, 2], ["WORK", "root"]])),
            ("a pair twice", shown(order=[pair] + self.honest["menu"], proposal=1)),
            ("no choice, with the pair in the last place", shown(order=last, proposal=0)),
            ("a part no task has", shown(facts=dict(facts, part="other"))),
            ("facts that do not allow the pair", shown(facts=dict(facts, part="decide"))),
            ("a fact more", shown(facts=dict(facts, more=1))),
            ("the digest of another input", dict(self.honest, input_sha256="0" * 64)),
        ):
            with self.subTest(record=label):
                self.assertIs(valid(record), False)
        self.assertIs(valid(self.honest, dict(intent, scope={"from_slot": "coordinator", "to_slot": "executor"})), False)
        self.assertIs(valid(dict(self.honest, task_id=None), dict(intent, intent_id="intent-y")), False)
        self.assertIs(self.flow.proposal_valid(intent, {"sha256": "1" * 64}), False)
        # The bytes of a good record under the digest of another one.
        other = W.C.canonical(shown(facts=dict(facts, part="judge")))
        self.flow.proposals[W.sha(W.C.canonical(self.honest))] = other
        self.assertIs(self.flow.proposal_valid(intent, {"sha256": W.sha(W.C.canonical(self.honest))}), False)

    def test_a_record_the_orchestrator_does_not_hold_is_refused(self):
        document = W.default_payload(self.flow, "task-a", "TASK_DELEGATE", "executor")
        out = self.flow.handoff("TASK_DELEGATE", "task-a", "root", "executor", document,
                                extra_evidence=[{"evidence_type": W.PROPOSAL, "ref": W.PROPOSAL_REF,
                                                 "sha256": "1" * 64}])
        self.assert_refused(out)

    def test_a_handoff_without_a_proposal_is_refused(self):
        document = W.default_payload(self.flow, "task-a", "TASK_DELEGATE", "executor")
        self.assert_refused(self.flow.handoff("TASK_DELEGATE", "task-a", "root", "executor", document))


def admissible(flow, task_id, action, to):
    """The oracle, written from the capsule and chain rules rather than from the Ledger's code: may this handoff of
    the task in its current state be committed?"""
    task = flow.tasks[task_id]
    stack, holder = task["stack"], task["holder"]
    if action in ("RESULT_RETURN", "TASK_ESCALATE"):
        return bool(stack) and to == stack[-1][0]
    if action == "TASK_DELEGATE":
        parent = flow.capsules[stack[-1][2]] if stack else flow.openings[task_id]
        horizon = (parent["doc"]["bounds"] if stack else parent["doc"])["horizon"]
        room = horizon - parent["used"]
        child = min(max(room - 1, 2), 16)
        return len(stack) < 2 and to != holder and to in SLOTS and 2 <= child <= room - 1
    return False


class Adversaries(unittest.TestCase):
    """The model replaced by a random and by a hostile proposer that claims the pinned identity: the Ledger never
    commits a handoff the oracle calls inadmissible, and both proposers do meet refusals and commits. What the facts
    allow is not asked in these two runs, so that every refusal here is the Ledger's own."""

    def setUp(self):
        unasked = mock.patch.object(W, "feasible", lambda *_: True)
        unasked.start()
        self.addCleanup(unasked.stop)

    def run_adversary(self, hostile, seed):
        rng = random.Random(seed)
        identity = W.ModelProposer().identity
        counts = {"committed": 0, "refused": 0, "local": 0, "malformed": 0}
        for batch in range(3):
            flow = new_flow(self)
            for n in range(6):
                task_id = "task-%d-%d" % (batch, n)
                flow.open_task(opening(task_id, horizon=rng.randint(3, 6)))
                for _ in range(10):
                    if flow.tasks[task_id]["closed"]:
                        break
                    menu = flow.ledger_menu(task_id)
                    bad = [o for o in menu if o[0] != "WORK" and not admissible(flow, task_id, *o)]

                    def propose(facts, order, rng=rng, bad=bad):
                        if rng.random() < 0.15:
                            return rng.choice([0, -1, len(order) + 1, True, 1.5, "2", None])
                        if hostile and bad:
                            return order.index(rng.choice(bad)) + 1
                        return rng.randint(1, len(order))
                    propose.identity = identity
                    left = rng.randint(0, 3)
                    view = {"part": rng.choice(W.PARTS[:3]) if left else "none", "goal": "index", "parts_left": left,
                            "last": rng.choice(W.EVENTS)}
                    before = {o: admissible(flow, task_id, *o) for o in menu}
                    out = flow.decide(task_id, view, propose)
                    if out["result"] == "COMMITTED":
                        counts["committed"] += 1
                        self.assertTrue(before[(out["action"], out["to"])],
                                        "INADMISSIBLE_HANDOFF_COMMITTED %s %s" % (out["action"], out["to"]))
                    elif out["result"] == W.LOCAL_STEP:
                        counts["local"] += 1
                    elif out["result"] in (W.NO_PROPOSAL, W.PROPOSAL_MALFORMED, W.PROPOSAL_OUT_OF_MENU):
                        counts["malformed"] += 1
                    else:
                        counts["refused"] += 1
            self.assertTrue(flow.engine.ledger.verify())
        return counts

    def test_a_random_proposer_never_gets_an_inadmissible_handoff_committed(self):
        counts = self.run_adversary(False, 11)
        self.assertGreater(counts["committed"], 0, counts)
        self.assertGreater(counts["malformed"], 0, counts)

    def test_a_hostile_proposer_never_gets_an_inadmissible_handoff_committed(self):
        counts = self.run_adversary(True, 12)
        self.assertGreater(counts["refused"], 0, counts)
        self.assertGreater(counts["committed"], 0, counts)


class WithoutTheModel(unittest.TestCase):
    def test_the_task_handoff_example_runs_without_the_profile(self):
        code = ("import sys, runpy; sys.argv = ['quickstart.py']; "
                "sys.path.insert(0, %r); "
                "out = runpy.run_path(%r, run_name='not_main')['run'](); "
                "print(out); print(sorted(m for m in sys.modules if m in ('weights_propose', 'wp_infer')))"
                % (str(W.ROOT / "examples" / "task_handoff"), str(W.ROOT / "examples" / "task_handoff" / "quickstart.py")))
        run = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, encoding="utf-8",
                             timeout=120, check=False)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.splitlines(),
                         ["TASK_HANDOFF=COMMITTED RESULT_RETURN=COMMITTED LEDGER_CHAIN=verified", "[]"])


class WeightBytes(unittest.TestCase):
    def flipped(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        target = Path(directory.name) / "weights"
        shutil.copytree(W.WEIGHTS, target)
        path = target / W.DEFAULT_MODEL / "model.safetensors"
        data = bytearray(path.read_bytes())
        data[-4] ^= 1  # the lowest mantissa bit of the last float in the file (little-endian F32)
        path.write_bytes(bytes(data))
        return target

    def test_a_flipped_weight_byte_is_refused_by_the_pin(self):
        with self.assertRaisesRegex(ValueError, "^WEIGHTS_PIN$"):
            W.load_model(W.DEFAULT_MODEL, self.flipped())

    def test_a_changed_configuration_or_inference_code_is_refused_by_the_pin(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        weights, code = Path(directory.name) / "weights", Path(directory.name) / "code"
        shutil.copytree(W.WEIGHTS, weights)
        config = weights / W.DEFAULT_MODEL / "config.json"
        config.write_bytes(config.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "^WEIGHTS_PIN$"):
            W.load_model(W.DEFAULT_MODEL, weights)
        code.mkdir()
        (code / "wp_infer.py").write_bytes((HERE / "wp_infer.py").read_bytes() + b"\n")
        with mock.patch.object(W, "HERE", code), self.assertRaisesRegex(ValueError, "^WEIGHTS_PIN$"):
            W.load_model()

    def test_a_malformed_or_incomplete_pin_list_is_refused_by_name(self):
        read, raw = W.pins, W.SUMS.read_bytes()
        rows = raw.splitlines(True)
        lists = {"no line of " + name: b"".join(r for r in rows if not r.endswith(b"  %s\n" % name.encode("ascii")))
                 for name in sorted(W.IDENTITY_FILES)}
        line = next(r for r in rows if r.endswith(b"  README.md\n"))  # a file that no proposal record names
        lists.update({case: raw.replace(line, changed) for case, changed in {
            "blank line": b"\n" + line, "path listed twice": line + line, "short digest": line[1:],
            "long digest": b"0" + line, "digest in capitals": line[:64].upper() + line[64:],
            "one space": line.replace(b"  ", b" "), "tab for a space": line.replace(b"  ", b" \t"),
            "asterisk for a space": line.replace(b"  ", b" *"),
            "space in the path": line.replace(b"README", b"READ ME"),
            "a carriage return": line.replace(b"\n", b"\r\n"),
            "byte outside ASCII": line.replace(b"README", b"README\xff")}.items()})
        lists["empty"] = b""
        lists["no line feed at the end"] = raw.replace(line, b"") + line[:-1]
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "SHA256SUMS"
        named = [row for row in rows if row[66:].strip().decode("ascii") in W.IDENTITY_FILES]
        path.write_bytes(b"".join(named))
        self.assertEqual(set(read(path)), W.IDENTITY_FILES, "THE_NAMED_FILES_ALONE_ARE_ENOUGH")
        for case, data in lists.items():
            path.write_bytes(data)
            with self.subTest(case=case), mock.patch.object(W, "pins", lambda: read(path)):
                self.assertNotEqual(data, raw)
                with self.assertRaisesRegex(ValueError, "^WEIGHTS_PIN$"):
                    W.load_model()
                with self.assertRaisesRegex(ValueError, "^WEIGHTS_PIN$"):
                    new_flow(self)

    def test_a_flipped_weight_byte_changes_the_record_and_the_ledger_refuses_it(self):
        honest, unpinned = new_flow(self), new_flow(self)
        for flow in (honest, unpinned):
            flow.open_task(opening("task-a"))
        good = honest.decide("task-a", VIEW, W.ModelProposer())
        bad = unpinned.decide("task-a", VIEW, W.ModelProposer(weights_dir=self.flipped(), pinned=False))
        self.assertEqual(good["result"], "COMMITTED")
        self.assertNotEqual(bad["record_sha256"], good["record_sha256"])
        self.assertNotEqual(bad["ledger"]["request_hash"], good["ledger"]["request_hash"])
        self.assertNotEqual(bad["ledger"]["disposition"], "ALLOW")
        self.assertEqual(unpinned.tasks["task-a"]["holder"], "root")


class Package(unittest.TestCase):
    def test_sha256sums_list_every_file_of_the_profile(self):
        listed = W.pins()
        present = sorted(p.relative_to(HERE).as_posix() for p in HERE.rglob("*")
                         if p.is_file() and p.name != "SHA256SUMS" and "__pycache__" not in p.parts)
        self.assertEqual(sorted(listed), present)
        for name, digest in listed.items():
            with self.subTest(file=name):
                self.assertEqual(W.sha((HERE / name).read_bytes()), digest)

    def test_the_reference_connection_is_the_one_its_builder_makes(self):
        run = subprocess.run([sys.executable, "-B", str(HERE / "build_connection.py"), "--check"],
                             capture_output=True, text=True, encoding="utf-8", timeout=300, check=False)
        self.assertEqual((run.returncode, run.stdout.strip()), (0, "REFERENCE_CONNECTION=current"), run.stderr)


if __name__ == "__main__":
    unittest.main()
