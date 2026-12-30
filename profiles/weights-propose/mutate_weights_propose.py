"""Break one fact at a time in a copy and require the test that names it to fail.

The copy holds the SDK, the task-handoff example and profile, and this profile. Each mutation replaces exact text in
one file (every anchor must occur once); after a change to this profile the copy's SHA256SUMS is re-pinned, so the
failure comes from the broken fact and not from a stale pin. Two options change that. With "rebuild" the reference
connection is regenerated from the mutated builder before the tests, so the declaration breaks together with its
builder. With "repin" false SHA256SUMS stays as it was, for the fact that the pins cover every file. The named test
must fail; every other failure is printed beside it. After the last mutation every test of this profile, and every
extra-evidence test of the example, must have failed under at least one mutation; a test that never failed is
named and the run fails.

test_denormals_are_not_flushed_in_this_process checks the interpreter that runs the tests, not the profile. No change
to the source can break it, so it has no mutation and is exempt from that count.

    python -B mutate_weights_propose.py --scratch <directory outside the package>
"""
import argparse
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PROFILE = "profiles/weights-propose"
EXAMPLE = "examples/task_handoff"
P_TESTS = (PROFILE, "test_weights_propose.py")
E_TESTS = (EXAMPLE, "test_handoff.py")
INFER, PROF, HANDOFF, CAPSULE = PROFILE + "/wp_infer.py", PROFILE + "/weights_propose.py", EXAMPLE + "/handoff.py", \
    EXAMPLE + "/capsule.py"

# name, file, [(old, new)], test module, test that must fail, and optionally {"rebuild": True} or {"repin": False}
MUTATIONS = (
    ("summation order of a linear layer", INFER,
     [("        for i in range(len(row)):\n            s += row[i] * x[i]",
       "        for i in reversed(range(len(row))):\n            s += row[i] * x[i]")],
     P_TESTS, "test_score_bytes_equal_the_reference"),
    ("exp from the platform library", INFER,
     [("    return ldexp(p, k)\n", "    import math\n    return math.exp(x)\n")],
     P_TESTS, "test_score_bytes_equal_the_reference"),
    ("GELU constant", INFER, [("GELU_K = 0.044715", "GELU_K = 0.04471")],
     P_TESTS, "test_score_bytes_equal_the_reference"),
    ("Taylor series of exp cut short", INFER,
     [("    p = EXP_COEF[13]\n    for c in EXP_COEF[12::-1]:", "    p = EXP_COEF[9]\n    for c in EXP_COEF[8::-1]:")],
     P_TESTS, "test_exp_and_tanh_built_from_arithmetic_agree_with_the_library_within_two_ulps"),
    ("decision read from a rung-1 head", PROF, [("DECISION_HEAD = 2", "DECISION_HEAD = 1")],
     P_TESTS, "test_choices_equal_the_works_recorded_predictions"),
    ("a tie goes to the last item", PROF, [("            if scores[i] > scores[best]:", "            if scores[i] >= scores[best]:")],
     P_TESTS, "test_a_tie_goes_to_the_first_item"),
    ("a view with any last event", PROF,
     [('or view["part"] not in PARTS or view["last"] not in EVENTS ', 'or view["part"] not in PARTS ')],
     P_TESTS, "test_a_view_outside_the_facts_of_a_task_is_refused_by_name"),
    ("a word beside those of the training", PROF, [('"scan", "sort")', '"scan", "sort", "publish")')],
     P_TESTS, "test_a_view_outside_the_facts_of_a_task_is_refused_by_name"),
    ("an outcome under another name", PROF, [('PROPOSAL_INFEASIBLE = "PROPOSAL_INFEASIBLE"', 'PROPOSAL_INFEASIBLE = "REFUSED"')],
     P_TESTS, "test_every_outcome_has_the_name_that_the_readme_gives"),
    ("a word that is no text", PROF, [('            or not all(type(view[name]) is str for name in ("part", "last", "goal"))\n', "")],
     P_TESTS, "test_a_view_outside_the_facts_of_a_task_is_refused_by_name"),
    ("a goal the models never met", PROF, [(' or view["goal"] not in GOALS\n', "\n")],
     P_TESTS, "test_a_view_outside_the_facts_of_a_task_is_refused_by_name"),
    ("a part to do with none left", PROF,
     [('\n            or (view["part"] == "none") != (view["parts_left"] == 0)):', "):")],
     P_TESTS, "test_a_view_outside_the_facts_of_a_task_is_refused_by_name"),
    ("a choice the facts do not allow handed on", PROF,
     [('        if not feasible(facts, action, recipient):\n'
       '            return {"result": PROPOSAL_INFEASIBLE, "action": action, "to": recipient}\n', "")],
     P_TESTS, "test_a_choice_the_facts_do_not_allow_is_refused_before_the_ledger"),
    ("a task returned with a part left", PROF,
     [('        return action == "RESULT_RETURN" and part == "none"\n', '        return action == "RESULT_RETURN"\n')],
     P_TESTS, "test_the_facts_allow_what_the_work_recorded_and_nothing_beside_the_table"),
    ("a delegation without room", PROF, [(' and facts["remaining"] >= ROOM', "")],
     P_TESTS, "test_the_facts_allow_what_the_work_recorded_and_nothing_beside_the_table"),
    ("a delegation to a slot above", PROF, [("recipient in BELOW.get(holder, ()) and part in CAN[recipient]", "part in CAN[recipient]")],
     P_TESTS, "test_the_facts_allow_what_the_work_recorded_and_nothing_beside_the_table"),
    ("resolver ignores what the facts allow", PROF, [(" and feasible(facts, *order[value - 1])", "")],
     P_TESTS, "test_each_part_of_a_record_is_checked_on_its_own"),
    ("a closed task decided again", PROF,
     [('        if self.tasks[task_id]["closed"]:\n            return {"result": TASK_CLOSED}\n', "")],
     P_TESTS, "test_a_decision_needs_an_open_task_and_a_model_of_the_profile"),
    ("resolver ignores the sender", PROF,
     [(' or intent["scope"]["from_slot"] != ledger["holder"]:', ":")],
     P_TESTS, "test_each_part_of_a_record_is_checked_on_its_own"),
    ("loader ignores the configuration pin", PROF,
     [('                or identity["config_sha256"] != expected["weights/%s/config.json" % name]\n', "")],
     P_TESTS, "test_a_changed_configuration_or_inference_code_is_refused_by_the_pin"),
    ("menu without the depth limit", PROF,
     [('    if depth + 1 <= max_depth and "TASK_DELEGATE" in actions:', '    if "TASK_DELEGATE" in actions:')],
     P_TESTS, "test_the_ledger_menu_of_a_state_is_the_menu_the_model_was_trained_on"),
    ("menu without escalation", PROF,
     [('for a in ("RESULT_RETURN", "TASK_ESCALATE") if a in actions]', 'for a in ("RESULT_RETURN",) if a in actions]')],
     P_TESTS, "test_the_ledger_menu_of_a_state_is_the_menu_the_model_was_trained_on"),
    ("menu with every declared action", PROF,
     [('[a for a in scope["action_ids"] if a in self.grant["permitted_action_ids"]]', 'scope["action_ids"]')],
     P_TESTS, "test_the_menu_offers_only_declared_and_granted_actions"),
    ("the horizon of a delegated task read from its opening", PROF,
     [('            cap = self.capsules[stack[-1][2]]\n'
       '            remaining = cap["doc"]["bounds"]["horizon"] - cap["used"]\n',
       '            remaining = self.openings[task_id]["doc"]["horizon"] - self.openings[task_id]["used"]\n')],
     P_TESTS, "test_the_facts_of_a_task_follow_its_top_capsule"),
    ("an escalation written as a result", PROF,
     [('    kind = "result_record" if action == "RESULT_RETURN" else "escalation_record"\n',
       '    kind = "result_record"\n')],
     P_TESTS, "test_a_handoff_carries_the_document_of_its_action"),
    ("the proposer handed the record's own facts", PROF,
     [("proposer(dict(facts), [tuple(o) for o in order])", "proposer(facts, [tuple(o) for o in order])")],
     P_TESTS, "test_a_proposer_cannot_change_what_its_record_says_it_was_given"),
    ("a bool taken as an index", PROF,
     [("    if type(value) is not int:\n        return PROPOSAL_MALFORMED",
       "    if not isinstance(value, int):\n        return PROPOSAL_MALFORMED")],
     P_TESTS, "test_values_that_are_not_an_index_are_refused_before_the_ledger"),
    ("no upper bound on the index", PROF, [("    if not 1 <= value <= size:", "    if value < 1:")],
     P_TESTS, "test_values_that_are_not_an_index_are_refused_before_the_ledger"),
    ("zero taken for a menu item", PROF, [("    if value == 0:\n        return NO_PROPOSAL\n", "")],
     P_TESTS, "test_values_that_are_not_an_index_are_refused_before_the_ledger"),
    ("work handed to the Ledger", PROF,
     [('        if action == LOCAL:\n'
       '            return {"result": LOCAL_STEP, "action": action, "to": recipient, "record_sha256": digest}\n', "")],
     P_TESTS, "test_work_stays_local_and_the_ledger_is_not_asked"),
    ("a decision sent without its record", PROF,
     [(',\n                           extra_evidence=[{"evidence_type": PROPOSAL, "ref": PROPOSAL_REF, "sha256": digest}])',
       ")")],
     P_TESTS, "test_a_model_decision_is_committed_with_its_record_as_evidence"),
    ("resolver ignores the chosen pair", PROF,
     [('        if order[value - 1] != (intent["action_id"], intent["scope"]["to_slot"]):\n            return False\n',
       "")],
     P_TESTS, "test_a_record_for_another_pair_is_refused"),
    ("resolver ignores the menu", PROF,
     [("        if sorted(order) != self.ledger_menu(task_id):", "        if False:")],
     P_TESTS, "test_a_record_with_another_menu_is_refused"),
    ("resolver ignores the weights pin", PROF,
     [('        if (name not in MODELS or record["weights_sha256"] != self.pins.get("weights/%s/model.safetensors" % name)\n'
       '                or record["config_sha256"]',
       '        if (name not in MODELS\n                or record["config_sha256"]')],
     P_TESTS, "test_a_record_naming_other_weights_is_refused"),
    ("resolver ignores the configuration pin", PROF,
     [('                or record["config_sha256"] != self.pins.get("weights/%s/config.json" % name)\n', "")],
     P_TESTS, "test_a_record_naming_another_configuration_is_refused"),
    ("configuration compared with the weights digest", PROF,
     [('record["config_sha256"] != self.pins.get("weights/%s/config.json" % name)',
       'record["config_sha256"] != self.pins.get("weights/%s/model.safetensors" % name)')],
     P_TESTS, "test_the_honest_record_is_admitted"),
    ("resolver ignores the inference code pin", PROF,
     [('                or record["impl_sha256"] != self.pins.get("wp_infer.py")):', "                ):")],
     P_TESTS, "test_a_record_naming_other_inference_code_is_refused"),
    ("resolver ignores the Ledger facts", PROF,
     [('        if any(facts.get(k) != ledger[k] for k in LEDGER_FACTS) or intent["scope"]["from_slot"] != ledger["holder"]:',
       '        if intent["scope"]["from_slot"] != ledger["holder"]:')],
     P_TESTS, "test_a_record_with_other_ledger_facts_is_refused"),
    ("resolver accepts a record it does not hold", PROF,
     [('        data = self.proposals.get(item["sha256"].lower())\n        if data is None or sha(data) != item["sha256"].lower():\n            return False\n',
       '        data = self.proposals.get(item["sha256"].lower())\n        if data is None:\n            return True\n')],
     P_TESTS, "test_a_record_the_orchestrator_does_not_hold_is_refused"),
    ("a proposal not required", PROFILE + "/build_connection.py",
     [('requirement["required_evidence_types"] + ["MODEL_PROPOSAL"]', 'requirement["required_evidence_types"]')],
     P_TESTS, "test_a_handoff_without_a_proposal_is_refused", {"rebuild": True}),
    ("loader ignores the pin", PROF, [("    if pinned:\n        expected = pins()", "    if False:\n        expected = pins()")],
     P_TESTS, "test_a_flipped_weight_byte_is_refused_by_the_pin"),
    ("a file without a pin", PROF,
     [("    if end or len(out) != len(rows) or not IDENTITY_FILES <= set(out):", "    if end or len(out) != len(rows):")],
     P_TESTS, "test_a_malformed_or_incomplete_pin_list_is_refused_by_name"),
    ("a malformed or repeated pin line passed over", PROF,
     [("    if end or len(out) != len(rows) or not IDENTITY_FILES <= set(out):", "    if end or not IDENTITY_FILES <= set(out):")],
     P_TESTS, "test_a_malformed_or_incomplete_pin_list_is_refused_by_name"),
    ("a path listed twice", PROF, [("    if end or len(out) != len(rows) or", "    if end or None in rows or")],
     P_TESTS, "test_a_malformed_or_incomplete_pin_list_is_refused_by_name"),
    ("a pin list with any line ends", PROF,
     [('    *lines, end = Path(path).read_bytes().split(b"\\n")', '    lines, end = Path(path).read_bytes().splitlines(), b""')],
     P_TESTS, "test_a_malformed_or_incomplete_pin_list_is_refused_by_name"),
    ("a last pin without its line feed", PROF, [("    if end or len(out) != len(rows) or", "    if len(out) != len(rows) or")],
     P_TESTS, "test_a_malformed_or_incomplete_pin_list_is_refused_by_name"),
    ("a claimed name of any kind recorded", PROF, [("isinstance(v := said.get(k), str) and v.isascii()", "(v := said.get(k))")],
     P_TESTS, "test_a_proposer_that_does_not_name_its_model_in_text_is_refused_as_evidence"),
    ("an identity of any kind asked for its names", PROF, [("    said = said if isinstance(said, dict) else {}\n", "")],
     P_TESTS, "test_a_proposer_that_does_not_name_its_model_in_text_is_refused_as_evidence"),
    ("a task looked up by anything", PROF, [("not isinstance(task_id, str) or task_id not in self.tasks", "task_id not in self.tasks")],
     P_TESTS, "test_a_decision_needs_an_open_task_and_a_model_of_the_profile"),
    ("a pin of any length", PROF, [('rb"([0-9a-f]{64})  ([!-~]+)"', 'rb"([0-9a-f]+)  ([!-~]+)"')],
     P_TESTS, "test_a_malformed_or_incomplete_pin_list_is_refused_by_name"),
    ("a pin in capitals", PROF, [('rb"([0-9a-f]{64})  ([!-~]+)"', 'rb"([0-9a-fA-F]{64})  ([!-~]+)"')],
     P_TESTS, "test_a_malformed_or_incomplete_pin_list_is_refused_by_name"),
    ("any two bytes between the pin and the path", PROF,
     [('rb"([0-9a-f]{64})  ([!-~]+)"', 'rb"([0-9a-f]{64})..([!-~]+)"')],
     P_TESTS, "test_a_malformed_or_incomplete_pin_list_is_refused_by_name"),
    ("a path of any bytes", PROF, [('rb"([0-9a-f]{64})  ([!-~]+)"', 'rb"([0-9a-f]{64})  (.+)"')],
     P_TESTS, "test_a_malformed_or_incomplete_pin_list_is_refused_by_name"),
    ("the example depends on the profile", HANDOFF,
     [("import capsule as C\n", "import capsule as C\nimport weights_propose  # noqa: F401\n")],
     P_TESTS, "test_the_task_handoff_example_runs_without_the_profile"),
    ("a profile file changed without its digest", PROFILE + "/README.md",
     [("# Weights propose, the Ledger decides\n", "# Weights propose, the Ledger decides.\n")],
     P_TESTS, "test_sha256sums_list_every_file_of_the_profile", {"repin": False}),
    ("the Ledger lets a capsule widen", CAPSULE,
     [('    if not within(cap, parent_record) or cap["bounds"]["horizon"] > remaining - 1:',
       "    if not within(cap, parent_record):")],
     P_TESTS, "test_a_hostile_proposer_never_gets_an_inadmissible_handoff_committed"),
    ("extra items before the built-in items", HANDOFF,
     [('            "items": [{"evidence_type": kind, "ref": f"evidence://synthetic/task-handoff/{kind.lower()}",\n'
       '                       "sha256": refs[kind].upper(), "status": "VALID"} for kind in kinds] + extra,',
       '            "items": extra + [{"evidence_type": kind, "ref": f"evidence://synthetic/task-handoff/{kind.lower()}",\n'
       '                       "sha256": refs[kind].upper(), "status": "VALID"} for kind in kinds],')],
     E_TESTS, "test_extra_items_follow_the_builtin_items_in_the_given_order"),
    ("a built-in type may be repeated", HANDOFF,
     [('                or item["evidence_type"] in builtin or item["evidence_type"] in seen):',
       '                or item["evidence_type"] in seen):')],
     E_TESTS, "test_a_repeated_builtin_type_is_refused_before_a_step"),
    ("the fallback takes extra items", HANDOFF,
     [('    if action == FALLBACK:\n        raise ValueError("EXTRA_EVIDENCE")\n    builtin, seen, out = TASK_ACTIONS[action][2], set(), []',
       '    builtin, seen, out = TASK_ACTIONS.get(action, ("", "", ("DECLARATION_BINDING",)))[2], set(), []')],
     E_TESTS, "test_the_fallback_with_extra_evidence_is_refused_before_a_step"),
    ("a malformed digest is accepted", HANDOFF,
     [('                or not isinstance(item["sha256"], str) or HEX64.fullmatch(item["sha256"]) is None\n', "")],
     E_TESTS, "test_malformed_extra_items_are_refused_before_a_step"),
    ("an unknown evidence type taken for valid", HANDOFF,
     [('                valid = kind == "DECLARATION_BINDING" and digest == self.engine.declaration_hash.lower()',
       '                valid = kind != "DECLARATION_BINDING" or digest == self.engine.declaration_hash.lower()')],
     E_TESTS, "test_an_extra_item_of_an_unknown_type_is_invalid_and_refused_without_commit"),
    ("extra items checked after the step", HANDOFF,
     [("        extra = extra_items(action, extra_evidence)\n", ""),
      ("        self.step += 1\n        task = self.tasks.get(task_id)",
       "        self.step += 1\n        extra = extra_items(action, extra_evidence)\n        task = self.tasks.get(task_id)")],
     E_TESTS, "test_a_repeated_builtin_type_is_refused_before_a_step"),
    ("request bytes change without extra evidence", HANDOFF,
     [('            "received_at": now, "payload_hash": digest, "history_summary_hash": head,',
       '            "received_at": now, "payload_hash": digest, "history_summary_hash": head.upper(),')],
     E_TESTS, "test_the_quickstart_request_hashes_are_the_pinned_ones"),
    ("an empty extra evidence becomes an item", HANDOFF,
     [("    if not items:\n        return []\n",
       '    if not items:\n        return [{"evidence_type": "NO_EXTRA_EVIDENCE", "ref": "evidence://synthetic/none",\n'
       '                 "sha256": "0" * 64, "status": "VALID"}]\n')],
     E_TESTS, "test_without_extra_evidence_a_request_carries_only_the_builtin_items"),
    ("extra evidence marks the intent", HANDOFF,
     [('        intent_id = f"intent-{task_id}-{self.step}"\n',
       '        intent_id = f"intent-{task_id}-{self.step}" + ("-extra" if extra else "")\n')],
     E_TESTS, "test_without_extra_evidence_a_request_carries_only_the_builtin_items"),
)
# The tests every run must see fail at least once. All of this profile's; of the example, the extra-evidence class.
COVERED = {P_TESTS: None, E_TESTS: "ExtraEvidenceTest"}
UNMUTATED = frozenset({"test_denormals_are_not_flushed_in_this_process"})
RESULT = re.compile(r"^(test_\w+) \(([\w.]+)\) \.\.\. (ok|FAIL|ERROR|skipped.*)$", re.M)
# A failing subtest leaves its test's verbose line without a verdict; the report header names it.
HEADER = re.compile(r"^(FAIL|ERROR): (test_\w+) \(", re.M)


def pin(copy):
    """Rewrite the copy's SHA256SUMS over its current files, as the profile's maintainer would."""
    root = copy / PROFILE
    names = sorted(p.relative_to(root).as_posix() for p in root.rglob("*")
                   if p.is_file() and p.name != "SHA256SUMS" and "__pycache__" not in p.parts)
    lines = ["%s  %s\n" % (hashlib.sha256((root / n).read_bytes()).hexdigest(), n) for n in names]
    (root / "SHA256SUMS").write_bytes("".join(lines).encode("ascii"))


def run_tests(copy, where, module):
    out = subprocess.run([sys.executable, "-B", "-m", "unittest", "-v", module.removesuffix(".py")],
                         cwd=copy / where, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=1800,
                         check=False)
    lines = RESULT.findall(out.stderr)
    results = {name: verdict for name, _, verdict in lines}
    owners = {name: qualified for name, qualified, _ in lines}
    for verdict, name in HEADER.findall(out.stderr):
        results[name] = verdict
    return out.returncode, results, owners, out.stderr


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scratch", type=Path)
    args = parser.parse_args()
    if args.scratch is not None and args.scratch.resolve().is_relative_to(ROOT):
        parser.error("--scratch must be outside the source tree")
    with TemporaryDirectory(prefix="nc25-weights-propose-", dir=args.scratch) as scratch:
        copy = Path(scratch)
        ignore = shutil.ignore_patterns("__pycache__")
        for part in ("sdk/python", EXAMPLE, "profiles/task-handoff", PROFILE):
            shutil.copytree(ROOT / part, copy / part, ignore=ignore)
        originals, cover, seen = {}, {}, set()
        for tests in (P_TESTS, E_TESTS):
            code, results, owners, err = run_tests(copy, *tests)
            if code != 0 or not results or any(v != "ok" for v in results.values()):
                raise SystemExit("WEIGHTS_PROPOSE_BASELINE_FAILED %s\n%s" % (tests[1], err[-4000:]))
            cover[tests] = {n for n, q in owners.items() if COVERED[tests] is None or COVERED[tests] in q.split(".")}
            seen |= set(results)
        if not UNMUTATED <= seen:
            raise SystemExit("WEIGHTS_PROPOSE_EXEMPT_UNKNOWN %s" % ", ".join(sorted(UNMUTATED - seen)))
        reddened = {tests: set() for tests in cover}
        passed = 0
        connection = copy / PROFILE / "reference-connection.json"
        for name, target, edits, tests, expected, *rest in MUTATIONS:
            where, module = tests
            options = rest[0] if rest else {}
            path = copy / target
            original = originals.setdefault(target, path.read_text(encoding="utf-8"))
            text = original
            for old, new in edits:
                if text.count(old) != 1:
                    raise SystemExit("WEIGHTS_PROPOSE_MUTATION_ANCHOR %s" % name)
                text = text.replace(old, new)
            saved = connection.read_bytes()
            path.write_bytes(text.encode("utf-8"))
            try:
                if options.get("rebuild"):
                    build = subprocess.run([sys.executable, "-B", "build_connection.py"], cwd=copy / PROFILE,
                                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                                           timeout=600, check=False)
                    if build.returncode != 0 or connection.read_bytes() == saved:
                        raise SystemExit("WEIGHTS_PROPOSE_MUTATION_REBUILD %s\n%s" % (name, build.stderr[-4000:]))
                if target.startswith(PROFILE) and options.get("repin", True):
                    pin(copy)
                code, results, _, err = run_tests(copy, where, module)
            finally:
                path.write_bytes(original.encode("utf-8"))
                connection.write_bytes(saved)
                if target.startswith(PROFILE):
                    pin(copy)
            failed = sorted(k for k, v in results.items() if v in ("FAIL", "ERROR"))
            if code == 0 or results.get(expected) not in ("FAIL", "ERROR"):
                raise SystemExit("WEIGHTS_PROPOSE_MUTATION_MISSED %s (failed: %s)\n%s" % (name, failed, err[-4000:]))
            passed += 1
            reddened[tests].update(failed)
            others = [k for k in failed if k != expected]
            print("PASS %s -> %s%s" % (name, expected, (" (also: %s)" % ", ".join(others)) if others else ""),
                  flush=True)
        unbroken = sorted(n for tests in cover for n in cover[tests] - reddened[tests] - UNMUTATED)
        if unbroken:
            raise SystemExit("WEIGHTS_PROPOSE_TEST_UNBROKEN %s" % ", ".join(unbroken))
    print("WEIGHTS_PROPOSE_MUTATIONS=%d/%d PASS" % (passed, len(MUTATIONS)))


if __name__ == "__main__":
    main()
