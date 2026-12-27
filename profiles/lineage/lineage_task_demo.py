"""Exercise task isolation in a shared Lineage SQLite database, and what an assignment refuses."""

import argparse
import json
import tempfile
from pathlib import Path

from lineage import Lineage, Rejected, fingerprint


OWNER = "owner"
ACTOR = "worker"
BODY = b"same result in both tasks"


def check(condition, code):
    if not condition:
        raise AssertionError(code)


def ids(route):
    return [step["id"] for step in route]


def refused(code, operation):
    try:
        operation()
    except Rejected as error:
        check(str(error) == code, f"expected {code}, received {error}")
        return code
    raise AssertionError(f"expected {code}, operation succeeded")


def prove_fixture(binding):
    digest = fingerprint(binding)
    transport = {"id": fingerprint(["courier", digest]), "status": "STORED", "binding_sha256": digest}
    ledger = {"id": fingerprint(["ledger", digest]), "status": "COMMITTED",
              "binding_sha256": digest, "transport_id": transport["id"]}
    return transport, ledger


def open_task(database, task_id):
    with Lineage(database, task_id=task_id) as lineage:
        root = lineage.root(OWNER, "assemble result", b"root result", ("B",), 1)
        step = lineage.delegate(root, OWNER, "B", ACTOR, "produce result", BODY)
        attempt = lineage.dispatch(step, OWNER, prove_fixture)
        artifact = lineage.save_result(attempt, ACTOR, BODY)
        return {"root": root, "step": step, "attempt": attempt, "artifact": artifact}


def run(database):
    left = open_task(database, "left")
    right = open_task(database, "right")
    check(all(left[key] != right[key] for key in left), "TASK_SCOPED_IDENTIFIERS")
    with Lineage(database, task_id="left") as left_db, Lineage(database, task_id="right") as right_db:
        left_before = left_db.branch(left["step"])
        right_before = right_db.branch(right["step"])
        expected = "STEP_OUTSIDE_TASK"
        controls = {
            "foreign_branch": refused(expected, lambda: left_db.branch(right["step"])),
            "foreign_result": refused(expected, lambda: left_db.trace_result(right["artifact"])),
            "foreign_attempt_accept": refused(expected, lambda: left_db.accept(
                right["attempt"], OWNER, right["artifact"],
            )),
            "foreign_attempt_save": refused(expected, lambda: left_db.save_result(
                right["attempt"], ACTOR, BODY,
            )),
            "foreign_artifact_for_local_attempt": refused("RESULT_OTHER_ATTEMPT", lambda: left_db.accept(
                left["attempt"], OWNER, right["artifact"],
            )),
        }
        check(left_before == left_db.branch(left["step"]) and right_before == right_db.branch(right["step"]),
              "TASK_REFUSALS_LEAVE_BOTH_HISTORIES_INTACT")

        forward = ids(left_db.follow(("B",)))
        reverse = ids(left_db.trace_result(left["artifact"])["path"])
        check(forward == [left["root"], left["step"]] and reverse == list(reversed(forward)),
              "TASK_FORWARD_AND_REVERSE_SCOPE")
        left_acceptance = left_db.accept(left["attempt"], OWNER, left["artifact"])
        check(left_acceptance["status"] == "ACCEPTED" and right_db.branch(right["step"]) == right_before,
              "TASK_LOCAL_ACCEPTANCE_INDEPENDENT")
        right_acceptance = right_db.accept(right["attempt"], OWNER, right["artifact"])
        check(right_acceptance["status"] == "ACCEPTED" and left_acceptance["id"] != right_acceptance["id"],
              "TASK_OTHER_SCOPE_ACCEPTS_OWN_RESULT")
    return {"status": "PASS", "left": left, "right": right, "controls": controls,
            "forward": forward, "reverse": reverse,
            "left_acceptance": left_acceptance, "right_acceptance": right_acceptance}


def assignment_controls(database):
    """One root for a task, also after its store was opened anew, and only values an assignment can carry."""
    with Lineage(database, task_id="assigned") as lineage:
        root = lineage.root(OWNER, "assemble result", b"root result", ("B",), 1)
    with Lineage(database, task_id="assigned") as lineage:
        before = lineage.branch(root)
        call = {"parent": root, "issuer": OWNER, "name": "B", "actor": ACTOR, "action": "produce result", "expected": BODY}
        controls = {"second_root": refused("STEP_ALREADY_ASSIGNED", lambda: lineage.root(
            "another-owner", "assemble another result", b"", (), 0))}
        for label, code, change in (
            ("actor_absent", "EXECUTOR_INVALID", {"actor": None}),
            ("actor_blank", "EXECUTOR_INVALID", {"actor": " "}),
            ("name_not_text", "STEP_NAME_INVALID", {"name": 7}),
            ("child_name_not_text", "STEP_NAME_INVALID", {"children": (7,)}),
            ("depth_not_integer", "DELEGATION_DEPTH", {"depth": "0"}),
        ):
            controls[label] = refused(code, lambda: lineage.delegate(**{**call, **change}))
        check(lineage.branch(root) == before, "REFUSED_ASSIGNMENT_LEAVES_THE_TASK_AS_IT_WAS")
        lineage.delegate(**call)
    with Lineage(database, task_id="unassigned") as lineage:
        controls["root_depth_not_integer"] = refused("DELEGATION_DEPTH", lambda: lineage.root(
            OWNER, "assemble result", b"", (), None))
        lineage.root(OWNER, "assemble result", b"", (), 0)
    return controls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-dir", type=Path, default=Path(tempfile.gettempdir()))
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    if args.report and args.report.exists():
        parser.error("--report already exists")
    scratch = Path(tempfile.mkdtemp(prefix="lineage-tasks-", dir=args.work_dir.resolve()))
    result = run(scratch / "lineage.sqlite")
    result["assignment_controls"] = assignment_controls(scratch / "assignments.sqlite")
    result["run_directory"] = str(scratch)
    if args.report:
        with args.report.open("x", encoding="utf-8", newline="\n") as output:
            json.dump(result, output, indent=2)
            output.write("\n")
    print("PASS | task-scoped traces and acceptance | cross-task substitutions refused")


if __name__ == "__main__":
    main()
