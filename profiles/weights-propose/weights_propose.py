"""Weights propose, the Ledger decides: a task-handoff decision proposed by a small trained model, decided by NC25OL.

The profile runs on the task-handoff example (examples/task_handoff). For a task the Ledger already holds it builds
the menu of (action, recipient) pairs from the declaration's instance scope, the grant and the task's own state, asks a
proposer for one item, and hands the chosen pair to the Ledger through TaskHandoff.handoff. The proposer is the rung-2
model G0 of "Weights Propose, Code and the Ledger Decide", or any callable with the same signature. Its output is an
untrusted claim: a value that is not an index into the menu, and a choice that the facts of the task do not allow, are
refused here with codes of their own before the Ledger is asked, and every proposed handoff is evaluated by the Ledger
against the declaration, the grant and its controls.

A proposal record names the model, the SHA-256 of its weights, configuration and inference code, the facts and the
menu the model was given, and the chosen index. Its digest travels as a MODEL_PROPOSAL evidence item, so the Ledger's
request hash and receipt cover it. The evidence resolver never runs the model: it checks the record against the pins
in SHA256SUMS, recomputes the menu from its own state and requires the chosen pair to be the intent's action and
recipient, and to be one that the record's facts allow. The record states provenance; it is not a proof that these
weights made the choice (that would need a signature over the record). A WORK step stays local and never reaches the
Ledger.
"""
import hashlib
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE), str(ROOT / "examples" / "task_handoff"), str(ROOT / "sdk" / "python")]

import capsule as C  # noqa: E402
import handoff as H  # noqa: E402
import wp_infer  # noqa: E402

CONNECTION = HERE / "reference-connection.json"
SUMS = HERE / "SHA256SUMS"
WEIGHTS = HERE / "weights"
MODELS = ("G0-s1", "G0-s2")
DEFAULT_MODEL = "G0-s1"
DECISION_HEAD = 2  # heads 0 and 1 choose rung-1 evidence; head 2 is the rung-2 decision
PROPOSAL = "MODEL_PROPOSAL"
PROPOSAL_REF = "evidence://weights-propose/proposal"
LOCAL = "WORK"  # the local work step of the rung-2 menu; it never reaches the Ledger
RECORD_FIELDS = {"schema", "impl_sha256", "model", "weights_sha256", "config_sha256", "task_id", "facts", "menu",
                 "input_sha256", "proposal"}
IDENTITY = ("impl_sha256", "model", "weights_sha256", "config_sha256")
LEDGER_FACTS = ("holder", "delegator", "depth", "remaining")
PARTS = ("decide", "judge", "mech", "none")
EVENTS = ("opened", "delegated_in", "worked", "returned_in", "escalated_in")
# The goals the models were trained on. `task_facts` refuses another word before a model is asked, and no other rule reads the goal.
GOALS = ("audit", "build", "check", "draft", "index", "merge", "parse", "probe", "read", "scan", "sort")
# What a holder does itself, the slots below it, and the least horizon that leaves a child capsule two steps.
CAN = {"root": ("decide",), "coordinator": ("judge", "mech"), "executor": ("mech",)}
BELOW = {"root": ("coordinator", "executor"), "coordinator": ("executor",), "executor": ()}
ROOM = 3
PIN_LINE = re.compile(rb"([0-9a-f]{64})  ([!-~]+)")
# Every file whose digest a proposal record can name.
IDENTITY_FILES = frozenset(["wp_infer.py"] + ["weights/%s/%s" % (m, f) for m in MODELS
                                               for f in ("config.json", "model.safetensors")])
# Outcomes the profile gives itself; every other outcome is the Ledger's.
NO_PROPOSAL = "NO_PROPOSAL"
PROPOSAL_MALFORMED = "PROPOSAL_MALFORMED"
PROPOSAL_OUT_OF_MENU = "PROPOSAL_OUT_OF_MENU"
PROPOSAL_INFEASIBLE = "PROPOSAL_INFEASIBLE"
LOCAL_STEP = "LOCAL_STEP"
TASK_CLOSED = "TASK_CLOSED"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pins(path=SUMS):
    """{relative path: sha256} from SHA256SUMS. The list is refused whole with WEIGHTS_PIN when a line is not a SHA-256
    in lower-case hexadecimal, two spaces, a path of printable ASCII without spaces and a line feed, when a path is
    listed twice, or when one of IDENTITY_FILES is not listed. A proposal record that names no digest therefore cannot
    pass for a pinned model. A digest is not compared with its file here."""
    *lines, end = Path(path).read_bytes().split(b"\n")
    rows = [PIN_LINE.fullmatch(line) for line in lines]
    out = {row[2].decode("ascii"): row[1].decode("ascii") for row in rows if row}
    if end or len(out) != len(rows) or not IDENTITY_FILES <= set(out):
        raise ValueError("WEIGHTS_PIN")
    return out


def load_model(name=DEFAULT_MODEL, weights_dir=WEIGHTS, pinned=True):
    """A model and its identity {model, weights_sha256, config_sha256, impl_sha256}. With PINNED the three files
    must match SHA256SUMS; an unpinned load names whatever bytes it read, so a resolver bound to the pins refuses
    its proposals."""
    if name not in MODELS:
        raise ValueError("MODEL_NAME")
    weights = (Path(weights_dir) / name / "model.safetensors").read_bytes()
    config = (Path(weights_dir) / name / "config.json").read_bytes()
    impl = (HERE / "wp_infer.py").read_bytes()
    identity = {"model": name, "weights_sha256": sha(weights), "config_sha256": sha(config), "impl_sha256": sha(impl)}
    if pinned:
        expected = pins()
        if (identity["weights_sha256"] != expected["weights/%s/model.safetensors" % name]
                or identity["config_sha256"] != expected["weights/%s/config.json" % name]
                or identity["impl_sha256"] != expected["wp_infer.py"]):
            raise ValueError("WEIGHTS_PIN")
    return wp_infer.Model(config, weights), identity


def menu_from(holder, delegator, depth, actions, slots, max_depth=H.MAX_DEPTH):
    """The rung-2 menu of a state, as a sorted list of (action, recipient) pairs: a return and an escalation to the
    delegator when there is one, a delegation to every other declared slot while the depth allows one more level,
    and the local work step. ACTIONS are the declared and granted action identifiers, SLOTS the declared recipients."""
    out = []
    if delegator != "-":
        out += [(a, delegator) for a in ("RESULT_RETURN", "TASK_ESCALATE") if a in actions]
    if depth + 1 <= max_depth and "TASK_DELEGATE" in actions:
        out += [("TASK_DELEGATE", s) for s in slots if s != holder]
    return sorted(set(out + [(LOCAL, holder)]))


def presented(menu, key):
    """The menu in the order the proposer sees it: drawn from KEY alone, never from the answer."""
    return sorted(menu, key=lambda o: sha(("%s|%s|%s" % (key, o[0], o[1])).encode("utf-8")))


def model_text(facts, order):
    """The model's input: the facts as one JSON object and the menu items as JSON objects, as in training."""
    return json.dumps(facts, sort_keys=True), [json.dumps({"action": a, "to": t}, sort_keys=True) for a, t in order]


def input_digest(facts, order):
    instruction, candidates = model_text(facts, order)
    return sha(C.canonical([instruction, candidates]))


class ModelProposer:
    """The decision head of a G0 model: the highest-scoring menu item, the first one on a tie. Slot 0 ("none fits")
    is never chosen, as in the paper's rung-2 code."""

    def __init__(self, name=DEFAULT_MODEL, weights_dir=WEIGHTS, pinned=True):
        self.model, self.identity = load_model(name, weights_dir, pinned)

    def __call__(self, facts, order):
        instruction, candidates = model_text(facts, order)
        scores = self.model.scores(instruction, candidates)[DECISION_HEAD]
        best = 1
        for i in range(2, len(scores)):
            if scores[i] > scores[best]:
                best = i
        return best


def claimed_identity(proposer):
    """What the proposer says it is, as the four texts a record holds. Anything that is not ASCII text is recorded as an
    empty name, and a record with an empty name is refused as evidence."""
    said = getattr(proposer, "identity", None)
    said = said if isinstance(said, dict) else {}
    return {k: v if isinstance(v := said.get(k), str) and v.isascii() else "" for k in IDENTITY}


def check_proposal(value, size):
    """None for an index into a menu of SIZE items, else the profile's refusal code. A bool is not an index."""
    if type(value) is not int:
        return PROPOSAL_MALFORMED
    if value == 0:
        return NO_PROPOSAL
    if not 1 <= value <= size:
        return PROPOSAL_OUT_OF_MENU
    return None


def task_facts(view):
    """Check the caller's part of the facts: part, goal, parts_left and last. They steer the proposal, and
    `feasible` judges it by the part. There is a part exactly while parts are left."""
    if (not isinstance(view, dict) or set(view) != {"part", "goal", "parts_left", "last"}
            or not all(type(view[name]) is str for name in ("part", "last", "goal"))
            or view["part"] not in PARTS or view["last"] not in EVENTS or view["goal"] not in GOALS
            or type(view["parts_left"]) is not int or not 0 <= view["parts_left"] <= 64
            or (view["part"] == "none") != (view["parts_left"] == 0)):
        raise ValueError("TASK_FACTS")
    return dict(view)


def feasible(facts, action, recipient):
    """Whether the facts of a task allow this step of its menu, by the rules the work's training rows were made with. The
    menu has named the delegator already as the only recipient of a return and of an escalation. A result goes
    back when no part is left. A part is worked on by a holder that can do it and escalated by one that cannot. It is
    delegated only to a slot that stands below the holder and can do the part itself, while the horizon has room for the
    child. A slot of another name can do nothing itself and has nobody below it."""
    part, holder = facts["part"], facts["holder"]
    if action == "RESULT_RETURN" or part == "none":
        return action == "RESULT_RETURN" and part == "none"
    if action == "TASK_DELEGATE":
        return recipient in BELOW.get(holder, ()) and part in CAN[recipient] and facts["remaining"] >= ROOM
    return (part in CAN.get(holder, ())) == (action == LOCAL)


class ModelHandoff(H.TaskHandoff):
    """TaskHandoff bound to the weights-propose connection, with a proposer in front of every handoff."""

    CONNECTION = CONNECTION

    def __init__(self, workdir, clock, transport=None):
        self.pins = pins()
        self.proposals = {}
        super().__init__(workdir, clock, transport)

    # The Ledger's side of the facts: what this orchestrator's own state says about the task.
    def ledger_facts(self, task_id):
        task = self.tasks[task_id]
        stack = task["stack"]
        if stack:
            cap = self.capsules[stack[-1][2]]
            remaining = cap["doc"]["bounds"]["horizon"] - cap["used"]
        else:
            opening = self.openings[task_id]
            remaining = opening["doc"]["horizon"] - opening["used"]
        return {"holder": task["holder"], "delegator": stack[-1][0] if stack else "-", "depth": len(stack),
                "remaining": remaining}

    def ledger_menu(self, task_id):
        scope = self.declaration["instance_scope"]
        actions = [a for a in scope["action_ids"] if a in self.grant["permitted_action_ids"]]
        f = self.ledger_facts(task_id)
        return menu_from(f["holder"], f["delegator"], f["depth"], actions, scope["scope_constraints"]["to_slot"])

    def decide(self, task_id, view, proposer, payload=None):
        """One decision of a task: the proposer's choice from the Ledger's menu, refused here when it is not an
        index or the facts do not allow it, kept local for WORK, and otherwise handed to the Ledger with its proposal
        record as evidence.
        PAYLOAD(flow, task_id, action, recipient) builds the handoff document; default_payload by default."""
        if not isinstance(task_id, str) or task_id not in self.tasks:
            raise ValueError("TASK_ID")
        if self.tasks[task_id]["closed"]:
            return {"result": TASK_CLOSED}
        facts = dict(task_facts(view), **self.ledger_facts(task_id))
        order = presented(self.ledger_menu(task_id), "%s:%d:%d" % (task_id, self.step, len(self.proposals)))
        value = proposer(dict(facts), [tuple(o) for o in order])
        code = check_proposal(value, len(order))
        if code is not None:
            return {"result": code}
        action, recipient = order[value - 1]
        if not feasible(facts, action, recipient):
            return {"result": PROPOSAL_INFEASIBLE, "action": action, "to": recipient}
        record = {"schema": 1, **claimed_identity(proposer), "task_id": task_id, "facts": facts,
                  "menu": [list(o) for o in order], "input_sha256": input_digest(facts, order), "proposal": value}
        data = C.canonical(record)
        digest = sha(data)
        self.proposals[digest] = data
        if action == LOCAL:
            return {"result": LOCAL_STEP, "action": action, "to": recipient, "record_sha256": digest}
        document = (payload or default_payload)(self, task_id, action, recipient)
        out = self.handoff(action, task_id, facts["holder"], recipient, document,
                           extra_evidence=[{"evidence_type": PROPOSAL, "ref": PROPOSAL_REF, "sha256": digest}])
        return {"result": out.get("outcome") or out["disposition"], "action": action, "to": recipient,
                "record_sha256": digest, "ledger": out}

    def resolve_evidence(self, intent, evidence, now):
        """MODEL_PROPOSAL items are checked here; every other item goes to the task-handoff resolver."""
        mine = [i for i in evidence["items"] if i["evidence_type"] == PROPOSAL]
        rest = dict(evidence, items=[i for i in evidence["items"] if i["evidence_type"] != PROPOSAL])
        resolved = super().resolve_evidence(intent, rest, now)
        checked = [dict(i, status="VALID" if self.proposal_valid(intent, i) else "INVALID") for i in mine]
        return dict(resolved, items=resolved["items"] + checked)

    def proposal_valid(self, intent, item):
        """The record behind the item is one this orchestrator holds, names the pinned weights, configuration and
        inference code, was made for this task in its current Ledger state and from this Ledger's menu, chose exactly
        the intent's action and recipient, and holds facts that allow them. The model is not run."""
        data = self.proposals.get(item["sha256"].lower())
        if data is None or sha(data) != item["sha256"].lower():
            return False
        try:
            record = json.loads(data)
        except ValueError:
            return False
        if not isinstance(record, dict) or set(record) != RECORD_FIELDS or record["schema"] != 1:
            return False
        name = record["model"]
        if (name not in MODELS or record["weights_sha256"] != self.pins.get("weights/%s/model.safetensors" % name)
                or record["config_sha256"] != self.pins.get("weights/%s/config.json" % name)
                or record["impl_sha256"] != self.pins.get("wp_infer.py")):
            return False
        task_id = self.intent_task.get(intent["intent_id"])
        if record["task_id"] != task_id or task_id not in self.tasks:
            return False
        facts, menu = record["facts"], record["menu"]
        if not isinstance(facts, dict) or not isinstance(menu, list) or not all(
                isinstance(o, list) and len(o) == 2 and all(isinstance(x, str) for x in o) for o in menu):
            return False
        ledger = self.ledger_facts(task_id)
        if any(facts.get(k) != ledger[k] for k in LEDGER_FACTS) or intent["scope"]["from_slot"] != ledger["holder"]:
            return False
        order = [tuple(o) for o in menu]
        if sorted(order) != self.ledger_menu(task_id):
            return False
        value = record["proposal"]
        if check_proposal(value, len(order)) is not None:
            return False
        if order[value - 1] != (intent["action_id"], intent["scope"]["to_slot"]):
            return False
        try:
            view = task_facts({k: facts.get(k) for k in ("part", "goal", "parts_left", "last")})
        except ValueError:
            return False
        if set(facts) != set(view) | set(LEDGER_FACTS):
            return False
        return record["input_sha256"] == input_digest(facts, order) and feasible(facts, *order[value - 1])


def default_payload(flow, task_id, action, recipient):
    """The handoff document for a chosen pair: a capsule that asks for the widest horizon the parent allows (at
    least the capsule minimum, so a parent without room yields a capsule the Ledger refuses), or a result or
    escalation record of the top capsule."""
    task = flow.tasks[task_id]
    stack = task["stack"]
    top = stack[-1][2] if stack else None
    if action == "TASK_DELEGATE":
        parent = flow.capsules[top]["doc"] if top else flow.openings[task_id]["doc"]
        window = parent["bounds"] if parent["kind"] == "task_capsule" else parent
        remaining = flow.ledger_facts(task_id)["remaining"]
        revision = max(flow.revisions.get((task_id, top), {}), default=0) + 1
        return {
            "kind": "task_capsule", "schema": C.SCHEMA, "task_id": task_id, "revision": revision,
            "goal": "Carry out the remaining parts of %s." % task_id,
            "bounds": {"horizon": min(max(remaining - 1, C.CAPSULE_HORIZON[0]), C.CAPSULE_HORIZON[1]),
                       "issued_at": window["issued_at"], "expires_at": window["expires_at"]},
            "acceptance": [{"id": "result", "kind": "receipt_valid", "spec": "A returned result record."}],
            "state_ref": {"head": task["head"]}, "provenance": {"issuer": task["holder"], "parent": top},
        }
    kind = "result_record" if action == "RESULT_RETURN" else "escalation_record"
    return {"kind": kind, "schema": C.SCHEMA, "task_id": task_id, "capsule": top,
            "body": "Parts done." if kind == "result_record" else "A part is blocked."}
