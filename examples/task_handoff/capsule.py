"""Validate task openings, delegation capsules, results, and escalations.

The caller provides registry state and the ledger clock. A reason function
returns the first refusal code or None. Acceptance specifications are opaque
text here. The caller is responsible for authenticating the named slots.
"""
import hashlib
import json
import re
from datetime import datetime, timezone

SCHEMA = 1
TEXT_UNITS = 600
MAX_BYTES = 6144
TASK_ID_RE = re.compile(r"^[a-z][a-z0-9-]{0,31}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
TIME_RE = re.compile(r"^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$")
SLOTS = ("root", "coordinator", "executor")
CRITERIA = ("battery_green", "receipt_valid", "file_digest")
OPENING_FIELDS = {"kind", "schema", "task_id", "horizon", "issued_at", "expires_at", "body"}
CAPSULE_FIELDS = {"kind", "schema", "task_id", "revision", "goal", "bounds", "acceptance", "state_ref", "provenance"}
BOUNDS_FIELDS = {"horizon", "issued_at", "expires_at"}
CRITERION_FIELDS = {"id", "kind", "spec"}
RECORD_FIELDS = {"kind", "schema", "task_id", "capsule", "body"}
OPENING_HORIZON = (3, 64)
CAPSULE_HORIZON = (2, 16)
MAX_CRITERIA = 8
MAX_REVISION = 2 ** 31


def canonical(obj):
    """Encode the handoff document as compact UTF-8 JSON with sorted keys."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


def units(value):
    """Count UTF-16 code units, including surrogate pairs."""
    return len(value.encode("utf-16-le")) // 2


def text(value):
    return (isinstance(value, str) and bool(value.strip()) and all(ch.isprintable() for ch in value)
            and units(value) <= TEXT_UNITS)


def integer(value, low, high):
    return type(value) is int and low <= value <= high


def task_id_ok(value):
    # Full matching also rejects a trailing newline.
    return isinstance(value, str) and TASK_ID_RE.fullmatch(value) is not None


def hex64(value):
    return isinstance(value, str) and HEX64_RE.fullmatch(value) is not None


def instant(value):
    """Parse a UTC timestamp with whole seconds and a trailing Z, or return None."""
    found = TIME_RE.fullmatch(value) if isinstance(value, str) else None
    if found is None:
        return None
    try:
        return datetime(*map(int, found.groups()), tzinfo=timezone.utc)
    except ValueError:
        return None


def ordered(issued_at, expires_at):
    start, end = instant(issued_at), instant(expires_at)
    return start is not None and end is not None and start < end


def bounds_of(record):
    """Read the start, end and horizon from a validated opening or capsule."""
    source = record["bounds"] if record["kind"] == "task_capsule" else record
    return instant(source["issued_at"]), instant(source["expires_at"]), source["horizon"]


def open_at(record, now):
    """Include the start of the window and exclude its end."""
    start, end, _ = bounds_of(record)
    return start <= now < end


def within(child, parent):
    """Check containment of the entire child window."""
    child_start, child_end, _ = bounds_of(child)
    parent_start, parent_end, _ = bounds_of(parent)
    return parent_start <= child_start and child_end <= parent_end


def opening_reason(obj):
    """Validate the task identifier before checking the opening fields."""
    if not isinstance(obj, dict) or not task_id_ok(obj.get("task_id")):
        return "TASK_ID"
    ok = (set(obj) == OPENING_FIELDS and obj["kind"] == "task_opening" and integer(obj["schema"], SCHEMA, SCHEMA)
          and integer(obj["horizon"], *OPENING_HORIZON) and ordered(obj["issued_at"], obj["expires_at"])
          and text(obj["body"]))
    return None if ok else "TASK_SHAPE"


def criterion(value):
    return (isinstance(value, dict) and set(value) == CRITERION_FIELDS and text(value["id"])
            and value["kind"] in CRITERIA and text(value["spec"]))


def capsule_shape(obj):
    """Validate capsule fields and the encoded message size."""
    if not isinstance(obj, dict) or set(obj) != CAPSULE_FIELDS:
        return "CAPSULE_SHAPE"
    bounds, criteria, state, origin = obj["bounds"], obj["acceptance"], obj["state_ref"], obj["provenance"]
    ok = (obj["kind"] == "task_capsule" and integer(obj["schema"], SCHEMA, SCHEMA) and task_id_ok(obj["task_id"])
          and integer(obj["revision"], 1, MAX_REVISION) and text(obj["goal"])
          and isinstance(bounds, dict) and set(bounds) == BOUNDS_FIELDS
          and integer(bounds["horizon"], *CAPSULE_HORIZON) and ordered(bounds["issued_at"], bounds["expires_at"])
          and isinstance(criteria, list) and 1 <= len(criteria) <= MAX_CRITERIA and all(map(criterion, criteria))
          and len({item["id"] for item in criteria}) == len(criteria)
          and isinstance(state, dict) and set(state) == {"head"} and hex64(state["head"])
          and isinstance(origin, dict) and set(origin) == {"issuer", "parent"} and origin["issuer"] in SLOTS
          and (origin["parent"] is None or hex64(origin["parent"]))
          and len(canonical(obj)) <= MAX_BYTES)
    return None if ok else "CAPSULE_SHAPE"


def record_shape(obj, kind):
    """Validate the expected return or escalation record.

    Its single text field is limited to 600 UTF-16 units, so the whole
    record fits within the 6144-byte message limit for either kind.
    """
    ok = (isinstance(obj, dict) and set(obj) == RECORD_FIELDS and obj["kind"] == kind
          and integer(obj["schema"], SCHEMA, SCHEMA) and task_id_ok(obj["task_id"]) and hex64(obj["capsule"])
          and text(obj["body"]))
    return None if ok else "RECORD_SHAPE"


def revision_reason(registered, revision, document, in_flight):
    """Allow a new high revision or a retry of the same document after its attempt ends.

    The registry maps each permitted revision to its document digest.
    """
    if revision in registered:
        return None if registered[revision] == document and not in_flight else "CAPSULE_REVISION"
    return None if revision > max(registered, default=0) else "CAPSULE_REVISION"


def delegation_reason(cap, *, now, head, task_id, parent, parent_record, parent_used, issuer, holder, registered,
                      in_flight):
    """Check a delegation against the current task and its remaining budget.

    The parent is the top capsule digest, or None for the initial delegation.
    Its record is the task opening at the first level. The issuer and holder
    come from the registry. Each delegation consumes one unit of the budget.
    """
    reason = capsule_shape(cap)
    if reason:
        return reason
    if not open_at(cap, now):
        return "CAPSULE_WINDOW"
    if cap["state_ref"]["head"] != head:
        return "CAPSULE_STALE_HEAD"
    origin = cap["provenance"]
    if cap["task_id"] != task_id or origin["parent"] != parent or origin["issuer"] != issuer or issuer != holder:
        return "CAPSULE_PROVENANCE"
    remaining = bounds_of(parent_record)[2] - parent_used
    if not within(cap, parent_record) or cap["bounds"]["horizon"] > remaining - 1:
        return "CAPSULE_WIDENS"
    return revision_reason(registered, cap["revision"], digest(cap), in_flight)


def record_reason(record, kind, *, task_id, top):
    """Check that the record closes the top capsule for this task."""
    reason = record_shape(record, kind)
    if reason:
        return reason
    if record["task_id"] != task_id or record["capsule"] != top:
        return "RECORD_CAPSULE"
    return None
