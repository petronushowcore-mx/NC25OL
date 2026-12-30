"""OTCS execution bridge for NC25OL.

NC2.5 owns the admissibility atmosphere.  The OTCS side contributes typed
facts (rights receipts, the current project head, and content-addressed
objects) and performs the downstream compare-and-swap append only after the
NC2.5 engine has issued a permit.  No OTCS field named ``allowed`` or
equivalent is accepted by this bridge.

The bridge deliberately keeps two authority classes separate:

* ``authority_grant_id`` in an NC2.5 intent is the operational grant used by
  the local admission engine;
* OTCS entry-content rights, Registry Operating Grant, consent, and mark
  permission are evidence receipts required by the OTCS domain profile.

OTCS hash references are opaque.  Their declared RFC 8785 digest is kept
exactly as it was received, case included, and never recomputed with NC2.5
canonical JSON: the operation sent on the wire is the operation submitted, and
the OTCS receipt stored and returned carries the digests OTCS wrote.  Every
comparison of two digests is made on their upper-case forms, and the bridge's
own identities (the submission and replay identity, the admission evidence for
the submitted operation) are computed on the upper-case form, so a resubmission
that differs only in hex case replays instead of conflicting.  NC2.5 canonical
hashing is used only for those local identities.  Engine-side values stay
canonical upper case: the engine upper-cases ``downstream_receipt_hash`` when it
builds its receipt seed, so the sealed value is the OTCS receipt digest in upper
case, not its received characters.

The SQLite outbox closes the ordinary crash seams around a non-transactional
downstream call. Each recovered operation and its original intent/evidence
snapshot must match an authenticated submitted admission decision in the durable
engine. Snapshots returned by transitions are checked before use, and the local
admission snapshot never crosses the OTCS wire. Legacy rows without it are
refused. Every row also carries a MAC over its columns (see the lease paragraph
below), which is not a downstream receipt seal.  A PREPARED row revalidates its engine binding and permit
before OTCS is called. A consumed permit requires reconciliation; other dead
permits become NOT_EXECUTED. The permit is asked for once more after the row has moved
to CALLING, immediately before the call, since the wait for the outbox and the reads of
the engine take time. While the permit is
still live, an ambiguous retry can re-issue the same OTCS request, and
project-scoped OTCS idempotency must replay the original receipt so a second
external effect cannot occur.  Recovery of a CALLING or AMBIGUOUS row whose
permit has stopped being live is refused instead: neither state proves the
request ever left the machine, so re-driving it could be a FIRST effect under a
dead permit.  A definitive rejection of a retry does not establish that the
earlier call had no effect, so it is not recorded as a failed execution: the
row becomes RECONCILIATION_REQUIRED and the retry raises
OTCS_REJECTED_AFTER_PRIOR_CALL.  Only a rejection of a row's first call is
taken as "no effect".  If OTCS has committed and the NC2.5 permit can no longer be
finalized, the row becomes RECONCILIATION_REQUIRED; the bridge does not invent
a late authorization.

A downstream call is leased.  The move into CALLING records in the row a fresh
random owner token and an expiry, ``lease_until``, at the engine's clock plus
``call_lease_seconds``. The clock is read with the outbox's write lock held, and a
reading past the permit's end counts as that end. Every move out of CALLING by the caller that made the
call is a compare-and-set on that token, in the same IMMEDIATE transaction as the
state check, and a caller whose lease was taken over moves nothing, records
nothing in the engine and raises OTCS_LEASE_LOST.  ``recover()`` refuses a
CALLING row whose lease is live with OTCS_CALL_IN_FLIGHT, before any other step,
with no downstream call and nothing written; a row whose lease has expired,
because its worker crashed or runs past the lease, it takes over with a lease of
its own and drives as before.  So a concurrent ``recover()`` no longer re-drives a call in flight,
on one condition the bridge cannot check: the lease must outlast the port's own
call timeout and the check of the permit before the call.  A worker whose check outlasts
its lease sends nothing.  A call still running when its lease expires can be taken over and
re-driven, which is a second downstream call that only the port's idempotent
replay keeps from being a second effect.  The row MAC covers the lease with
the rest of the row, under a key the engine derives for the outbox alone
(``_derived_key``), so a writer of the file without that key cannot forge or
clear it.  Such a row is refused, by the code of its text when a column is
malformed and as OTCS_OUTBOX_ROW_MAC otherwise.  The rows an earlier version
wrote have no MAC, so an outbox that holds any is refused with the same code when
it is opened and stays unchanged, and the version that wrote the rows can still
bring them to their end as long as it can load the engine's state, which the first
write of this release brings to a format that version does not load.  The MAC does
not detect a file restored to an earlier row of its own.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import math
from contextlib import closing, contextmanager
import re
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol

from nc25_universal_ledger import (
    ContractViolation,
    MAX_NESTING_DEPTH,
    columns_detail,
    refuse_stored_artefact,
    refuse_unreadable_database,
    _clock_reading,
    _decode_stored_text,
    _normalize_declared_hash_case,
    _permit_time_refusal,
    IntegrityViolation,
    ROLE_EXECUTOR,
    ROLE_ARCHITECT,
    ROLE_OPERATOR,
    UniversalConnectionLedger,
    parse_utc,
    sha256_hex,
    submitted_request_hash,
    utc_text,
)


OTCS_BRIDGE_VERSION = "1.0.0"
OTCS_HASH_PROFILE = "RFC8785_SHA256"
OTCS_APPEND_ACTION_ID = "OTCS_APPEND_EVENT"
OTCS_HEAD_EVIDENCE_TYPE = "OTCS_EXPECTED_HEAD"
OTCS_OPERATION_EVIDENCE_TYPE = "NC25_OTCS_BRIDGE_OPERATION"
"""The bridge's own refusal vocabulary, declared where it is raised.

The engine declares `PUBLIC_MESSAGE_CODES` and `ARCHITECT_DECISION_CODES`
the same way, and for the same reason: a caller reads the declaration, not
a reader's scan of the source. The failure-surface ratchet holds the two
in step and reddens in EITHER direction, so a code added to the bridge
without being added here fails acceptance, and a name here that no site
raises fails it too.

🔴 These codes do NOT travel the adapter's wire and are absent from
`Error.code` on purpose. Measured: the adapter mentions OTCS zero times,
the OpenAPI contract zero times. A bridge refusal is raised in-process to
the Python caller that imported this module; publishing it as a wire code
would promise an HTTP client something no response can carry.

🔴 NAMED LIMIT, stated because a partner meets it first: the bridge has no
wire schema at all - neither `otcs_append_request` nor the receipt is
described in the contract or in `core/schemas/`. This vocabulary says WHAT
can refuse; it does not say what the message looks like.
"""
OTCS_REFUSAL_CODES = frozenset(
    {
        "OTCS_BRIDGE_JSON",
        "OTCS_BRIDGE_VERSION",
        "OTCS_CALL_IN_FLIGHT",
        "OTCS_CALL_LEASE_SECONDS",
        "OTCS_CLIENT_INVALID",
        "OTCS_CLOCK_BEFORE_PERMIT",
        "OTCS_DURABLE_ENGINE_REQUIRED",
        "OTCS_EVENT_ID_NOT_SUCCESSOR",
        "OTCS_EVIDENCE_BINDING",
        "OTCS_EVIDENCE_DUPLICATE",
        "OTCS_GOVERNING_OBJECT_MISMATCH",
        "OTCS_HASH_DIGEST",
        "OTCS_HASH_OBJECT_ID",
        "OTCS_HASH_OBJECT_KIND",
        "OTCS_HASH_PROFILE",
        "OTCS_HASH_REF_FIELDS",
        "OTCS_HEAD_EVENT_ID",
        "OTCS_HEAD_EVENT_REF_MISMATCH",
        "OTCS_HEAD_FIELDS",
        "OTCS_HEAD_GOVERNING_KIND_MISMATCH",
        "OTCS_HEAD_HISTORY_KIND",
        "OTCS_HEAD_OBJECT_KIND",
        "OTCS_HEAD_PROJECT_ID",
        "OTCS_HEAD_PROJECT_MISMATCH",
        "OTCS_HEAD_SEQUENCE",
        "OTCS_IDEMPOTENCY_CONFLICT",
        "OTCS_INTENT_BINDING",
        "OTCS_INTENT_SCOPE",
        "OTCS_LEASE_LOST",
        "OTCS_LEGAL_EVIDENCE_FIELDS",
        "OTCS_LOCAL_FINALIZATION_REFUSED",
        "OTCS_OPERATION_EFFECTIVE_AT",
        "OTCS_OPERATION_EVENT_ID",
        "OTCS_OPERATION_EVENT_TYPE",
        "OTCS_OPERATION_FIELDS",
        "OTCS_OPERATION_IDEMPOTENCY_KEY",
        "OTCS_OPERATION_PROJECT_ID",
        "OTCS_OPERATION_SEQUENCE",
        "OTCS_OPERATION_TARGET",
        "OTCS_OUTBOX_COLUMNS",
        "OTCS_OUTBOX_CONFLICT",
        "OTCS_OUTBOX_CONNECTOR_ID",
        "OTCS_OUTBOX_ENGINE_BINDING",
        "OTCS_OUTBOX_EXECUTION_REQUEST",
        "OTCS_OUTBOX_MISSING",
        "OTCS_OUTBOX_PERMIT",
        "OTCS_OUTBOX_PERMIT_BINDING",
        "OTCS_OUTBOX_PERMIT_HASH",
        "OTCS_OUTBOX_ADMISSION",
        "OTCS_OUTBOX_REQUEST",
        "OTCS_OUTBOX_RESULT_STATE",
        "OTCS_OUTBOX_ROW_JSON",
        "OTCS_OUTBOX_ROW_KEY",
        "OTCS_OUTBOX_ROW_MAC",
        "OTCS_OUTBOX_ROW_TEXT",
        "OTCS_OUTBOX_STATE",
        "OTCS_OUTBOX_TRANSITION",
        "OTCS_RECEIPT_DIGEST_REF_MISMATCH",
        "OTCS_RECEIPT_EFFECTIVE_AT",
        "OTCS_RECEIPT_EPOCH",
        "OTCS_RECEIPT_EVENT_ID",
        "OTCS_RECEIPT_EVENT_REF_MISMATCH",
        "OTCS_RECEIPT_FIELDS",
        "OTCS_RECEIPT_ID",
        "OTCS_RECEIPT_IDEMPOTENCY_KEY",
        "OTCS_RECEIPT_ISSUER",
        "OTCS_RECEIPT_KEY_ID",
        "OTCS_RECEIPT_LOG_ROOT_KIND",
        "OTCS_RECEIPT_MISMATCH",
        "OTCS_RECEIPT_PROJECT_ID",
        "OTCS_RECEIPT_PROOF_REF",
        "OTCS_RECEIPT_SEQUENCE",
        "OTCS_RECEIPT_SIGNATURE_REF",
        "OTCS_PERMIT_NOT_LIVE_ON_RECOVERY",
        "OTCS_RECEIPT_UNUSABLE",
        "OTCS_RECONCILIATION_REQUIRED",
        "OTCS_RECOVERY_REQUIRED",
        "OTCS_REGISTRY_MODE",
        "OTCS_REJECTED_AFTER_PRIOR_CALL",
        "OTCS_SEQUENCE_NOT_SUCCESSOR",
    }
)

# The subset whose guard answers only from inside: on every public path an
# earlier guard speaks first, so a caller cannot receive these however the
# input is shaped. They are witnessed by the suite anyway - a guard that
# can fire deserves a witness - and named here so the vocabulary is not
# read as a promise about the surface.
#   OTCS_OUTBOX_RESULT_STATE   no public path hands a non-terminal row
#                              to result construction
#   OTCS_OUTBOX_CONNECTOR_ID   OTCS_OUTBOX_ENGINE_BINDING always answers
#                              first on every public route
#   OTCS_RECEIPT_MISMATCH      its only producer, _validate_receipt, has
#                              exactly one call site, and that site reissues
#                              every bridge error as OTCS_RECEIPT_UNUSABLE:
#                              the caller sees this code as the DETAIL of the
#                              wrapper, never as the code. Counted here on
#                              that measurement, not on a reading.
#
# OTCS_OUTBOX_STATE is NOT in this set. The module's state set and the table's
# CHECK constraint are the same set only when this module created the table. A
# deployment that hands the bridge a pre-existing database with a table of the
# right shape and no CHECK reaches the code through the PUBLIC read: a row in an
# unknown state arrives through outbox_record/get with no earlier guard in the
# way. Two of the reasons above are driven the same way and are not reached BY
# THAT ROUTE -- which is weaker than unreachable, and is written that way on
# purpose.
#
# OTCS_REJECTED_AFTER_PRIOR_CALL is not in it either: `recover()` answers with it
# whenever the port definitively rejects the re-sent request of a row that was
# CALLING or AMBIGUOUS, and no earlier guard on that public route speaks first.
OTCS_INTERNAL_ONLY_CODES = frozenset(
    {
        "OTCS_OUTBOX_RESULT_STATE",
        "OTCS_OUTBOX_CONNECTOR_ID",
        "OTCS_RECEIPT_MISMATCH",
    }
)

OTCS_LEGAL_EVIDENCE_TYPES = (
    "OTCS_ENTRY_CONTENT_RIGHTS",
    "OTCS_REGISTRY_OPERATING_GRANT",
    "OTCS_CONSENT_RECORD",
    "OTCS_MARK_PERMISSION",
)

_IDENTIFIER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._:-]{1,127}$")
_SHA256_RE = re.compile(r"^[A-Fa-f0-9]{64}$")
_REGISTRY_MODES = frozenset({"full_snapshot", "reference_only"})
_OUTBOX_COLUMNS = frozenset(
    {
        "project_id",
        "idempotency_key",
        "operation_hash",
        "permit_hash",
        "request_json",
        "state",
        "receipt_json",
        "execution_request_json",
        "local_receipt_json",
        "rejection_code",
        "last_error",
        "updated_at",
        "lease_owner",
        "lease_until",
        "row_mac",
    }
)
# The column that holds the row's MAC, over every other column as stored (`_row_mac`). An
# earlier version declared neither it nor, before that, the two lease columns. The
# constructor adds what such a table lacks when it holds no row, and refuses it otherwise.
_OUTBOX_MAC_COLUMNS = frozenset({"row_mac"})
_ROW_MAC_RE = re.compile(r"^[0-9a-f]{64}\Z")
# The two columns that hold a downstream call's lease (see `OTCSBridge.recover`). They are
# the two an earlier version did not declare, so they are also what the constructor adds to
# an outbox that version created: see `SQLiteOTCSOutbox.__init__`.
_OUTBOX_LEASE_COLUMNS = frozenset({"lease_owner", "lease_until"})
# The owner token a lease carries: `secrets.token_hex(16)`, and nothing else is read as one.
_LEASE_OWNER_RE = re.compile(r"^[0-9a-f]{32}$")
# The bounds of `call_lease_seconds`. The ceiling is the engine's own ceiling on a permit's
# lifetime: a recovery can drive a row only under a live permit, so a lease that outlives
# every permit could only ever expire into a dead one.
DEFAULT_CALL_LEASE_SECONDS = 120
MAX_CALL_LEASE_SECONDS = 900
# The columns the create statement names in its PRIMARY KEY, in the same spirit: the pair
# that makes a row idempotent. A stored table is asked for it beside the column names.
_OUTBOX_KEY = frozenset({"project_id", "idempotency_key"})
# The declared columns as a SELECT names them, sorted so the statement text is the same on
# every run. The reads used `SELECT *`, which asks the table for whatever it has: the column
# guard runs on its own connection and the row statements on another, so a schema changed
# between the two - by a second process, which this module's lock does not reach - was read
# back in full. A statement that names its columns cannot be handed an undeclared one, and a
# column that has gone becomes a driver error the row guard already translates by name. The
# window between the check and the read is not closed by this and is not claimed to be.
_OUTBOX_PROJECTION = ", ".join(sorted(_OUTBOX_COLUMNS))
# The columns the create statement declares without NOT NULL, read off it rather than
# chosen: the decoder admits NULL in these and refuses it in the other seven, so a stored
# table that dropped a NOT NULL cannot hand back a record with a hole the schema forbids.
_OUTBOX_NULLABLE = frozenset(
    {
        "receipt_json",
        "execution_request_json",
        "local_receipt_json",
        "rejection_code",
        "last_error",
        "lease_owner",
        "lease_until",
        "row_mac",
    }
)
_OUTBOX_STATES = frozenset(
    {
        "PREPARED",
        "CALLING",
        "AMBIGUOUS",
        "DOWNSTREAM_COMMITTED",
        "DOWNSTREAM_REJECTED",
        "LOCAL_COMMITTED",
        "LOCAL_FAILED",
        "NOT_EXECUTED",
        "RECONCILIATION_REQUIRED",
    }
)


class OTCSBridgeError(Exception):
    """A stable bridge failure with a machine-readable code."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


class OTCSAppendRejected(OTCSBridgeError):
    """A definitive OTCS refusal of the one request it answers.

    By the port contract (`OTCSClient.append_event`) it is raised before any effect of
    that request, and only when OTCS holds no append under the request's project-scoped
    idempotency key. The second half is what would make it speak for earlier calls too,
    and it is the half a port that compares the expected head first breaks. So the bridge
    relies on the first half alone, which is about THIS call, and takes the rejection as
    "no external effect" only when this call is the row's first: the row entered the call
    PREPARED, so nothing earlier can have reached OTCS, as long as the outbox was kept. A row
    that was restored, or made again after its outbox was lost, reads PREPARED too. Such a
    rejection ends DOWNSTREAM_REJECTED, then LOCAL_FAILED with a FAILED execution in the
    engine, or NOT_EXECUTED when the permit died meanwhile.

    A rejection of a RETRY - the row entered the call CALLING or AMBIGUOUS, so an earlier
    call may have reached OTCS and committed with its response lost - establishes nothing
    about that earlier call: a port that compares the expected head before it looks the
    key up refuses the retry of an append it has already made, "before any effect" of the
    retry and after the effect of the original. That rejection records no execution; the
    row becomes RECONCILIATION_REQUIRED and the call raises `OTCSReconciliationRequired`
    with OTCS_REJECTED_AFTER_PRIOR_CALL, the downstream's own code kept as the detail.
    """


class OTCSReconciliationRequired(OTCSBridgeError):
    """OTCS may have committed, and the bridge can neither finalize nor rule it out.

    Raised when the row cannot be settled locally without knowing what OTCS did: a
    receipt that cannot be used, a local finalization the engine refuses, a mid-call row
    whose permit is no longer live, a definitive rejection of a retry. The row is left
    RECONCILIATION_REQUIRED, and a later execute or recover for the key is refused with
    OTCS_RECONCILIATION_REQUIRED instead of reaching OTCS again.
    """


class OTCSClient(Protocol):
    """Verified downstream port with project-scoped idempotent replay."""

    def append_event(self, request: Mapping[str, Any]) -> Mapping[str, Any]:
        """CAS-append, or raise ``OTCSAppendRejected`` before any effect.

        Replay comes first. A request whose project-scoped idempotency key
        (``operation.project_id``, ``operation.idempotency_key``) OTCS already
        holds an append for MUST be answered with that append's original receipt,
        BEFORE any comparison of the expected head: the head has by then moved past
        the request's expected head because of that very append, so a port that
        compares first refuses its own earlier effect. ``OTCSAppendRejected`` is
        raised only when no append exists for that key, and means this request
        produced no effect.

        The bridge does not rely on that ordering to stay truthful. A rejection
        answering a retry - a row recovered from CALLING or AMBIGUOUS - is treated
        as unknown effect: the row becomes RECONCILIATION_REQUIRED with
        OTCS_REJECTED_AFTER_PRIOR_CALL, never a failed execution. A port that
        breaks the ordering costs a reconciliation, not a false FAILED record; a
        port that keeps it never reaches that path for an append it made.

        A successful return must already have passed OTCS signature and
        inclusion-proof verification against the deployment trust policy.

        Each call is made under the bridge's call lease (``call_lease_seconds``)
        and must return or raise before the lease expires: past it, a recovery may
        take the row over and send the request again, and only the replay rule
        above keeps that second call from being a second effect.
        """


def _mapping(value: Any, code: str) -> dict[str, Any]:
    # A plain copy, not `dict(value)`: the copy is what every later question is asked
    # of, and `dict(value)` of a dict subclass runs its own iteration. See `_plain_copy`.
    copied = _plain_copy(value, code)
    if type(copied) is not dict:
        raise OTCSBridgeError(code, "expected object")
    return copied


def _closed(value: Mapping[str, Any], fields: set[str], code: str) -> dict[str, Any]:
    mapped = _mapping(value, code)
    if set(mapped) != fields:
        raise OTCSBridgeError(
            code,
            f"expected={sorted(fields)} actual={sorted(mapped)}",
        )
    return mapped


# Every helper below that admits a string converts it to a PLAIN `str` first, with the base
# implementation, before asking it anything. `isinstance(value, str)` admits a subclass, and
# every question asked of the object afterwards - `len`, truthiness, `fullmatch`, `upper`,
# a parse - can run the object's own code. Without normalisation in `_text`, a subclass
# whose `__len__` raises can interrupt receipt admission after the downstream effect. The same
# normalisation `_stored_reason` makes, applied at every door that takes a string, so the
# answer is about the characters. `_integer` does the same for numbers with `int.__index__`.
#
# The answer is also what gets KEPT. The value objects below store each helper's return in
# place of what they were handed, and admit a nested reference only as the exact class, so
# every later comparison - `!=` between two references, a receipt against its operation -
# is between plain values. Until that, the helpers asked the right question and the objects
# kept the original anyway. Measured: a subclass that says it equals everything passed the
# event-reference check and was stored as itself, `hash_profile` admitted any object whose
# `__ne__` answered False, and an int whose `__lt__` lied put a negative sequence past a
# minimum of one.
#
# And the question "is this a string" is asked of the value's REAL type, `type(value)`, not
# through `isinstance`. `isinstance` consults the object's `__class__`, which a property on
# its class can answer with anything: measured, an object that is no string at all but
# says it is one passed `isinstance(value, str)` at every door, and the base normalisation
# after it then raised TypeError under no code - on the rejection path, after the
# downstream effect, with the row left CALLING. `type(value)` is the type the object
# actually has - the one the base methods check before they run - and a `__class__`
# property cannot fake it.


def _plain_text(value: str) -> str:
    return str.__str__(value)


def _is(value: Any, kind: type) -> bool:
    """`isinstance` by the value's real type: see the note above `_plain_text`."""
    return issubclass(type(value), kind)


def _identifier(value: Any, code: str) -> str:
    if not _is(value, str):
        raise OTCSBridgeError(code, "invalid identifier")
    value = _plain_text(value)
    if _IDENTIFIER_RE.fullmatch(value) is None:
        raise OTCSBridgeError(code, "invalid identifier")
    return value


def _storable_text(value: str) -> bool:
    """Can this string be written into a TEXT column and read back as itself?

    One home, because the question is asked twice: on the way IN by `_text`, which admits
    a receipt's free text, and on the way OUT by the decoder's walk over a stored row.
    Asking it in one place only was the defect: a lone surrogate in a receipt field passed
    admission, and the INSERT then died at the binding with a raw UnicodeEncodeError, after
    the downstream effect.

    The test is the round trip rather than `isascii`, for the same reason the decoder gives:
    its subject is the write-back, so it must refuse exactly what cannot be written and
    nothing else. A string of ordinary non-ASCII text encodes and passes.

    `str.encode(value, ...)` and not `value.encode(...)`: `isinstance(value, str)` admits a
    SUBCLASS, whose `encode` is the object's own code and may raise anything at all, and
    the clause below catches one exception type. No caller hands one over: both
    `_stored_reason` and `_text` normalise to a plain string before calling this, and the
    decoder's walk gets exact strings from `json.loads`. The base call stays so the
    predicate is right for a caller that does not normalise, and it is said here that it
    is not load-bearing: removing it reddens no case. The case that reddens when `_text`
    stops normalising is the value-object case, which builds a receipt directly; a receipt
    through `execute` reaches `_text` already plain, because the mapping door copies it.
    The base call's controls, in both directions: a subclass whose `encode` raises fires
    on a normal call and not through the base method; an ordinary string still encodes; a
    lone surrogate is still refused.
    """
    try:
        str.encode(value, "utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _stored_reason(value: Any, maximum: int = 500) -> str:
    """Render a downstream reason so it can be stored, without inventing one.

    Used for the code a downstream sends with a definitive rejection. That rejection
    settles the row either way - as a refused first call, known by the client contract
    to have produced no effect, or as a refused retry, which leaves the effect of the
    earlier call unknown and the row RECONCILIATION_REQUIRED - so refusing to record it
    would leave the row mid-call over an answer that has arrived; and the module does not
    invent a reason, so the downstream's own word is kept wherever it can be. Measured,
    two forms could not be: a lone surrogate died at the binding as a raw
    UnicodeEncodeError, and a code that is not a string at all died there as a raw
    ProgrammingError.

    Also used for the detail of a refusal whose value may not be a string at all - a bridge
    version, a registry mode, a hash profile - because an f-string built from the value
    itself would run its own `__bool__` and `__format__`.

    So a string keeps its characters where they can be stored and carries the escape
    `backslashreplace` writes where they cannot; anything that is not a string is
    rendered by `repr`, then normalised to a plain string before use. If rendering
    fails, `<unrenderable NAME>` records that, with the name of the value's type - read
    so that neither the value nor its metaclass runs.

    Truncated at the same bound `_text` uses, and truncated rather than refused, which is
    the difference between the two: `_text` guards what a caller MAY submit, so it says no;
    this records what a downstream ALREADY did, so it keeps as much as it can hold. The
    length of what a downstream sends is its choice, and this row is not the place to
    argue with it.
    """
    if _is(value, str):
        # A PLAIN string of the same characters, and not the object itself. `isinstance`
        # admits a subclass, and every operation below would then run the subclass's code:
        # `encode` inside `_storable_text`, and `__getitem__` in the truncation three lines
        # down, whose override could return anything at all, including a value sqlite
        # cannot bind, which is the raw driver error this function exists to prevent. One
        # normalisation closes the whole class rather than one method. `str.__str__` is the base
        # implementation, so it runs nothing the subclass defines; measured against a
        # plant overriding `__str__`, `__repr__`, `__getitem__`, `__add__`, `__iter__`
        # and `encode` - it returns an exact `str`, and a lone surrogate survives it, so
        # the storability question below is still asked of the same characters.
        text = str.__str__(value)
    else:
        try:
            text = _plain_text(repr(value))
        except Exception:
            # `repr` is not a safe operation on a value from outside: it runs the
            # object's own code. Measured, with a well-behaved object as the control: an
            # object whose `__repr__` raises sends that exception out of this function,
            # and this function is called from inside the handler for a definitive
            # rejection - so the row is left mid-call over an answer that has already
            # arrived, which is the exact outcome this function exists to prevent. What
            # is still known about a value that will not describe itself is its type,
            # and the name is read through `type`'s own descriptor: the
            # attribute `type(value).__name__` goes through the metaclass, which a caller's
            # class can override, and a class's name may itself be a str subclass - both
            # measured, so the name is taken by the base descriptor and made plain.
            name = _plain_text(type.__dict__["__name__"].__get__(type(value), type))
            text = "<unrenderable %s>" % name
    # Base method for the same reason as everywhere else in this function, though on
    # this path it does not matter: the normalisation above makes `text` a plain
    # string before anything here runs. Written this way so the line stays right if
    # the normalisation is ever moved. A text that has a UTF-8 form comes back as it is.
    return str.encode(text, "utf-8", "backslashreplace").decode("utf-8")[:maximum]


def _text(value: Any, code: str, maximum: int = 500) -> str:
    if not _is(value, str):
        raise OTCSBridgeError(code, "invalid text")
    value = _plain_text(value)
    if not value or len(value) > maximum:
        raise OTCSBridgeError(code, "invalid text")
    # Shape is not storability, and this admitted text the store could not keep. The
    # detail says which of the two refused, because "invalid text" for a string of the
    # right length and the wrong characters sends a reader looking at the length.
    if not _storable_text(value):
        raise OTCSBridgeError(code, "unwritable text")
    return value


def _sha256(value: Any, code: str) -> str:
    """A SHA-256 hex digest in either case, kept as the characters it arrived as.

    Like the other helpers it answers with the plain value and changes nothing, so the
    case a digest arrived in is the case kept, and an OTCS digest goes back to OTCS as
    OTCS wrote it. It upper-cased its answer, and `OTCSHashRef` kept that answer: an
    operation submitted with the lower-case digests OTCS emits went out on the wire in
    another case than the one submitted, outside the `^[a-f0-9]{64}$` the OTCS schemas
    allow, and the stored receipt no longer carried the digest OTCS returned. Measured,
    both. A caller that COMPARES the answer upper-cases both sides itself.
    """
    if not _is(value, str):
        raise OTCSBridgeError(code, "invalid SHA-256")
    value = _plain_text(value)
    if _SHA256_RE.fullmatch(value) is None:
        raise OTCSBridgeError(code, "invalid SHA-256")
    return value


def _integer(value: Any, code: str, minimum: int = 0) -> int:
    if type(value) is bool or not _is(value, int):
        raise OTCSBridgeError(code, "invalid integer")
    value = int.__index__(value)
    if value < minimum:
        raise OTCSBridgeError(code, "invalid integer")
    return value


def _exact(value: Any, kind: type, code: str) -> Any:
    """Admit a nested reference only as the class itself.

    Its own `__post_init__` is what made its fields plain, and references are compared
    with `!=`, which a subclass or a look-alike answers with its own code.
    """
    if type(value) is not kind:
        raise OTCSBridgeError(code, "expected " + kind.__name__)
    return value


def _plain_copy(value: Any, code: str, depth: int = 0) -> Any:
    """A caller's value as plain data, read by base implementations wherever there is one.

    `execute` hands what it is given to comparisons, to a hash and to the engine, and each
    of those asks the object: `!=` and `upper` run a subclass's own methods, and so does
    iterating a dict subclass. Measured, each against the same wrong value as a plain
    string: a scope field of other characters whose `__ne__` said equal, and an evidence
    digest of other characters whose `upper` answered with the right one, both passed the
    binding and reached the downstream. So the value is copied once, at the door: strings,
    integers and floats through their base implementations, dicts, lists and tuples as the
    same kinds of plain container read by the base iterators. Any other mapping has no
    base reading, so it is copied once by its own methods - the one place the caller's
    code runs - and a failure of that copy is refused under `code`. A key is made plain too, two
    keys that become the same string are refused rather than collapsed into whichever
    came last, and a key that is not a string is refused: no document here has one, and
    unrefused it would escape as a raw TypeError from the sorted detail of `_closed` -
    measured, an integer key beside a string one.

    Anything else is left as it is, for the checks that refuse it by name, so a value this
    copy does not recognise meets the same code as without the copy - which holds only
    while every reader before those checks asks the value's real type. An object whose
    `__class__` says str or list reaches a hash-case normaliser or a binding check first,
    so those readers ask the real type, and a sweep in the bridge suite plants such
    objects at every place of the three documents.

    Past the nesting limit the value is refused here, under `code`, before anything is
    asked of it, not left uncopied for the engine's depth guard: that guard is not the
    first reader - the replay identity's hash-case normaliser walks the whole document
    before the hash reaches it, with no bound, and so does the binding check before that.
    Measured without this refusal: a plain list nested 3000 deep leaves `execute` as a raw
    RecursionError, and a str or dict subclass past the limit runs its own `upper` or
    `items` and leaves as whatever that raises. Counted by CONTAINERS - the top-level value
    at depth zero, and a container entered at depth MAX_NESTING_DEPTH or deeper refused -
    which is how the wire's bracket scan and the stored-row walk count. The door counts each
    argument from its own top, but a stored row nests the intent and the evidence bundle two
    levels deeper (request, then admission) and the walk counts the row from its top, so a
    document within two levels of the limit passes here and its row would be refused on
    read-back. None is written today: the engine's intent and evidence checks refuse such
    nesting before an ALLOW. The engine's own walk counts values instead
    and admits one container more when the innermost is empty; the door does not inherit
    that. Counting as the engine did, it let such a document through here, and the walk
    refuses that document when it reads a row back - which the door case's boundary row
    and the stored-document case pin between them.
    """
    kind = type(value)
    if kind is bool:
        return value
    if issubclass(kind, str):
        return str.__str__(value)
    if issubclass(kind, int):
        return int.__index__(value)
    if issubclass(kind, float):
        return float.__float__(value)
    if issubclass(kind, (list, tuple, Mapping)) and depth >= MAX_NESTING_DEPTH:
        raise OTCSBridgeError(code, "nested past %d" % MAX_NESTING_DEPTH)
    if issubclass(kind, list):
        return [_plain_copy(item, code, depth + 1) for item in list.__iter__(value)]
    if issubclass(kind, tuple):
        return tuple(_plain_copy(item, code, depth + 1) for item in tuple.__iter__(value))
    if issubclass(kind, dict):
        pairs = list(dict.items(value))
    elif issubclass(kind, Mapping):
        try:
            pairs = list(dict(value).items())
        except Exception as exc:
            raise OTCSBridgeError(code, "unreadable mapping") from exc
    else:
        return value
    copied: dict[Any, Any] = {}
    for key, item in pairs:
        if not issubclass(type(key), str):
            raise OTCSBridgeError(code, "a key that is not text")
        key = str.__str__(key)
        if key in copied:
            raise OTCSBridgeError(code, "a key named twice")
        copied[key] = _plain_copy(item, code, depth + 1)
    return copied


def _time(value: Any, code: str) -> str:
    if not _is(value, str):
        raise OTCSBridgeError(code, "invalid timestamp")
    value = _plain_text(value)
    try:
        parse_utc(value)
    except ContractViolation as exc:
        raise OTCSBridgeError(code, "invalid timestamp") from exc
    return value


def _canonical_text(value: Mapping[str, Any]) -> str:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise OTCSBridgeError("OTCS_BRIDGE_JSON", "not canonicalizable") from exc


def _row_mac(key: bytes, row: Mapping[str, Any]) -> str:
    """The MAC of one outbox row, HMAC-SHA256 over every other column as stored, by name."""
    body = {column: row[column] for column in sorted(_OUTBOX_COLUMNS - _OUTBOX_MAC_COLUMNS)}
    return hmac.new(key, _canonical_text(body).encode("utf-8"), hashlib.sha256).hexdigest()


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


@dataclass(frozen=True)
class OTCSHashRef:
    """A typed OTCS digest.  ``digest`` is accepted as an opaque OTCS fact.

    Opaque includes its case: ``digest`` keeps the characters it arrived as, and
    ``to_mapping()`` hands them back, so an operation goes to OTCS and a receipt is stored
    as written. ``canonical_digest`` is the same digest in upper case, and it is the form
    every comparison uses - two references are equal when they differ only in hex case -
    and the form the bridge's own identities are computed on (``to_mapping(canonical=True)``).
    """

    object_kind: str
    object_id: str
    hash_profile: str
    digest: str

    def __post_init__(self) -> None:
        # Every field is kept as the helper's answer: see the note above `_plain_text`.
        object.__setattr__(
            self, "object_kind", _identifier(self.object_kind, "OTCS_HASH_OBJECT_KIND"))
        object.__setattr__(self, "object_id", _text(self.object_id, "OTCS_HASH_OBJECT_ID"))
        if (
            not _is(self.hash_profile, str)
            or _plain_text(self.hash_profile) != OTCS_HASH_PROFILE
        ):
            raise OTCSBridgeError("OTCS_HASH_PROFILE", _stored_reason(self.hash_profile))
        object.__setattr__(self, "hash_profile", OTCS_HASH_PROFILE)
        object.__setattr__(self, "digest", _sha256(self.digest, "OTCS_HASH_DIGEST"))

    @property
    def canonical_digest(self) -> str:
        """The digest in upper case: what is compared and hashed, never what is sent."""
        return str.upper(self.digest)

    # Written by hand, because the generated pair compares `digest` as characters. While
    # `_sha256` upper-cased, that was a case-insensitive comparison by accident; once the
    # received case is kept, the generated `__eq__` would refuse a receipt whose previous
    # head carries the digests of the operation in the other case, and reject an operation
    # whose governing object and head name one object in two cases. `dataclass` keeps a
    # method the class defines, and `__hash__` is defined beside `__eq__` so that equal
    # references hash alike. The type is the value's real one, as everywhere here; the
    # nested references are admitted only as this exact class, so `other` is one.
    def _compared(self) -> tuple[str, str, str, str]:
        return (self.object_kind, self.object_id, self.hash_profile, self.canonical_digest)

    def __eq__(self, other: object) -> bool:
        if type(other) is not type(self):
            return NotImplemented
        return self._compared() == other._compared()

    def __hash__(self) -> int:
        return hash(self._compared())

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "OTCSHashRef":
        mapped = _closed(
            value,
            {"object_kind", "object_id", "hash_profile", "digest"},
            "OTCS_HASH_REF_FIELDS",
        )
        return cls(**mapped)

    def to_mapping(self, *, canonical: bool = False) -> dict[str, Any]:
        """The reference as received; ``canonical=True`` for a bridge-local identity."""
        return {
            "object_kind": self.object_kind,
            "object_id": self.object_id,
            "hash_profile": self.hash_profile,
            "digest": self.canonical_digest if canonical else self.digest,
        }


@dataclass(frozen=True)
class OTCSHeadRef:
    """The exact OTCS project head against which the append must CAS."""

    project_id: str
    governing_object_kind: str
    governing_digest: OTCSHashRef
    project_sequence: int
    event_id: str
    event_digest: OTCSHashRef
    history_digest: OTCSHashRef

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "project_id", _identifier(self.project_id, "OTCS_HEAD_PROJECT_ID"))
        object.__setattr__(
            self,
            "governing_object_kind",
            _identifier(self.governing_object_kind, "OTCS_HEAD_OBJECT_KIND"),
        )
        object.__setattr__(
            self, "project_sequence", _integer(self.project_sequence, "OTCS_HEAD_SEQUENCE"))
        object.__setattr__(self, "event_id", _identifier(self.event_id, "OTCS_HEAD_EVENT_ID"))
        _exact(self.governing_digest, OTCSHashRef, "OTCS_HASH_REF_FIELDS")
        _exact(self.event_digest, OTCSHashRef, "OTCS_HASH_REF_FIELDS")
        _exact(self.history_digest, OTCSHashRef, "OTCS_HASH_REF_FIELDS")
        if self.governing_digest.object_kind != self.governing_object_kind:
            raise OTCSBridgeError("OTCS_HEAD_GOVERNING_KIND_MISMATCH")
        if (
            self.event_digest.object_kind != "project_event"
            or self.event_digest.object_id != self.event_id
        ):
            raise OTCSBridgeError("OTCS_HEAD_EVENT_REF_MISMATCH")
        if self.history_digest.object_kind != "project_history":
            raise OTCSBridgeError("OTCS_HEAD_HISTORY_KIND")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "OTCSHeadRef":
        mapped = _closed(
            value,
            {
                "project_id",
                "governing_object_kind",
                "governing_digest",
                "project_sequence",
                "event_id",
                "event_digest",
                "history_digest",
            },
            "OTCS_HEAD_FIELDS",
        )
        return cls(
            project_id=mapped["project_id"],
            governing_object_kind=mapped["governing_object_kind"],
            governing_digest=OTCSHashRef.from_mapping(mapped["governing_digest"]),
            project_sequence=mapped["project_sequence"],
            event_id=mapped["event_id"],
            event_digest=OTCSHashRef.from_mapping(mapped["event_digest"]),
            history_digest=OTCSHashRef.from_mapping(mapped["history_digest"]),
        )

    def to_mapping(self, *, canonical: bool = False) -> dict[str, Any]:
        """The head as received; ``canonical=True`` upper-cases its digests."""
        return {
            "project_id": self.project_id,
            "governing_object_kind": self.governing_object_kind,
            "governing_digest": self.governing_digest.to_mapping(canonical=canonical),
            "project_sequence": self.project_sequence,
            "event_id": self.event_id,
            "event_digest": self.event_digest.to_mapping(canonical=canonical),
            "history_digest": self.history_digest.to_mapping(canonical=canonical),
        }


@dataclass(frozen=True)
class OTCSAppendOperation:
    """One candidate OTCS event, before NC2.5 admission."""

    bridge_version: str
    project_id: str
    event_id: str
    event_type: str
    project_sequence: int
    idempotency_key: str
    effective_at: str
    target_system_id: str
    registry_mode: str
    governing_object: OTCSHashRef
    payload: OTCSHashRef
    expected_head: OTCSHeadRef
    legal_evidence: tuple[tuple[str, OTCSHashRef], ...]

    def __post_init__(self) -> None:
        keep = object.__setattr__
        if (
            not _is(self.bridge_version, str)
            or _plain_text(self.bridge_version) != OTCS_BRIDGE_VERSION
        ):
            raise OTCSBridgeError("OTCS_BRIDGE_VERSION", _stored_reason(self.bridge_version))
        keep(self, "bridge_version", OTCS_BRIDGE_VERSION)
        # In the order the fields were always checked, so a value wrong in two places is
        # refused under the same code as before.
        keep(self, "project_id", _identifier(self.project_id, "OTCS_OPERATION_PROJECT_ID"))
        keep(self, "event_id", _identifier(self.event_id, "OTCS_OPERATION_EVENT_ID"))
        keep(self, "event_type", _identifier(self.event_type, "OTCS_OPERATION_EVENT_TYPE"))
        keep(
            self,
            "project_sequence",
            _integer(self.project_sequence, "OTCS_OPERATION_SEQUENCE", 1),
        )
        keep(
            self,
            "idempotency_key",
            _identifier(self.idempotency_key, "OTCS_OPERATION_IDEMPOTENCY_KEY"),
        )
        keep(self, "effective_at", _time(self.effective_at, "OTCS_OPERATION_EFFECTIVE_AT"))
        keep(
            self, "target_system_id", _identifier(self.target_system_id, "OTCS_OPERATION_TARGET"))
        if (
            not _is(self.registry_mode, str)
            or _plain_text(self.registry_mode) not in _REGISTRY_MODES
        ):
            raise OTCSBridgeError("OTCS_REGISTRY_MODE", _stored_reason(self.registry_mode))
        keep(self, "registry_mode", _plain_text(self.registry_mode))
        _exact(self.governing_object, OTCSHashRef, "OTCS_HASH_REF_FIELDS")
        _exact(self.payload, OTCSHashRef, "OTCS_HASH_REF_FIELDS")
        _exact(self.expected_head, OTCSHeadRef, "OTCS_HEAD_FIELDS")
        # The evidence pairs are read as an exact tuple of exact pairs, so iterating them
        # runs nothing of the caller's, and a key named twice is refused rather than
        # collapsed by `dict` into whichever came last.
        if type(self.legal_evidence) is not tuple:
            raise OTCSBridgeError("OTCS_LEGAL_EVIDENCE_FIELDS", "expected a tuple of pairs")
        pairs = []
        for pair in self.legal_evidence:
            if type(pair) is not tuple or len(pair) != 2 or not _is(pair[0], str):
                raise OTCSBridgeError("OTCS_LEGAL_EVIDENCE_FIELDS", "expected a tuple of pairs")
            pairs.append(
                (
                    _plain_text(pair[0]),
                    _exact(pair[1], OTCSHashRef, "OTCS_LEGAL_EVIDENCE_FIELDS"),
                )
            )
        if len({key for key, _ in pairs}) != len(pairs):
            raise OTCSBridgeError("OTCS_LEGAL_EVIDENCE_FIELDS", "a type named twice")
        keep(self, "legal_evidence", tuple(pairs))
        if self.expected_head.project_id != self.project_id:
            raise OTCSBridgeError("OTCS_HEAD_PROJECT_MISMATCH")
        if self.project_sequence != self.expected_head.project_sequence + 1:
            raise OTCSBridgeError("OTCS_SEQUENCE_NOT_SUCCESSOR")
        if self.event_id == self.expected_head.event_id:
            raise OTCSBridgeError("OTCS_EVENT_ID_NOT_SUCCESSOR")
        if self.governing_object != self.expected_head.governing_digest:
            raise OTCSBridgeError("OTCS_GOVERNING_OBJECT_MISMATCH")
        legal = dict(self.legal_evidence)
        if set(legal) != set(OTCS_LEGAL_EVIDENCE_TYPES):
            raise OTCSBridgeError(
                "OTCS_LEGAL_EVIDENCE_FIELDS",
                f"expected={sorted(OTCS_LEGAL_EVIDENCE_TYPES)} actual={sorted(legal)}",
            )

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "OTCSAppendOperation":
        mapped = _closed(
            value,
            {
                "bridge_version",
                "project_id",
                "event_id",
                "event_type",
                "project_sequence",
                "idempotency_key",
                "effective_at",
                "target_system_id",
                "registry_mode",
                "governing_object",
                "payload",
                "expected_head",
                "legal_evidence",
            },
            "OTCS_OPERATION_FIELDS",
        )
        legal = _mapping(mapped["legal_evidence"], "OTCS_LEGAL_EVIDENCE_FIELDS")
        return cls(
            bridge_version=mapped["bridge_version"],
            project_id=mapped["project_id"],
            event_id=mapped["event_id"],
            event_type=mapped["event_type"],
            project_sequence=mapped["project_sequence"],
            idempotency_key=mapped["idempotency_key"],
            effective_at=mapped["effective_at"],
            target_system_id=mapped["target_system_id"],
            registry_mode=mapped["registry_mode"],
            governing_object=OTCSHashRef.from_mapping(mapped["governing_object"]),
            payload=OTCSHashRef.from_mapping(mapped["payload"]),
            expected_head=OTCSHeadRef.from_mapping(mapped["expected_head"]),
            legal_evidence=tuple(
                (key, OTCSHashRef.from_mapping(legal[key]))
                for key in sorted(legal)
            ),
        )

    def legal_evidence_mapping(self) -> dict[str, OTCSHashRef]:
        return dict(self.legal_evidence)

    def to_mapping(self, *, canonical: bool = False) -> dict[str, Any]:
        """The operation as submitted, digests in their received case.

        That is the form sent to OTCS and stored in the outbox request. ``canonical=True``
        upper-cases every digest, and is the form the bridge's own identities hash: the
        submission identity and the submitted-operation evidence, which were computed on
        upper-case digests when `_sha256` normalised them, and still are, so a row stored
        then is recognised now and a resubmission in the other case is the same submission.
        """
        return {
            "bridge_version": self.bridge_version,
            "project_id": self.project_id,
            "event_id": self.event_id,
            "event_type": self.event_type,
            "project_sequence": self.project_sequence,
            "idempotency_key": self.idempotency_key,
            "effective_at": self.effective_at,
            "target_system_id": self.target_system_id,
            "registry_mode": self.registry_mode,
            "governing_object": self.governing_object.to_mapping(canonical=canonical),
            "payload": self.payload.to_mapping(canonical=canonical),
            "expected_head": self.expected_head.to_mapping(canonical=canonical),
            "legal_evidence": {
                key: value.to_mapping(canonical=canonical)
                for key, value in self.legal_evidence
            },
        }


@dataclass(frozen=True)
class OTCSReceiptRef:
    """Content-addressed receipt returned by a successful OTCS append."""

    receipt_id: str
    project_id: str
    event_id: str
    project_sequence: int
    idempotency_key: str
    previous_head: OTCSHeadRef
    event_digest: OTCSHashRef
    receipt_digest: OTCSHashRef
    issuer_id: str
    operator_epoch: str
    key_id: str
    effective_at: str
    signature_ref: str
    log_root: OTCSHashRef
    inclusion_proof_ref: str

    def __post_init__(self) -> None:
        # Each field is kept as the helper's answer, so a receipt compared with its
        # operation is compared by characters: see the note above `_plain_text`.
        keep = object.__setattr__
        for name, code in (
            ("receipt_id", "OTCS_RECEIPT_ID"),
            ("project_id", "OTCS_RECEIPT_PROJECT_ID"),
            ("event_id", "OTCS_RECEIPT_EVENT_ID"),
            ("idempotency_key", "OTCS_RECEIPT_IDEMPOTENCY_KEY"),
            ("issuer_id", "OTCS_RECEIPT_ISSUER"),
            ("operator_epoch", "OTCS_RECEIPT_EPOCH"),
            ("key_id", "OTCS_RECEIPT_KEY_ID"),
        ):
            keep(self, name, _identifier(getattr(self, name), code))
        keep(
            self,
            "project_sequence",
            _integer(self.project_sequence, "OTCS_RECEIPT_SEQUENCE", 1),
        )
        keep(self, "effective_at", _time(self.effective_at, "OTCS_RECEIPT_EFFECTIVE_AT"))
        keep(self, "signature_ref", _text(self.signature_ref, "OTCS_RECEIPT_SIGNATURE_REF"))
        keep(
            self,
            "inclusion_proof_ref",
            _text(self.inclusion_proof_ref, "OTCS_RECEIPT_PROOF_REF"),
        )
        _exact(self.previous_head, OTCSHeadRef, "OTCS_HEAD_FIELDS")
        _exact(self.event_digest, OTCSHashRef, "OTCS_HASH_REF_FIELDS")
        _exact(self.receipt_digest, OTCSHashRef, "OTCS_HASH_REF_FIELDS")
        _exact(self.log_root, OTCSHashRef, "OTCS_HASH_REF_FIELDS")
        if (
            self.event_digest.object_kind != "project_event"
            or self.event_digest.object_id != self.event_id
        ):
            raise OTCSBridgeError("OTCS_RECEIPT_EVENT_REF_MISMATCH")
        if (
            self.receipt_digest.object_kind != "append_receipt"
            or self.receipt_digest.object_id != self.receipt_id
        ):
            raise OTCSBridgeError("OTCS_RECEIPT_DIGEST_REF_MISMATCH")
        if self.log_root.object_kind != "transparency_log_root":
            raise OTCSBridgeError("OTCS_RECEIPT_LOG_ROOT_KIND")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "OTCSReceiptRef":
        mapped = _closed(
            value,
            {
                "receipt_id",
                "project_id",
                "event_id",
                "project_sequence",
                "idempotency_key",
                "previous_head",
                "event_digest",
                "receipt_digest",
                "issuer_id",
                "operator_epoch",
                "key_id",
                "effective_at",
                "signature_ref",
                "log_root",
                "inclusion_proof_ref",
            },
            "OTCS_RECEIPT_FIELDS",
        )
        return cls(
            receipt_id=mapped["receipt_id"],
            project_id=mapped["project_id"],
            event_id=mapped["event_id"],
            project_sequence=mapped["project_sequence"],
            idempotency_key=mapped["idempotency_key"],
            previous_head=OTCSHeadRef.from_mapping(mapped["previous_head"]),
            event_digest=OTCSHashRef.from_mapping(mapped["event_digest"]),
            receipt_digest=OTCSHashRef.from_mapping(mapped["receipt_digest"]),
            issuer_id=mapped["issuer_id"],
            operator_epoch=mapped["operator_epoch"],
            key_id=mapped["key_id"],
            effective_at=mapped["effective_at"],
            signature_ref=mapped["signature_ref"],
            log_root=OTCSHashRef.from_mapping(mapped["log_root"]),
            inclusion_proof_ref=mapped["inclusion_proof_ref"],
        )

    def to_mapping(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "project_id": self.project_id,
            "event_id": self.event_id,
            "project_sequence": self.project_sequence,
            "idempotency_key": self.idempotency_key,
            "previous_head": self.previous_head.to_mapping(),
            "event_digest": self.event_digest.to_mapping(),
            "receipt_digest": self.receipt_digest.to_mapping(),
            "issuer_id": self.issuer_id,
            "operator_epoch": self.operator_epoch,
            "key_id": self.key_id,
            "effective_at": self.effective_at,
            "signature_ref": self.signature_ref,
            "log_root": self.log_root.to_mapping(),
            "inclusion_proof_ref": self.inclusion_proof_ref,
        }


def _stored_lease(owner: Any, until: Any) -> tuple[str, datetime] | None:
    """The call lease a stored row carries, as (owner token, expiry), or None for none.

    Both columns NULL is no lease. Anything else must be the pair this module writes - a
    token from `secrets.token_hex(16)` and a time `utc_text` wrote - and is refused by name
    otherwise, under the code a plain column of the wrong shape already has, rather than
    read as a lease that is, or is not, live. One home for the reading, because it is asked
    in two places: by the decoder of every public read, and inside the transaction of
    `SQLiteOTCSOutbox.transition`. In both the decoder has already refused a column that is
    neither text nor NULL.
    """
    if owner is None and until is None:
        return None
    if owner is None or until is None:
        raise OTCSBridgeError("OTCS_OUTBOX_ROW_TEXT", "lease: one of its two columns is null")
    if _LEASE_OWNER_RE.fullmatch(owner) is None:
        raise OTCSBridgeError("OTCS_OUTBOX_ROW_TEXT", "lease_owner: not a lease token")
    try:
        return owner, parse_utc(until)
    except ContractViolation as exc:
        raise OTCSBridgeError("OTCS_OUTBOX_ROW_TEXT", "lease_until: not a timestamp") from exc


def _live_lease_expiry(owner: Any, until: Any, now: datetime | None) -> datetime | None:
    """The expiry of a lease still live at `now`, or None when the row may be taken.

    A CALLING row with NO lease is taken as expired, since it says nothing about a call in
    flight, and after a crash it is exactly the row recovery exists for. The bridge never
    writes one, and the constructor refuses the rows an earlier version wrote without a
    lease. Expired means `now` has reached the expiry, the way the engine reads a permit's
    `expires_at`. Without a `now` there is nothing to judge a lease by, and it is taken as
    live.
    """
    lease = _stored_lease(owner, until)
    if lease is None:
        return None
    if now is not None and now >= lease[1]:
        return None
    return lease[1]


def _outbox_schema_detail(
    connection: sqlite3.Connection, expected_columns: frozenset[str]
) -> str:
    """Check the same column and binary-key contract before reading or migrating."""
    columns = list(connection.execute("PRAGMA table_xinfo(otcs_bridge_outbox)"))
    key_collations = list(connection.execute(
        "SELECT k.name, k.coll FROM pragma_index_list('otcs_bridge_outbox') AS i "
        "JOIN pragma_index_xinfo(i.name) AS k WHERE i.origin = 'pk' AND k.key = 1"
    ))
    detail = columns_detail(expected_columns, {row[1] for row in columns})
    if detail:
        return detail
    key = {row[1] for row in columns if row[5]}
    if key != _OUTBOX_KEY:
        return "primary key %s" % (", ".join(sorted(key)) if key else "absent")
    if any(row[1].upper() != "BINARY" for row in key_collations):
        return "primary key collation is not BINARY"
    return ""


class SQLiteOTCSOutbox:
    """Small durable state machine around the OTCS/NC2.5 commit seam."""

    def __init__(self, path: str | Path, *, row_key: bytes) -> None:
        # The key of the row MAC, refused before the file is touched. OTCSBridge derives it
        # from the engine's signing key (`_derived_key`), so a writer of this file who does
        # not hold that key cannot write a row this store will read.
        if type(row_key) is not bytes or len(row_key) < 32:
            raise OTCSBridgeError("OTCS_OUTBOX_ROW_KEY", "32 bytes or more")
        self._row_key = row_key
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        # Under the lock, as every other connection in this class is taken - for that
        # discipline and nothing more. The lock is this instance's own, made on the line
        # above, so during construction no other thread can hold it, and two
        # constructions on one path each take their own: it serialises nothing between
        # them, in one block or in two. What keeps two racing constructions harmless is
        # `IF NOT EXISTS` for the table and, for the columns an earlier table lacks, the
        # write transaction that reads the schema again below. A statement outside the lock
        # would be one nobody reading the rest of the class expects, which is the whole
        # reason it is inside.
        with self._lock, closing(self._connect(require_table=False)) as connection:
            # Under the same classifier as the header read in `_connect`. That read does not
            # cover what runs after it on the same connection: measured, a file whose
            # hundred-byte header is valid and whose schema page is overwritten passes the
            # read and, without a guard here, raises `database disk image is malformed` HERE,
            # past this module.
            # Through `_translate`, for the reason the engine's constructor gives at the
            # same place: `refuse_unreadable_database` answers None for the CONSTRAINT
            # class by design, so an `IntegrityError` raised INSIDE
            # `refuse_stored_artefact` - by `connection.execute(CREATE)` - would leave this
            # module as the driver's own exception WITHOUT this wrapper; with it, the
            # translator names it. Defensive, and said as such: the engine's own
            # measurement holds here too - a `CREATE TABLE IF NOT EXISTS` over a foreign table raises
            # nothing, and DDL reaches the constraint class only by building a unique index
            # over rows that already hold duplicates. This schema's primary key does build
            # one - `sqlite_autoindex_otcs_bridge_outbox_1`, measured - but only with the
            # table, over no rows, and `IF NOT EXISTS` builds nothing over a table already
            # there. Should an index over stored rows ever be added, the translator's
            # detail is worded for a ROW write and would need its own. That is what the
            # wrapper covers, and all it covers: the `raise` below stands outside the
            # `_translate` block - still inside the lock and the connection - so on the
            # artefact path, a driver error the classifier attributes to the stored file,
            # which the helper returns rather than raises, the refusal is named because this
            # code re-raises it by hand, not because the translator answered. Two paths, two
            # namers: a constraint by the translator, an artefact by the line below.
            with self._translate():
                refusal = refuse_stored_artefact(
                    connection,
                    (
                    """
                CREATE TABLE IF NOT EXISTS otcs_bridge_outbox (
                    project_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    operation_hash TEXT NOT NULL,
                    permit_hash TEXT NOT NULL,
                    request_json TEXT NOT NULL,
                    state TEXT NOT NULL,
                    receipt_json TEXT,
                    execution_request_json TEXT,
                    local_receipt_json TEXT,
                    rejection_code TEXT,
                    last_error TEXT,
                    updated_at TEXT NOT NULL,
                    lease_owner TEXT,
                    lease_until TEXT,
                    row_mac TEXT,
                    PRIMARY KEY (project_id, idempotency_key),
                    CHECK (state IN (
                        'PREPARED', 'CALLING', 'AMBIGUOUS',
                        'DOWNSTREAM_COMMITTED', 'DOWNSTREAM_REJECTED',
                        'NOT_EXECUTED',
                        'LOCAL_COMMITTED', 'LOCAL_FAILED',
                        'RECONCILIATION_REQUIRED'
                    ))
                )
                """,
                ),
            )
            if refusal is not None:
                detail, cause = refusal
                raise OTCSBridgeError("OTCS_OUTBOX_COLUMNS", detail) from cause
            # Nothing is left to commit here. The driver opens no transaction for a create, so
            # the table stood as soon as the statement had run.
            # An outbox an earlier version created lacks the MAC column, or that and the two
            # columns that hold a call's lease, and the create above does nothing to a table
            # already there. The missing columns are added here to a table whose columns are
            # EXACTLY one of those two shapes; any other set is left to the column guard
            # below, which refuses it by name as before. The
            # key and its collation are checked by the same shape predicate under the
            # migration's write lock, before ALTER, so a foreign key is refused unchanged. The
            # columns are read once without a lock, so a construction over a table that
            # needs nothing takes no write lock, and read again under an IMMEDIATE
            # transaction before anything is added, so two constructions racing on one file
            # add them once: the second finds them there. One-way: an earlier version's
            # guard refuses the migrated table (undeclared columns), which keeps a process
            # that knows no lease off rows that carry one. Under the same translation as the
            # statements before it.
            # Only a table WITHOUT ROWS is migrated. A row an earlier version wrote has no MAC,
            # and signing it here would sign whatever the file held, so a writer who dropped
            # the column could have forged rows signed at the next construction. Migrated, such
            # a table would hold rows that this store refuses and that the version which wrote
            # them can no longer open, and nothing could bring them to an end. It is refused
            # before anything is added and stays as that version left it.
            def columns_an_earlier_version_lacks() -> frozenset[str]:
                present = {
                    row[1]
                    for row in connection.execute("PRAGMA table_xinfo(otcs_bridge_outbox)")
                }
                # Two explicit shapes, not a loop over a tuple of sets: the set-order audit of
                # this tree reads any loop whose items are sets as an order given to a set.
                if present == _OUTBOX_COLUMNS - _OUTBOX_MAC_COLUMNS:
                    return _OUTBOX_MAC_COLUMNS
                if present == _OUTBOX_COLUMNS - _OUTBOX_LEASE_COLUMNS - _OUTBOX_MAC_COLUMNS:
                    return _OUTBOX_LEASE_COLUMNS | _OUTBOX_MAC_COLUMNS
                return frozenset()

            with self._translate():
                if columns_an_earlier_version_lacks():
                    connection.execute("BEGIN IMMEDIATE")
                    lacking = columns_an_earlier_version_lacks()
                    if lacking:
                        detail = _outbox_schema_detail(connection, _OUTBOX_COLUMNS - lacking)
                        if detail:
                            raise OTCSBridgeError("OTCS_OUTBOX_COLUMNS", detail)
                        if connection.execute("SELECT 1 FROM otcs_bridge_outbox LIMIT 1").fetchone():
                            raise OTCSBridgeError(
                                "OTCS_OUTBOX_ROW_MAC", "the outbox holds rows an earlier version wrote")
                        for column in sorted(lacking):
                            connection.execute(
                                "ALTER TABLE otcs_bridge_outbox ADD COLUMN " + column + " TEXT"
                            )
                    connection.commit()
        # The subject here is the table of THIS name, not the file: a database already
        # holding other tables is adopted, and the create adds ours beside them. Measured -
        # a file carrying one unrelated table is accepted and comes back carrying two.
        # Nothing in this module claims the file exclusively, and refusing a shared one
        # would forbid co-locating this outbox with the engine's own state.
        # The create connection skips _connect's current-schema guard: the table may
        # not exist yet, or a legacy table may still need migration. Its migration branch
        # validates the legacy schema before ALTER. This final checked open requires the
        # current schema, including the lease columns; CREATE TABLE IF NOT EXISTS alone
        # does not validate a foreign table already present.
        with self._lock:
            self._connect().close()

    def _connect(self, *, require_table: bool = True) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=30)
        connection.row_factory = sqlite3.Row
        # The FIRST statement that touches the file, guarded. It is not the only guarded
        # one, and it does not cover what runs after it on this connection: the create the
        # constructor performs has a guard of its own. Both halves are measured. Without
        # this prologue the bridge escapes with sqlite3.DatabaseError on a path that is not
        # a database, while the state store, whose own prologue is guarded, refuses by
        # name. And with the prologue but without a guard on the create, a file whose
        # hundred-byte header is valid and whose schema page is overwritten PASSES here and
        # raises `database disk image is malformed` out of the create.
        #
        # What is guarded, said as a list rather than as "every statement", which would not
        # be true. The guards in this file, each named by what it wraps: this prologue,
        # inline, just below; the COLUMN read further down, which has its own try/except;
        # the create, in the constructor, through `refuse_stored_artefact` under its own
        # `_translate`; the COMMIT that finishes it, under a `_translate` of its own; the
        # LEASE MIGRATION after it, its read and its writes under one more `_translate`; and
        # `_rows`, one guard around every statement a public call runs against ROWS. A guard
        # wraps one statement or many - the create is one, `_rows` is all of a call's - and
        # the list counts guards, not statements. It is named rather than counted: a figure
        # beside the list does not move when guards split or merge. The list is of the FILE, not
        # of one connection: each connection passes the guards on its own path, and the
        # constructor's initial _connect(require_table=False) skips this method's
        # column check. During legacy migration that same connection runs the shared
        # schema check before ALTER; the constructor's final checked open requires the
        # current schema, including the lease columns.
        #
        # What each one consults, said per failure, because "every guard asks the
        # classifier" is true of one failure only. For a driver error that
        # is NOT a constraint failure, every one of them consults `refuse_unreadable_database`,
        # the one home for that classification. A constraint failure is the one thing that
        # function answers None for, on purpose, and `_translate` answers it itself, by the
        # exception's class rather than by the code, as a column refusal: on this module's
        # own writes a constraint can only be one the stored table carries. So the guards
        # that go through `_translate` - the create, the lease migration, and
        # `_rows` - answer both, and the inline handlers - the prologue and the column
        # read - answer only the first, because the statements they run read and never
        # write. The create runs
        # through `_translate` because the classifier answers None for a constraint, and
        # asking is not being answered.
        # The row guard stands because of a measurement: a corrupt DATA page under an
        # intact schema page passes both reads here, and without the guard a raw driver
        # error leaves a public read.
        try:
            # `schema_version` reads the database header; a connection-level setting such
            # as `busy_timeout` does not touch the file at all and would guard nothing.
            connection.execute("PRAGMA schema_version")
        except sqlite3.DatabaseError as exc:
            unreadable = refuse_unreadable_database(exc)
            connection.close()
            if unreadable is None:
                raise
            raise OTCSBridgeError("OTCS_OUTBOX_COLUMNS", unreadable) from exc
        # Same reason as the engine's state store, which is where the factory lives: a
        # TEXT column that is not valid UTF-8 fails inside the driver at the fetch, before
        # the decoder can refuse it, and no bridge code names that. Decoded this way the
        # value reaches `_decoded`, which refuses it as an unreadable row.
        connection.text_factory = _decode_stored_text
        if require_table:
            try:
                detail = _outbox_schema_detail(connection, _OUTBOX_COLUMNS)
            except sqlite3.DatabaseError as exc:
                unreadable = refuse_unreadable_database(exc)
                connection.close()
                if unreadable is None:
                    raise
                raise OTCSBridgeError("OTCS_OUTBOX_COLUMNS", unreadable) from exc
            if detail:
                connection.close()
                raise OTCSBridgeError("OTCS_OUTBOX_COLUMNS", detail)
        return connection

    @contextmanager
    def _rows(self):
        """Open the outbox for statements that read and write rows, refusing by name.

        The prologue and the create are guarded where they stand; these are the rest, the
        layer where a stored artefact would otherwise leave raw. Measured: a corrupt data
        page under an intact schema page passes the header read and the column read, and
        an unguarded SELECT then raises `database disk image is malformed` out of `get`.

        A constraint failure is answered separately and deliberately. This module's writes
        satisfy this module's declaration by construction - `transition` refuses a state
        outside `_OUTBOX_STATES` before it writes, and `prepare` inserts under
        BEGIN IMMEDIATE after finding no row - so a constraint that fires is one the stored
        table carries and this store did not declare. Measured: a table with our column
        names and `receipt_json TEXT NOT NULL` is accepted by the name guard, because that
        guard compares names by design, and the first INSERT then left a raw IntegrityError.
        """
        with self._lock, closing(self._connect()) as connection:
            with self._translate():
                yield connection

    @contextmanager
    def _translate(self):
        """The translation alone, without opening anything.

        Split out so the CONSTRUCTOR can use it: its commit runs on a connection this class
        already holds, and it was the one statement on a stored file left outside. Splitting
        rather than repeating keeps one body for the decision - a second copy of these two
        branches is how the two halves of a question drift apart.
        """
        try:
            yield
        except sqlite3.IntegrityError as exc:
            raise OTCSBridgeError(
                "OTCS_OUTBOX_COLUMNS",
                "constraint not declared by this store",
            ) from exc
        except sqlite3.DatabaseError as exc:
            unreadable = refuse_unreadable_database(exc)
            if unreadable is None:
                raise
            raise OTCSBridgeError("OTCS_OUTBOX_COLUMNS", unreadable) from exc

    def _authentic(self, row: Mapping[str, Any]) -> None:
        """Refuse a stored row whose MAC is absent or is not the MAC of its columns.

        Asked after `_decoded`, so a column of the wrong shape is still refused by its own
        name and the MAC is computed only over values that decoded. A row without a MAC is
        refused as such; the constructor opens no table with rows of an earlier version.

        The MAC says that a holder of the key wrote the row. It does not say the row is the
        latest the store wrote, since a file restored to an earlier row of its own carries a valid
        MAC. The bridge's binding to the engine's permit answers for the state of such a row
        (a consumed permit sends it to reconciliation), and a lease restored to an expired one
        lets a recovery re-drive a call, which the port's idempotent replay must absorb, as it
        must for a lease that expired honestly.
        """
        stored = row["row_mac"]
        if stored is None:
            raise OTCSBridgeError("OTCS_OUTBOX_ROW_MAC", "row written without a MAC")
        if not _ROW_MAC_RE.fullmatch(stored) or not hmac.compare_digest(
            stored, _row_mac(self._row_key, row)
        ):
            raise OTCSBridgeError("OTCS_OUTBOX_ROW_MAC", "MAC does not match the row")

    @staticmethod
    def _decoded(row: sqlite3.Row | None) -> dict[str, Any] | None:
        def _refuse_unwritable(value: Any, field: str) -> None:
            """Refuse what in `value` cannot be written back, naming its column.

            Three things: a string that will not encode, a number the canonical form
            refuses, a value nested past the engine's limit. One home, because the question
            is asked twice - of the stored text and of what the parse produced - and the two
            must not drift. Keys as well as values: a surrogate in a key is written back
            with the rest of the object.

            The first of its two call sites hands it only the raw columns that are STRINGS.
            Raw values are flat - the driver returns scalars - but they need not be strings:
            the column guard compares NAMES, so a stored table declaring those names with
            other types, or with none, passes it. Measured under this connection's own text
            factory, with TEXT as the control: a declared type's affinity converts on the
            way in - TEXT turns a stored number into a str, INTEGER and REAL turn numeric
            text into numbers and leave other text a str - and BLOB, or no declared type,
            converts nothing, so a value comes back as what was stored: a str, an int, a
            float or bytes; the bridge's own typeless sweep table shows it, since its stored
            strings come back as strings. The non-strings are not this walk's to judge, and
            they are not handed to it: its float branch, which exists for what the parse
            produces, would refuse a non-finite REAL in a plain column as
            OTCS_OUTBOX_ROW_JSON, while a finite one in the same column meets the shape
            check as OTCS_OUTBOX_ROW_TEXT - two codes for one fact. They are refused
            further on: in a JSON column as OTCS_OUTBOX_ROW_JSON
            before the parse; in `state` as OTCS_OUTBOX_STATE by the state check, which runs
            first and which the shape check then skips; in every other plain column as
            OTCS_OUTBOX_ROW_TEXT by the shape check. Named here because what this walk
            leaves alone is refused elsewhere, and a sentence calling that self-evident
            would survive those checks' removal.

            Walked with an explicit stack rather than by recursion, and the reason belongs
            to the SECOND call site, which walks what the parse produced. That one runs
            OUTSIDE the `except` that turns a
            RecursionError from the parse into a refusal, and on 3.12 the parser's C limit
            (1500) is above the interpreter's Python limit (1000): a stored array nested
            between the two parses and would then exhaust the stack HERE, leaving as a bare
            RecursionError under no code of ours. An explicit stack removes the failure
            rather than catching it.

            The stack alone is NOT enough. A value deep enough to exhaust `copy.deepcopy`
            in the public read - roughly two frames per level against a 1000-frame limit -
            but shallow enough for the parser would still parse, walk and return, and die
            two calls later under no code of ours. So the walk also applies the engine's
            MAX_NESTING_DEPTH to the parsed structure: the same limit a submitted document
            meets, read from the same place, and applied at the same level, measured at the
            boundary. Seeding the top-level value at 1 would count one level more than the
            adapter's bracket scan and refuse a stored value of exactly MAX containers, as
            deep as a body the wire admits. Only with both does the answer stop depending
            on which of the interpreter's limits is smaller.
            """
            # Seeded at 0, so the bound here is the bound on the wire and not one level
            # stricter. Measured at the boundary with MAX_NESTING_DEPTH = 64: with the
            # top-level value seeded at 1, a value of exactly 64 containers - as deep as a
            # body the adapter's scan ADMITS - is REFUSED here, and a row holding one
            # cannot be read back through any public call and nothing repairs it. The
            # outbox rows are written by this bridge, not through the wire.
            # The adapter counts opening brackets from zero; counting values from one
            # visits a scalar inside N containers at N+1. At 63 and at 65 the two agree,
            # which is why only a case at exactly the limit shows it.
            pending = [(value, 0)]
            while pending:
                item, depth = pending.pop()
                # Depth is carried because this walk is the only place that visits every
                # node of the parsed value, and the engine's limit has to be applied to a
                # STORED structure as well as to a submitted one. Without it a value in
                # the band between the parser's own limit and the interpreter's recursion
                # limit parses here, passes every guard, and then dies in the
                # `copy.deepcopy` of the public read - a bare RecursionError under no code
                # of ours, which is the class this decoder exists to close, one layer
                # further out. Measured: at 400 levels the value parses and copies; at
                # 600 it parses and the copy raises.
                if isinstance(item, (Mapping, list, tuple)) and depth >= MAX_NESTING_DEPTH:
                    # Counted on ENTERING a container, because that is what the wire
                    # counts: its scan counts opening brackets, so its depth is the number
                    # of containers. Counting visited NODES agrees only for values whose
                    # deepest node is a scalar - a container's own depth is one less than
                    # its members', so a value ending in an EMPTY container has no node at
                    # the depth its bracket count implies: at one past the limit with a
                    # scalar inside both refuse, while with the innermost container empty
                    # the wire refuses and a node count admits. The two agree on every shape
                    # measured - 63, 64 and 65 containers with a scalar at the bottom, 64 and
                    # 65 with an empty container at the bottom - and the stored-document case
                    # holds both to those shapes, 63 with an empty bottom added.
                    raise OTCSBridgeError(
                        "OTCS_OUTBOX_ROW_JSON",
                        "%s: nested past %d" % (field, MAX_NESTING_DEPTH))
                if isinstance(item, str):
                    # The same predicate admission asks, and for the same reason: this
                    # decides whether the value can be written back, and admission decides
                    # whether it should ever have been written at all.
                    if not _storable_text(item):
                        raise OTCSBridgeError("OTCS_OUTBOX_ROW_TEXT", field)
                elif isinstance(item, float) and not math.isfinite(item):
                    # The same question as the line above, asked of a number. A float is
                    # not a string, so without this branch it would match nothing in this
                    # walk: `json.loads` admits the bare tokens NaN, Infinity and
                    # -Infinity, and this module's canonical dump passes allow_nan=False,
                    # so such a value would travel the whole recovery path and die at the
                    # LAST step - after the engine-side effect is committed, under no
                    # code of ours. Refused here, before the effect, which is the same
                    # reason the text check stands where it stands.
                    #
                    # The predicate is finiteness rather than a test for NaN, because the
                    # rule it must agree with is the dump's own: allow_nan=False refuses
                    # exactly the non-finite. Naming the three tokens would close three
                    # shapes and leave the class open.
                    #
                    # The code is the JSON one and not a new name: the family is already
                    # "the stored JSON carries what our canonical form cannot express",
                    # which is what that code says, and the detail carries the rest.
                    raise OTCSBridgeError(
                        "OTCS_OUTBOX_ROW_JSON",
                        "%s: not a finite number" % field)
                elif isinstance(item, Mapping):
                    for key, member in item.items():
                        pending.append((key, depth + 1))
                        pending.append((member, depth + 1))
                elif isinstance(item, (list, tuple)):
                    pending.extend((member, depth + 1) for member in item)

        if row is None:
            return None
        result = dict(row)
        # A stored TEXT column that is not valid UTF-8 arrives here as lone surrogates,
        # because the connection decodes with surrogateescape rather than letting the
        # driver fail at the fetch. Such a value survives json.dumps and dies at the first
        # encode, under no code of ours. Traced, not inferred: the sweep's recovery case
        # went recover -> _advance -> transition -> connection.execute, and raised
        # UnicodeEncodeError where the driver encodes the parameter on the way BACK into
        # the database - a value read two calls earlier killing a write.
        # It is refused here, where the column has a name to put in the detail. The test is
        # the round trip rather than `isascii` because its subject is the write-back - it
        # refuses exactly what cannot be stored again. Measured, and no live difference:
        # every value this module writes into `last_error` is a refusal code or an
        # exception's type name, both ASCII, and swapping the round trip for an ASCII test
        # leaves the whole bridge suite green. The round trip is the one that stays right
        # if a future writer stores text. Strings only: see the walk's docstring for why a
        # raw number or BLOB is left to the checks that name its column's shape.
        for field, value in result.items():
            if type(value) is str:
                _refuse_unwritable(value, field)
        # Which JSON columns were NULL in the store, kept because the parse erases it: the
        # text `null` parses to None as well, and the shape check below saw one value for
        # two different stored things and named both "null". Consulted where a null is
        # refused, which is `request_json` alone. In the three nullable columns both read as
        # absence, deliberately: this module writes NULL there for "none", so a stored
        # `null` is foreign text that means the same thing, and nothing downstream could
        # tell the two apart if it were kept.
        sql_null = set()
        for field in (
            "request_json",
            "receipt_json",
            "execution_request_json",
            "local_receipt_json",
        ):
            raw = result.pop(field)
            if raw is None:
                sql_null.add(field)
            # Text first, and refused as text: `json.loads` accepts BYTES, so a BLOB of
            # valid JSON in a column the schema declares TEXT would parse and come back as
            # the record - measured on a typeless table, the row's own document stored as a
            # BLOB, with invalid bytes and an integer as controls, which the parse does
            # refuse. The driver hands a TEXT column back as an exact `str`.
            if raw is not None and type(raw) is not str:
                raise OTCSBridgeError("OTCS_OUTBOX_ROW_JSON", "%s: not text" % field)
            # The outbox is plain SQLite, its row MAC is asked only after this
            # decode, and a deployment may hand the bridge a table this module
            # did not create. A stored
            # column that does not parse - invalid text, an integer literal
            # past the digit limit, an array nested past the interpreter's
            # recursion limit - is refused with its own code, so json.loads
            # does not carry it past the bridge vocabulary. RecursionError is
            # not a ValueError, and no nesting scan runs here as it does before
            # the wire adapter's parse. A value that is not text never gets
            # here - it is refused just above - so the parse is handed a str or
            # None, and a TypeError, which the parse raises on a number (bytes
            # it does parse), is not one of its answers.
            try:
                result[field.removesuffix("_json")] = (
                    json.loads(raw) if raw is not None else None
                )
            except (ValueError, RecursionError) as exc:
                raise OTCSBridgeError("OTCS_OUTBOX_ROW_JSON", field) from exc
            # And whether what parsed is a DOCUMENT. Every value this module writes into
            # these four columns is an object; the parse admits any JSON value, so a stored
            # `[]` would come back as the record's `request` and `7` as `request=7` -
            # measured, with an object as the control - and `outbox_record` would hand both
            # to a caller that has no such shape to read. Asked before the walk below,
            # because whether this is a document at all comes before what its values are
            # made of.
            parsed = result[field.removesuffix("_json")]
            if parsed is not None and type(parsed) is not dict:
                raise OTCSBridgeError(
                    "OTCS_OUTBOX_ROW_JSON", "%s: not an object" % field)
            # And again over what the parse produced. The loop above proves only that the
            # STORED text encodes: a JSON column whose text is pure ASCII can carry the
            # escape `\udXXX`, which parses into a lone surrogate, and that value is then
            # written back verbatim - the receipt is, having no shape check on the recovery
            # path - so the same driver encode dies, after the engine-side effect and under
            # no code. The first loop cannot see it, because the bytes it examines are
            # innocent.
            _refuse_unwritable(result[field.removesuffix("_json")], field)
        # The stored value is the detail only when it is text: `detail` is a string by its
        # declaration, and a BLOB here - which the shape check below never sees, because
        # it skips the column this line answers - handed the refusal raw bytes. Anything
        # else is said the way the shape check says it for every other column: NULL as
        # null, and every other value that is not text - bytes or a number - as not text.
        state = result["state"]
        if state not in _OUTBOX_STATES:
            detail = (state if type(state) is str
                      else "state: null" if state is None else "state: not text")
            raise OTCSBridgeError("OTCS_OUTBOX_STATE", detail)
        # And the SHAPE the schema declares, which the storability walk does not ask: it
        # tests strings and passes every non-string through. Measured on a stored table
        # with the module's names and no types, the unmodified row as control: a BLOB or an
        # integer in `last_error`, `operation_hash`, `permit_hash`, `rejection_code` or
        # `updated_at` would come back from `outbox_record` as `bytes` or `int` - a record no
        # declared reading describes, the same reason the undeclared column is refused. A
        # sweep that counts only exceptions leaving the vocabulary passes it, because an
        # answer of the wrong shape counts as an answer. Every plain column is text, or NULL
        # where the schema allows it. The JSON columns are asked only whether NULL is
        # allowed, under their own code - a non-text value there is refused before the
        # parse - and of the four only `request_json` is declared NOT NULL, so it is the one
        # this can refuse.
        # Asked AFTER the state check, and the order is a decision: a row with an unknown
        # state is answered by the more specific code, which two cases pin, and the
        # question here still reaches every row whose state is one of the nine.
        for field, value in result.items():
            stored = field + "_json" if field + "_json" in _OUTBOX_COLUMNS else field
            if value is None:
                if stored in _OUTBOX_NULLABLE:
                    continue
                # Two literal raises and not one with a chosen code: the vocabulary is
                # read statically, and a raise whose code is an expression is one no
                # scanner of this tree can classify.
                if stored.endswith("_json"):
                    raise OTCSBridgeError(
                        "OTCS_OUTBOX_ROW_JSON",
                        "%s: %s" % (stored, "null" if stored in sql_null else "JSON null"))
                raise OTCSBridgeError("OTCS_OUTBOX_ROW_TEXT", "%s: null" % stored)
            if not stored.endswith("_json") and not isinstance(value, str):
                raise OTCSBridgeError("OTCS_OUTBOX_ROW_TEXT", "%s: not text" % stored)
        # And the call lease, read as the pair it is, after the check above has said each
        # of its columns is text or NULL. This module writes both or neither, and both only
        # by a move into CALLING: every move out of CALLING clears them, so a lease on a row
        # in any other state is one this module did not write. Read with `get` because a
        # caller may hand this decoder a mapping that predates the two columns.
        lease = _stored_lease(result.get("lease_owner"), result.get("lease_until"))
        if lease is not None and state != "CALLING":
            raise OTCSBridgeError("OTCS_OUTBOX_ROW_TEXT", "lease: on a row that is not CALLING")
        # The MAC was held to the shape of a text column above and is asked by `_authentic`;
        # it is not part of the record a caller reads.
        result.pop("row_mac", None)
        return result

    def get(self, project_id: str, idempotency_key: str) -> dict[str, Any] | None:
        # Every key predicate explicitly selects binary equality. An adopted table may
        # give its columns NOCASE while its primary key correctly uses BINARY.
        with self._rows() as connection:
            row = connection.execute(
                "SELECT " + _OUTBOX_PROJECTION + " FROM otcs_bridge_outbox "
                "WHERE project_id COLLATE BINARY = ? AND idempotency_key COLLATE BINARY = ?",
                (project_id, idempotency_key),
            ).fetchone()
        decoded = self._decoded(row)
        if row is not None:
            self._authentic(row)
        return decoded

    def prepare(
        self,
        operation: OTCSAppendOperation,
        operation_hash: str,
        permit_hash: str,
        request: Mapping[str, Any],
    ) -> dict[str, Any]:
        request_text = _canonical_text(request)
        with self._rows() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT " + _OUTBOX_PROJECTION + " FROM otcs_bridge_outbox "
                "WHERE project_id COLLATE BINARY = ? AND idempotency_key COLLATE BINARY = ?",
                (operation.project_id, operation.idempotency_key),
            ).fetchone()
            if row is None:
                stored = {
                    "project_id": operation.project_id,
                    "idempotency_key": operation.idempotency_key,
                    "operation_hash": operation_hash,
                    "permit_hash": permit_hash,
                    "request_json": request_text,
                    "state": "PREPARED",
                    "receipt_json": None,
                    "execution_request_json": None,
                    "local_receipt_json": None,
                    "rejection_code": None,
                    "last_error": None,
                    "updated_at": _utc_now(),
                    "lease_owner": None,
                    "lease_until": None,
                }
                stored["row_mac"] = _row_mac(self._row_key, stored)
                columns = sorted(stored)
                connection.execute(
                    "INSERT INTO otcs_bridge_outbox (" + ", ".join(columns) + ") VALUES ("
                    + ", ".join("?" for _ in columns) + ")",
                    [stored[column] for column in columns],
                )
            else:
                existing = self._decoded(row)
                self._authentic(row)
                if (
                    existing["operation_hash"] != operation_hash
                    or existing["permit_hash"] != permit_hash
                    or _canonical_text(existing["request"]) != request_text
                ):
                    raise OTCSBridgeError("OTCS_IDEMPOTENCY_CONFLICT")
            connection.commit()
        record = self.get(operation.project_id, operation.idempotency_key)
        if record is None:
            raise OTCSBridgeError("OTCS_OUTBOX_MISSING")
        return record

    def transition(
        self,
        project_id: str,
        idempotency_key: str,
        expected_states: set[str],
        new_state: str,
        *,
        receipt: Mapping[str, Any] | None = None,
        execution_request: Mapping[str, Any] | None = None,
        local_receipt: Mapping[str, Any] | None = None,
        rejection_code: str | None = None,
        last_error: str | None = None,
        lease: tuple[str, Callable[[], str]] | None = None,
        holder: str | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Move one row from one of `expected_states` to `new_state`, under its call lease.

        The lease is asked in the same IMMEDIATE transaction as the state: the write lock is
        taken before the row is read, so no other writer can move the row between the
        questions and the write.

        * `holder` is the owner token of the caller that made the call. Its move is made
          only while the row still carries that token. Once the lease has been taken over -
          or the row has left CALLING under another worker - the move is refused as
          OTCS_LEASE_LOST, before the state is compared, and nothing is written.
        * A caller without a token that finds the row CALLING moves it only if the row's
          lease has expired at `now`, the engine's clock. A live lease, or no `now` to judge
          it by, is OTCS_CALL_IN_FLIGHT. A row with no lease counts as expired: see
          `_live_lease_expiry`.
        * `lease`, an owner token and a function that gives the expiry in `utc_text` form, is
          written only by a move INTO CALLING. The function is called with the write lock held, so
          the wait for that lock takes nothing from the lease. A move without one clears both columns, so AMBIGUOUS and
          every later state carry no lease. (A move into CALLING without one leaves a row
          that counts as expired; the bridge never makes it, and the suite does, to build
          that row.)
        """
        if new_state not in _OUTBOX_STATES or not expected_states <= _OUTBOX_STATES:
            raise OTCSBridgeError("OTCS_OUTBOX_TRANSITION")
        if lease is not None and new_state != "CALLING":
            raise OTCSBridgeError("OTCS_OUTBOX_TRANSITION", "a lease outside CALLING")
        with self._rows() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT " + _OUTBOX_PROJECTION + " FROM otcs_bridge_outbox "
                "WHERE project_id COLLATE BINARY = ? AND idempotency_key COLLATE BINARY = ?",
                (project_id, idempotency_key),
            ).fetchone()
            if row is None:
                raise OTCSBridgeError("OTCS_OUTBOX_MISSING")
            # The whole row is decoded and authenticated before any of it is believed, since a
            # state or a lease the MAC does not vouch for is one a writer of the file chose.
            self._decoded(row)
            self._authentic(row)
            # The holder first: a caller whose lease is gone is told THAT, whatever state
            # the row has since reached, rather than a conflict that reads as its own error.
            if holder is not None and row["lease_owner"] != holder:
                raise OTCSBridgeError("OTCS_LEASE_LOST", f"actual={row['state']}")
            if row["state"] not in expected_states:
                raise OTCSBridgeError(
                    "OTCS_OUTBOX_CONFLICT",
                    f"expected={sorted(expected_states)} actual={row['state']}",
                )
            if holder is None:
                # A row in another state carries no lease, which `_decoded` has asked.
                expiry = _live_lease_expiry(row["lease_owner"], row["lease_until"], now)
                if expiry is not None:
                    raise OTCSBridgeError(
                        "OTCS_CALL_IN_FLIGHT", "lease until " + utc_text(expiry))
            lease_owner, lease_until = (lease[0], lease[1]()) if lease is not None else (None, None)
            stored = dict(row)
            stored.update({
                "state": new_state,
                "receipt_json": _canonical_text(receipt) if receipt is not None else None,
                "execution_request_json": _canonical_text(execution_request)
                if execution_request is not None
                else None,
                "local_receipt_json": _canonical_text(local_receipt)
                if local_receipt is not None
                else None,
                "rejection_code": rejection_code,
                "last_error": last_error,
                "updated_at": _utc_now(),
                "lease_owner": lease_owner,
                "lease_until": lease_until,
            })
            stored["row_mac"] = _row_mac(self._row_key, stored)
            connection.execute(
                "UPDATE otcs_bridge_outbox SET state = ?, receipt_json = ?, "
                "execution_request_json = ?, local_receipt_json = ?, "
                "rejection_code = ?, last_error = ?, updated_at = ?, "
                "lease_owner = ?, lease_until = ?, row_mac = ? "
                "WHERE project_id COLLATE BINARY = ? AND idempotency_key COLLATE BINARY = ?",
                (
                    stored["state"],
                    stored["receipt_json"],
                    stored["execution_request_json"],
                    stored["local_receipt_json"],
                    stored["rejection_code"],
                    stored["last_error"],
                    stored["updated_at"],
                    stored["lease_owner"],
                    stored["lease_until"],
                    stored["row_mac"],
                    project_id,
                    idempotency_key,
                ),
            )
            connection.commit()
        record = self.get(project_id, idempotency_key)
        if record is None:
            raise OTCSBridgeError("OTCS_OUTBOX_MISSING")
        return record


class OTCSBridge:
    """Coordinate NC2.5 admission, one OTCS append, and local finalization.

    Each downstream call holds its outbox row under a lease of ``call_lease_seconds``,
    which must exceed the check of the permit before the call and the port's own call
    timeout together; see ``__init__`` and ``recover``.
    """

    def __init__(
        self,
        engine: UniversalConnectionLedger,
        client: OTCSClient,
        outbox_path: str | Path,
        *,
        call_lease_seconds: int = DEFAULT_CALL_LEASE_SECONDS,
        _fault_hook: Callable[[str], None] | None = None,
    ) -> None:
        """Attach the bridge to a durable engine and a project-idempotent client.

        Both arguments are refused rather than coerced: an engine constructed
        without ``state_path`` cannot survive the crash seam this bridge exists
        to close, and a client without ``append_event`` is not the port.

        ``call_lease_seconds`` - an integer from 1 to 900, default 120, refused
        otherwise as OTCS_CALL_LEASE_SECONDS - is how long a downstream call holds
        its row. The move into CALLING records a lease that expires that many
        seconds later by the engine's clock, and until then ``recover()`` refuses
        the row as OTCS_CALL_IN_FLIGHT. Two consequences follow, both the
        deployment's to weigh. The lease must EXCEED the check of the permit and the
        port's call timeout together. A worker whose check outlasts its lease sends
        nothing, and a call still running when its lease expires can be taken over
        and re-driven by a recovery, which is a second downstream call, and only the port's
        idempotent replay keeps it from being a second effect. And after a crash a
        row stays CALLING, refused to every recovery, until its lease expires; a
        lease longer than the permit's remaining lifetime therefore expires into a
        dead permit, and the row goes to RECONCILIATION_REQUIRED instead of being
        resumed. No lease outlives the permit by more than ``call_lease_seconds``.

        ``_fault_hook`` is NOT part of the offered surface.  It is the seam the
        outbox regression tests use to stop the process at a named point and
        prove that recovery re-drives the row without a second downstream
        effect.  The leading underscore is the whole contract: production code
        passes nothing here.
        """
        if getattr(engine, "_state_store", None) is None:
            raise OTCSBridgeError(
                "OTCS_DURABLE_ENGINE_REQUIRED",
                "construct the ledger with state_path before attaching the bridge",
            )
        append = getattr(client, "append_event", None)
        if not callable(append):
            raise OTCSBridgeError("OTCS_CLIENT_INVALID")
        # Before the outbox is opened, so a refused argument touches no file.
        lease_seconds = _integer(call_lease_seconds, "OTCS_CALL_LEASE_SECONDS", 1)
        if lease_seconds > MAX_CALL_LEASE_SECONDS:
            raise OTCSBridgeError(
                "OTCS_CALL_LEASE_SECONDS", "above %d" % MAX_CALL_LEASE_SECONDS)
        self._engine = engine
        self._client = client
        self._call_lease_seconds = lease_seconds
        self._outbox = SQLiteOTCSOutbox(
            outbox_path, row_key=engine._derived_key("otcs-outbox-row"))
        self._fault_hook = _fault_hook

    def execute(
        self,
        operation: Mapping[str, Any],
        intent: Mapping[str, Any],
        evidence_bundle: Mapping[str, Any],
    ) -> dict[str, Any]:
        # Copied once, here, and only the copies are used below: the validators, the
        # replay identity and the engine all read the same plain data. Validating a copy
        # and then handing on the original would let the two answer differently - a dict
        # subclass iterates by its own code when `dict()` copies it. See `_plain_copy`.
        operation = _plain_copy(operation, "OTCS_OPERATION_FIELDS")
        intent = _plain_copy(intent, "OTCS_INTENT_BINDING")
        evidence_bundle = _plain_copy(evidence_bundle, "OTCS_EVIDENCE_BINDING")
        candidate = OTCSAppendOperation.from_mapping(operation)
        self._validate_intent_binding(candidate, intent)
        self._validate_evidence_binding(candidate, evidence_bundle)
        operation_hash = self._submission_hash(candidate, intent, evidence_bundle)
        admission_evidence = self._admission_evidence(candidate, evidence_bundle)
        answer = self._stored_answer(candidate, operation_hash)
        if answer is not None:
            return answer

        # This is the only admissibility decision.  OTCS has supplied facts;
        # NC2.5 now applies the active profile/declaration and issues (or does
        # not issue) the permit before any downstream call can occur.
        try:
            operator_result = self._engine.evaluate_intent(
                intent,
                admission_evidence,
                actor_scope=ROLE_OPERATOR,
            )
        except IntegrityViolation:
            raise
        except ContractViolation:
            # Another worker may have admitted this submission since the look above, and sent it. Its row
            # says what became of the append, which the refusal does not. A denial below asks it too.
            answer = self._stored_answer(candidate, operation_hash)
            if answer is None:
                raise
            return answer
        if operator_result["disposition"] != "ALLOW":
            return self._stored_answer(candidate, operation_hash) or {
                "status": "NOT_ADMISSIBLE",
                "operator_result": copy.deepcopy(operator_result),
                "otcs_receipt": None,
                "ledger_receipt": None,
            }

        permit_hash = operator_result["permit_hash"]
        request = {
            "message_type": "otcs_append_request",
            "bridge_version": OTCS_BRIDGE_VERSION,
            "operation": candidate.to_mapping(),
            # Local recovery witness; removed from the downstream wire copy.
            "admission": {
                "intent": copy.deepcopy(intent),
                "evidence_bundle": copy.deepcopy(evidence_bundle),
            },
            "nc25_permit": {
                "permit_hash": permit_hash,
                "profile_hash": self._engine.profile_hash,
                "declaration_hash": self._engine.declaration_hash,
                "intent_id": intent["intent_id"],
                "connector_id": intent["connector_id"],
                # Only the compact declared-hash binding crosses the boundary;
                # the full NC2.5 profile and declaration remain local.
                "binding": copy.deepcopy(dict(intent["binding"])),
            },
        }
        row = self._outbox.prepare(
            candidate,
            operation_hash,
            permit_hash,
            request,
        )
        self._fault("after_prepare")
        result = self._advance(row, recovery=False)
        result["operator_result"] = copy.deepcopy(operator_result)
        return result

    def _stored_answer(
        self, candidate: OTCSAppendOperation, operation_hash: str
    ) -> dict[str, Any] | None:
        """What the row of a submission answers, or None while no worker has written one.

        The row of another submission under the same key refuses this one.
        """
        row = self._outbox.get(candidate.project_id, candidate.idempotency_key)
        if row is None:
            return None
        if row["operation_hash"] != operation_hash:
            raise OTCSBridgeError("OTCS_IDEMPOTENCY_CONFLICT")
        return self._advance(row, recovery=False)

    def recover(self, project_id: str, idempotency_key: str) -> dict[str, Any]:
        """Resume an exact stored operation.

        CALLING and AMBIGUOUS both leave transmission uncertain. Either may
        replay the exact request by key only while its permit remains live.
        A dead permit refuses with OTCS_PERMIT_NOT_LIVE_ON_RECOVERY and leaves
        RECONCILIATION_REQUIRED, because absence of a downstream effect cannot
        be established from either state.

        For the same reason, a definitive rejection of the replayed request
        (``OTCSAppendRejected``) is not taken as "no effect": the first call
        may have committed with its response lost, and a port that compares the
        expected head before it looks the key up refuses the retry of its own
        append. The row becomes RECONCILIATION_REQUIRED, the downstream's code
        is kept as its rejection code, no execution is recorded in the engine,
        and the call raises OTCSReconciliationRequired with
        OTCS_REJECTED_AFTER_PRIOR_CALL.

        A row is CALLING for the whole time a call waits on OTCS, and the call
        holds it under a lease (the constructor's ``call_lease_seconds``). While
        the lease is live this method refuses the row with OTCS_CALL_IN_FLIGHT,
        before any other step: no downstream call, no permit check, nothing
        written - the caller holding the lease settles the row itself. A row whose
        lease has expired is taken for a worker that crashed mid-call: recovery
        takes a lease of its own, in the transaction that finds the old one
        expired, and goes on as for AMBIGUOUS, the permit check above included. A
        CALLING row with no lease, written by an earlier version, counts as
        expired. So after a crash a row stays CALLING until its lease expires, and
        the lease must exceed the check of the permit and the port's call timeout
        together. A worker whose check outlasts its lease sends nothing. A call still
        running when its lease expires is re-driven by the recovery that takes it over - a
        second downstream call, which only the port's idempotent replay keeps from
        being a second effect - and the worker that lost the lease then moves
        nothing, records nothing in the engine, and raises OTCS_LEASE_LOST.

        A stored downstream receipt resumes local finalization without another
        OTCS call. The ledger still enforces the permit at finalization.
        """

        project_id = _identifier(project_id, "OTCS_OPERATION_PROJECT_ID")
        idempotency_key = _identifier(idempotency_key, "OTCS_OPERATION_IDEMPOTENCY_KEY")
        row = self._outbox.get(project_id, idempotency_key)
        if row is None:
            raise OTCSBridgeError("OTCS_OUTBOX_MISSING")
        return self._advance(row, recovery=True)

    def outbox_record(
        self, project_id: str, idempotency_key: str
    ) -> dict[str, Any] | None:
        """Return a defensive copy of one bridge recovery record.

        The same two identifiers are admitted the same way as at every other public door.
        They went straight to the store here while `recover`, one method above and taking
        exactly the same pair, refused a malformed one by name - so the shape a caller had
        to satisfy depended on which method it called. A door is not made safe by the
        door beside it.
        """

        project_id = _identifier(project_id, "OTCS_OPERATION_PROJECT_ID")
        idempotency_key = _identifier(idempotency_key, "OTCS_OPERATION_IDEMPOTENCY_KEY")
        record = self._outbox.get(project_id, idempotency_key)
        return copy.deepcopy(record)

    @staticmethod
    def _validate_intent_binding(
        operation: OTCSAppendOperation,
        intent: Mapping[str, Any],
    ) -> None:
        mapped = _mapping(intent, "OTCS_INTENT_BINDING")
        comparisons = {
            "action_id": OTCS_APPEND_ACTION_ID,
            "idempotency_key": operation.idempotency_key,
            "target_system_id": operation.target_system_id,
            # Upper case on both sides: the reference keeps the case it arrived in.
            "payload_hash": operation.payload.canonical_digest,
            "history_summary_hash": operation.expected_head.history_digest.canonical_digest,
            "state_anchor_hash": operation.expected_head.event_digest.canonical_digest,
        }
        # The real type and the base `upper`: the door leaves a value it does not recognise
        # for the checks that refuse it by name, and this one meets it first. A value whose
        # `__class__` says str passed `isinstance` here and had no `upper` - measured, it
        # left `execute` as a raw AttributeError. See the note above `_plain_text`.
        for field, expected in comparisons.items():
            actual = mapped.get(field)
            if field.endswith("_hash") and _is(actual, str):
                actual = str.upper(actual)
            if actual != expected:
                raise OTCSBridgeError("OTCS_INTENT_BINDING", field)
        scope = _mapping(mapped.get("scope"), "OTCS_INTENT_SCOPE")
        expected_scope = {
            "project_id": operation.project_id,
            "event_type": operation.event_type,
            "registry_mode": operation.registry_mode,
            "governing_object_kind": operation.governing_object.object_kind,
        }
        for field, expected in expected_scope.items():
            if scope.get(field) != expected:
                raise OTCSBridgeError("OTCS_INTENT_SCOPE", field)

    @staticmethod
    def _validate_evidence_binding(
        operation: OTCSAppendOperation,
        evidence_bundle: Mapping[str, Any],
    ) -> None:
        bundle = _mapping(evidence_bundle, "OTCS_EVIDENCE_BINDING")
        items = bundle.get("items")
        # Real types throughout, for the reason `_validate_intent_binding` gives.
        if not _is(items, list):
            raise OTCSBridgeError("OTCS_EVIDENCE_BINDING", "items")
        by_type: dict[str, Mapping[str, Any]] = {}
        for raw in items:
            item = _mapping(raw, "OTCS_EVIDENCE_BINDING")
            evidence_type = item.get("evidence_type")
            if not _is(evidence_type, str):
                raise OTCSBridgeError("OTCS_EVIDENCE_BINDING", "evidence_type")
            if evidence_type in by_type:
                raise OTCSBridgeError("OTCS_EVIDENCE_DUPLICATE", evidence_type)
            by_type[evidence_type] = item
        # Upper case on both sides, as in `_validate_intent_binding`.
        expected = {
            key: value.canonical_digest
            for key, value in operation.legal_evidence_mapping().items()
        }
        expected[OTCS_HEAD_EVIDENCE_TYPE] = (
            operation.expected_head.event_digest.canonical_digest
        )
        for evidence_type, digest in expected.items():
            item = by_type.get(evidence_type)
            if item is None:
                raise OTCSBridgeError("OTCS_EVIDENCE_BINDING", evidence_type)
            actual = item.get("sha256")
            if not _is(actual, str) or str.upper(actual) != digest:
                raise OTCSBridgeError("OTCS_EVIDENCE_BINDING", evidence_type)

    @staticmethod
    def _operation_from_row(row: Mapping[str, Any]) -> OTCSAppendOperation:
        request = _mapping(row.get("request"), "OTCS_OUTBOX_REQUEST")
        operation = request.get("operation")
        return OTCSAppendOperation.from_mapping(
            _mapping(operation, "OTCS_OUTBOX_REQUEST")
        )

    @staticmethod
    def _submission_hash(operation, intent, evidence_bundle) -> str:
        # The operation's digests are not among the engine's declared hash fields, so the
        # normaliser leaves them alone and the canonical mapping upper-cases them here.
        return sha256_hex(_normalize_declared_hash_case({
            "identity_profile": "NC25_OTCS_BRIDGE_SUBMISSION_V1",
            "operation": operation.to_mapping(canonical=True),
            "intent": dict(intent),
            "evidence_bundle": dict(evidence_bundle),
        }))

    @staticmethod
    def _admission_evidence(operation, evidence_bundle) -> dict[str, Any]:
        evidence = copy.deepcopy(dict(evidence_bundle))
        items = evidence.get("items")
        if not isinstance(items, list) or any(
            not isinstance(item, Mapping)
            or item.get("evidence_type") == OTCS_OPERATION_EVIDENCE_TYPE
            for item in items
        ):
            raise OTCSBridgeError("OTCS_EVIDENCE_BINDING", "reserved operation evidence")
        # This records which operation was submitted, not an OTCS rights grant.
        items.append({
            "evidence_type": OTCS_OPERATION_EVIDENCE_TYPE,
            "ref": "urn:nc25:otcs:submitted-operation:v1",
            "sha256": sha256_hex(operation.to_mapping(canonical=True)),
            "status": "VALID",
        })
        return evidence

    def _validate_row_admission(self, row: Mapping[str, Any]) -> OTCSAppendOperation:
        request = _mapping(row.get("request"), "OTCS_OUTBOX_REQUEST")
        # A legacy row cannot prove this binding. Never issue it a replacement permit.
        admission = _closed(
            request.get("admission"), {"intent", "evidence_bundle"},
            "OTCS_OUTBOX_ADMISSION",
        )
        intent = _mapping(admission["intent"], "OTCS_OUTBOX_ADMISSION")
        evidence = _mapping(admission["evidence_bundle"], "OTCS_OUTBOX_ADMISSION")
        operation = self._operation_from_row(row)
        if (row.get("project_id"), row.get("idempotency_key")) != (
            operation.project_id, operation.idempotency_key,
        ):
            raise OTCSBridgeError("OTCS_OUTBOX_ADMISSION", "row selectors")
        if row.get("operation_hash") != self._submission_hash(operation, intent, evidence):
            raise OTCSBridgeError("OTCS_OUTBOX_ADMISSION", "submission identity")
        submitted_hash = submitted_request_hash(intent, self._admission_evidence(operation, evidence))
        # The durable engine authenticates this submitted decision independently
        # of the outbox. Recomputing an outbox hash cannot create an admission.
        try:
            decision = self._engine.architect_decision(
                submitted_hash, actor_scope=ROLE_ARCHITECT,
            )
        except IntegrityViolation:
            raise
        except ContractViolation as exc:
            if exc.code != "DECISION_UNKNOWN":
                raise
            raise OTCSBridgeError("OTCS_OUTBOX_ADMISSION", "unknown submission") from exc
        nc25 = _mapping(request.get("nc25_permit"), "OTCS_OUTBOX_REQUEST")
        # `_sha256` keeps the stored case; the engine's permit hash is upper case.
        if (decision.get("disposition") != "ALLOW"
                or decision.get("request_hash") != submitted_hash
                or decision.get("permit_hash")
                != str.upper(_sha256(row.get("permit_hash"), "OTCS_OUTBOX_REQUEST"))
                or decision.get("intent_id") != intent.get("intent_id")
                or nc25.get("intent_id") != intent.get("intent_id")):
            raise OTCSBridgeError("OTCS_OUTBOX_ADMISSION", "decision binding")
        # Direct engine submissions also need the bridge's cross-object contract.
        self._validate_intent_binding(operation, intent)
        self._validate_evidence_binding(operation, evidence)
        return operation

    def _validate_row_engine_binding(self, row: Mapping[str, Any]) -> None:
        if "admission" not in _mapping(row.get("request"), "OTCS_OUTBOX_REQUEST"):
            raise OTCSBridgeError("OTCS_OUTBOX_ADMISSION", "legacy row has no admission")
        request = _closed(
            row.get("request"),
            {
                "message_type",
                "bridge_version",
                "operation",
                "nc25_permit",
                "admission",
            },
            "OTCS_OUTBOX_REQUEST",
        )
        if request["message_type"] != "otcs_append_request":
            raise OTCSBridgeError(
                "OTCS_OUTBOX_ENGINE_BINDING",
                "message_type",
            )
        if request["bridge_version"] != OTCS_BRIDGE_VERSION:
            raise OTCSBridgeError(
                "OTCS_OUTBOX_ENGINE_BINDING",
                "bridge_version",
            )
        nc25 = _closed(
            request.get("nc25_permit"),
            {
                "permit_hash",
                "profile_hash",
                "declaration_hash",
                "intent_id",
                "connector_id",
                "binding",
            },
            "OTCS_OUTBOX_REQUEST",
        )
        row_permit_hash = _sha256(
            row.get("permit_hash"),
            "OTCS_OUTBOX_PERMIT_HASH",
        )
        request_permit_hash = _sha256(
            nc25.get("permit_hash"),
            "OTCS_OUTBOX_PERMIT_HASH",
        )
        # Compared in upper case: `_sha256` answers with the characters as stored.
        if str.upper(row_permit_hash) != str.upper(request_permit_hash):
            raise OTCSBridgeError(
                "OTCS_OUTBOX_ENGINE_BINDING",
                "permit_hash",
            )
        expected_binding = {
            "profile_id": self._engine.profile["profile_id"],
            "profile_version": self._engine.profile["profile_version"],
            "profile_hash": self._engine.profile_hash,
            "declaration_id": self._engine.declaration["declaration_id"],
            "declaration_version": self._engine.declaration[
                "declaration_version"
            ],
            "declaration_hash": self._engine.declaration_hash,
        }
        binding = _closed(
            nc25.get("binding"),
            set(expected_binding),
            "OTCS_OUTBOX_REQUEST",
        )
        if _normalize_declared_hash_case(binding) != expected_binding:
            raise OTCSBridgeError(
                "OTCS_OUTBOX_ENGINE_BINDING",
                "binding",
            )
        comparisons = {
            "profile_hash": self._engine.profile_hash,
            "declaration_hash": self._engine.declaration_hash,
            "connector_id": self._engine.declaration["connector"][
                "connector_id"
            ],
        }
        for field, expected in comparisons.items():
            if nc25.get(field) != expected:
                raise OTCSBridgeError(
                    "OTCS_OUTBOX_ENGINE_BINDING",
                    field,
                )

    def _permit_not_live_reason(
        self,
        row: Mapping[str, Any],
        operation: OTCSAppendOperation,
    ) -> str | None:
        try:
            permit = self._engine.architect_permit(
                row["permit_hash"],
                actor_scope=ROLE_ARCHITECT,
            )
        except IntegrityViolation:
            # A broken seal, chain or persisted state is the engine reporting
            # that it cannot vouch for itself.  That is not "the permit is not
            # live": turning it into a reason string would terminate the row as
            # NOT_EXECUTED under a false rejection code, and nothing here
            # constrains rejection_code, so the falsehood would persist.
            raise
        except ContractViolation as exc:
            return exc.code
        permit_hash = _sha256(
            permit.get("permit_hash"),
            "OTCS_OUTBOX_PERMIT_HASH",
        )
        # Compared in upper case: `_sha256` answers with the characters as stored.
        if str.upper(permit_hash) != str.upper(_sha256(
            row.get("permit_hash"),
            "OTCS_OUTBOX_PERMIT_HASH",
        )):
            raise OTCSBridgeError(
                "OTCS_OUTBOX_PERMIT_BINDING",
                "permit_hash",
            )
        request = _mapping(row.get("request"), "OTCS_OUTBOX_REQUEST")
        nc25 = _mapping(request.get("nc25_permit"), "OTCS_OUTBOX_REQUEST")
        body = _mapping(permit.get("permit_body"), "OTCS_OUTBOX_PERMIT")
        comparisons = {
            "intent_id": nc25.get("intent_id"),
            "connector_id": nc25.get("connector_id"),
            "action_id": OTCS_APPEND_ACTION_ID,
            "target_system_id": operation.target_system_id,
            "state_anchor_hash": operation.expected_head.event_digest.canonical_digest,
            "binding": nc25.get("binding"),
        }
        for field, expected in comparisons.items():
            actual = body.get(field)
            if field == "binding":
                actual, expected = (
                    _normalize_declared_hash_case(_mapping(binding, "OTCS_OUTBOX_PERMIT"))
                    for binding in (actual, expected)
                )
            if actual != expected:
                raise OTCSBridgeError(
                    "OTCS_OUTBOX_PERMIT_BINDING",
                    field,
                )
        if permit.get("consumed") is True:
            return "PERMIT_ALREADY_CONSUMED"
        invalidated_reason = permit.get("invalidated_reason")
        if invalidated_reason is not None:
            return invalidated_reason
        if permit.get("reservation_active") is not True:
            return "RESERVATION_INACTIVE"
        if self._engine.status != "ACTIVE":
            return "DECLARATION_NOT_ACTIVE"
        now = _clock_reading(self._engine.clock)
        if _permit_time_refusal(body, now) == "EXECUTION_TIME_PRECEDES_PERMIT":
            # This clock reads more than five seconds before the permit was issued. It is wrong, and
            # by it no permit can be judged live or dead. Nothing is sent and the row stays as it
            # is, so a recovery goes on once the clock is right again.
            raise OTCSBridgeError("OTCS_CLOCK_BEFORE_PERMIT", "issued at " + body["issued_at"])
        # The declaration had begun when the permit was issued, so only its end is asked.
        if now >= parse_utc(self._engine.declaration["expires_at"]):
            return "DECLARATION_OUTSIDE_VALIDITY"
        if now >= parse_utc(body["expires_at"]):
            return "PERMIT_EXPIRED"
        # Last, so every reason above keeps its place: a permit the engine can no longer
        # verify (a signer key it does not hold, a failing signature) is refused HERE, before
        # the downstream call. `commit_execution` makes the same two checks, but only after
        # the append, so the effect had already happened when the refusal came.
        try:
            self._engine.architect_permit_verification(
                row["permit_hash"],
                actor_scope=ROLE_ARCHITECT,
            )
        except IntegrityViolation:
            # Same reasoning as above: the engine cannot vouch for the permit, which is
            # not the permit being dead. The row stays where it was; a repaired registry
            # lets it resume without touching OTCS twice.
            raise
        except ContractViolation as exc:
            return exc.code
        return None

    def _fault(self, point: str) -> None:
        if self._fault_hook is not None:
            self._fault_hook(point)

    def _advance(
        self,
        row: Mapping[str, Any],
        *,
        recovery: bool,
    ) -> dict[str, Any]:
        self._validate_row_engine_binding(row)
        operation = self._validate_row_admission(row)

        def transition(*args, **kwargs):
            # transition() re-reads SQLite. Admit that new snapshot before using it.
            changed = self._outbox.transition(*args, **kwargs)
            self._validate_row_engine_binding(changed)
            self._validate_row_admission(changed)
            return changed

        state = row["state"]
        if state in {"LOCAL_COMMITTED", "LOCAL_FAILED", "NOT_EXECUTED"}:
            return self._result(row)
        if state == "RECONCILIATION_REQUIRED":
            raise OTCSReconciliationRequired(
                "OTCS_RECONCILIATION_REQUIRED",
                row["last_error"],
            )

        project_id = operation.project_id
        idempotency_key = operation.idempotency_key

        def end_unsent(reason: str, expected: set[str], **holding: Any) -> dict[str, Any]:
            """End a row whose permit is dead, before this call has sent anything."""
            # A consumed permit means the engine recorded an execution under it. A PREPARED row
            # cannot prove this operation never reached OTCS (the outbox may have been restored
            # or recreated), so with such a permit it goes to reconciliation instead of a
            # NOT_EXECUTED terminal fact, as a row that was in a call before does with any.
            never_called = state == "PREPARED" and reason != "PERMIT_ALREADY_CONSUMED"
            ended = transition(
                project_id,
                idempotency_key,
                expected,
                "NOT_EXECUTED" if never_called else "RECONCILIATION_REQUIRED",
                rejection_code=reason,
                last_error=reason,
                **holding,
            )
            if never_called:
                return self._result(ended)
            # Named for the CLASS, not one member of it:
            # _permit_not_live_reason answers with any of eight reasons
            # (consumed, reservation inactive, declaration not active or
            # outside validity, expired, a stored invalidation reason, a
            # refusal code from the lookup itself, or one from the permit's
            # verification, such as PERMIT_KEY_REVOKED), and a name like
            # EXPIRED would cover one of the eight.
            raise OTCSReconciliationRequired("OTCS_PERMIT_NOT_LIVE_ON_RECOVERY", reason)

        if state == "PREPARED":
            reason = self._permit_not_live_reason(row, operation)
            if reason is not None:
                return end_unsent(reason, {"PREPARED"})
        if state in {"CALLING", "AMBIGUOUS"} and not recovery:
            raise OTCSBridgeError("OTCS_RECOVERY_REQUIRED", state)
        # The lease first, before the permit and before anything is written; only a row in
        # CALLING carries one. A live lease means a call is in flight under the worker holding
        # it, which settles the row itself; re-driving it would be a second downstream call, and
        # moving it - even to RECONCILIATION_REQUIRED for a dead permit - would discard the
        # answer that worker is waiting for. An expired lease, or none (see
        # `_live_lease_expiry`), no longer holds the row for its worker, which crashed or
        # runs past its lease, and the row is recovered as before. Asked again, with the
        # write lock held, by every transition below that moves the row.
        expiry = _live_lease_expiry(
            row.get("lease_owner"), row.get("lease_until"), _clock_reading(self._engine.clock)
        )
        if expiry is not None:
            raise OTCSBridgeError("OTCS_CALL_IN_FLIGHT", "lease until " + utc_text(expiry))
        if state in {"CALLING", "AMBIGUOUS"}:
            # NEITHER state proves the request left the machine, so neither may
            # be re-driven once the permit stops being live.
            #
            # AMBIGUOUS includes append failures other than OTCSAppendRejected.
            # A client raising ConnectionRefusedError before a single byte is
            # sent lands here with effects still zero. Re-driving it could
            # therefore produce a first downstream effect under a dead permit.
            #
            # Refusing costs nothing that was available anyway: a row whose
            # permit is dead cannot be finalized locally either way, so the
            # downstream call before that refusal buys a wasted replay at best
            # and an unauthorised effect at worst.
            #
            # The terminal state is RECONCILIATION_REQUIRED rather than
            # NOT_EXECUTED because "nothing happened" is a fact this bridge
            # cannot establish for either state; it can only assume it. The row
            # is handed to a human with the effect status honestly unknown.
            reason = self._permit_not_live_reason(row, operation)
            if reason is not None:
                # Without a token of its own: from CALLING this moves the row only while
                # the lease it found expired is still expired, not one taken since.
                return end_unsent(reason, {state}, now=_clock_reading(self._engine.clock))
        if state in {"PREPARED", "CALLING", "AMBIGUOUS"}:
            # Only from the state this call judged. Whether a rejection below answers a first call
            # or a retry is read from that state, and a row another worker has moved since is
            # refused as OTCS_OUTBOX_CONFLICT, before anything is sent.
            allowed = {state}
            # The lease this call holds: a fresh random token and an expiry by the engine's
            # clock, written in the move into CALLING. From CALLING that move is a takeover,
            # made only if the lease the row carries is still expired at `now`, so of two
            # recoveries racing for one crashed row the second finds the first's lease live.
            # Every move out of CALLING below names this token as its holder, and is refused
            # as OTCS_LEASE_LOST - writing nothing, recording nothing in the engine - once
            # another worker has taken the row over.
            lease_owner = secrets.token_hex(16)
            now = _clock_reading(self._engine.clock)
            permit = self._engine.architect_permit(row["permit_hash"], actor_scope=ROLE_ARCHITECT)
            # The report below is stamped no earlier than `issued_at`, even by a clock that steps
            # back meanwhile. The engine refuses a report from before the permit for good.
            issued_at, permit_ends = (
                parse_utc(permit["permit_body"][field]) for field in ("issued_at", "expires_at")
            )

            def lease_until() -> str:
                # One reading far ahead would otherwise hold the row for as long, for every worker.
                begins = min(_clock_reading(self._engine.clock), permit_ends)
                return utc_text(begins + timedelta(seconds=self._call_lease_seconds))

            row = transition(
                project_id,
                idempotency_key,
                allowed,
                "CALLING",
                lease=(lease_owner, lease_until),
                now=now,
            )
            # Asked again under the lease. Since the check above this call has waited for the
            # outbox, up to 30 seconds, and read the engine, and the permit may have ended or its
            # grant been revoked meanwhile. Nothing but this copy stands between the answer and
            # the call, and what ends the permit in that moment is met by the local commit.
            try:
                reason = self._permit_not_live_reason(row, operation)
                if reason is None:
                    # That check can wait, for a signing service among others. Meanwhile the permit can end, and so
                    # can this lease, and then another worker may be making the call. The row was read back after the
                    # lease was written, so it can already carry the lease of that worker.
                    now = _clock_reading(self._engine.clock)
                    if now >= permit_ends:
                        reason = "PERMIT_EXPIRED"
                    elif (row["lease_owner"] != lease_owner
                            or _live_lease_expiry(lease_owner, row["lease_until"], now) is None):
                        raise OTCSBridgeError("OTCS_LEASE_LOST", "before the call")
            except BaseException:
                # Nothing was sent, so the row goes back to what was known of it.
                transition(
                    project_id,
                    idempotency_key,
                    {"CALLING"},
                    "PREPARED" if state == "PREPARED" else "AMBIGUOUS",
                    holder=lease_owner,
                )
                raise
            if reason is not None:
                return end_unsent(reason, {"CALLING"}, holder=lease_owner)
            wire_request = copy.deepcopy(row["request"])
            del wire_request["admission"]
            try:
                raw_receipt = self._client.append_event(wire_request)
            except OTCSAppendRejected as exc:
                rejection_code = _stored_reason(exc.code)
                if state in {"CALLING", "AMBIGUOUS"}:
                    # A RETRY, decided by the state the row entered this call in. An
                    # earlier call may have reached OTCS and committed with its response
                    # lost, and this request is the identical one, carrying the same
                    # expected head. The rejection speaks about THIS call only: a port
                    # that compares the head before it looks the key up refuses the retry
                    # of an append it has already made - "before any effect" of the retry,
                    # after the effect of the original. Measured with the suite's own
                    # fake: a lost response, then a stale-head rejection of the retry,
                    # recorded the attempt as a FAILED execution - no debit, row
                    # LOCAL_FAILED - over an append OTCS held; with the permit dead by
                    # then it would have been NOT_EXECUTED, the same falsehood.
                    #
                    # AMBIGUOUS left by an exception raised before anything was sent is
                    # included on purpose: it is the same state, and nothing stored proves
                    # which shape it was - `last_error` names an exception type, not
                    # whether bytes left - so the bridge cannot know. CALLING likewise: a
                    # crash leaves a row there both before the request left and after.
                    #
                    # So no execution is recorded, FAILED or otherwise, and nothing is
                    # debited: the row goes to reconciliation with the downstream's own
                    # code kept, as the refusal's detail and in both stored columns.
                    transition(
                        project_id,
                        idempotency_key,
                        {"CALLING"},
                        "RECONCILIATION_REQUIRED",
                        rejection_code=rejection_code,
                        last_error=rejection_code,
                        holder=lease_owner,
                    )
                    raise OTCSReconciliationRequired(
                        "OTCS_REJECTED_AFTER_PRIOR_CALL", rejection_code
                    ) from exc
                # The row's FIRST call: it entered PREPARED, so in an outbox that was kept
                # nothing earlier can have reached OTCS, and the client contract makes this
                # rejection a settled "no effect". The attempt is recorded as a FAILED execution.
                execution_request = self._execution_request(
                    row,
                    operation,
                    outcome="FAILED",
                    downstream_receipt_hash=None,
                    committed_at=utc_text(max(issued_at, _clock_reading(self._engine.clock))),
                )
                row = transition(
                    project_id,
                    idempotency_key,
                    {"CALLING"},
                    "DOWNSTREAM_REJECTED",
                    execution_request=execution_request,
                    rejection_code=rejection_code,
                    holder=lease_owner,
                )
            except BaseException as exc:
                transition(
                    project_id,
                    idempotency_key,
                    {"CALLING"},
                    "AMBIGUOUS",
                    last_error=type(exc).__name__,
                    holder=lease_owner,
                )
                raise
            else:
                try:
                    receipt = OTCSReceiptRef.from_mapping(raw_receipt)
                    self._validate_receipt(operation, receipt)
                except OTCSBridgeError as exc:
                    transition(
                        project_id,
                        idempotency_key,
                        {"CALLING"},
                        "RECONCILIATION_REQUIRED",
                        last_error=exc.code,
                        holder=lease_owner,
                    )
                    raise OTCSReconciliationRequired(
                        "OTCS_RECEIPT_UNUSABLE", exc.code
                    ) from exc
                except Exception as exc:  # noqa: BLE001 - the class, not a list of it
                    # The receipt is admitted AFTER the downstream effect, so an exception
                    # that is not ours, left uncaught, would leave this `try` with the row
                    # CALLING over an effect that happened: the receipt object's own code, run
                    # while it is read - a mapping whose `keys` raises, a value whose methods
                    # do. The object's code runs in two places. `_plain_copy` copies a mapping
                    # that is not a dict by its own methods and refuses an Exception from them
                    # by name, so it arrives above as OTCS_RECEIPT_FIELDS. A value the copy
                    # leaves as it is meets the check that refuses it, and a hash profile that
                    # is not a string is refused as OTCS_HASH_PROFILE with its own repr as the
                    # detail, an Exception from that repr recorded in its place. A
                    # BaseException that is not an Exception, from either place, passes both
                    # clauses of this `try` and leaves the row CALLING under this call's
                    # lease, as a crash at this point would; recovery waits for the lease to
                    # expire and then rests on OTCS idempotent replay. What is left
                    # for this clause is what no copy sees - a fault in this module's own
                    # receipt code - and the answer is the one the bridge already has for a
                    # receipt it cannot use: RECONCILIATION_REQUIRED, which asks an operator
                    # rather than guessing.
                    # Fail-closed by design, and witnessed by a case that injects that fault.
                    transition(
                        project_id,
                        idempotency_key,
                        {"CALLING"},
                        "RECONCILIATION_REQUIRED",
                        last_error=type(exc).__name__,
                        holder=lease_owner,
                    )
                    raise OTCSReconciliationRequired(
                        "OTCS_RECEIPT_UNUSABLE", type(exc).__name__
                    ) from exc
                try:
                    self._fault("after_downstream_response")
                except BaseException as exc:
                    transition(
                        project_id,
                        idempotency_key,
                        {"CALLING"},
                        "AMBIGUOUS",
                        last_error=type(exc).__name__,
                        holder=lease_owner,
                    )
                    raise
                # The local execution is committed at the ledger's own time, as on the
                # FAILED path above. The receipt's effective_at is the counterparty's
                # time and stays in the stored receipt. Taken as the commit time, a
                # receipt time more than five seconds ahead of this clock, or more
                # than five seconds before the permit was issued, refused local
                # finalization of an append OTCS had already made and sent it to
                # reconciliation.
                # The engine's request carries the digest in upper case, as it always
                # has; the engine upper-cases this field in its receipt seed in any case.
                # The OTCS receipt stored beside it keeps the characters OTCS returned.
                execution_request = self._execution_request(
                    row,
                    operation,
                    outcome="COMMITTED",
                    downstream_receipt_hash=receipt.receipt_digest.canonical_digest,
                    committed_at=utc_text(max(issued_at, _clock_reading(self._engine.clock))),
                )
                row = transition(
                    project_id,
                    idempotency_key,
                    {"CALLING"},
                    "DOWNSTREAM_COMMITTED",
                    receipt=receipt.to_mapping(),
                    execution_request=execution_request,
                    holder=lease_owner,
                )
                self._fault("after_downstream_persisted")

        finals = {"DOWNSTREAM_COMMITTED": "LOCAL_COMMITTED", "DOWNSTREAM_REJECTED": "LOCAL_FAILED"}
        if row["state"] not in finals:
            # A transition reads the row back after its own write, and another worker had already
            # moved it on from the same stored report. What it reached is answered as it stands.
            return self._advance(row, recovery=recovery)
        # `row` is the one checked at the top or the one the last transition admitted.
        execution_request = row.get("execution_request")
        if not isinstance(execution_request, Mapping):
            raise OTCSBridgeError("OTCS_OUTBOX_EXECUTION_REQUEST")
        try:
            local_receipt = self._engine.commit_execution(
                execution_request,
                actor_scope=ROLE_EXECUTOR,
                route_permit_hash=row["permit_hash"],
            )
        except IntegrityViolation:
            # Preserve the exact request and downstream receipt.  A repaired
            # local integrity fault can retry without touching OTCS again.
            #
            # This clause stands FIRST on purpose: IntegrityViolation subclasses
            # ContractViolation, so written second it is unreachable and the
            # sentence above is false — the row went to RECONCILIATION_REQUIRED,
            # which _advance then refuses forever.  The engine orders the same
            # two handlers this way in _state_locked for the same reason.
            raise
        except ContractViolation as exc:
            if exc.code in {"CLOCK_VALUE", "TIMEZONE_REQUIRED", "ENGINE_CALL_NESTED"}:
                # The clock named no moment in this reading, or this report comes from inside another call of the
                # engine. Neither says anything of the permit.
                raise
            if exc.code == "EXECUTION_TIME_IN_FUTURE":
                # This worker's clock reads a time before the report's own, because it is behind or
                # because the worker that stored the report was ahead. The permit is live and the
                # row stays as it is, so a later recovery makes the same report again, without a
                # call to OTCS. The stamp is not replaced, since a worker that commits the old one
                # meanwhile would leave the new one refused as another report.
                raise
            if row["state"] == "DOWNSTREAM_COMMITTED":
                transition(
                    project_id,
                    idempotency_key,
                    {"DOWNSTREAM_COMMITTED"},
                    "RECONCILIATION_REQUIRED",
                    receipt=row.get("receipt"),
                    execution_request=execution_request,
                    last_error=exc.code,
                )
                raise OTCSReconciliationRequired(
                    "OTCS_LOCAL_FINALIZATION_REFUSED", exc.code
                ) from exc
            if self._permit_not_live_reason(row, operation) is not None:
                # The row is DOWNSTREAM_REJECTED here, which it is only when a definitive refusal
                # answered its FIRST call - a refused retry goes to
                # RECONCILIATION_REQUIRED in the handler above, never here - so the
                # client contract makes the refusal a settled "no external effect".
                # And the engine cannot record a failed execution under a permit
                # that stopped being live: it refuses the report, and when the permit is
                # invalidated it records the first such report of each outcome as
                # EXECUTION_REPORT_REFUSED. That event does not settle the row. Left
                # alone, the row would stay DOWNSTREAM_REJECTED for good, and every
                # execute and recover would ask the engine again and raise again.
                # NOT_EXECUTED is the honest end here, which it is
                # not for CALLING and AMBIGUOUS, where "nothing happened" cannot be
                # established - and not for a refused retry either, for the same
                # reason. The downstream's own code stays the rejection code; why local
                # finalisation was refused is kept in last_error. A refusal for any
                # other reason is not a dead permit and still leaves loudly, as before.
                row = transition(
                    project_id,
                    idempotency_key,
                    {"DOWNSTREAM_REJECTED"},
                    "NOT_EXECUTED",
                    execution_request=execution_request,
                    rejection_code=row.get("rejection_code"),
                    last_error=exc.code,
                )
                return self._result(row)
            raise
        self._fault("after_local_commit")
        row = transition(
            project_id,
            idempotency_key,
            {row["state"]},
            finals[row["state"]],
            receipt=row.get("receipt"),
            execution_request=execution_request,
            local_receipt=local_receipt,
            rejection_code=row.get("rejection_code"),
        )
        return self._result(row)

    @staticmethod
    def _execution_request(
        row: Mapping[str, Any],
        operation: OTCSAppendOperation,
        *,
        outcome: str,
        downstream_receipt_hash: str | None,
        committed_at: str,
    ) -> dict[str, Any]:
        request = _mapping(row["request"], "OTCS_OUTBOX_REQUEST")
        nc25 = _mapping(request.get("nc25_permit"), "OTCS_OUTBOX_REQUEST")
        binding = _mapping(nc25.get("binding"), "OTCS_OUTBOX_REQUEST")
        return {
            "message_type": "execution_request",
            "permit_hash": row["permit_hash"],
            "connector_id": _identifier(
                nc25.get("connector_id"),
                "OTCS_OUTBOX_CONNECTOR_ID",
            ),
            # The same compact declared-hash binding the outbox row carries,
            # copied so the stored request cannot be mutated through this
            # object. This request does not leave the process: it is the
            # engine's own execution request.
            "binding": copy.deepcopy(binding),
            # Upper case, as the engine-side value always was: local, never on the wire.
            "state_anchor_hash": operation.expected_head.event_digest.canonical_digest,
            "outcome": outcome,
            "downstream_receipt_hash": downstream_receipt_hash,
            "committed_at": committed_at,
        }

    def _validate_receipt(
        self,
        operation: OTCSAppendOperation,
        receipt: OTCSReceiptRef,
    ) -> None:
        expected = {
            "project_id": operation.project_id,
            "event_id": operation.event_id,
            "project_sequence": operation.project_sequence,
            "idempotency_key": operation.idempotency_key,
        }
        for field, value in expected.items():
            if getattr(receipt, field) != value:
                raise OTCSBridgeError("OTCS_RECEIPT_MISMATCH", field)
        if receipt.previous_head != operation.expected_head:
            raise OTCSBridgeError("OTCS_RECEIPT_MISMATCH", "previous_head")

    @staticmethod
    def _result(row: Mapping[str, Any]) -> dict[str, Any]:
        statuses = {
            "LOCAL_COMMITTED": "COMMITTED",
            "LOCAL_FAILED": "DOWNSTREAM_REJECTED",
            "NOT_EXECUTED": "NOT_EXECUTED",
        }
        status = statuses.get(row["state"])
        if status is None:
            raise OTCSBridgeError("OTCS_OUTBOX_RESULT_STATE", row["state"])
        return {
            "status": status,
            "permit_hash": row["permit_hash"],
            "otcs_receipt": copy.deepcopy(row.get("receipt")),
            "ledger_receipt": copy.deepcopy(row.get("local_receipt")),
            "rejection_code": row.get("rejection_code"),
        }
