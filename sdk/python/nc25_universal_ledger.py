"""Reference engine for the NC25OL.

Working mode is the default. It requires an existing protected state bundle
and an independent Ed25519 state witness; this needs the pinned cryptography
wheel. Explicit demonstration mode retains in-memory or single-declaration
SQLite storage with HMAC and can run on the standard library alone.

Permit signatures and ledger-event signatures are versioned detached envelopes
(`{version, algorithm, key_id, signature}`) produced by a pluggable signer:
the reference default is HMAC-SHA256, and detached Ed25519 is supported for
both surfaces. Permit verification routes by `key_id`, so signing keys can be
rotated and revoked (their permits fail closed). A retired key's permits stay
verifiable while the process holds its verifier; the verifier registry is
process-local and not persisted, so after a restart they are refused with
PERMIT_KEY_UNKNOWN until the rotation is repeated.
Production substitutions are listed in the package runbook.
"""

from __future__ import annotations

import base64
import copy
from contextlib import contextmanager
import functools
import hashlib
import hmac
import inspect
import json
import re
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Literal, Mapping, Protocol, overload

# Import remains possible without cryptography so explicit HMAC demonstrations
# can run. Working mode needs Ed25519 witness identities; constructing such a
# signer without the pinned wheel fails closed with ED25519_UNAVAILABLE.
try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    _ED25519_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised by a subprocess regression
    InvalidSignature = None  # type: ignore[assignment,misc]
    serialization = None  # type: ignore[assignment]
    Ed25519PrivateKey = None  # type: ignore[assignment,misc]
    Ed25519PublicKey = None  # type: ignore[assignment,misc]
    _ED25519_AVAILABLE = False


CORE_ANCHOR = {
    "file_name": "NC25_v3_0_patched_v4.tex",
    "core_version": "3.0",
    "doi": "10.17605/OSF.IO/NHTC5",
    "sha256": "20F1EA17E0B986627CAD9AFA7C02E1DC5088C43A779435E5A38F11E43A06C9C3",
}

ROLE_GOVERNANCE = "nc25.governance"
ROLE_OPERATOR = "nc25.operator"
ROLE_EXECUTOR = "nc25.executor"
ROLE_ARCHITECT = "nc25.architect"

NON_EXECUTABLE = {"REFUSAL", "MANUAL_REVIEW"}
EXECUTION_OUTCOMES = {"COMMITTED", "FAILED", "ABORTED"}
IDENTIFIER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._:-]{1,127}$")
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
SHA256_RE = re.compile(r"^[A-Fa-f0-9]{64}$")

# Secret-name backstop. A defense-in-depth guard behind the exact-key contract
# (_require_exact_keys): it refuses a MAPPING KEY that reads as a credential
# field name in any separator style or casing. Keys are lowercased and stripped
# to [a-z0-9] before comparison, so "api_key", "apiKey", and "x-api-key" all
# reduce to a form ending in "apikey". It cannot stop a secret value smuggled
# under a benign key; its job is to catch honest mislabeling, not a determined
# smuggler.
#
# Bare high-signal names and credential compounds are denied. Content-bearing
# qualifiers such as "_value", "_pem", and "_v2" do not make them benign.
# Explicit metadata predicates ("is_secret", "uses_api_key") and classification
# labels ("trade_secret", "top_secret") remain valid. Non-secret references
# must say what they are, for example "signing_key_ref" or "encryption_key_arn".
_SECRET_WORD_SUFFIXES = ("password", "passphrase", "secret")
_SECRET_COMPOUND_SUFFIXES = (
    "accesskey",
    "accesstoken",
    "apikey",
    "apitoken",
    "authorizationheader",
    "authtoken",
    "bearertoken",
    "clienttoken",
    "encryptionkey",
    "idtoken",
    "jwttoken",
    "masterkey",
    "oauthtoken",
    "privatekey",
    "refreshtoken",
    "sastoken",
    "secretkey",
    "securitytoken",
    "sessionkey",
    "sessiontoken",
    "signingkey",
    "sshkey",
    "subscriptionkey",
)
LOCAL_SECRET_KEYS = {
    "authorization",
    "credential",
    "credentials",
    "jwt",
    "rawpayload",
    "token",
}
_SECRET_CONTENT_SUFFIXES = (
    "blob",
    "bytes",
    "data",
    "digest",
    "hash",
    "header",
    "json",
    "material",
    "pem",
    "text",
    "value",
)
_NON_SECRET_EXACT_KEYS = {"topsecret", "tradesecret"}
_NON_SECRET_METADATA_PREFIXES = {
    "contains",
    "has",
    "is",
    "not",
    "requires",
    "supports",
    "uses",
}


def _key_tokens(key: Any) -> tuple[str, ...]:
    separated = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(key))
    return tuple(
        part.lower()
        for part in re.split(r"[^A-Za-z0-9]+", separated)
        if part
    )


def _has_secret_shape(normalized: str) -> bool:
    candidate = normalized
    while candidate:
        if (
            candidate in LOCAL_SECRET_KEYS
            or candidate.endswith(_SECRET_WORD_SUFFIXES)
            or candidate.endswith(_SECRET_COMPOUND_SUFFIXES)
        ):
            return True
        versionless = re.sub(r"(?:v)?[0-9]+$", "", candidate)
        if versionless != candidate:
            candidate = versionless
            continue
        for suffix in _SECRET_CONTENT_SUFFIXES:
            if candidate.endswith(suffix) and len(candidate) > len(suffix):
                candidate = candidate[: -len(suffix)]
                break
        else:
            return False
    return False


def _is_secret_key_name(key: Any) -> bool:
    normalized = re.sub(r"[^a-z0-9]", "", str(key).lower())
    if not normalized or normalized in _NON_SECRET_EXACT_KEYS:
        return False
    tokens = _key_tokens(key)
    if (
        len(tokens) > 1
        and tokens[0] in _NON_SECRET_METADATA_PREFIXES
        and _has_secret_shape("".join(tokens[1:]))
    ):
        return False
    return _has_secret_shape(normalized)


class ContractViolation(RuntimeError):
    """Raised when an input cannot satisfy the declared contract."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}" if detail else code)


class IntegrityViolation(ContractViolation):
    """Raised when a seal, signature, or append-only chain is invalid."""


MAX_NESTING_DEPTH = 64


def _plain_json(value: Any, path: str = "$", depth: int = 0) -> Any:
    if depth > MAX_NESTING_DEPTH:
        raise ContractViolation("NESTING_DEPTH_EXCEEDED", path)
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ContractViolation("JSON_OBJECT_KEY_TYPE", path)
            result[key] = _plain_json(item, f"{path}.{key}", depth + 1)
        return result
    if issubclass(type(value), list):
        return [
            _plain_json(item, f"{path}[{index}]", depth + 1)
            for index, item in enumerate(value)
        ]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise ContractViolation("JSON_VALUE_TYPE", path)


def canonical_json(value: Any) -> bytes:
    """Return canonical UTF-8 JSON bytes for every protocol and domain hash.

    Not every hash in the package: `SQLiteStateStore._encode` serializes the
    persisted snapshot separately, with `ensure_ascii=True` and no NaN guard,
    and that text is hashed and MAC-ed on the storage path. The two are
    deliberately independent — one is the wire and domain canon, the other is
    private to the store — so neither is a substitute for the other.
    """

    try:
        return json.dumps(
            _plain_json(value),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except ContractViolation:
        raise
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
        raise ContractViolation(
            "CANONICAL_JSON_INVALID",
            type(exc).__name__,
        ) from exc


def sha256_hex(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest().upper()


def hmac_hex(key: bytes, text: str) -> str:
    return hmac.new(key, text.encode("ascii"), hashlib.sha256).hexdigest().upper()


class EventSigner(Protocol):
    def sign(self, message: bytes) -> Mapping[str, str]:
        ...

    def verify(self, message: bytes, signature: Any) -> bool:
        ...


EvidenceResolver = Callable[
    [Mapping[str, Any], Mapping[str, Any], datetime],
    Mapping[str, Any],
]

# Authoritative control derivation: receives the submitted intent and the
# evaluation instant, returns the control results derived from enterprise
# systems of record. They replace the connector-asserted flags as gate inputs.
# On an ALLOW they are bound into the permit body's request_hash; the
# request_hash of the decision and of the operator result is the submitted
# hash (intent and submitted evidence) and does not cover them.
ControlResolver = Callable[
    [Mapping[str, Any], datetime],
    Mapping[str, Any],
]

# The three boolean control maps, keyed by the profile-declared flag ids.
CONTROL_BOOLEAN_FIELDS = (
    "prerequisite_results",
    "hard_block_flags",
    "manual_review_flags",
)
# The ambiguity surface is an identifier set, not a boolean map.
CONTROL_AMBIGUITY_FIELD = "ambiguity_flags"
CONTROL_FIELDS = CONTROL_BOOLEAN_FIELDS + (CONTROL_AMBIGUITY_FIELD,)



def _require_ed25519() -> None:
    if not _ED25519_AVAILABLE:
        raise ContractViolation("ED25519_UNAVAILABLE")


class Ed25519DetachedSigner:
    """Detached Ed25519 envelope for append-only event hashes."""

    VERSION = "1"
    ALGORITHM = "Ed25519"

    def __init__(
        self,
        key_id: str,
        private_key: "Ed25519PrivateKey | None",
        public_key: "Ed25519PublicKey",
    ) -> None:
        _require_ed25519()
        if not isinstance(key_id, str) or not key_id or len(key_id) > 200:
            raise ContractViolation("SIGNATURE_KEY_ID")
        self.key_id = key_id
        self._private_key = private_key
        self._public_key = public_key

    @classmethod
    def generate(cls, key_id: str) -> "Ed25519DetachedSigner":
        _require_ed25519()
        private_key = Ed25519PrivateKey.generate()
        return cls(key_id, private_key, private_key.public_key())

    @classmethod
    def from_private_bytes(
        cls,
        key_id: str,
        private_key_bytes: bytes,
    ) -> "Ed25519DetachedSigner":
        _require_ed25519()
        if not isinstance(private_key_bytes, bytes) or len(private_key_bytes) != 32:
            raise ContractViolation("ED25519_PRIVATE_KEY")
        private_key = Ed25519PrivateKey.from_private_bytes(private_key_bytes)
        return cls(key_id, private_key, private_key.public_key())

    @classmethod
    def from_public_bytes(
        cls,
        key_id: str,
        public_key_bytes: bytes,
    ) -> "Ed25519DetachedSigner":
        _require_ed25519()
        if not isinstance(public_key_bytes, bytes) or len(public_key_bytes) != 32:
            raise ContractViolation("ED25519_PUBLIC_KEY")
        return cls(
            key_id,
            None,
            Ed25519PublicKey.from_public_bytes(public_key_bytes),
        )

    def public_key_bytes(self) -> bytes:
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def sign(self, message: bytes) -> Mapping[str, str]:
        if self._private_key is None:
            raise ContractViolation("ED25519_PRIVATE_KEY_REQUIRED")
        signature = self._private_key.sign(message)
        return {
            "version": self.VERSION,
            "algorithm": self.ALGORITHM,
            "key_id": self.key_id,
            "signature": base64.b64encode(signature).decode("ascii"),
        }

    def verify(self, message: bytes, signature: Any) -> bool:
        try:
            envelope = dict(signature)
            if set(envelope) != {"version", "algorithm", "key_id", "signature"}:
                return False
            if envelope["version"] != self.VERSION:
                return False
            if envelope["algorithm"] != self.ALGORITHM:
                return False
            if envelope["key_id"] != self.key_id:
                return False
            encoded = envelope["signature"]
            if not isinstance(encoded, str):
                return False
            signature_bytes = base64.b64decode(encoded, validate=True)
            if len(signature_bytes) != 64:
                return False
            self._public_key.verify(signature_bytes, message)
            return True
        except (InvalidSignature, TypeError, ValueError):
            return False


class HmacDetachedSigner:
    """Detached HMAC-SHA256 envelope — the reference default permit signer.

    Same envelope shape as `Ed25519DetachedSigner`, so the wire contract and
    the verification routing are identical across both algorithms. Production
    replaces this with an asymmetric signer whose key custody lives in a
    KMS/HSM; the HMAC default exists so the reference engine runs with no key
    material beyond its signing key.
    """

    VERSION = "1"
    ALGORITHM = "HMAC-SHA256"

    def __init__(self, key: bytes, key_id: str) -> None:
        if not key:
            raise ContractViolation("SIGNING_KEY_REQUIRED")
        if not isinstance(key_id, str) or not key_id or len(key_id) > 200:
            raise ContractViolation("SIGNATURE_KEY_ID")
        self._key = key
        self.key_id = key_id

    def sign(self, message: bytes) -> Mapping[str, str]:
        return {
            "version": self.VERSION,
            "algorithm": self.ALGORITHM,
            "key_id": self.key_id,
            "signature": hmac_hex(self._key, message.decode("ascii")),
        }

    def verify(self, message: bytes, signature: Any) -> bool:
        try:
            envelope = dict(signature)
            if set(envelope) != {"version", "algorithm", "key_id", "signature"}:
                return False
            if envelope["version"] != self.VERSION:
                return False
            if envelope["algorithm"] != self.ALGORITHM:
                return False
            if envelope["key_id"] != self.key_id:
                return False
            encoded = envelope["signature"]
            if not isinstance(encoded, str):
                return False
            return hmac.compare_digest(
                encoded,
                hmac_hex(self._key, message.decode("ascii")),
            )
        except (TypeError, ValueError, UnicodeDecodeError):
            return False


def utc_text(value: datetime) -> str:
    if value.tzinfo is None:
        raise ContractViolation("TIMEZONE_REQUIRED")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_utc(value: str) -> datetime:
    # AttributeError is caught for the same reason TypeError is: a value of the
    # wrong type. An int, None, a list or a mapping has no `.replace`, and the
    # AttributeError that follows is not a ContractViolation and carries no
    # refusal code - so a caller reaches past the published vocabulary on a
    # path the package says is covered by it. Widening the catch keeps the one
    # refusal this function already raises; it adds no second one.
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, TypeError, ValueError) as exc:
        raise ContractViolation("INVALID_TIMESTAMP", _short_detail(value)) from exc
    if parsed.tzinfo is None:
        raise ContractViolation("TIMEZONE_REQUIRED", _short_detail(value))
    try:
        return parsed.astimezone(timezone.utc)
    except OverflowError as exc:
        raise ContractViolation("INVALID_TIMESTAMP", _short_detail(value)) from exc


def _permit_time_refusal(body: Mapping[str, Any], observed_at: datetime) -> str | None:
    """The refusal a permit's time bounds give at an observation, or None.

    An observation at or after `expires_at` finds the permit expired
    (PERMIT_EXPIRED); one more than five seconds before `issued_at` precedes it
    (EXECUTION_TIME_PRECEDES_PERMIT). The check before a send applies exactly
    this, and a caller that reads its clock again immediately before the send
    applies it to that reading.
    """
    if observed_at >= parse_utc(body["expires_at"]):
        return "PERMIT_EXPIRED"
    if parse_utc(body["issued_at"]) - observed_at > timedelta(seconds=5):
        return "EXECUTION_TIME_PRECEDES_PERMIT"
    return None


def load_json(path: str | Path) -> dict[str, Any]:
    with Path(path).open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ContractViolation("JSON_OBJECT_REQUIRED", str(path))
    return value


def _require_scope(actual: str, expected: str) -> None:
    if type(actual) is not str or actual != expected:
        raise ContractViolation("ROLE_SCOPE_MISMATCH", f"expected {expected}")


def _require_mapping(value: Any, code: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ContractViolation(code, "object required")
    return value


def _require_exact_keys(
    value: Mapping[str, Any],
    required: set[str],
    code: str,
) -> None:
    actual = set(value)
    missing = required - actual
    extra = actual - required
    if missing:
        raise ContractViolation(code, f"missing fields: {sorted(missing)}")
    if extra:
        raise ContractViolation(code, f"unknown fields: {sorted(extra)}")


# A refused value is quoted back so the caller can see WHICH value was
# refused; it does not need to be quoted back in full. The adapter returns this
# detail as the error message, so without a bound the response length is set by
# the request: an identifier of 900 KiB would come back as a message of 900 KiB.
# Every legitimate value the helpers that quote back a refused value accept is
# far shorter than the bound, so a truncated detail only ever appears on a
# value already refused. There are six such call sites across five functions,
# so the bound is stated once here rather than at each of them.
MAX_DETAIL_LENGTH = 128


def _short_detail(value: Any) -> str:
    text = str(value)
    if len(text) <= MAX_DETAIL_LENGTH:
        return text
    return text[:MAX_DETAIL_LENGTH] + "..."


def _require_identifier(value: Any, code: str) -> str:
    # Native protocol strings cannot override equality or hashing at actor checks.
    if type(value) is not str or not IDENTIFIER_RE.fullmatch(value):
        raise ContractViolation(code, _short_detail(value))
    return value


def _require_version(value: Any, code: str) -> str:
    if type(value) is not str or not VERSION_RE.fullmatch(value):
        raise ContractViolation(code, _short_detail(value))
    return value


def _require_sha256(value: Any, code: str) -> str:
    if type(value) is not str or not SHA256_RE.fullmatch(value):
        raise ContractViolation(code, _short_detail(value))
    return value.upper()


# The field names the shipped schemas declare as a SHA-256, nested ones
# included. Every other field - and every one of the schemas' `identifier`
# fields in particular - is case-SENSITIVE and must stay that way. The two sets
# do not overlap, and a regression check compares this inventory against the
# schemas themselves, so the two cannot drift apart in silence.
DECLARED_HASH_FIELDS = frozenset(
    {
        "declaration_hash",
        "downstream_receipt_hash",
        "history_summary_hash",
        "latest_receipt_root",
        "ledger_event_hash",
        "ledger_head_hash",
        "payload_hash",
        "permit_hash",
        "predecessor_declaration_hash",
        "profile_hash",
        "receipt_hash",
        "request_hash",
        "sha256",
        "state_anchor_hash",
        "witness_hash",
    }
)

# The fields whose value is a map keyed by DATA: the scope dimensions a
# declaration names, resource names and flag names. A key inside such a map is
# not a schema field, so a scope dimension spelled like a field above does not
# make its value a hash: the value keeps its case in the request identity, as
# the scope check compares it. The schemas type none of these maps' values as a
# SHA-256, and the same regression check compares this inventory against them.
DATA_KEYED_FIELDS = frozenset(
    {
        "action_target_bindings",
        "hard_block_flags",
        "manual_review_flags",
        "prerequisite_results",
        "resource_claims",
        "resource_debits",
        "scope",
        "scope_constraints",
    }
)

# Passed down in place of a field name to everything inside a map keyed by data,
# at any depth: no key below such a map names a field.
_DATA_VALUE = object()

# The version of the state this SDK writes. A state of version 2.0.0 was written under
# the earlier identity rule, which also upper-cased a SHA-256 under a declared hash field
# below a map in DATA_KEYED_FIELDS. Restored, every idempotency key it records is listed
# in earlier_identity_keys, which each 2.1.0 state carries, so the mark stays with those
# records and a key recorded later is not under it.
STATE_VERSION = "2.1.0"
STATE_VERSION_EARLIER_IDENTITY = "2.0.0"


def _normalize_declared_hash_case(value: Any, field: Any = None) -> Any:
    """Upper-case the SHA-256 fields the schemas DECLARE, however deeply nested.

    This builds the replay identity of a request, and it honours the wire rule
    "a hash is accepted in either case" on the fields where that rule is given.

    Normalising by SHAPE instead - any 64-hex string anywhere - would quietly pull
    opaque identifiers into the identity whenever a deployment chose hex-shaped
    values for them. Two consequences, both measured: an idempotency key differing
    only in case produces ONE request identity but TWO stored entries, so a single
    logical payment can hold two reservations and be executed twice; and two
    DIFFERENT principals presenting one key replay each other's permit, because the
    conflict guard compares identities in which the requester's case has already
    been erased. The inventory is not a
    maintenance burden invented here - it is the schemas' own, and it is
    checked against them.

    A field is known by its name as a schema property. The keys of a map named in
    DATA_KEYED_FIELDS are data, not fields, so nothing inside such a map is
    normalised: a scope dimension a declaration calls `payload_hash` keeps its
    value's case, and two requests that differ only there are two requests.
    """
    # The value's real type, and the base `upper`: `isinstance` asks `__class__`, which a
    # caller's object can answer as it likes - measured through the bridge, an object that
    # says `str` in a declared hash field would reach `fullmatch`, and one that says `list`
    # would be iterated, each leaving as a raw TypeError. Asked of every branch, because
    # the class is the question and not the type it lies about.
    kind = type(value)
    if issubclass(kind, str):
        if field in DECLARED_HASH_FIELDS and SHA256_RE.fullmatch(value):
            return str.upper(value)
        return value
    if issubclass(kind, Mapping):
        # A map keyed by data, and anything inside it, passes no field name down: its keys are not fields.
        named = field is not _DATA_VALUE and field not in DATA_KEYED_FIELDS
        return {
            key: _normalize_declared_hash_case(item, key if named else _DATA_VALUE)
            for key, item in value.items()
        }
    if issubclass(kind, (list, tuple)):
        # A list inherits the field it arrived under, so a declared hash field
        # holding a list of hashes is still normalised.
        return [_normalize_declared_hash_case(item, field) for item in value]
    return value


def _earlier_rule_folds_data(value: Any, field: Any = None, below: bool = False) -> bool:
    """Whether the identity rule of a 2.0.0 state upper-cased a value this rule keeps.

    That rule read every key as a field name, those of the maps in DATA_KEYED_FIELDS
    included, so it upper-cased a SHA-256 under a declared hash field below such a map,
    at any depth. This rule keeps that value's case. A record of the earlier rule cannot
    tell apart two requests that differ only there; a request without such a value is
    treated alike by both rules.
    """
    kind = type(value)
    if issubclass(kind, str):
        return below and field in DECLARED_HASH_FIELDS and SHA256_RE.fullmatch(value) is not None
    if issubclass(kind, Mapping):
        inside = below or field in DATA_KEYED_FIELDS
        return any(_earlier_rule_folds_data(item, key, inside) for key, item in value.items())
    if issubclass(kind, (list, tuple)):
        return any(_earlier_rule_folds_data(item, field, below) for item in value)
    return False


def _require_non_negative_int(value: Any, code: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ContractViolation(code, _short_detail(value))
    return value


def _unique_ids(values: Any, code: str, allow_empty: bool = False) -> list[str]:
    if not isinstance(values, list) or (not values and not allow_empty):
        raise ContractViolation(code, "non-empty array required")
    result = [_require_identifier(value, code) for value in values]
    if len(result) != len(set(result)):
        raise ContractViolation(code, "duplicate identifier")
    return result


def _bool_map(value: Any, exact_keys: set[str], code: str) -> dict[str, bool]:
    mapping = _require_mapping(value, code)
    if set(mapping) != exact_keys:
        missing = exact_keys - set(mapping)
        extra = set(mapping) - exact_keys
        raise ContractViolation(
            code,
            f"missing={sorted(missing)} extra={sorted(extra)}",
        )
    if any(not isinstance(item, bool) for item in mapping.values()):
        raise ContractViolation(code, "boolean values required")
    return dict(mapping)


def _validate_core_anchor(value: Any, code: str = "CORE_ANCHOR_MISMATCH") -> None:
    anchor = _require_mapping(value, code)
    if dict(anchor) != CORE_ANCHOR:
        raise ContractViolation(code)


def _validate_evidence_ref(value: Any, code: str) -> None:
    item = _require_mapping(value, code)
    _require_exact_keys(item, {"evidence_type", "ref", "sha256"}, code)
    _require_identifier(item["evidence_type"], code)
    if not isinstance(item["ref"], str) or not item["ref"]:
        raise ContractViolation(code, "empty evidence reference")
    _require_sha256(item["sha256"], code)


def _deep_secret_scan(
    value: Any,
    path: str = "$",
    depth: int = 0,
    declared_keys: dict[int, frozenset[str]] | None = None,
) -> None:
    # declared_keys maps the identity of a mapping to the identifiers the
    # profile declares for its keys. Such a key names a condition, a resource
    # or an action, not a field: a declared flag COMPROMISED_PASSWORD read as a
    # field name refused every intent of a valid profile with a false
    # SECRET_FIELD_FORBIDDEN. Any other key of that mapping, every free-form
    # mapping and every value keep the guard.
    if depth > MAX_NESTING_DEPTH:
        raise ContractViolation("NESTING_DEPTH_EXCEEDED", path)
    if isinstance(value, Mapping):
        declared = (declared_keys or {}).get(id(value), frozenset())
        for key, item in value.items():
            if key not in declared and _is_secret_key_name(key):
                raise ContractViolation("SECRET_FIELD_FORBIDDEN", f"{path}.{key}")
            _deep_secret_scan(item, f"{path}.{key}", depth + 1, declared_keys)
    elif issubclass(type(value), list):
        for index, item in enumerate(value):
            _deep_secret_scan(item, f"{path}[{index}]", depth + 1, declared_keys)


def _find_forbidden_key(
    value: Any,
    forbidden: set[str],
    path: str = "$",
    depth: int = 0,
) -> str | None:
    if depth > MAX_NESTING_DEPTH:
        raise ContractViolation("NESTING_DEPTH_EXCEEDED", path)
    if isinstance(value, Mapping):
        for key, item in value.items():
            item_path = f"{path}.{key}"
            if str(key) in forbidden:
                return item_path
            nested = _find_forbidden_key(item, forbidden, item_path, depth + 1)
            if nested is not None:
                return nested
    elif issubclass(type(value), list):
        for index, item in enumerate(value):
            nested = _find_forbidden_key(
                item,
                forbidden,
                f"{path}[{index}]",
                depth + 1,
            )
            if nested is not None:
                return nested
    return None


def _deep_forbidden_operator_scan(value: Any, forbidden: set[str], path: str = "$") -> None:
    forbidden_path = _find_forbidden_key(value, forbidden, path)
    if forbidden_path is not None:
        raise ContractViolation("OPERATOR_GATE_DATA_FORBIDDEN", forbidden_path)


def mapping_witness_hash(profile: Mapping[str, Any]) -> str:
    """The witness hash: the canonical witness without `witness_hash`, bound to its profile.

    The hashed object carries the witness together with the identifier and the
    domain name of the profile it witnesses. Before 01.09.04 it carried the witness
    alone, so a witness copied unchanged into another profile that reused the same
    action and effect identifiers still matched its own hash, and the most literal
    transfer by similarity passed every check. Now such a copy fails as
    WITNESS_HASH_MISMATCH until someone computes a hash for the new profile, which
    is a visible act. Whether the mapping is true for that domain remains a review
    obligation the engine cannot discharge.
    """
    witness = {
        key: value
        for key, value in profile["mapping_witness"].items()
        if key != "witness_hash"
    }
    return sha256_hex(
        {
            "mapping_witness": witness,
            "profile_id": profile["profile_id"],
            "domain_name": profile["domain"]["domain_name"],
        }
    )


def validate_profile(profile: Mapping[str, Any]) -> None:
    required = {
        "schema_version",
        "profile_id",
        "profile_version",
        "created_at",
        "core_anchor",
        "domain",
        "action_alphabet",
        "effect_classes",
        "resource_catalog",
        "controls",
        "evidence_requirements",
        "mapping_witness",
        "roles",
        "failure_posture",
        "change_control",
        "registry_policy",
    }
    _require_exact_keys(profile, required, "PROFILE_FIELDS")
    if profile["schema_version"] != "1.0.0":
        raise ContractViolation("PROFILE_SCHEMA_VERSION")
    _require_identifier(profile["profile_id"], "PROFILE_ID")
    _require_version(profile["profile_version"], "PROFILE_VERSION")
    parse_utc(profile["created_at"])
    _validate_core_anchor(profile["core_anchor"])

    domain = _require_mapping(profile["domain"], "PROFILE_DOMAIN")
    _require_exact_keys(domain, {"domain_name", "description"}, "PROFILE_DOMAIN")
    if any(not isinstance(domain[key], str) or not domain[key] for key in domain):
        raise ContractViolation("PROFILE_DOMAIN")

    effects: dict[str, Mapping[str, Any]] = {}
    if not isinstance(profile["effect_classes"], list) or not profile["effect_classes"]:
        raise ContractViolation("PROFILE_EFFECTS")
    for raw in profile["effect_classes"]:
        effect = _require_mapping(raw, "PROFILE_EFFECT")
        _require_exact_keys(
            effect,
            {"effect_class_id", "description", "mutates_external_state"},
            "PROFILE_EFFECT",
        )
        effect_id = _require_identifier(effect["effect_class_id"], "PROFILE_EFFECT_ID")
        if effect_id in effects:
            raise ContractViolation("DUPLICATE_EFFECT_ID", effect_id)
        if not isinstance(effect["description"], str) or not effect["description"]:
            raise ContractViolation("PROFILE_EFFECT_DESCRIPTION", effect_id)
        if not isinstance(effect["mutates_external_state"], bool):
            raise ContractViolation("PROFILE_EFFECT_MUTATION_FLAG", effect_id)
        effects[effect_id] = effect

    resources: dict[str, Mapping[str, Any]] = {}
    if not isinstance(profile["resource_catalog"], list):
        raise ContractViolation("PROFILE_RESOURCES")
    for raw in profile["resource_catalog"]:
        resource = _require_mapping(raw, "PROFILE_RESOURCE")
        _require_exact_keys(
            resource,
            {"resource_id", "unit", "claim_rule", "reservation_required"},
            "PROFILE_RESOURCE",
        )
        resource_id = _require_identifier(resource["resource_id"], "PROFILE_RESOURCE_ID")
        if resource_id in resources:
            raise ContractViolation("DUPLICATE_RESOURCE_ID", resource_id)
        if not isinstance(resource["claim_rule"], str) or resource["claim_rule"] not in {
            "NON_NEGATIVE",
            "POSITIVE",
            "ZERO",
            "POSITIVE_IF_EFFECTFUL",
        }:
            raise ContractViolation("RESOURCE_CLAIM_RULE", resource_id)
        if not isinstance(resource["reservation_required"], bool):
            raise ContractViolation("RESOURCE_RESERVATION_FLAG", resource_id)
        if not isinstance(resource["unit"], str) or not resource["unit"]:
            raise ContractViolation("RESOURCE_UNIT", resource_id)
        resources[resource_id] = resource

    actions: dict[str, Mapping[str, Any]] = {}
    if not isinstance(profile["action_alphabet"], list) or not profile["action_alphabet"]:
        raise ContractViolation("PROFILE_ACTIONS")
    for raw in profile["action_alphabet"]:
        action = _require_mapping(raw, "PROFILE_ACTION")
        _require_exact_keys(
            action,
            {
                "action_id",
                "description",
                "effect_class_id",
                "structural_cost",
                "required_resource_ids",
            },
            "PROFILE_ACTION",
        )
        action_id = _require_identifier(action["action_id"], "PROFILE_ACTION_ID")
        if action_id in actions:
            raise ContractViolation("DUPLICATE_ACTION_ID", action_id)
        if not isinstance(action["effect_class_id"], str) or action["effect_class_id"] not in effects:
            raise ContractViolation("UNKNOWN_EFFECT_CLASS", action_id)
        required_resources = _unique_ids(
            action["required_resource_ids"],
            "ACTION_RESOURCE_IDS",
            allow_empty=True,
        )
        unknown_resources = set(required_resources) - set(resources)
        if unknown_resources:
            raise ContractViolation(
                "UNKNOWN_RESOURCE_ID",
                f"{action_id}: {sorted(unknown_resources)}",
            )
        _require_non_negative_int(action["structural_cost"], "STRUCTURAL_COST")
        if not isinstance(action["description"], str) or not action["description"]:
            raise ContractViolation("ACTION_DESCRIPTION", action_id)
        actions[action_id] = action

    controls = _require_mapping(profile["controls"], "PROFILE_CONTROLS")
    _require_exact_keys(
        controls,
        {
            "required_prerequisite_ids",
            "hard_block_flag_ids",
            "manual_review_flag_ids",
            "safe_fallback_action_id",
        },
        "PROFILE_CONTROLS",
    )
    prerequisites = set(
        _unique_ids(
            controls["required_prerequisite_ids"],
            "PREREQUISITE_IDS",
            allow_empty=True,
        )
    )
    hard_blocks = set(
        _unique_ids(
            controls["hard_block_flag_ids"],
            "HARD_BLOCK_IDS",
            allow_empty=True,
        )
    )
    manual_flags = set(
        _unique_ids(
            controls["manual_review_flag_ids"],
            "MANUAL_REVIEW_IDS",
            allow_empty=True,
        )
    )
    control_overlap = (
        (prerequisites & hard_blocks)
        | (prerequisites & manual_flags)
        | (hard_blocks & manual_flags)
    )
    if control_overlap:
        raise ContractViolation("CONTROL_CLASS_OVERLAP")
    fallback_id = _require_identifier(
        controls["safe_fallback_action_id"],
        "SAFE_FALLBACK_ID",
    )
    if fallback_id not in actions:
        raise ContractViolation("SAFE_FALLBACK_UNKNOWN")
    fallback = actions[fallback_id]
    fallback_effect = effects[fallback["effect_class_id"]]
    if (
        fallback["structural_cost"] != 0
        or fallback["required_resource_ids"]
        or fallback_effect["mutates_external_state"]
    ):
        raise ContractViolation("SAFE_FALLBACK_NOT_ZERO_EFFECT")
    # A committed action that mutates external state is exactly what the
    # structural budget accounts. At cost zero it would commit without ever
    # touching the budget, so a declaration with capacity zero would still admit
    # it without limit. Only a non-mutating action may be free. Checked after the
    # fallback, whose own rule above names the fallback's defect first.
    for action_id, action in actions.items():
        if (
            action["structural_cost"] == 0
            and effects[action["effect_class_id"]]["mutates_external_state"]
        ):
            raise ContractViolation("EFFECTFUL_ACTION_ZERO_COST", action_id)

    evidence_covered_actions: set[str] = set()
    requirement_ids: set[str] = set()
    if (
        not isinstance(profile["evidence_requirements"], list)
        or not profile["evidence_requirements"]
    ):
        raise ContractViolation("EVIDENCE_REQUIREMENTS")
    for raw in profile["evidence_requirements"]:
        requirement = _require_mapping(raw, "EVIDENCE_REQUIREMENT")
        _require_exact_keys(
            requirement,
            {
                "requirement_id",
                "applies_to_action_ids",
                "required_evidence_types",
            },
            "EVIDENCE_REQUIREMENT",
        )
        requirement_id = _require_identifier(
            requirement["requirement_id"],
            "EVIDENCE_REQUIREMENT_ID",
        )
        if requirement_id in requirement_ids:
            raise ContractViolation("DUPLICATE_EVIDENCE_REQUIREMENT", requirement_id)
        requirement_ids.add(requirement_id)
        applies = set(
            _unique_ids(
                requirement["applies_to_action_ids"],
                "EVIDENCE_ACTION_IDS",
            )
        )
        if not applies <= set(actions):
            raise ContractViolation("EVIDENCE_UNKNOWN_ACTION")
        _unique_ids(
            requirement["required_evidence_types"],
            "REQUIRED_EVIDENCE_TYPES",
        )
        evidence_covered_actions |= applies
    if evidence_covered_actions != set(actions):
        raise ContractViolation(
            "EVIDENCE_ACTION_COVERAGE",
            f"missing={sorted(set(actions) - evidence_covered_actions)}",
        )

    witness = _require_mapping(profile["mapping_witness"], "MAPPING_WITNESS")
    _require_exact_keys(
        witness,
        {
            "witness_id",
            "method",
            "evidence_refs",
            "covered_action_ids",
            "covered_effect_class_ids",
            "witness_hash",
        },
        "MAPPING_WITNESS",
    )
    _require_identifier(witness["witness_id"], "WITNESS_ID")
    if not isinstance(witness["method"], str) or len(witness["method"]) < 20:
        raise ContractViolation("WITNESS_METHOD")
    if not isinstance(witness["evidence_refs"], list) or not witness["evidence_refs"]:
        raise ContractViolation("WITNESS_EVIDENCE")
    for item in witness["evidence_refs"]:
        _validate_evidence_ref(item, "WITNESS_EVIDENCE")
    if set(_unique_ids(witness["covered_action_ids"], "WITNESS_ACTIONS")) != set(
        actions
    ):
        raise ContractViolation("WITNESS_ACTION_COVERAGE")
    if set(
        _unique_ids(witness["covered_effect_class_ids"], "WITNESS_EFFECTS")
    ) != set(effects):
        raise ContractViolation("WITNESS_EFFECT_COVERAGE")
    declared_witness_hash = _require_sha256(
        witness["witness_hash"],
        "WITNESS_HASH",
    )
    if mapping_witness_hash(profile) != declared_witness_hash:
        raise IntegrityViolation("WITNESS_HASH_MISMATCH")

    roles = _require_mapping(profile["roles"], "PROFILE_ROLES")
    _require_exact_keys(
        roles,
        {
            "governance_scope",
            "operator_scope",
            "executor_scope",
            "architect_scope",
            "observer_projection_fields",
            "forbidden_operator_fields",
        },
        "PROFILE_ROLES",
    )
    expected_roles = {
        "governance_scope": ROLE_GOVERNANCE,
        "operator_scope": ROLE_OPERATOR,
        "executor_scope": ROLE_EXECUTOR,
        "architect_scope": ROLE_ARCHITECT,
    }
    if any(roles[key] != expected for key, expected in expected_roles.items()):
        raise ContractViolation("ROLE_SCOPE_DEFINITION")
    projections = set(
        _unique_ids(
            roles["observer_projection_fields"],
            "OBSERVER_PROJECTION_FIELDS",
        )
    )
    if not projections <= {"channel", "message_code", "event_time", "subject_ref"}:
        raise ContractViolation("OBSERVER_PROJECTION_EXPANSION")
    forbidden = roles["forbidden_operator_fields"]
    if not isinstance(forbidden, list) or not forbidden or not all(isinstance(item, str) for item in forbidden):
        raise ContractViolation("FORBIDDEN_OPERATOR_FIELDS")
    required_forbidden = {
        "architect_trace",
        "boundary_geometry",
        "gate_margin",
        "gate_statistics",
        "reason_vector",
        "sub_verdicts",
        "threshold_vector",
    }
    if not required_forbidden <= set(forbidden):
        raise ContractViolation("FORBIDDEN_OPERATOR_COVERAGE")

    failure = _require_mapping(profile["failure_posture"], "FAILURE_POSTURE")
    required_failure = {
        "missing_required_data",
        "ambiguity",
    }
    _require_exact_keys(failure, required_failure, "FAILURE_POSTURE")
    if dict(failure) != {
        "missing_required_data": "REFUSAL",
        "ambiguity": "MANUAL_REVIEW",
    }:
        raise ContractViolation("FIXED_FAILURE_POSTURE")

    change = _require_mapping(profile["change_control"], "CHANGE_CONTROL")
    _require_exact_keys(
        change,
        {"material_fields_require_new_version", "live_gate_override_allowed"},
        "CHANGE_CONTROL",
    )
    if (
        change["material_fields_require_new_version"] is not True
        or change["live_gate_override_allowed"] is not False
    ):
        raise ContractViolation("LIVE_GATE_OVERRIDE")

    registry = _require_mapping(profile["registry_policy"], "REGISTRY_POLICY")
    _require_exact_keys(registry, {"mode", "forbidden_fields"}, "REGISTRY_POLICY")
    if registry["mode"] != "HASH_ONLY":
        raise ContractViolation("REGISTRY_NOT_HASH_ONLY")
    required_registry_forbidden = {
        "raw_intent",
        "raw_evidence",
        "reusable_credentials",
        "gate_geometry",
        "sub_verdicts",
        "reason_vector",
    }
    if (
        not isinstance(registry["forbidden_fields"], list)
        or not all(isinstance(item, str) for item in registry["forbidden_fields"])
        or not required_registry_forbidden <= set(registry["forbidden_fields"])
    ):
        raise ContractViolation("REGISTRY_FORBIDDEN_COVERAGE")

    _deep_secret_scan(profile)


def validate_declaration(
    declaration: Mapping[str, Any],
    profile: Mapping[str, Any],
) -> None:
    required = {
        "schema_version",
        "declaration_id",
        "declaration_version",
        "created_at",
        "effective_from",
        "expires_at",
        "core_anchor",
        "profile_binding",
        "connector",
        "instance_scope",
        "structural_budget",
        "resource_limits",
        "governance",
        "interfaces",
        "mapping_witness_binding",
        "revision",
    }
    _require_exact_keys(declaration, required, "DECLARATION_FIELDS")
    if declaration["schema_version"] != "1.0.0":
        raise ContractViolation("DECLARATION_SCHEMA_VERSION")
    _require_identifier(declaration["declaration_id"], "DECLARATION_ID")
    _require_version(declaration["declaration_version"], "DECLARATION_VERSION")
    created = parse_utc(declaration["created_at"])
    effective = parse_utc(declaration["effective_from"])
    expires = parse_utc(declaration["expires_at"])
    if not created <= effective < expires:
        raise ContractViolation("DECLARATION_TIME_ORDER")
    _validate_core_anchor(declaration["core_anchor"])
    if declaration["core_anchor"] != profile["core_anchor"]:
        raise ContractViolation("PROFILE_CORE_MISMATCH")

    binding = _require_mapping(declaration["profile_binding"], "PROFILE_BINDING")
    _require_exact_keys(
        binding,
        {"profile_id", "profile_version", "profile_hash"},
        "PROFILE_BINDING",
    )
    if binding["profile_id"] != profile["profile_id"]:
        raise ContractViolation("PROFILE_ID_MISMATCH")
    if binding["profile_version"] != profile["profile_version"]:
        raise ContractViolation("PROFILE_VERSION_MISMATCH")
    if _require_sha256(binding["profile_hash"], "PROFILE_HASH") != sha256_hex(profile):
        raise IntegrityViolation("PROFILE_HASH_MISMATCH")

    connector = _require_mapping(declaration["connector"], "CONNECTOR")
    _require_exact_keys(
        connector,
        {"connector_id"},
        "CONNECTOR",
    )
    _require_identifier(connector["connector_id"], "CONNECTOR_ID")

    action_map = {item["action_id"]: item for item in profile["action_alphabet"]}
    effect_ids = {item["effect_class_id"] for item in profile["effect_classes"]}
    resource_ids = {item["resource_id"] for item in profile["resource_catalog"]}

    scope = _require_mapping(declaration["instance_scope"], "INSTANCE_SCOPE")
    _require_exact_keys(
        scope,
        {
            "action_ids",
            "effect_class_ids",
            "target_system_ids",
            "action_target_bindings",
            "scope_constraints",
        },
        "INSTANCE_SCOPE",
    )
    selected_actions = set(_unique_ids(scope["action_ids"], "SCOPE_ACTION_IDS"))
    selected_effects = set(_unique_ids(scope["effect_class_ids"], "SCOPE_EFFECT_IDS"))
    targets = set(_unique_ids(scope["target_system_ids"], "SCOPE_TARGET_IDS"))
    if not selected_actions <= set(action_map):
        raise ContractViolation("SCOPE_UNKNOWN_ACTION")
    action_target_bindings = _require_mapping(
        scope["action_target_bindings"],
        "SCOPE_ACTION_TARGET_BINDINGS",
    )
    if set(action_target_bindings) != selected_actions:
        raise ContractViolation("SCOPE_ACTION_TARGET_COVERAGE")
    for action_id, raw_targets in action_target_bindings.items():
        bound_targets = set(
            _unique_ids(raw_targets, "SCOPE_ACTION_TARGET_IDS")
        )
        if not bound_targets <= targets:
            raise ContractViolation("SCOPE_ACTION_TARGET_RANGE", action_id)
    if not selected_effects <= effect_ids:
        raise ContractViolation("SCOPE_UNKNOWN_EFFECT")
    mapped_effects = {action_map[action]["effect_class_id"] for action in selected_actions}
    if not mapped_effects <= selected_effects:
        raise ContractViolation("SCOPE_EFFECT_OMISSION")
    constraints = _require_mapping(scope["scope_constraints"], "SCOPE_CONSTRAINTS")
    if not constraints:
        raise ContractViolation("EMPTY_SCOPE_CONSTRAINTS")
    for name, values in constraints.items():
        _require_identifier(name, "SCOPE_DIMENSION_ID")
        if (
            not isinstance(values, list)
            or not values
            or any(not isinstance(value, str) or not value for value in values)
        ):
            raise ContractViolation("SCOPE_CONSTRAINT_VALUES", name)
        if len(values) != len(set(values)):
            raise ContractViolation("SCOPE_CONSTRAINT_VALUES", name)

    structural = _require_mapping(
        declaration["structural_budget"],
        "STRUCTURAL_BUDGET",
    )
    _require_exact_keys(
        structural,
        {"capacity"},
        "STRUCTURAL_BUDGET",
    )
    _require_non_negative_int(structural["capacity"], "STRUCTURAL_CAPACITY")

    # The declaration's place in its connector's revision lineage. Its shape is
    # checked here; the lineage itself is checked at activation against the
    # lineage registry (DeclarationLineage), which is what makes the revision
    # count finite and keeps a revision from replenishing the structural budget.
    revision = _require_mapping(declaration["revision"], "DECLARATION_REVISION")
    _require_exact_keys(
        revision,
        {"revision_index", "predecessor_declaration_hash", "revision_budget"},
        "DECLARATION_REVISION",
    )
    revision_index = _require_non_negative_int(revision["revision_index"], "REVISION_INDEX")
    revision_budget = _require_non_negative_int(revision["revision_budget"], "REVISION_BUDGET")
    if revision_index > revision_budget:
        raise ContractViolation(
            "REVISION_BUDGET_EXHAUSTED", f"{revision_index} > {revision_budget}"
        )
    if revision_index == 0:
        if revision["predecessor_declaration_hash"] is not None:
            raise ContractViolation("REVISION_PREDECESSOR", "genesis has no predecessor")
    else:
        _require_sha256(revision["predecessor_declaration_hash"], "REVISION_PREDECESSOR")

    if not isinstance(declaration["resource_limits"], list):
        raise ContractViolation("RESOURCE_LIMITS")
    limits: dict[str, Mapping[str, Any]] = {}
    for raw in declaration["resource_limits"]:
        limit = _require_mapping(raw, "RESOURCE_LIMIT")
        _require_exact_keys(
            limit,
            {
                "resource_id",
                "max_per_intent",
                "max_committed_per_window",
                "window_seconds",
            },
            "RESOURCE_LIMIT",
        )
        resource_id = _require_identifier(limit["resource_id"], "RESOURCE_LIMIT_ID")
        if resource_id in limits or resource_id not in resource_ids:
            raise ContractViolation("RESOURCE_LIMIT_ID", resource_id)
        max_per_intent = _require_non_negative_int(
            limit["max_per_intent"],
            "RESOURCE_MAX_PER_INTENT",
        )
        max_window = _require_non_negative_int(
            limit["max_committed_per_window"],
            "RESOURCE_MAX_WINDOW",
        )
        window_seconds = _require_non_negative_int(
            limit["window_seconds"],
            "RESOURCE_WINDOW_SECONDS",
        )
        if window_seconds == 0 or max_per_intent > max_window:
            raise ContractViolation("RESOURCE_LIMIT_ORDER", resource_id)
        limits[resource_id] = limit
    required_resources = {
        resource_id
        for action_id in selected_actions
        for resource_id in action_map[action_id]["required_resource_ids"]
    }
    if not required_resources <= set(limits):
        raise ContractViolation(
            "RESOURCE_LIMIT_COVERAGE",
            f"missing={sorted(required_resources - set(limits))}",
        )

    governance = _require_mapping(declaration["governance"], "GOVERNANCE")
    _require_exact_keys(
        governance,
        {
            "approval_owner_id",
            "authority_issuer_id",
            "revision_authority_ids",
            "no_live_gate_override",
        },
        "GOVERNANCE",
    )
    for key in (
        "approval_owner_id",
        "authority_issuer_id",
    ):
        _require_identifier(governance[key], "GOVERNANCE_ID")
    _unique_ids(governance["revision_authority_ids"], "REVISION_AUTHORITIES")
    if governance["no_live_gate_override"] is not True:
        raise ContractViolation("GOVERNANCE_CHANGE_CONTROL")

    interfaces = _require_mapping(declaration["interfaces"], "INTERFACES")
    _require_exact_keys(
        interfaces,
        {
            "off_limits_system_ids",
        },
        "INTERFACES",
    )
    off_limits = set(
        _unique_ids(
            interfaces["off_limits_system_ids"],
            "OFF_LIMITS_SYSTEMS",
            allow_empty=True,
        )
    )
    if targets & off_limits:
        raise ContractViolation("TARGET_OFF_LIMITS_OVERLAP")

    witness_binding = _require_mapping(
        declaration["mapping_witness_binding"],
        "WITNESS_BINDING",
    )
    _require_exact_keys(
        witness_binding,
        {"witness_id", "witness_hash"},
        "WITNESS_BINDING",
    )
    if witness_binding["witness_id"] != profile["mapping_witness"]["witness_id"]:
        raise ContractViolation("WITNESS_ID_MISMATCH")
    if _require_sha256(
        witness_binding["witness_hash"],
        "WITNESS_HASH",
    ) != _require_sha256(
        profile["mapping_witness"]["witness_hash"],
        "PROFILE_WITNESS_HASH",
    ):
        raise IntegrityViolation("WITNESS_BINDING_MISMATCH")


    # Action-target bindings are keyed by the selected action ids the profile
    # declares, with lists of declared target ids as values.
    _deep_secret_scan(
        declaration,
        declared_keys={id(action_target_bindings): frozenset(selected_actions)},
    )


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(timezone.utc)


class FixedClock:
    def __init__(self, instant: datetime) -> None:
        if instant.tzinfo is None:
            raise ContractViolation("TIMEZONE_REQUIRED")
        self._instant = instant.astimezone(timezone.utc)

    def now(self) -> datetime:
        return self._instant

    def advance(self, **delta: int) -> None:
        self._instant += timedelta(**delta)


PUBLIC_MESSAGE_CODE_BY_DISPOSITION: dict[str, str] = {
    "ALLOW": "EXECUTION_AUTHORIZED",
    "REFUSAL": "EXECUTION_DENIED",
    "MANUAL_REVIEW": "HUMAN_REVIEW_REQUIRED",
}

PUBLIC_MESSAGE_CODES = frozenset(PUBLIC_MESSAGE_CODE_BY_DISPOSITION.values())

# Closed architect-facing decision vocabulary. The failure-surface ratchet
# extracts the live emitters independently and requires exact equality with
# this declaration, so adding a gate outcome cannot silently widen the public
# decision language.
ARCHITECT_DECISION_CODES = frozenset(
    {
        "ACTION_OUT_OF_SCOPE",
        "ACTION_TARGET_MISMATCH",
        "ALLOW_ISSUED",
        "AUTHORITATIVE_RESOLUTION_FAILED",
        "AMBIGUOUS_INTENT",
        "AUTHORITY_EXPIRED",
        "AUTHORITY_NOT_YET_VALID",
        "AUTHORITY_REVOKED",
        "AUTHORITY_SUBJECT_MISMATCH",
        "AUTHORITY_UNKNOWN",
        "BINDING_MISMATCH",
        "CONNECTOR_MISMATCH",
        "EFFECTFUL_RESOURCE_MUST_BE_POSITIVE",
        "EFFECT_GATE_PASS",
        "EFFECT_OUT_OF_SCOPE",
        "EVIDENCE_INVALID",
        "EVIDENCE_MISSING",
        "HARD_BLOCK",
        "MANUAL_REVIEW_REQUIRED",
        "PREREQUISITE_FALSE",
        "RESOURCE_CLAIM_SET",
        "RESOURCE_MUST_BE_POSITIVE",
        "RESOURCE_MUST_BE_ZERO",
        "RESOURCE_PER_INTENT_LIMIT",
        "RESOURCE_WINDOW_LIMIT",
        "SCOPE_DIMENSION_MISMATCH",
        "SCOPE_VALUE_OUT_OF_RANGE",
        "STRUCTURAL_BUDGET_EXHAUSTED",
        "TARGET_OUT_OF_SCOPE",
    }
)


class AppendOnlyLedger:
    """In-memory signed hash chain used only as a reference behavior."""

    def __init__(
        self,
        signing_key: bytes,
        clock: SystemClock | FixedClock,
        event_signer: EventSigner | None = None,
    ) -> None:
        if not signing_key:
            raise ContractViolation("SIGNING_KEY_REQUIRED")
        if event_signer is None:
            # One signature contract for the whole package: the default event
            # signer emits the same versioned detached envelope as the permit
            # surface, so independent chain verifiers see a single shape.
            event_signer = HmacDetachedSigner(signing_key, "ledger-hmac")
        if not callable(getattr(event_signer, "sign", None)) or not callable(
            getattr(event_signer, "verify", None)
        ):
            raise ContractViolation("EVENT_SIGNER_INVALID")
        self._key = signing_key
        self._clock = clock
        self._event_signer = event_signer
        self._events: list[dict[str, Any]] = []

    def append(
        self,
        event_type: str,
        actor_role: str,
        subject_ref: str,
        payload: Mapping[str, Any],
        declared_keys: dict[int, frozenset[str]] | None = None,
    ) -> str:
        _require_identifier(event_type, "EVENT_TYPE")
        _require_identifier(subject_ref, "EVENT_SUBJECT")
        _deep_secret_scan(payload, declared_keys=declared_keys)
        previous = self._events[-1]["event_hash"] if self._events else "0" * 64
        body = {
            "event_index": len(self._events),
            "event_time": utc_text(self._clock.now()),
            "event_type": event_type,
            "actor_role": actor_role,
            "subject_ref": subject_ref,
            "payload": copy.deepcopy(dict(payload)),
            "previous_event_hash": previous,
        }
        event_hash = sha256_hex(body)
        signature = dict(self._event_signer.sign(event_hash.encode("ascii")))
        event = {
            **body,
            "event_hash": event_hash,
            "signature": signature,
        }
        self._events.append(event)
        return event_hash

    def verify(self) -> bool:
        """Report whether the recorded chain still holds.

        Returns False for a chain that does not verify: a broken index, a
        broken back-link, a hash that does not match, a malformed signature
        envelope, or a signature that fails.

        Raises ContractViolation when a stored event carries a value that
        cannot be canonicalised at all. That is not a verdict about the chain
        either: the bytes to hash cannot be formed. Each form leaves under its
        own code, measured: a non-finite number as CANONICAL_JSON_INVALID, a
        key that is not text as JSON_OBJECT_KEY_TYPE, a structure past
        MAX_NESTING_DEPTH as NESTING_DEPTH_EXCEEDED - `canonical_json` catches
        what the encoder raises and re-raises a ContractViolation untouched,
        so the walk's own codes reach the caller. The hostile-value sweep
        drives all three beside the integrity refusal, so each code is pinned
        by a run rather than by this paragraph.

        Raises IntegrityViolation("EVENT_SIGNER_REQUIRED") for the cases that
        are not an answer about the chain but the absence of any means to
        answer: a persisted signed chain read back under a signer that does
        not declare the envelope's algorithm and key_id. The two channels are
        deliberate and distinct - "the chain does not verify" and "nothing
        here can verify it" are different facts, and collapsing them would
        lose the second. Callers that read the bool must therefore let this
        exception through.

        The separation runs on DECLARED signer identity, and that is as far as
        it reaches. A signer presenting the envelope's key_id with different
        key material is indistinguishable from a forger by construction, so it
        stays a chain verdict; a signer that does not declare both cannot be
        compared at all. The signature envelope is also outside the event
        hash, so a writer who can reach the stored chain can choose which of
        the two labels an operator sees. Both remain the same fail-closed
        refusal.
        """
        previous = "0" * 64
        for index, event in enumerate(self._events):
            if event.get("event_index") != index:
                return False
            if event.get("previous_event_hash") != previous:
                return False
            # Not copied. A copy here would have no reader - `sha256_hex` walks this
            # mapping through `_plain_json`, which builds fresh containers and mutates
            # nothing - and it would run BEFORE the walk, as the first thing a deep stored
            # value meets: measured, with a copy here a payload 600 levels deep leaves
            # verify() and the public read as a bare RecursionError, while the walk refuses
            # at 65 by its own code. A copy taken ahead of a guard is a guard's worth of
            # depth spent before the guard.
            body = {
                key: value
                for key, value in event.items()
                if key not in {"event_hash", "signature"}
            }
            expected_hash = sha256_hex(body)
            # A stored hash that is not ASCII text is a hash that does not
            # match; compare_digest raises on it rather than answering, so the
            # type is settled first and the verdict stays False.
            stored_hash = event.get("event_hash")
            if (
                not isinstance(stored_hash, str)
                or not stored_hash.isascii()
                or not hmac.compare_digest(stored_hash, expected_hash)
            ):
                return False
            signature = event.get("signature")
            if (
                not isinstance(signature, Mapping)
                or set(signature) != SIGNATURE_ENVELOPE_FIELDS
            ):
                return False
            declared_algorithm = getattr(self._event_signer, "ALGORITHM", None)
            declared_key_id = getattr(self._event_signer, "key_id", None)
            if (
                declared_algorithm is not None
                and declared_key_id is not None
                and (
                    signature.get("algorithm") != declared_algorithm
                    or signature.get("key_id") != declared_key_id
                )
            ):
                # The configured signer cannot speak for this envelope at all:
                # a different algorithm, or the same algorithm under a
                # different declared key. Signer configuration is deliberately
                # not stored, so both are the absence of any means to answer
                # rather than an answer about the chain, and both fail closed
                # and loudly. Recognising the signer by what it DECLARES and
                # not by its type is what lets the second case be seen: a
                # rotated key read back as a forged chain is the report this
                # separation exists to prevent.
                #
                # The EventSigner protocol requires only sign and verify, so a
                # signer that does not declare BOTH cannot be compared this
                # way; for it the two facts collapse back into False. That is
                # a named limit of this check, not an oversight.
                raise IntegrityViolation("EVENT_SIGNER_REQUIRED")
            if not self._event_signer.verify(
                expected_hash.encode("ascii"),
                signature,
            ):
                return False
            previous = expected_hash
        return True

    def head(self) -> dict[str, Any]:
        return {
            "event_count": len(self._events),
            "head_hash": self._events[-1]["event_hash"]
            if self._events
            else "0" * 64,
        }

    def events_copy(self) -> list[dict[str, Any]]:
        return copy.deepcopy(self._events)

    def _restore_events(self, events: list[dict[str, Any]]) -> None:
        self._events = events


def refuse_stored_artefact(connection: "sqlite3.Connection", statements):
    """Run statements on a connection, naming a stored artefact rather than escaping.

    One home, because the class is wider than one statement: guarding the header read
    alone leaves the statement that follows it on the same connection, the create,
    unguarded. Measured: a database whose first hundred bytes are a valid header and
    whose schema page is overwritten passes `PRAGMA schema_version` and then raises
    `sqlite3.DatabaseError: database disk image is malformed` out of an unguarded
    create, past both stores, which is the class both stores exist to close.

    Returns None when every statement ran, and the artefact detail paired with its driver
    error when one of them says the file is not our store. The RAISE stays with the caller,
    and that is a decision rather than a style: the refusal vocabulary belongs to the
    caller's module, and a raise whose exception class and code arrive as arguments is a
    raise no static reader of this tree can classify: raised here, it would be an
    emission point the static ratchet check cannot attribute.

    The connection is closed on the path this function answers - a `sqlite3.DatabaseError`,
    whether it becomes a refusal or is re-raised. Why here, given that both callers close
    their own: because this function RETURNS on the refusal path rather than raising, and
    a returned connection is one no statement in this function still owns. On the re-raise
    path that reason does not apply - the exception reaches a caller that closes its own -
    and the close runs there only because it stands before the branch deciding between the
    two. Both callers
    close their own as well - the bridge wraps its connection in `closing(...)`, the state
    store in a `try/finally` - so on the refusal path the connection is closed twice, which
    sqlite3 permits. Twice and known beats once and assumed. NOT on every path: anything
    that is not a `sqlite3.DatabaseError` leaves through here with the connection open,
    because that is the only class the handler catches. `MemoryError`, the shape
    `SQLITE_NOMEM` takes, is the live example; a `TypeError` from a statement that is not a
    string is another, and unreachable while both callers pass literals. Said as a class
    with an example rather than as the example alone, which would read as a complete list.
    Both callers close their own - one through `closing(...)`, one through a `finally` - so
    widening the code here would duplicate what the callers already guarantee. And on
    success - `None`, every statement run - the connection is left open
    on purpose, because it is the caller's: the bridge commits the create on it, and the
    state store closes it in its `finally`.
    """
    for statement in statements:
        try:
            connection.execute(statement)
        except sqlite3.DatabaseError as exc:
            unreadable = refuse_unreadable_database(exc)
            connection.close()
            if unreadable is None:
                raise
            return unreadable, exc
    return None


def refuse_unreadable_database(exc: "sqlite3.DatabaseError") -> str | None:
    """Say whether a driver error means "this is not our store", or is transient.

    One home, because both stores ask it and the distinction is not obvious. The statements
    that read a stored table's columns are themselves statements: a path holding bytes that
    are not a SQLite database makes the first of them raise `sqlite3.DatabaseError`, before
    any guard sees a value, and that is the class both stores exist to close - a stored
    artefact leaving the refusal vocabulary - one layer above the values.

    The transient class is named POSITIVELY, by the driver's own error names, and not as
    "every OperationalError": a database whose stored table is a virtual table naming a
    module this build lacks makes `PRAGMA table_xinfo` raise `OperationalError: no such
    module`, which is not transient at all - it is a permanent property of that file
    against this build - and re-raising it as transient would put a raw driver error
    outside the refusal vocabulary, one layer above the values, which is the class both
    stores exist to close. Measured on this build (sqlite 3.45.3):
    a locked database is SQLITE_BUSY, an unopenable file is SQLITE_CANTOPEN, a path of
    foreign bytes is SQLITE_NOTADB, and `no such module` is plain SQLITE_ERROR.

    Which side is which is the second decision on this point. Naming the transient side
    positively does not make its COMPLEMENT the artefact side. Measured over eleven error
    names: five belong to neither, `SQLITE_IOERR`, `SQLITE_NOMEM`, `SQLITE_FULL`,
    `SQLITE_INTERRUPT` and `SQLITE_PROTOCOL`; refused as `unreadable: <name>`, they would
    land under codes whose only declared meaning is that the table's columns are not ours.
    A full disk would be published as an integrity verdict about a database that is
    correct, and the caller would lose the exception type that tells it to retry.

    That count is a measurement, not the rows: the suite drives each code by name on the
    side it belongs to, with the class the driver raises for each, and two shapes beside
    them, an extended code and an error the driver did not code at all. `SQLITE_NOMEM` has
    no row: the driver answers that code with MemoryError, which no `except
    sqlite3.DatabaseError` catches, so this function never sees it and a row about it
    would ask a shape that never arrives.

    So an error is a verdict about the stored artefact only when it SAYS so: the file is
    not a database, its schema is malformed, or a statement against that schema failed -
    `no such module` on a virtual table is the live example. The function therefore holds
    ONE list, the artefact codes, and every code not in it keeps its own type, because a
    fault we cannot attribute to the artefact is not a statement about the artefact. The
    transient codes are named where they are pinned - in the bridge suite's by-name rows,
    which drive both sides with the class the driver raises for each.

    SQLITE_SCHEMA is not an artefact code. Its row takes the class from the module's
    documented mapping, because no test here can provoke the code, and by the criterion
    above it does not belong in the list: it says the schema changed while a statement
    ran - after the driver, which prepares with `prepare_v2`, has already re-prepared the
    statement and tried again - which is a concurrent change, not a property of whose
    table this is. It keeps its type, beside SQLITE_BUSY.

    Keyed on the driver's BASE code, not on its name. The driver reports EXTENDED result
    codes - measured, a primary-key violation arrives as SQLITE_CONSTRAINT_PRIMARYKEY,
    1555 - and SQLite defines an extended code as the base code with high bits set, so
    the low byte is the base. A table keyed by base names would let an extended
    artefact code keep its type: SQLITE_CORRUPT_INDEX is 779, whose low byte is
    SQLITE_CORRUPT. The detail keeps the base wording, because the base is what the
    refusal is about.

    But the fold is not general: applied to every base it would open a hole of its own.
    Under SQLITE_CORRUPT the extensions all say corruption - _VTAB, _SEQUENCE,
    _INDEX - so the low byte answers for them. Under SQLITE_ERROR they say something
    else entirely: SQLITE_ERROR_RETRY, 513, is an instruction to try the statement again,
    and SQLITE_ERROR_SNAPSHOT, 769, is about a WAL snapshot that has moved on. Both mask
    to 1, and a fold over every base would publish them as "unreadable: SQLITE_ERROR" - a
    PERMANENT verdict about the
    file, which is the exact defect this function's own account describes one paragraph
    above: a transient condition named as permanent takes from the caller the exception
    type that would have told it to retry. Measured on this build, all three names exist
    and all three mask to 1. So the fold is per-base and named: only the families whose
    extensions carry the base's meaning are folded, and the rest must match exactly.

    An error with NO code gets no verdict and keeps its type. A fallback type test -
    every DatabaseError that is not an OperationalError read as "not a database" - would
    serve only builds before 3.11, which lack the attribute and are not supported; on the
    supported ones it would be reached only by errors the MODULE raises itself, with no
    SQLite code behind them: measured on 3.12.9, a statement on a closed connection and a
    wrong binding count are ProgrammingError with no code, and a fallback would publish
    both as a verdict that the stored file is not a database. A fault in the caller is not
    a statement about the file. Named limit: on a build before 3.11 a
    driver error carries no code either, so there a corrupt file keeps its type too; this
    function does not guess from message text.

    Returns the detail to refuse with, or None to re-raise.
    """
    artefact = {sqlite3.SQLITE_NOTADB: "not a database",
                sqlite3.SQLITE_CORRUPT: "malformed database",
                sqlite3.SQLITE_ERROR: "unreadable: SQLITE_ERROR",
                sqlite3.SQLITE_FORMAT: "unreadable: SQLITE_FORMAT",
                # One extension of SQLITE_ERROR named on its own, because the family is
                # not foldable and this member is not transient: a stored table declared
                # with a collation this build does not register raises
                # SQLITE_ERROR_MISSING_COLLSEQ, and no retry makes the collation appear.
                # Measured: a table created with a custom collation and reopened on a
                # connection without it answers `no such collation sequence` as an
                # OperationalError carrying this extended code, and the classifier said
                # None, so the store re-raised a raw driver error out of a public call.
                # Its two siblings stay off this side and keep their own type: RETRY is an
                # instruction to try again, SNAPSHOT is about a moved WAL snapshot.
                sqlite3.SQLITE_ERROR_MISSING_COLLSEQ: "unreadable: missing collation"}
    # The families whose extended codes mean what their base means. Only SQLITE_CORRUPT
    # qualifies on this build: its three extensions all report corruption. A base absent
    # from this set answers for itself alone, so an extension of it keeps its own type
    # rather than inheriting a verdict nobody measured.
    foldable = frozenset({sqlite3.SQLITE_CORRUPT})
    code = getattr(exc, "sqlite_errorcode", None)
    if isinstance(code, bool) or not isinstance(code, int):
        return None
    if code in artefact:
        return artefact[code]
    base = code & 0xFF
    if base in foldable:
        return artefact[base]
    return None


def _decode_stored_text(raw: bytes) -> str:
    """Decode a stored TEXT column without failing inside the driver.

    The default factory raises on bytes that are not valid UTF-8, and it raises at the
    fetch - before the type and encoding guards that every stored value is supposed to
    meet, and as a driver error that no refusal code describes. With surrogateescape the
    undecodable bytes survive as lone surrogates and the value reaches those guards.

    What refuses it there is each store's own rule, not one rule: the state store by the
    ASCII check its three hashed and MAC'd columns already carry, the bridge by a round
    trip through `encode`. The round trip is chosen because its subject is the write-back:
    it refuses exactly what cannot be stored again, which is where the value would die.
    Measured, and NOT a live difference today: every value the bridge itself writes into
    `last_error` is a code or an exception's type name, both ASCII, so nothing in that
    module tells the two predicates apart, and swapping one for the other leaves the whole
    bridge suite green. The round trip stays right if a future writer stores text.

    Nothing else changes: bytes that decode as UTF-8 decode identically here.
    """
    return raw.decode("utf-8", "surrogateescape")


def columns_detail(declared: Iterable[str], present: Iterable[str]) -> str:
    """Say what is wrong with a stored table's columns, or nothing when they agree.

    One home for the whole comparison, not only for the sentence. Both stores refuse the
    same class, and while each took its own set differences the two could drift - one
    sorted its names, the other kept declaration order, so the same fault read differently
    depending on which store saw it - and both told the same untruth about a table that is
    not there: `PRAGMA table_xinfo`, the read both stores make, answers an absent table with
    no rows at all, as `table_info` does, so every
    declared name fell into "missing" and the caller was handed a sentence describing a
    malformed table where there was none. An empty `present` is therefore its own answer.
    """
    declared = set(declared)
    present = set(present)
    # `declared and` matters: with nothing declared and nothing present the two sets AGREE,
    # and the answer is the empty sentence the equality earns. Without that clause the
    # absent-table answer would be a claim about a database made from the caller's own
    # empty argument - both callers pass a module constant, so it is unreachable today,
    # and the fix is a narrower branch rather than a new refusal nobody can classify.
    if declared and not present:
        return "table absent"
    missing = declared - present
    undeclared = present - declared
    parts = []
    if missing:
        parts.append("missing " + ",".join(sorted(missing)))
    if undeclared:
        parts.append("undeclared " + ",".join(sorted(undeclared)))
    return "; ".join(parts)


class SQLiteStateStore:
    """Single-node durable state for one or more declaration hashes."""

    _SCHEMA = """
        CREATE TABLE IF NOT EXISTS ledger_state (
            declaration_hash TEXT PRIMARY KEY,
            profile_hash TEXT NOT NULL,
            state_json TEXT NOT NULL,
            state_hash TEXT NOT NULL,
            state_mac TEXT NOT NULL
        ) WITHOUT ROWID
    """

    def __init__(self, path: str | Path) -> None:
        if isinstance(path, bool) or not isinstance(path, (str, Path)):
            raise ContractViolation("STATE_PATH")
        if str(path) == ":memory:":
            raise ContractViolation("STATE_PATH_NOT_DURABLE")
        self.path = Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = self._connect(require_table=False)
        try:
            # Under the same classifier as the prologue above it: these are statements
            # that touch the file, and a driver error from one of them belongs to the
            # refusal vocabulary rather than to the caller.
            #
            # SHADOWED here, and said so rather than implied: on THIS store the prologue
            # runs four statements under one guard, and both stored artefacts measured
            # reach it first - a path of foreign bytes at `PRAGMA schema_version`, and a
            # valid header over a corrupt schema page at `PRAGMA synchronous=FULL`. What
            # would reach this guard is a file that survives all four and fails on the
            # journal mode or on the create. None is exhibited, so no test witnesses this
            # site, and the two cases in the suite that look like its witnesses are
            # witnesses of the prologue.
            #
            # The bridge is the opposite case: its prologue guards `PRAGMA schema_version`
            # alone, so there the create is the statement a file of exactly this shape
            # reaches, and without its guard it leaves as a raw driver error. Same shape,
            # different reach - which is the reason this guard is kept and disclosed rather
            # than removed as unreachable.
            # Through the translator, like the row statements and the commit. The
            # helper asks `refuse_unreadable_database` about a driver error, and that
            # function answers None for the CONSTRAINT class on purpose - a constraint
            # failure is not "this file is not our store" - so an `IntegrityError` from
            # the create WOULD leave raw, past this module's vocabulary; none has been
            # seen to. Measured, no statement these constructors issue can produce one
            # today: a
            # `CREATE TABLE IF NOT EXISTS` over a foreign table raises nothing, and DDL
            # reaches that class only through a UNIQUE INDEX over stored duplicates,
            # which neither schema builds: this table's key is the table itself (WITHOUT
            # ROWID), and the bridge's primary-key index is built with its table, over no
            # rows - measured. The guard is one `with`, and the day a schema
            # grows such an index it is already here - with one caveat for that day: the
            # translator's detail, "constraint not declared by this store", is worded for a
            # ROW write, and stored rows breaking a new unique index would need their own.
            with self._translate():
                refusal = refuse_stored_artefact(
                    connection, ("PRAGMA journal_mode=WAL", self._SCHEMA))
            if refusal is not None:
                detail, cause = refusal
                raise IntegrityViolation("STATE_COLUMNS", detail) from cause
        finally:
            connection.close()
        # The connection above skips the column guard, because the table may not exist yet,
        # and the schema statement does nothing when a foreign table is already there. This
        # checked open refuses such a table where the store is opened, not at the first read.
        self._connect().close()

    _COLUMNS = ("declaration_hash", "profile_hash", "state_json", "state_hash", "state_mac")
    # The column the create statement makes the key of this WITHOUT ROWID table.
    _KEY = frozenset({"declaration_hash"})

    def _connect(self, *, require_table: bool = True) -> sqlite3.Connection:
        connection = sqlite3.connect(
            str(self.path),
            timeout=30.0,
            isolation_level=None,
        )
        # These are the first statements to touch the file, and a path holding bytes that
        # are not a SQLite database makes one of them raise before any guard runs - the
        # same class as a stored value leaving the vocabulary, one layer up. The helper
        # decides which driver errors mean "not our store" and which are transient.
        try:
            # `schema_version` first and deliberately: it reads the database header, while
            # a connection-level setting such as `busy_timeout` touches no file at all. The
            # guard must not depend on which of the settings below happens to reach disk.
            connection.execute("PRAGMA schema_version")
            connection.execute("PRAGMA busy_timeout=30000")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA trusted_schema=OFF")
        except sqlite3.DatabaseError as exc:
            detail = refuse_unreadable_database(exc)
            connection.close()
            if detail is None:
                raise
            raise IntegrityViolation("STATE_COLUMNS", detail) from exc
        # A TEXT column holding bytes that are not valid UTF-8 fails inside the
        # driver at the fetch, as sqlite3.OperationalError, before any guard here
        # sees the value when the engine is already serving - a stored form no declared
        # code describes, which the wire then answers as an internal failure. Decoding
        # with surrogateescape
        # hands the guards a string instead: it is not ASCII, so the column's own
        # refusal names it. Valid values decode exactly as before.
        connection.text_factory = _decode_stored_text
        if require_table:
            # The store opens a table it did not create when one is already
            # there, so the table's columns are checked before any statement
            # names one: a missing column raised sqlite3.OperationalError past
            # the refusal vocabulary instead of an integrity code.
            # Both directions. A table with every declared column plus others is not
            # this store's table, and the store says so where it opens it. The reason is
            # not the outbox's: that decoder builds its record from `SELECT *`, so an
            # undeclared column leaves through a public read; here the read names its four
            # columns and an extra one is never returned. What the check buys here is that
            # a foreign table is refused as such instead of being written into.
            # Guarded for the same reason as the statements above: a database whose header
            # passed but whose schema page is unreadable fails HERE rather than there.
            try:
                columns = list(connection.execute("PRAGMA table_xinfo(ledger_state)"))
            except sqlite3.DatabaseError as exc:
                detail = refuse_unreadable_database(exc)
                connection.close()
                if detail is None:
                    raise
                raise IntegrityViolation("STATE_COLUMNS", detail) from exc
            detail = columns_detail(self._COLUMNS, {row[1] for row in columns})
            if detail:
                connection.close()
                raise IntegrityViolation("STATE_COLUMNS", detail)
            # And its KEY, which the names alone do not ask for. A create does nothing
            # when a foreign table of the name is already there and does not retrofit a
            # constraint, so a table with these five columns and no primary key passes the
            # names - and this one is a WITHOUT ROWID table whose key IS the table. The rows
            # just read report it: `table_xinfo` gives each column's position in the key,
            # zero outside it. Measured on the outbox, whose key is the same question one
            # module over: without it two rows sharing the identifiers live in the table
            # and the reader answers with whichever comes first.
            key = {row[1] for row in columns if row[5]}
            if key != self._KEY:
                connection.close()
                raise IntegrityViolation(
                    "STATE_COLUMNS",
                    "primary key %s" % (", ".join(sorted(key)) if key else "absent"))
        return connection

    @contextmanager
    def _translate(self):
        """Translate a driver error into this store's vocabulary, opening nothing.

        Named `_rows` until the bridge grew a `_rows` of its own that OPENS the outbox and
        yields a connection, while its translation-only half is called `_translate`. One
        name then carried two contracts in two files that send the reader from one to the
        other, so this one takes the name that says what it does. It guards the statements
        that read and write ROWS, as the prologue guards its own.

        The prologue and the create are guarded where they stand; these are the rest.
        Measured: a corrupt data page under an intact schema page passes the header read
        and the column read, and the row read then left `database disk image is malformed`
        out of a public call on a re-opened engine.

        A constraint failure is answered separately and deliberately. This store writes all
        five of its columns and upserts on its own key, so it cannot violate its own
        declaration; a constraint that fires is one the stored table carries and this store
        did not declare. Measured: a table with these five names and
        `CHECK (length(state_json) < 10)` is accepted by the name guard - which compares
        names by design, so the hostile-value sweep can build a typeless table - and the
        first write then left a raw IntegrityError.
        """
        try:
            yield
        except sqlite3.IntegrityError as exc:
            raise IntegrityViolation(
                "STATE_COLUMNS",
                "constraint not declared by this store",
            ) from exc
        except sqlite3.DatabaseError as exc:
            unreadable = refuse_unreadable_database(exc)
            if unreadable is None:
                raise
            raise IntegrityViolation("STATE_COLUMNS", unreadable) from exc

    def begin_immediate(self) -> sqlite3.Connection:
        connection = self._connect()
        try:
            with self._translate():
                connection.execute("BEGIN IMMEDIATE")
        except BaseException:
            connection.close()
            raise
        return connection

    @staticmethod
    def _encode(state: Mapping[str, Any]) -> str:
        return json.dumps(
            state,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )

    def load(
        self,
        connection: sqlite3.Connection,
        declaration_hash: str,
        profile_hash: str,
        signing_key: bytes,
    ) -> dict[str, Any] | None:
        # The fetch is inside the guard, not only the execute: a corrupt page can raise
        # when the row is read as well as when the statement is prepared.
        with self._translate():
            row = connection.execute(
                "SELECT profile_hash, state_json, state_hash, state_mac "
                "FROM ledger_state WHERE declaration_hash = ?",
                (declaration_hash,),
            ).fetchone()
        if row is None:
            return None
        stored_profile_hash, state_json, state_hash, state_mac = row
        if stored_profile_hash != profile_hash:
            raise IntegrityViolation("STATE_PROFILE_MISMATCH")
        # The writer stores ASCII text in all three columns, so a column that
        # is not ASCII text was not written by it. The type and encoding are
        # checked BEFORE hashing and comparing: `.encode("ascii")` raises
        # UnicodeEncodeError on non-ASCII text and AttributeError on bytes, and
        # `hmac.compare_digest` raises TypeError on non-ASCII text or bytes, so
        # a tampered row left the refusal vocabulary instead of answering with
        # the code it names.
        if not (
            isinstance(state_json, str)
            and state_json.isascii()
            and isinstance(state_hash, str)
            and state_hash.isascii()
        ):
            raise IntegrityViolation("STATE_HASH_FAILURE")
        expected_hash = hashlib.sha256(state_json.encode("ascii")).hexdigest().upper()
        if not hmac.compare_digest(state_hash, expected_hash):
            raise IntegrityViolation("STATE_HASH_FAILURE")
        # The MAC's subject is the digest recomputed from the stored text, not the stored
        # hash column. Today the two are the SAME STRING here - control reaches this line
        # only after the comparison above succeeded - so no stored row can tell the forms
        # apart, and this is defence in depth rather than a live distinction: the binding
        # survives a future removal or reordering of that comparison, which is the only
        # way the two subjects could ever differ.
        expected_mac = hmac_hex(signing_key, expected_hash)
        if not (
            isinstance(state_mac, str) and state_mac.isascii()
        ) or not hmac.compare_digest(state_mac, expected_mac):
            raise IntegrityViolation("STATE_MAC_FAILURE")
        # Authenticated is not well-formed: a holder of the key can store text the
        # parser refuses, or nesting past the parser's own recursion limit.
        try:
            value = json.loads(state_json)
        except (RecursionError, ValueError) as exc:
            raise IntegrityViolation("STATE_SHAPE", "state_json") from exc
        if not isinstance(value, dict):
            raise IntegrityViolation("STATE_SHAPE")
        return value

    def read(
        self,
        declaration_hash: str,
        profile_hash: str,
        signing_key: bytes,
    ) -> dict[str, Any] | None:
        connection = self._connect()
        try:
            with self._translate():
                connection.execute("BEGIN")
            value = self.load(
                connection,
                declaration_hash,
                profile_hash,
                signing_key,
            )
            with self._translate():
                connection.commit()
            return value
        except BaseException:
            if connection.in_transaction:
                with self._translate():
                    connection.rollback()
            raise
        finally:
            connection.close()

    def save(
        self,
        connection: sqlite3.Connection,
        declaration_hash: str,
        profile_hash: str,
        signing_key: bytes,
        state: Mapping[str, Any],
    ) -> None:
        state_json = self._encode(state)
        state_hash = hashlib.sha256(state_json.encode("ascii")).hexdigest().upper()
        state_mac = hmac_hex(signing_key, state_hash)
        with self._translate():
            connection.execute(
                "INSERT INTO ledger_state "
                "(declaration_hash, profile_hash, state_json, state_hash, state_mac) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(declaration_hash) DO UPDATE SET "
                "profile_hash = excluded.profile_hash, "
                "state_json = excluded.state_json, "
                "state_hash = excluded.state_hash, "
                "state_mac = excluded.state_mac",
                (
                    declaration_hash,
                    profile_hash,
                    state_json,
                    state_hash,
                    state_mac,
                ),
            )


LINEAGE_RECORD_FIELDS = frozenset(
    {
        "connector_id", "head_declaration_hash", "revision_index", "revision_budget",
        "state", "successor_declaration_hash", "carried_capacity", "effective_capacity",
    }
)


class DeclarationLineage:
    """The revision lineage of declarations: one lineage per connector.

    A new declaration version used to start a new accounting instance with the full
    declared capacity, with no count of revisions and no link to its predecessor, so
    governance could reverse an exhausted structural budget by re-declaring. In the
    NC2.5 core the execution and revision budgets are separate and consuming one
    cannot replenish the other. This registry is the governance record that holds
    that line for one connector:

    * the genesis declaration (revision_index 0) opens the lineage and fixes its
      revision_budget; a second genesis for the same connector is refused;
    * the head is closed for one named successor, recording the structural capacity
      it carries: the predecessor's remaining capacity less its active reservations;
    * the successor is admitted only as the next index after a closed head that
      names it, under the same budget and within it, and its effective capacity is
      the lesser of its declared capacity and the carried capacity, so a revision
      never adds capacity;
    * only the open head may admit new work.

    Records are canonical JSON with an HMAC under the registry key, stored in
    SQLite (``path``) or in memory (``path=None``, one process). Like the engine's
    state store it authenticates bytes, not their place in time: a genuine older
    registry file restored before a cold start is not detected, and production
    needs an independent monotonic anchor for it as for the state.
    """

    _SCHEMA = """
        CREATE TABLE IF NOT EXISTS declaration_lineage (
            connector_id TEXT PRIMARY KEY,
            record_json TEXT NOT NULL,
            record_mac TEXT NOT NULL
        ) WITHOUT ROWID
    """

    def __init__(self, signing_key: bytes, path: str | Path | None = None) -> None:
        if type(signing_key) is not bytes or not signing_key:
            raise ContractViolation("LINEAGE_KEY_REQUIRED")
        self._key = signing_key
        self._lock = threading.RLock()
        self._memory: dict[str, tuple[str, str]] | None = None
        self._path: Path | None = None
        if path is None:
            self._memory = {}
            return
        if isinstance(path, bool) or not isinstance(path, (str, Path)) or str(path) == ":memory:":
            raise ContractViolation("LINEAGE_PATH")
        self._path = Path(path).expanduser().resolve()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self._path, isolation_level=None)
        try:
            connection.execute(self._SCHEMA)
        finally:
            connection.close()

    def _seal(self, record: Mapping[str, Any]) -> tuple[str, str]:
        text = canonical_json(record).decode("utf-8")
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest().upper()
        return text, hmac_hex(self._key, digest)

    def _open(self, connector_id: str, stored: tuple[Any, Any] | None) -> dict[str, Any] | None:
        if stored is None:
            return None
        text, mac = stored
        if not isinstance(text, str) or not isinstance(mac, str) or not mac.isascii():
            raise IntegrityViolation("LINEAGE_MAC_FAILURE", connector_id)
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest().upper()
        if not hmac.compare_digest(mac, hmac_hex(self._key, digest)):
            raise IntegrityViolation("LINEAGE_MAC_FAILURE", connector_id)
        try:
            record = json.loads(text)
        except (RecursionError, ValueError) as exc:
            raise IntegrityViolation("LINEAGE_SHAPE", connector_id) from exc
        try:
            if not isinstance(record, dict) or set(record) != LINEAGE_RECORD_FIELDS:
                raise ContractViolation("LINEAGE_SHAPE")
            if record["connector_id"] != connector_id:
                raise ContractViolation("LINEAGE_SHAPE")
            _require_sha256(record["head_declaration_hash"], "LINEAGE_SHAPE")
            _require_non_negative_int(record["revision_index"], "LINEAGE_SHAPE")
            _require_non_negative_int(record["revision_budget"], "LINEAGE_SHAPE")
            _require_non_negative_int(record["effective_capacity"], "LINEAGE_SHAPE")
            if record["state"] == "OPEN":
                if record["successor_declaration_hash"] is not None or record["carried_capacity"] is not None:
                    raise ContractViolation("LINEAGE_SHAPE")
            elif record["state"] == "CLOSED":
                _require_sha256(record["successor_declaration_hash"], "LINEAGE_SHAPE")
                _require_non_negative_int(record["carried_capacity"], "LINEAGE_SHAPE")
            else:
                raise ContractViolation("LINEAGE_SHAPE")
            if record["revision_index"] > record["revision_budget"]:
                raise ContractViolation("LINEAGE_SHAPE")
        except ContractViolation as exc:
            raise IntegrityViolation("LINEAGE_SHAPE", connector_id) from exc
        return record

    @contextmanager
    def _transaction(self):
        with self._lock:
            if self._memory is not None:
                memory = self._memory
                staged: dict[str, tuple[str, str]] = {}

                def read(connector_id: str) -> dict[str, Any] | None:
                    return self._open(connector_id, staged.get(connector_id, memory.get(connector_id)))

                def write(record: Mapping[str, Any]) -> None:
                    staged[record["connector_id"]] = self._seal(record)

                yield read, write
                memory.update(staged)
                return
            connection = sqlite3.connect(self._path, isolation_level=None)
            # Rolled back in `finally` unless the COMMIT ran, rather than in an
            # `except` that re-raises: the exception travels on unchanged either
            # way, and the failure surface gains no re-raise site of its own.
            committed = False
            try:
                connection.execute("BEGIN IMMEDIATE")

                def read(connector_id: str) -> dict[str, Any] | None:
                    row = connection.execute(
                        "SELECT record_json, record_mac FROM declaration_lineage "
                        "WHERE connector_id = ?",
                        (connector_id,),
                    ).fetchone()
                    return self._open(connector_id, row)

                def write(record: Mapping[str, Any]) -> None:
                    text, mac = self._seal(record)
                    connection.execute(
                        "INSERT INTO declaration_lineage VALUES (?,?,?) "
                        "ON CONFLICT(connector_id) DO UPDATE SET "
                        "record_json=excluded.record_json, record_mac=excluded.record_mac",
                        (record["connector_id"], text, mac),
                    )

                yield read, write
                connection.execute("COMMIT")
                committed = True
            finally:
                if not committed and connection.in_transaction:
                    connection.execute("ROLLBACK")
                connection.close()

    def record(self, connector_id: str) -> dict[str, Any] | None:
        """The lineage record of a connector, or None; a read for audit and tests."""
        with self._transaction() as (read, _write):
            record = read(_require_identifier(connector_id, "REVISION_LINEAGE_UNKNOWN"))
        return copy.deepcopy(record)

    def admit(
        self,
        connector_id: str,
        declaration_hash: str,
        revision_index: int,
        revision_budget: int,
        predecessor_declaration_hash: str | None,
        declared_capacity: int,
    ) -> int:
        """Admit a declaration as the lineage head; return its effective structural capacity.

        Idempotent for the declaration that is already the open head, so an activation
        whose local state was lost can be repeated without moving the lineage twice.
        """
        with self._transaction() as (read, write):
            record = read(connector_id)
            if (
                record is not None
                and record["head_declaration_hash"] == declaration_hash
                and record["state"] == "OPEN"
                and record["revision_index"] == revision_index
            ):
                return record["effective_capacity"]
            if revision_index == 0:
                if record is not None:
                    raise ContractViolation("REVISION_LINEAGE_EXISTS", connector_id)
                effective = declared_capacity
            else:
                if record is None:
                    raise ContractViolation("REVISION_LINEAGE_UNKNOWN", connector_id)
                if record["revision_budget"] != revision_budget:
                    raise ContractViolation(
                        "REVISION_BUDGET_CHANGED",
                        f"{revision_budget} != {record['revision_budget']}",
                    )
                if record["head_declaration_hash"] != str.upper(predecessor_declaration_hash):
                    raise ContractViolation("REVISION_PREDECESSOR_NOT_HEAD")
                if record["revision_index"] + 1 != revision_index:
                    raise ContractViolation(
                        "REVISION_INDEX_NOT_NEXT",
                        f"{revision_index} after {record['revision_index']}",
                    )
                if (
                    record["state"] != "CLOSED"
                    or record["successor_declaration_hash"] != declaration_hash
                ):
                    raise ContractViolation("REVISION_PREDECESSOR_NOT_CLOSED")
                effective = min(declared_capacity, record["carried_capacity"])
            write({
                "connector_id": connector_id,
                "head_declaration_hash": declaration_hash,
                "revision_index": revision_index,
                "revision_budget": revision_budget,
                "state": "OPEN",
                "successor_declaration_hash": None,
                "carried_capacity": None,
                "effective_capacity": effective,
            })
            return effective

    def close(
        self,
        connector_id: str,
        declaration_hash: str,
        successor_declaration_hash: str,
        carried_capacity: int,
    ) -> int:
        """Close the head for one named successor; return the carried capacity on record.

        Idempotent for the same successor: the capacity first recorded is returned, so
        a repeated close after a lost local write reports what the registry holds.
        """
        with self._transaction() as (read, write):
            record = read(connector_id)
            if record is None:
                raise ContractViolation("REVISION_LINEAGE_UNKNOWN", connector_id)
            if record["head_declaration_hash"] != declaration_hash:
                raise ContractViolation("REVISION_NOT_HEAD")
            if record["state"] == "CLOSED":
                if record["successor_declaration_hash"] == successor_declaration_hash:
                    return record["carried_capacity"]
                raise ContractViolation("REVISION_ALREADY_CLOSED")
            if record["revision_index"] >= record["revision_budget"]:
                # A successor would need an index past the budget, so closing would
                # leave the connector with no admissible head at all.
                raise ContractViolation(
                    "REVISION_BUDGET_EXHAUSTED",
                    f"{record['revision_index']} of {record['revision_budget']}",
                )
            write({
                **record,
                "state": "CLOSED",
                "successor_declaration_hash": successor_declaration_hash,
                "carried_capacity": carried_capacity,
            })
            return carried_capacity

    def require_open_head(self, connector_id: str, declaration_hash: str) -> None:
        with self._transaction() as (read, _write):
            record = read(connector_id)
        if record is None:
            raise ContractViolation("REVISION_LINEAGE_UNKNOWN", connector_id)
        if record["head_declaration_hash"] != declaration_hash or record["state"] != "OPEN":
            raise ContractViolation("DECLARATION_SUPERSEDED")


@dataclass
class PermitRecord:
    body: dict[str, Any]
    permit_hash: str
    # Versioned detached envelope {version, algorithm, key_id, signature};
    # verification routes by key_id through the engine's verifier registry.
    signature: dict[str, str]
    consumed: bool = False
    reservation_active: bool = True
    invalidated_reason: str | None = None


# Exact field set of a detached signature envelope (permit and ledger-event).
SIGNATURE_ENVELOPE_FIELDS = frozenset(
    {"version", "algorithm", "key_id", "signature"}
)

# The fields of the records the engine writes into its state, as it writes them. A
# restore holds every stored record to its set. The permit body, the operator result and
# the receipt are the schemas' own sets, and a regression check compares them. The event,
# the decision and the receipt seed have no schema; they are held by the restore itself,
# since a persistent engine reloads its own state on its next call, and a set that drifts
# from what the engine writes refuses the engine's own writes at once.
LEDGER_EVENT_FIELDS = frozenset(
    {
        "event_index", "event_time", "event_type", "actor_role", "subject_ref",
        "payload", "previous_event_hash", "event_hash", "signature",
    }
)
DECISION_FIELDS = frozenset(
    {
        "intent_id", "request_hash", "disposition", "message_code", "gate_engaged",
        "gate_bit", "structural_gate", "effect_gate", "recorded_at",
    }
)
ALLOW_DECISION_FIELDS = DECISION_FIELDS | {"permit_hash"}
OPERATOR_RESULT_FIELDS = frozenset(
    {
        "message_type", "intent_id", "request_hash", "disposition", "channel",
        "message_code", "permit_hash", "expires_at",
    }
)
PERMIT_BODY_FIELDS = frozenset(
    {
        "message_type", "permit_id", "intent_id", "request_hash", "binding",
        "authority_grant_id", "connector_id", "action_id", "effect_class_id",
        "target_system_id", "state_anchor_hash", "structural_cost", "resource_claims",
        "reservation_id", "gate_engaged", "gate_bit", "structural_gate", "effect_gate",
        "issued_at", "ttl_seconds", "expires_at",
    }
)
RECEIPT_SEED_FIELDS = frozenset(
    {
        "message_type", "receipt_id", "permit_hash", "intent_id", "outcome",
        "structural_debit", "resource_debits", "downstream_receipt_hash", "recorded_at",
    }
)
RECEIPT_FIELDS = (RECEIPT_SEED_FIELDS - {"downstream_receipt_hash"}) | {
    "ledger_event_hash",
    "receipt_hash",
}


def _nesting_exceeds(value: Any, limit: int) -> bool:
    """Whether any value inside `value` lies deeper than `limit`, found without recursion.

    The depth of `value` itself is 0. A walk that recursed would fail on the very input it
    exists to refuse.
    """
    pending = [(value, 0)]
    while pending:
        item, depth = pending.pop()
        if depth > limit:
            return True
        if isinstance(item, Mapping):
            pending.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)
    return False


def _stored_time(value: Any, field: str) -> None:
    """A stored instant must parse the way its readers parse it."""
    try:
        parse_utc(value)
    except ContractViolation as exc:
        raise ContractViolation("STATE_SHAPE", field) from exc


def _stored_amounts(value: Any, field: str) -> None:
    """A stored claim or debit map: identifiers to non-negative integers."""
    if not isinstance(value, Mapping):
        raise ContractViolation("STATE_SHAPE", field)
    for resource_id, amount in value.items():
        _require_identifier(resource_id, "STATE_SHAPE")
        _require_non_negative_int(amount, "STATE_SHAPE")


def _check_stored_decision(decision: Mapping[str, Any]) -> None:
    """A decision in the form `_record_non_executable` or an ALLOW writes it."""
    allow = decision.get("disposition") == "ALLOW"
    _require_exact_keys(
        decision, ALLOW_DECISION_FIELDS if allow else DECISION_FIELDS, "STATE_SHAPE"
    )
    # Text first: a set lookup on a list raises a bare TypeError.
    _require_identifier(decision["disposition"], "STATE_SHAPE")
    _require_identifier(decision["intent_id"], "STATE_SHAPE")
    _require_sha256(decision["request_hash"], "STATE_SHAPE")
    _require_identifier(decision["message_code"], "STATE_SHAPE")
    _stored_time(decision["recorded_at"], "recorded_at")
    if allow:
        _require_sha256(decision["permit_hash"], "STATE_SHAPE")
        if not (
            decision["message_code"] == "ALLOW_ISSUED"
            and decision["gate_engaged"] is True
            and type(decision["gate_bit"]) is int
            and decision["gate_bit"] == 1
            and decision["structural_gate"] is True
            and decision["effect_gate"] is True
        ):
            raise ContractViolation("STATE_SHAPE", "gates")
        return
    engaged = decision["gate_engaged"]
    if (
        decision["disposition"] not in NON_EXECUTABLE
        or type(engaged) is not bool
        or (
            decision["gate_bit"] is not None
            if not engaged
            else type(decision["gate_bit"]) is not int or decision["gate_bit"] != 0
        )
        or not all(
            decision[gate] is None or type(decision[gate]) is bool
            for gate in ("structural_gate", "effect_gate")
        )
    ):
        raise ContractViolation("STATE_SHAPE", "gates")


def _check_receipt_fields(receipt: Mapping[str, Any], fields: frozenset[str]) -> None:
    """The fields a receipt and its seed share, in the form `commit_execution` writes."""
    _require_exact_keys(receipt, fields, "STATE_SHAPE")
    if receipt["message_type"] != "execution_receipt":
        raise ContractViolation("STATE_SHAPE", "message_type")
    _require_identifier(receipt["receipt_id"], "STATE_SHAPE")
    _require_sha256(receipt["permit_hash"], "STATE_SHAPE")
    _require_identifier(receipt["intent_id"], "STATE_SHAPE")
    _require_identifier(receipt["outcome"], "STATE_SHAPE")
    if receipt["outcome"] not in EXECUTION_OUTCOMES:
        raise ContractViolation("STATE_SHAPE", "outcome")
    _require_non_negative_int(receipt["structural_debit"], "STATE_SHAPE")
    _stored_amounts(receipt["resource_debits"], "resource_debits")
    _stored_time(receipt["recorded_at"], "recorded_at")


def _check_stored_result(result: Mapping[str, Any]) -> None:
    """An operator result in the form `_operator_result` writes it."""
    _require_exact_keys(result, OPERATOR_RESULT_FIELDS, "STATE_SHAPE")
    if result["message_type"] != "operator_result":
        raise ContractViolation("STATE_SHAPE", "message_type")
    _require_identifier(result["intent_id"], "STATE_SHAPE")
    _require_sha256(result["request_hash"], "STATE_SHAPE")
    disposition = _require_identifier(result["disposition"], "STATE_SHAPE")
    allow = disposition == "ALLOW"
    if not allow and disposition not in NON_EXECUTABLE:
        raise ContractViolation("STATE_SHAPE", "disposition")
    if (
        result["channel"] != ("OUTPUT" if allow else "REFUSAL")
        or result["message_code"] != PUBLIC_MESSAGE_CODE_BY_DISPOSITION[disposition]
    ):
        raise ContractViolation("STATE_SHAPE", "channel")
    if allow:
        _require_sha256(result["permit_hash"], "STATE_SHAPE")
        _stored_time(result["expires_at"], "expires_at")
    elif result["permit_hash"] is not None or result["expires_at"] is not None:
        raise ContractViolation("STATE_SHAPE", "permit")


def _check_stored_event(event: Mapping[str, Any]) -> None:
    """An event in the form `AppendOnlyLedger.append` writes it.

    Of the payloads, the two whose fields an operation reads - the observer projection
    and the export read a refusal's disposition and an execution's outcome - are held to
    their form as well. The others no operation reads; their contents are bound by the
    chain alone.
    """
    _require_exact_keys(event, LEDGER_EVENT_FIELDS, "STATE_SHAPE")
    _require_non_negative_int(event["event_index"], "STATE_SHAPE")
    _stored_time(event["event_time"], "event_time")
    kind = _require_identifier(event["event_type"], "STATE_SHAPE")
    if type(event["actor_role"]) is not str or event["actor_role"] not in _KNOWN_ROLES:
        raise ContractViolation("STATE_SHAPE", "actor_role")
    _require_identifier(event["subject_ref"], "STATE_SHAPE")
    payload = _require_mapping(event["payload"], "STATE_SHAPE")
    if kind == "INTENT_NON_EXECUTABLE":
        _check_stored_decision(payload)
        if payload["disposition"] not in NON_EXECUTABLE:
            raise ContractViolation("STATE_SHAPE", "payload disposition")
    elif kind == "EXECUTION_RECORDED":
        _require_exact_keys(
            payload, {"execution_request_hash", "receipt_seed"}, "STATE_SHAPE"
        )
        _require_sha256(payload["execution_request_hash"], "STATE_SHAPE")
        seed = _require_mapping(payload["receipt_seed"], "STATE_SHAPE")
        _check_receipt_fields(seed, RECEIPT_SEED_FIELDS)
        if seed["downstream_receipt_hash"] is not None:
            _require_sha256(seed["downstream_receipt_hash"], "STATE_SHAPE")


MAX_PERMIT_TTL_SECONDS = 900


_KNOWN_ROLES = frozenset({ROLE_GOVERNANCE, ROLE_OPERATOR, ROLE_EXECUTOR, ROLE_ARCHITECT})


def _scope_reader(method: Any) -> tuple[Any, Any]:
    """Resolve, once at decoration time, how to read `actor_scope` off a call.

    Reading `kwargs["actor_scope"]` would be wrong: the argument is also
    passed positionally, so binding the real signature is the only way to
    find it without guessing. `bind_partial` never applies defaults, so an
    omitted role stays absent and refuses, which is the behaviour the
    contract names.
    """
    signature = inspect.signature(method)
    parameter = signature.parameters.get("actor_scope")
    if parameter is None:
        raise TypeError(f"{method.__qualname__} declares no actor_scope parameter")
    if parameter.default is not None:
        # A live role as the default would satisfy an omitted argument, and
        # nothing downstream would notice: the bind never consults defaults.
        raise TypeError(f"{method.__qualname__} actor_scope default must be None")

    def read(instance: Any, args: tuple, kwargs: dict) -> Any:
        return signature.bind_partial(instance, *args, **kwargs).arguments.get(
            "actor_scope"
        )

    return read, signature


def _state_locked(required_scope: str) -> Any:
    """Serialize a mutating operation, and refuse it before touching the store.

    The role is declared HERE, on the method, rather than in a central table:
    a table would be a second source of truth that drifts. It is checked as
    the wrapper's first statement, above the lock, so a refusal cannot open a
    transaction, cannot take the SQLite write lock, cannot verify a snapshot
    and cannot queue behind another writer. That placement is the property:
    a check in the method body would run AFTER the store has already loaded
    and verified a snapshot, so an unscoped caller on a state-backed engine
    would learn integrity status and drive a durable write.
    """
    if required_scope not in _KNOWN_ROLES:
        raise TypeError("_state_locked requires a declared role constant")

    def decorate(method: Any) -> Any:
        read_scope, signature = _scope_reader(method)

        @functools.wraps(method)
        def locked(self: Any, *args: Any, **kwargs: Any) -> Any:
            _require_scope(read_scope(self, args, kwargs), required_scope)
            with self._state_lock:
                if self._protected_store is not None:
                    return self._protected_store.invoke(self, method, args, kwargs, write=True)
                store = self._state_store
                if store is None:
                    return method(self, *args, **kwargs)

                connection = store.begin_immediate()
                rollback_state: dict[str, Any] | None = None
                try:
                    persisted = store.load(
                        connection,
                        self.declaration_hash,
                        self.profile_hash,
                        self._key,
                    )
                    self._refuse_state_rollback(persisted)
                    if persisted is not None:
                        self._restore_state(persisted)
                    rollback_state = self._snapshot_state()
                    # The signer and verifier registry are process-local and are
                    # deliberately absent from the persisted snapshot. Capture them
                    # in memory so a save failure after a signer mutation (which the
                    # snapshot cannot carry) is rolled back with the rest of the
                    # state, not left applied while the database reverts.
                    signer_rollback = (
                        self._permit_signer,
                        dict(self._permit_verifiers),
                    )
                    try:
                        result = method(self, *args, **kwargs)
                    except IntegrityViolation:
                        raise
                    except ContractViolation:
                        store.save(
                            connection,
                            self.declaration_hash,
                            self.profile_hash,
                            self._key,
                            self._snapshot_state(),
                        )
                        # Under the store's guard, like the INSERT above it and like the
                        # read path's own commit. A commit is a statement on the stored
                        # file; leaving it outside meant one decorator kept the promise
                        # the other made. Named limit: a commit-time artefact error was
                        # NOT reproduced here - corrupting the row page after the INSERT
                        # still committed, the page being cached - so this is symmetry
                        # and enumeration, not a closed measurement.
                        with store._translate():
                            connection.commit()
                        rollback_state = None
                        raise
                    store.save(
                        connection,
                        self.declaration_hash,
                        self.profile_hash,
                        self._key,
                        self._snapshot_state(),
                    )
                    with store._translate():
                        connection.commit()
                    rollback_state = None
                    return result
                except BaseException:
                    # The in-memory state is restored even when the rollback itself
                    # raises; that error then reaches the caller instead, unless the
                    # restore or the closing of the connection raises after it.
                    try:
                        if connection.in_transaction:
                            with store._translate():
                                connection.rollback()
                    finally:
                        if rollback_state is not None:
                            # The signer registry first, so the snapshot is checked
                            # and filtered against the registry it was taken with.
                            self._permit_signer = signer_rollback[0]
                            self._permit_verifiers = dict(signer_rollback[1])
                            self._restore_state(rollback_state)
                    raise
                finally:
                    connection.close()

        # The wrapper publishes the wrapped function's signature so callers and
        # tests read the real one, but NOT `__wrapped__`: that attribute is a
        # handle onto the undecorated function, and the undecorated function no
        # longer carries any scope check at all.
        locked.__signature__ = signature
        del locked.__wrapped__
        locked.__nc25_required_scope__ = required_scope
        return locked

    return decorate


def _state_read_locked(required_scope: str) -> Any:
    """Read under the state lock, and refuse before the store is consulted.

    Same placement rule as `_state_locked`: the role is checked first, so a
    refusal never reaches `store.read`, whose snapshot verification would
    otherwise answer an unscoped caller with an integrity code.
    """
    if required_scope not in _KNOWN_ROLES:
        raise TypeError("_state_read_locked requires a declared role constant")

    def decorate(method: Any) -> Any:
        read_scope, signature = _scope_reader(method)

        @functools.wraps(method)
        def locked(self: Any, *args: Any, **kwargs: Any) -> Any:
            _require_scope(read_scope(self, args, kwargs), required_scope)
            with self._state_lock:
                if self._protected_store is not None:
                    return self._protected_store.invoke(self, method, args, kwargs, write=False)
                store = self._state_store
                if store is not None:
                    persisted = store.read(
                        self.declaration_hash,
                        self.profile_hash,
                        self._key,
                    )
                    self._refuse_state_rollback(persisted)
                    if persisted is not None:
                        self._restore_state(persisted)
                return method(self, *args, **kwargs)

        locked.__signature__ = signature
        del locked.__wrapped__
        locked.__nc25_required_scope__ = required_scope
        return locked

    return decorate


class UniversalConnectionLedger:
    """Reference state machine for one profile and one connection declaration."""

    def __init__(
        self,
        profile: Mapping[str, Any],
        declaration: Mapping[str, Any],
        signing_key: bytes,
        clock: SystemClock | FixedClock | None = None,
        permit_ttl_seconds: int = 300,
        state_path: str | Path | None = None,
        event_signer: EventSigner | None = None,
        evidence_resolver: EvidenceResolver | None = None,
        permit_signer: EventSigner | None = None,
        control_resolver: ControlResolver | None = None,
        lineage: DeclarationLineage | None = None,
        *,
        runtime_mode: str = "working",
        state_witness: Any = None,
    ) -> None:
        if runtime_mode not in {"working", "demonstration"}:
            raise ContractViolation("RUNTIME_MODE")
        self._protected_store = None
        validate_profile(profile)
        validate_declaration(declaration, profile)
        if lineage is not None and type(lineage) is not DeclarationLineage:
            raise ContractViolation("LINEAGE_INVALID")
        self._lineage = lineage
        if (
            isinstance(permit_ttl_seconds, bool)
            or not isinstance(permit_ttl_seconds, int)
            or not 1 <= permit_ttl_seconds <= MAX_PERMIT_TTL_SECONDS
        ):
            raise ContractViolation("PERMIT_TTL")
        self.profile = copy.deepcopy(dict(profile))
        self.declaration = copy.deepcopy(dict(declaration))
        self.profile_hash = sha256_hex(self.profile)
        self.declaration_hash = sha256_hex(self.declaration)
        self._key = signing_key
        self.clock = clock or SystemClock()
        self._evidence_resolver = evidence_resolver
        self._control_resolver = control_resolver
        # Active permit signer plus a key_id-routed verifier registry. The
        # default is the reference HMAC envelope signer; an asymmetric signer
        # (e.g. Ed25519DetachedSigner) is a drop-in through the same protocol.
        # Rotation keeps retired keys in the registry so their permits remain
        # verifiable; revocation removes a key so its permits fail closed.
        if permit_signer is None:
            permit_signer = HmacDetachedSigner(signing_key, "reference-hmac")
        self._require_permit_signer(permit_signer)
        self._permit_signer = permit_signer
        self._permit_verifiers: dict[str, EventSigner] = {
            permit_signer.key_id: permit_signer
        }
        self._revoked_permit_keys: set[str] = set()
        self._state_lock = threading.RLock()
        if runtime_mode == "working":
            from nc25_state_witness import ProtectedStateStore
            if state_path is None or lineage is not None:
                raise ContractViolation("PROTECTED_STATE_REQUIRED")
            self._protected_store = ProtectedStateStore(
                state_path, signing_key, state_witness,
                self.declaration["connector"]["connector_id"],
            )
            self._state_store = self._protected_store
        else:
            if state_witness is not None:
                raise ContractViolation("RUNTIME_MODE", "witness in demonstration mode")
            self._state_store = SQLiteStateStore(state_path) if state_path is not None else None
        self.ledger = AppendOnlyLedger(signing_key, self.clock, event_signer)
        self.permit_ttl_seconds = permit_ttl_seconds
        self.status = "DRAFT"
        self.activated_at: str | None = None
        self.grants: dict[str, dict[str, Any]] = {}
        self.revoked_grants: set[str] = set()
        self.permits: dict[str, PermitRecord] = {}
        self.decisions: dict[str, dict[str, Any]] = {}
        self.idempotency: dict[str, tuple[str, dict[str, Any]]] = {}
        # Keys of the idempotency records the earlier identity rule computed: every key of
        # a restored 2.0.0 state (STATE_VERSION_EARLIER_IDENTITY), and no key recorded since.
        self._earlier_identity_keys: frozenset[str] = frozenset()
        self.execution_replays: dict[str, tuple[str, dict[str, Any]]] = {}
        self.structural_remaining = self.declaration["structural_budget"]["capacity"]
        self.committed_resources: list[tuple[datetime, dict[str, int]]] = []
        self.receipt_hashes: list[str] = []

        self._actions = {
            item["action_id"]: item for item in self.profile["action_alphabet"]
        }
        self._effects = {
            item["effect_class_id"]: item for item in self.profile["effect_classes"]
        }
        self._resources = {
            item["resource_id"]: item for item in self.profile["resource_catalog"]
        }
        self._limits = {
            item["resource_id"]: item for item in self.declaration["resource_limits"]
        }
        self._forbidden_operator_fields = set(
            self.profile["roles"]["forbidden_operator_fields"]
        )

        if self._protected_store is not None:
            self._protected_initial_state = self._snapshot_state()
            self._protected_store.restore(self)
        elif self._state_store is not None:
            persisted = self._state_store.read(
                self.declaration_hash,
                self.profile_hash,
                self._key,
            )
            if persisted is not None:
                self._restore_state(persisted)
                self._assert_integrity()

    # ---- permit signing key custody (reference semantics) ------------------
    @staticmethod
    def _require_permit_signer(signer: Any) -> None:
        if not callable(getattr(signer, "sign", None)) or not callable(
            getattr(signer, "verify", None)
        ):
            raise ContractViolation("PERMIT_SIGNER_INVALID")
        key_id = getattr(signer, "key_id", None)
        if not isinstance(key_id, str) or not key_id or len(key_id) > 200:
            raise ContractViolation("SIGNATURE_KEY_ID")

    @_state_locked(ROLE_GOVERNANCE)
    def rotate_permit_signer(
        self,
        new_signer: EventSigner,
        actor_scope: str | None = None,
    ) -> None:
        """Make `new_signer` the signing key; retire the current one.

        Key custody is a governance operation: it decides which permits the
        engine can still verify, and revocation is irreversible, so it carries
        the same explicit-scope requirement as every other public operation.

        The retired key stays in the verifier registry, so permits it signed
        remain verifiable until the key is explicitly revoked. The registry is
        process-local and not persisted: after a restart a retired key's
        permits are refused with PERMIT_KEY_UNKNOWN until the rotation is
        repeated in the new process. A revoked
        key_id can never be rotated back in: revocation is permanent for
        this declaration's lifetime, in-process and across state restore.
        """
        self._assert_integrity()
        self._require_permit_signer(new_signer)
        if new_signer.key_id in self._revoked_permit_keys:
            raise ContractViolation("PERMIT_KEY_REVOKED")
        if new_signer.key_id in self._permit_verifiers:
            raise ContractViolation("PERMIT_KEY_ROTATION_DUPLICATE")
        self._permit_verifiers[new_signer.key_id] = new_signer
        self._permit_signer = new_signer

    @_state_locked(ROLE_GOVERNANCE)
    def revoke_permit_key(
        self,
        key_id: str,
        actor_scope: str | None = None,
    ) -> None:
        """Revoke a retired key: permits signed under it now fail closed.

        Key custody is a governance operation, so this carries the same
        explicit-scope requirement as every other public operation.

        The active signing key cannot be revoked in place — rotate first, so
        the engine is never left unable to sign. Revocation is remembered, so
        executor and architect verification refuse the revoked key's permits
        with `PERMIT_KEY_REVOKED` rather than treating them as tampering.
        An operator replay of a permit that was still live instead returns the
        opaque REFUSAL result; a consumed or expired permit keeps answering
        PERMIT_ALREADY_CONSUMED or PERMIT_EXPIRED. With a `state_path`, the
        revoked set is part of the persisted snapshot, so revocation survives
        process restart.
        """
        self._assert_integrity()
        if key_id not in self._permit_verifiers:
            raise ContractViolation("PERMIT_KEY_NOT_REGISTERED")
        if key_id == self._permit_signer.key_id:
            raise ContractViolation("PERMIT_KEY_ACTIVE")
        del self._permit_verifiers[key_id]
        self._revoked_permit_keys.add(key_id)
        # A permit signed under a revoked key can never commit again — its
        # signature check fails closed with PERMIT_KEY_REVOKED. Holding its
        # capacity until the TTL expires would reserve structure for an
        # execution that cannot happen, so revocation releases it here, the
        # same way grant revocation releases the permits it kills.
        self._release_reservations(
            lambda record: record.signature.get("key_id") == key_id,
            "PERMIT_KEY_REVOKED",
        )

    def _verify_permit_signature(self, record: PermitRecord) -> None:
        # Fail closed on every branch. A revoked key is a policy refusal; an
        # envelope naming a key this engine never held, or failing the crypto
        # check, is an integrity failure.
        envelope = record.signature
        if (
            not isinstance(envelope, Mapping)
            or set(envelope) != SIGNATURE_ENVELOPE_FIELDS
            or not all(isinstance(value, str) for value in envelope.values())
        ):
            raise IntegrityViolation("PERMIT_SIGNATURE_ENVELOPE")
        key_id = envelope["key_id"]
        if key_id in self._revoked_permit_keys:
            raise ContractViolation("PERMIT_KEY_REVOKED")
        verifier = self._permit_verifiers.get(key_id)
        if verifier is None:
            raise IntegrityViolation("PERMIT_KEY_UNKNOWN")
        if not verifier.verify(record.permit_hash.encode("ascii"), envelope):
            raise IntegrityViolation("PERMIT_SIGNATURE_FAILURE")

    def _snapshot_state(self) -> dict[str, Any]:
        return {
            "state_version": STATE_VERSION,
            "earlier_identity_keys": sorted(self._earlier_identity_keys),
            "profile_hash": self.profile_hash,
            "declaration_hash": self.declaration_hash,
            "permit_ttl_seconds": self.permit_ttl_seconds,
            "status": self.status,
            "activated_at": copy.deepcopy(self.activated_at),
            "grants": copy.deepcopy(self.grants),
            "revoked_grants": sorted(self.revoked_grants),
            # Revoked permit-signing keys are durable state: a revoked key_id
            # must stay dead across process restart, or a restart would
            # silently resurrect its permits. The verifier registry itself is
            # runtime configuration (keys are not serializable) and is NOT
            # persisted.
            "revoked_permit_keys": sorted(self._revoked_permit_keys),
            "permits": {
                permit_hash: {
                    "body": copy.deepcopy(record.body),
                    "permit_hash": record.permit_hash,
                    "signature": copy.deepcopy(record.signature),
                    "consumed": record.consumed,
                    "reservation_active": record.reservation_active,
                    "invalidated_reason": record.invalidated_reason,
                }
                for permit_hash, record in sorted(self.permits.items())
            },
            "decisions": copy.deepcopy(self.decisions),
            "idempotency": {
                key: [request_hash, copy.deepcopy(result)]
                for key, (request_hash, result) in sorted(self.idempotency.items())
            },
            "execution_replays": {
                key: [request_hash, copy.deepcopy(receipt)]
                for key, (request_hash, receipt) in sorted(
                    self.execution_replays.items()
                )
            },
            "structural_remaining": self.structural_remaining,
            "committed_resources": [
                {"committed_at": utc_text(instant), "debits": copy.deepcopy(debits)}
                for instant, debits in self.committed_resources
            ],
            "receipt_hashes": copy.deepcopy(self.receipt_hashes),
            "ledger_events": self.ledger.events_copy(),
        }

    def _refuse_state_rollback(self, persisted: Mapping[str, Any] | None) -> None:
        """Refuse a stored snapshot that holds LESS history than this process has already seen.

        The snapshot MAC covers the snapshot's own hash and nothing about where it stands in
        time, so a genuine older row put back in the file would otherwise replace the newer
        in-memory state on the next call, and a single-use permit that had been committed
        could be committed again. What this process holds is a prefix of every later honest
        snapshot, so the stored chain must be at least as long and carry the head seen at
        that position. A longer chain that extends it - another instance appending to the
        same file - is accepted. A row that has vanished while this process holds history is
        the same loss.

        Limit, by construction: a process that holds no history yet (a cold start) has
        nothing to compare against and accepts what the file holds. Protection across a
        restart needs an external monotonic anchor; a counter kept inside the same
        rewritable snapshot is not one.

        Revoked signing keys and terminal permit invalidations are also monotone facts.
        They can change without appending an event, so a matching event head alone does not
        permit their loss. Another instance may add such facts; it may never erase ones this
        process has already observed. The persisted format is unchanged.

        Only the parts of the snapshot this check reads are inspected here. A container it
        cannot read - of the wrong type, or revoked keys with a member that is not a string -
        is passed over, not refused: both callers hand the same snapshot to `_restore_state`
        next, which refuses it as an IntegrityViolation. The records this check compares are
        the exception. The anchor event must be a mapping that carries the head hash, and the
        record of each permit this process holds as invalidated must be present, not null,
        and, when it is a mapping, carry the same reason. A record that fails is refused here
        as STATE_ROLLBACK, even where the row is only malformed; a permit record of any other
        form is passed over.

        `_restore_state` checks every field - its type, or for the state version, the two
        hashes and the permit TTL, equality with this engine's own value - and verifies the
        stored chain, and it holds every stored record to the form the engine writes: a grant
        to the grant contract, less the expiry check that belongs to the moment of issue; a
        decision, a permit body, an idempotency result and a replay receipt to the fields
        their creation writes, the permit body and the receipt under their own hashes; and an
        event the chain has verified to the fields `append` writes and, for the two payloads
        an operation reads, to their form. A value nested deeper than any record admits is
        refused before anything copies it, and the store refuses text its parser cannot
        read. Each refusal is an IntegrityViolation: STATE_SHAPE, or for an idempotency
        result or a replay receipt the code of its pair.

        Residual: the row has already passed the store's MAC check, so a snapshot shaped like
        that comes only from a holder of the keys or from a faulty writer. Each record is
        checked on its own: whether records agree with one another - a decision's permit
        present, a receipt among the receipt hashes, a permit's grant stored - is not checked,
        nor are the payloads no operation reads, nor a permit's signature, which the reads
        that use a permit verify. A record that keeps its form and changes its content is
        restored without a refusal: on reopen no rollback check runs, and on the per-call
        reload this check compares only the chain, the revoked keys and the invalidation
        reasons, so a changed event is caught per call only inside the history this process
        has seen.
        """
        if isinstance(persisted, Mapping):
            revoked_keys = persisted.get("revoked_permit_keys")
            if (
                isinstance(revoked_keys, list)
                and all(isinstance(key_id, str) for key_id in revoked_keys)
                and not self._revoked_permit_keys.issubset(revoked_keys)
            ):
                raise IntegrityViolation("STATE_ROLLBACK")
            stored_permits = persisted.get("permits")
            if isinstance(stored_permits, dict):
                for permit_hash, record in self.permits.items():
                    if record.invalidated_reason is None:
                        continue
                    prior = stored_permits.get(permit_hash)
                    if prior is None or (
                        isinstance(prior, Mapping)
                        and prior.get("invalidated_reason") != record.invalidated_reason
                    ):
                        raise IntegrityViolation("STATE_ROLLBACK")
        elif persisted is None and self._revoked_permit_keys:
            raise IntegrityViolation("STATE_ROLLBACK")
        seen = self.ledger.head()
        if seen["event_count"] == 0:
            return
        if persisted is None:
            raise IntegrityViolation("STATE_ROLLBACK")
        stored = persisted.get("ledger_events") if isinstance(persisted, Mapping) else None
        if not isinstance(stored, list):
            return
        if len(stored) < seen["event_count"]:
            raise IntegrityViolation("STATE_ROLLBACK")
        anchor = stored[seen["event_count"] - 1]
        if not isinstance(anchor, Mapping) or anchor.get("event_hash") != seen["head_hash"]:
            raise IntegrityViolation("STATE_ROLLBACK")

    def _restore_state(self, state: Mapping[str, Any]) -> None:
        """Validate and stage a stored representation before installing any of it.

        Stored contract faults are server-side integrity failures. Preserve
        their code and detail while keeping them off the client-error channel.
        Of the grant contract, only the issue-time expiry check is not repeated on
        historical grants: a grant may have expired since it was issued.
        """
        try:
            self._restore_checked_state(state)
        except IntegrityViolation:
            raise
        except ContractViolation as exc:
            raise IntegrityViolation(exc.code, exc.detail) from exc

    def _restore_checked_state(self, state: Mapping[str, Any]) -> None:
        # First, before anything that copies or compares: a value nested past the
        # interpreter's recursion limit stops a deep copy as a bare RecursionError.
        # Nothing written honestly lies deeper than this. Events and grants sit two
        # levels into the state and are walked at creation to MAX_NESTING_DEPTH below
        # themselves; the records further in are the engine's own and a few levels deep.
        if _nesting_exceeds(state, MAX_NESTING_DEPTH + 2):
            raise IntegrityViolation("STATE_SHAPE", "nesting depth")
        required = {
            "state_version",
            "profile_hash",
            "declaration_hash",
            "permit_ttl_seconds",
            "status",
            "activated_at",
            "grants",
            "revoked_grants",
            "revoked_permit_keys",
            "permits",
            "decisions",
            "idempotency",
            "execution_replays",
            "structural_remaining",
            "committed_resources",
            "receipt_hashes",
            "ledger_events",
        }
        # A 2.0.0 state predates the list of the keys the earlier identity rule recorded:
        # all of its keys are such. A state of any other version carries the list.
        earlier = isinstance(state, Mapping) and state.get("state_version") == STATE_VERSION_EARLIER_IDENTITY
        if not earlier:
            required.add("earlier_identity_keys")
        _require_exact_keys(state, required, "STATE_FIELDS")
        if state["state_version"] not in (STATE_VERSION, STATE_VERSION_EARLIER_IDENTITY):
            raise IntegrityViolation("STATE_VERSION")
        if state["profile_hash"] != self.profile_hash:
            raise IntegrityViolation("STATE_PROFILE_MISMATCH")
        if state["declaration_hash"] != self.declaration_hash:
            raise IntegrityViolation("STATE_DECLARATION_MISMATCH")
        if state["permit_ttl_seconds"] != self.permit_ttl_seconds:
            raise IntegrityViolation("STATE_PERMIT_TTL_MISMATCH")
        if not isinstance(state["status"], str) or state["status"] not in {"DRAFT", "ACTIVE", "SUPERSEDED"}:
            raise IntegrityViolation("STATE_STATUS")
        if state["activated_at"] is not None:
            parse_utc(state["activated_at"])
        _require_non_negative_int(state["structural_remaining"], "STATE_SHAPE")
        if state["structural_remaining"] > self.declaration["structural_budget"]["capacity"]:
            raise IntegrityViolation("STATE_SHAPE", "structural_remaining")
        if not isinstance(state["ledger_events"], list) or not all(
            isinstance(event, Mapping) for event in state["ledger_events"]
        ):
            raise IntegrityViolation("STATE_SHAPE", "ledger_events")
        if not isinstance(state["decisions"], dict) or not all(
            isinstance(key, str) and isinstance(value, Mapping)
            for key, value in state["decisions"].items()
        ):
            raise IntegrityViolation("STATE_SHAPE", "decisions")
        # Each stored record is held to the form the engine writes, because whatever
        # reads it next is not built to refuse it: measured, a grant whose permitted
        # actions are one string admitted an action the same text as a list refuses.
        for request_hash, decision in state["decisions"].items():
            try:
                _require_sha256(request_hash, "STATE_SHAPE")
                _check_stored_decision(decision)
            except ContractViolation as exc:
                raise IntegrityViolation("STATE_SHAPE", f"decision: {exc.detail}") from exc
        receipt_hashes = state["receipt_hashes"]
        if not isinstance(receipt_hashes, list):
            raise IntegrityViolation("STATE_SHAPE", "receipt_hashes")
        for receipt_hash in receipt_hashes:
            _require_sha256(receipt_hash, "STATE_SHAPE")
        if not isinstance(state["grants"], dict):
            raise IntegrityViolation("STATE_GRANTS")
        if not all(
            isinstance(key, str) and isinstance(value, Mapping)
            for key, value in state["grants"].items()
        ):
            raise IntegrityViolation("STATE_SHAPE", "grants")
        for grant_id, grant in state["grants"].items():
            try:
                self._validate_grant(grant, issuing=False)
            except ContractViolation as exc:
                raise IntegrityViolation("STATE_SHAPE", f"grant: {exc.code}") from exc
            if grant["grant_id"] != grant_id:
                raise IntegrityViolation("STATE_SHAPE", "grant: key")
        _unique_ids(state["revoked_grants"], "STATE_REVOKED_GRANTS", allow_empty=True)
        revoked_permit_keys = state["revoked_permit_keys"]
        if not isinstance(revoked_permit_keys, list) or not all(
            isinstance(key_id, str) for key_id in revoked_permit_keys
        ):
            raise IntegrityViolation("STATE_REVOKED_PERMIT_KEYS")
        # A restored process must not sign under a key the persisted state
        # says is revoked. Constructing with the default (or any revoked)
        # signer against such state fails loudly instead of silently
        # resurrecting the key.
        if self._permit_signer.key_id in set(revoked_permit_keys):
            raise IntegrityViolation("STATE_REVOKED_ACTIVE_KEY")
        if not isinstance(state["permits"], dict):
            raise IntegrityViolation("STATE_PERMITS")

        permits: dict[str, PermitRecord] = {}
        for permit_hash, value in state["permits"].items():
            _require_mapping(value, "STATE_PERMIT_FIELDS")
            _require_exact_keys(
                value,
                {
                    "body",
                    "permit_hash",
                    "signature",
                    "consumed",
                    "reservation_active",
                    "invalidated_reason",
                },
                "STATE_PERMIT_FIELDS",
            )
            if permit_hash != value["permit_hash"]:
                raise IntegrityViolation("STATE_PERMIT_KEY_MISMATCH")
            _require_sha256(permit_hash, "STATE_SHAPE")
            _require_mapping(value["body"], "STATE_SHAPE")
            if type(value["consumed"]) is not bool or type(value["reservation_active"]) is not bool:
                raise IntegrityViolation("STATE_SHAPE", "permit flags")
            if value["invalidated_reason"] is not None:
                _require_identifier(value["invalidated_reason"], "STATE_SHAPE")
            envelope = value["signature"]
            if (
                not isinstance(envelope, Mapping)
                or set(envelope) != SIGNATURE_ENVELOPE_FIELDS
                or not all(
                    isinstance(field, str) for field in envelope.values()
                )
            ):
                raise IntegrityViolation("STATE_PERMIT_SIGNATURE")
            try:
                self._check_stored_permit_body(value["body"], permit_hash)
            except ContractViolation as exc:
                raise IntegrityViolation("STATE_SHAPE", f"permit body: {exc.detail}") from exc
            permits[permit_hash] = PermitRecord(
                body=copy.deepcopy(value["body"]),
                permit_hash=value["permit_hash"],
                signature=dict(envelope),
                consumed=value["consumed"],
                reservation_active=value["reservation_active"],
                invalidated_reason=value["invalidated_reason"],
            )

        def restore_pairs(name: str) -> dict[str, tuple[str, dict[str, Any]]]:
            source = state[name]
            if not isinstance(source, dict):
                raise IntegrityViolation(f"STATE_{name.upper()}")
            restored: dict[str, tuple[str, dict[str, Any]]] = {}
            for key, pair in source.items():
                if (
                    not isinstance(key, str)
                    or not isinstance(pair, list)
                    or len(pair) != 2
                    or not isinstance(pair[0], str)
                    or not SHA256_RE.fullmatch(pair[0])
                    or not isinstance(pair[1], Mapping)
                ):
                    raise IntegrityViolation(f"STATE_{name.upper()}_PAIR")
                restored[key] = (pair[0], copy.deepcopy(pair[1]))
            return restored

        committed_resources: list[tuple[datetime, dict[str, int]]] = []
        if not isinstance(state["committed_resources"], list):
            raise IntegrityViolation("STATE_COMMITTED_RESOURCES")
        for item in state["committed_resources"]:
            _require_mapping(item, "STATE_COMMITTED_RESOURCE_FIELDS")
            _require_exact_keys(
                item,
                {"committed_at", "debits"},
                "STATE_COMMITTED_RESOURCE_FIELDS",
            )
            _require_mapping(item["debits"], "STATE_SHAPE")
            for resource_id, amount in item["debits"].items():
                _require_identifier(resource_id, "STATE_SHAPE")
                _require_non_negative_int(amount, "STATE_SHAPE")
            committed_resources.append(
                (parse_utc(item["committed_at"]), copy.deepcopy(item["debits"]))
            )

        # Every fallible parse/copy and chain check precedes installation.
        # In particular, a late replay-pair refusal must not filter a verifier
        # out of the running process or replace any of its prior state.
        idempotency = restore_pairs("idempotency")
        execution_replays = restore_pairs("execution_replays")
        for key, (_, result) in idempotency.items():
            try:
                _require_identifier(key, "STATE_SHAPE")
                _check_stored_result(result)
            except ContractViolation as exc:
                raise IntegrityViolation("STATE_IDEMPOTENCY_PAIR", f"result: {exc.detail}") from exc
        if earlier:
            earlier_keys = frozenset(idempotency)
        else:
            listed = state["earlier_identity_keys"]
            # Written sorted and without repeats, and naming only keys the state records.
            if type(listed) is not list or not all(
                type(key) is str and key in idempotency for key in listed
            ) or listed != sorted(set(listed)):
                raise IntegrityViolation("STATE_SHAPE", "earlier_identity_keys")
            earlier_keys = frozenset(listed)
        for key, (_, receipt) in execution_replays.items():
            try:
                _check_receipt_fields(receipt, RECEIPT_FIELDS)
                _require_sha256(receipt["ledger_event_hash"], "STATE_SHAPE")
                _require_sha256(receipt["receipt_hash"], "STATE_SHAPE")
                # Stored under its permit, and sealed by its own hash as issued.
                if receipt["permit_hash"] != key or receipt["receipt_hash"] != sha256_hex(
                    {field: item for field, item in receipt.items() if field != "receipt_hash"}
                ):
                    raise ContractViolation("STATE_SHAPE", "hash")
            except ContractViolation as exc:
                raise IntegrityViolation(
                    "STATE_EXECUTION_REPLAYS_PAIR", f"receipt: {exc.detail}"
                ) from exc
        activated_at = copy.deepcopy(state["activated_at"])
        grants = copy.deepcopy(state["grants"])
        decisions = copy.deepcopy(state["decisions"])
        receipts = copy.deepcopy(receipt_hashes)
        revoked_grants = set(state["revoked_grants"])
        revoked_keys = set(revoked_permit_keys)
        verifiers = {
            key_id: verifier
            for key_id, verifier in self._permit_verifiers.items()
            if key_id not in revoked_keys
        }
        events = copy.deepcopy(state["ledger_events"])
        candidate_chain = AppendOnlyLedger(self._key, self.clock, self.ledger._event_signer)
        candidate_chain._restore_events(events)
        if not candidate_chain.verify():
            raise IntegrityViolation("LEDGER_CHAIN_FAILURE")
        # After the chain: an event the chain refuses is a chain failure, and only an
        # event it admits is held to the form `append` writes.
        for event in events:
            try:
                _check_stored_event(event)
            except ContractViolation as exc:
                raise IntegrityViolation("STATE_SHAPE", f"event: {exc.detail}") from exc

        self.status = state["status"]
        self.activated_at = activated_at
        self.grants = grants
        self.revoked_grants = revoked_grants
        self._revoked_permit_keys = revoked_keys
        self._permit_verifiers = verifiers
        self.permits = permits
        self.decisions = decisions
        self.idempotency = idempotency
        self._earlier_identity_keys = earlier_keys
        self.execution_replays = execution_replays
        self.structural_remaining = state["structural_remaining"]
        self.committed_resources = committed_resources
        self.receipt_hashes = receipts
        self.ledger._restore_events(events)

    def _check_stored_permit_body(self, body: Mapping[str, Any], permit_hash: str) -> None:
        """A permit body in the form `evaluate_intent` issues it, under its own hash.

        Its signature is not checked here: a permit signed under a key revoked since is
        a legitimate record, and the reads that use a permit verify it themselves.
        """
        _require_exact_keys(body, PERMIT_BODY_FIELDS, "STATE_SHAPE")
        if body["message_type"] != "execution_permit":
            raise ContractViolation("STATE_SHAPE", "message_type")
        for key in (
            "permit_id", "intent_id", "authority_grant_id", "connector_id", "action_id",
            "effect_class_id", "target_system_id", "reservation_id",
        ):
            _require_identifier(body[key], "STATE_SHAPE")
        _require_sha256(body["request_hash"], "STATE_SHAPE")
        _require_sha256(body["state_anchor_hash"], "STATE_SHAPE")
        if not self._binding_matches(body["binding"]):
            raise ContractViolation("STATE_SHAPE", "binding")
        _require_non_negative_int(body["structural_cost"], "STATE_SHAPE")
        _stored_amounts(body["resource_claims"], "resource_claims")
        if not (
            body["gate_engaged"] is True
            and type(body["gate_bit"]) is int
            and body["gate_bit"] == 1
            and body["structural_gate"] is True
            and body["effect_gate"] is True
        ):
            raise ContractViolation("STATE_SHAPE", "gates")
        _stored_time(body["issued_at"], "issued_at")
        _stored_time(body["expires_at"], "expires_at")
        ttl = body["ttl_seconds"]
        if type(ttl) is not int or not 1 <= ttl <= MAX_PERMIT_TTL_SECONDS:
            raise ContractViolation("STATE_SHAPE", "ttl_seconds")
        if sha256_hex(body) != permit_hash:
            raise ContractViolation("STATE_SHAPE", "hash")

    def _now(self) -> datetime:
        value = self.clock.now()
        if not isinstance(value, datetime):
            raise ContractViolation("CLOCK_VALUE")
        if value.tzinfo is None:
            raise ContractViolation("TIMEZONE_REQUIRED")
        return value.astimezone(timezone.utc)

    def _assert_integrity(self) -> None:
        if sha256_hex(self.profile) != self.profile_hash:
            raise IntegrityViolation("PROFILE_SEAL_FAILURE")
        if sha256_hex(self.declaration) != self.declaration_hash:
            raise IntegrityViolation("DECLARATION_SEAL_FAILURE")
        if not self.ledger.verify():
            raise IntegrityViolation("LEDGER_CHAIN_FAILURE")

    def _assert_active(self, *, superseded_commit: bool = False) -> datetime:
        # A superseded declaration admits no new work. Only the commit of a permit
        # issued before the supersession is still accepted: its reservation was left
        # out of the capacity carried to the successor, so its debit stays here.
        if self.status == "SUPERSEDED" and not superseded_commit:
            raise ContractViolation("DECLARATION_SUPERSEDED")
        if self.status not in {"ACTIVE", "SUPERSEDED"}:
            raise ContractViolation("DECLARATION_NOT_ACTIVE")
        now = self._now()
        if not (
            parse_utc(self.declaration["effective_from"])
            <= now
            < parse_utc(self.declaration["expires_at"])
        ):
            raise ContractViolation("DECLARATION_OUTSIDE_VALIDITY")
        return now

    def _binding(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile["profile_id"],
            "profile_version": self.profile["profile_version"],
            "profile_hash": self.profile_hash,
            "declaration_id": self.declaration["declaration_id"],
            "declaration_version": self.declaration["declaration_version"],
            "declaration_hash": self.declaration_hash,
        }

    def _binding_matches(self, value: Any) -> bool:
        if not isinstance(value, Mapping):
            return False
        normalized = dict(value)
        for hash_field in ("profile_hash", "declaration_hash"):
            if isinstance(normalized.get(hash_field), str):
                normalized[hash_field] = normalized[hash_field].upper()
        return normalized == self._binding()

    @_state_locked(ROLE_GOVERNANCE)
    def activate(
        self,
        activated_by: str,
        approval_evidence_ref: str,
        actor_scope: str | None = None,
    ) -> str:
        self._assert_integrity()
        if self.status != "DRAFT":
            raise ContractViolation("DECLARATION_ALREADY_ACTIVATED")
        _require_identifier(activated_by, "ACTIVATION_ACTOR")
        # Activation attribution is pinned to the declared approval owner, the
        # same way issue_grant pins its issuer and revoke_grant its revoker —
        # otherwise the signed chain records an activator nothing verified.
        if activated_by != self.declaration["governance"]["approval_owner_id"]:
            raise ContractViolation("ACTIVATION_ACTOR_UNAUTHORIZED")
        if (
            not isinstance(approval_evidence_ref, str)
            or not approval_evidence_ref
        ):
            raise ContractViolation("ACTIVATION_EVIDENCE_REQUIRED")
        now = self._now()
        if not (
            parse_utc(self.declaration["effective_from"])
            <= now
            < parse_utc(self.declaration["expires_at"])
        ):
            raise ContractViolation("DECLARATION_OUTSIDE_VALIDITY")
        # Last before the event, so a refused activation never moves the lineage.
        if self._lineage is None:
            # Without the lineage registry nothing can show a predecessor was closed
            # or that its capacity is not being replenished, so only a genesis
            # declaration activates; nothing then stops another genesis for the same
            # connector elsewhere, which is what the registry exists to refuse.
            if self.declaration["revision"]["revision_index"] != 0:
                raise ContractViolation("REVISION_LINEAGE_REQUIRED")
            structural_capacity = self.declaration["structural_budget"]["capacity"]
        else:
            structural_capacity = self._lineage.admit(
                self.declaration["connector"]["connector_id"],
                self.declaration_hash,
                self.declaration["revision"]["revision_index"],
                self.declaration["revision"]["revision_budget"],
                self.declaration["revision"]["predecessor_declaration_hash"],
                self.declaration["structural_budget"]["capacity"],
            )
        self.ledger.append(
            "DECLARATION_ACTIVATED",
            ROLE_GOVERNANCE,
            self.declaration["declaration_id"],
            {
                "activated_by": activated_by,
                "approval_evidence_ref": approval_evidence_ref,
                "profile_hash": self.profile_hash,
                "declaration_hash": self.declaration_hash,
                "revision_index": self.declaration["revision"]["revision_index"],
                "predecessor_declaration_hash": self.declaration["revision"][
                    "predecessor_declaration_hash"
                ],
                "structural_capacity": structural_capacity,
            },
        )
        self.status = "ACTIVE"
        self.activated_at = utc_text(now)
        self.structural_remaining = structural_capacity
        return self.declaration_hash

    def _assert_revision_head(self) -> None:
        """With a lineage registry, only its open head admits new work.

        The engine's own SUPERSEDED status is a cache of the registry: a state restored
        from before the supersession still meets the registry here.
        """
        if self._lineage is not None:
            self._lineage.require_open_head(
                self.declaration["connector"]["connector_id"], self.declaration_hash
            )

    @_state_locked(ROLE_GOVERNANCE)
    def close_for_revision(
        self,
        successor_declaration_hash: str,
        actor_scope: str | None = None,
    ) -> dict[str, Any]:
        """Close this declaration for one named successor in the lineage registry.

        Records DECLARATION_SUPERSEDED with the structural capacity carried to the
        successor: the remaining capacity less the active reservations, whose permits
        may still commit here. From then on this declaration admits no new grant or
        evaluation; the successor activates only as the next revision, under the same
        revision budget, with at most the carried capacity.
        """
        self._assert_integrity()
        if self._lineage is None:
            raise ContractViolation("REVISION_LINEAGE_REQUIRED")
        successor = _require_sha256(successor_declaration_hash, "REVISION_SUCCESSOR_HASH")
        if successor == self.declaration_hash:
            raise ContractViolation("REVISION_SUCCESSOR_HASH", "a declaration cannot succeed itself")
        if self.status == "DRAFT":
            raise ContractViolation("DECLARATION_NOT_ACTIVE")
        if self.status == "SUPERSEDED":
            recorded = next(
                (
                    event["payload"]
                    for event in reversed(self.ledger.events_copy())
                    if event["event_type"] == "DECLARATION_SUPERSEDED"
                ),
                None,
            )
            if not isinstance(recorded, Mapping):
                raise IntegrityViolation("STATE_SHAPE", "supersession event")
            if recorded.get("successor_declaration_hash") == successor:
                return copy.deepcopy(recorded)
            raise ContractViolation("REVISION_ALREADY_CLOSED")
        carried = self.structural_remaining - self._active_structural_reserved(self._now())
        carried = self._lineage.close(
            self.declaration["connector"]["connector_id"],
            self.declaration_hash,
            successor,
            carried,
        )
        payload = {
            "declaration_hash": self.declaration_hash,
            "revision_index": self.declaration["revision"]["revision_index"],
            "successor_declaration_hash": successor,
            "carried_capacity": carried,
        }
        self.ledger.append(
            "DECLARATION_SUPERSEDED",
            ROLE_GOVERNANCE,
            self.declaration["declaration_id"],
            payload,
        )
        self.status = "SUPERSEDED"
        return copy.deepcopy(payload)

    def _validate_grant(self, grant: Mapping[str, Any], *, issuing: bool = True) -> None:
        """The grant contract, at issue and on restore.

        A restore runs it on every stored grant with `issuing=False`, which drops the
        one check that belongs to the moment of issue: a grant that was live when it
        was issued may have expired since.
        """
        required = {
            "message_type",
            "grant_id",
            "subject_id",
            "connector_id",
            "binding",
            "permitted_action_ids",
            "target_system_ids",
            "valid_from",
            "valid_until",
            "issued_by",
            "approval_evidence_ref",
        }
        _require_exact_keys(grant, required, "AUTHORITY_GRANT_FIELDS")
        if grant["message_type"] != "authority_grant":
            raise ContractViolation("AUTHORITY_MESSAGE_TYPE")
        for key in ("grant_id", "subject_id", "connector_id", "issued_by"):
            _require_identifier(grant[key], "AUTHORITY_IDENTIFIER")
        if grant["connector_id"] != self.declaration["connector"]["connector_id"]:
            raise ContractViolation("AUTHORITY_CONNECTOR_MISMATCH")
        if not self._binding_matches(grant["binding"]):
            raise ContractViolation("AUTHORITY_BINDING_MISMATCH")
        actions = set(
            _unique_ids(grant["permitted_action_ids"], "AUTHORITY_ACTIONS")
        )
        targets = set(_unique_ids(grant["target_system_ids"], "AUTHORITY_TARGETS"))
        if not actions <= set(self.declaration["instance_scope"]["action_ids"]):
            raise ContractViolation("AUTHORITY_ACTION_SCOPE")
        if not targets <= set(self.declaration["instance_scope"]["target_system_ids"]):
            raise ContractViolation("AUTHORITY_TARGET_SCOPE")
        if grant["issued_by"] != self.declaration["governance"]["authority_issuer_id"]:
            raise ContractViolation("AUTHORITY_ISSUER_MISMATCH")
        valid_from = parse_utc(grant["valid_from"])
        valid_until = parse_utc(grant["valid_until"])
        if valid_from >= valid_until:
            raise ContractViolation("AUTHORITY_TIME_ORDER")
        # Directional on purpose: a grant whose window has already closed is
        # refused with the code its first use would have produced, instead of
        # entering the chain as an AUTHORITY_GRANTED event for an authority
        # that was never live. A grant whose window is wholly in the FUTURE
        # is still issued - pre-issuing is a legitimate operation, and a rule
        # of "valid now" would have broken it.
        if issuing and valid_until <= self._now():
            raise ContractViolation("AUTHORITY_EXPIRED", grant["grant_id"])
        if (
            not isinstance(grant["approval_evidence_ref"], str)
            or not grant["approval_evidence_ref"]
        ):
            raise ContractViolation("AUTHORITY_EVIDENCE_REQUIRED")
        _deep_secret_scan(grant)

    def _grant_validity(
        self,
        grant_id: str,
        now: datetime,
    ) -> tuple[dict[str, Any] | None, str | None]:
        grant = self.grants.get(grant_id)
        if grant is None:
            return None, "AUTHORITY_UNKNOWN"
        if grant_id in self.revoked_grants:
            return grant, "AUTHORITY_REVOKED"
        if now < parse_utc(grant["valid_from"]):
            return grant, "AUTHORITY_NOT_YET_VALID"
        if now >= parse_utc(grant["valid_until"]):
            return grant, "AUTHORITY_EXPIRED"
        return grant, None

    @overload
    def issue_grant(self, grant: Mapping[str, Any], actor_scope: str | None = None,
                    *, with_status: Literal[False] = False) -> str: ...

    @overload
    def issue_grant(self, grant: Mapping[str, Any], actor_scope: str | None = None,
                    *, with_status: Literal[True]) -> tuple[str, bool]: ...

    @overload
    def issue_grant(self, grant: Mapping[str, Any], actor_scope: str | None = None,
                    *, with_status: bool) -> str | tuple[str, bool]: ...

    @_state_locked(ROLE_GOVERNANCE)
    def issue_grant(
        self,
        grant: Mapping[str, Any],
        actor_scope: str | None = None,
        *,
        with_status: bool = False,
    ) -> str | tuple[str, bool]:
        """Issue or replay a grant; optionally return (hash, created).

        Creation is determined inside the state transaction, so HTTP callers
        need not inspect a potentially stale in-memory grant dictionary.
        The default preserves the hash-only SDK result.
        """
        self._assert_integrity()
        self._assert_active()
        self._assert_revision_head()
        self._validate_grant(grant)
        grant_id = grant["grant_id"]
        grant_hash = sha256_hex(grant)
        if grant_id in self.grants:
            if grant_id in self.revoked_grants:
                raise ContractViolation("AUTHORITY_REVOKED", grant_id)
            # The replay identity follows the wire rule for hashes: a declared
            # SHA-256 is accepted in either case, so a re-issue differing only in
            # the case of one is the same grant and replays with the hash first
            # recorded. Copies are normalized; the grant stays as it was issued.
            stored = self.grants[grant_id]
            if sha256_hex(_normalize_declared_hash_case(stored)) == sha256_hex(
                _normalize_declared_hash_case(grant)
            ):
                stored_hash = sha256_hex(stored)
                return (stored_hash, False) if with_status else stored_hash
            raise ContractViolation("AUTHORITY_ID_CONFLICT", grant_id)
        self.ledger.append(
            "AUTHORITY_GRANTED",
            ROLE_GOVERNANCE,
            grant_id,
            {"grant": copy.deepcopy(dict(grant)), "grant_hash": grant_hash},
        )
        self.grants[grant_id] = copy.deepcopy(dict(grant))
        return (grant_hash, True) if with_status else grant_hash

    @_state_locked(ROLE_GOVERNANCE)
    def revoke_grant(
        self,
        revocation: Mapping[str, Any],
        actor_scope: str | None = None,
    ) -> None:
        self._assert_integrity()
        required = {
            "message_type",
            "grant_id",
            "declaration_hash",
            "revoked_at",
            "revoked_by",
            "reason_code",
            "evidence_ref",
        }
        _require_exact_keys(revocation, required, "REVOCATION_FIELDS")
        if revocation["message_type"] != "authority_revocation":
            raise ContractViolation("REVOCATION_MESSAGE_TYPE")
        grant_id = _require_identifier(revocation["grant_id"], "REVOCATION_GRANT_ID")
        if grant_id not in self.grants:
            raise ContractViolation("AUTHORITY_UNKNOWN", grant_id)
        if _require_sha256(
            revocation["declaration_hash"],
            "REVOCATION_DECLARATION_HASH",
        ) != self.declaration_hash:
            raise ContractViolation("REVOCATION_DECLARATION_MISMATCH")
        revoked_by = _require_identifier(revocation["revoked_by"], "REVOCATION_ACTOR")
        allowed_revokers = {
            self.declaration["governance"]["authority_issuer_id"],
            self.declaration["governance"]["approval_owner_id"],
            *self.declaration["governance"]["revision_authority_ids"],
        }
        if revoked_by not in allowed_revokers:
            raise ContractViolation("REVOCATION_ACTOR_UNAUTHORIZED")
        if (
            parse_utc(revocation["revoked_at"]) - self._now()
            > timedelta(seconds=5)
        ):
            raise ContractViolation("REVOCATION_IN_FUTURE")
        _require_identifier(revocation["reason_code"], "REVOCATION_REASON")
        if (
            not isinstance(revocation["evidence_ref"], str)
            or not revocation["evidence_ref"]
        ):
            raise ContractViolation("REVOCATION_EVIDENCE_REQUIRED")
        # Idempotent by STATE, the way a consumed permit's exact replay is:
        # the grant is already revoked, so the caller's request is already
        # true and nothing is recorded again. Every field was still validated
        # above, so a malformed repeat is refused exactly as a first attempt
        # would be. Recording a second AUTHORITY_REVOKED event grew the chain
        # on every retry and, through the release below, overwrote the reason
        # a permit had already been invalidated for.
        if grant_id in self.revoked_grants:
            return
        self.ledger.append(
            "AUTHORITY_REVOKED",
            ROLE_GOVERNANCE,
            grant_id,
            copy.deepcopy(dict(revocation)),
        )
        self.revoked_grants.add(grant_id)
        self._release_reservations(
            lambda record: record.body["authority_grant_id"] == grant_id,
            "AUTHORITY_REVOKED",
        )

    def _validate_intent(self, intent: Mapping[str, Any]) -> None:
        required = {
            "message_type",
            "intent_id",
            "idempotency_key",
            "connector_id",
            "requester_id",
            "authority_grant_id",
            "binding",
            "action_id",
            "target_system_id",
            "scope",
            "resource_claims",
            "received_at",
            "payload_hash",
            "history_summary_hash",
            "state_anchor_hash",
            "prerequisite_results",
            "hard_block_flags",
            "manual_review_flags",
            "ambiguity_flags",
        }
        _require_exact_keys(intent, required, "INTENT_FIELDS")
        if intent["message_type"] != "intent":
            raise ContractViolation("INTENT_MESSAGE_TYPE")
        # The binding's SHAPE is form, and form is refused here - before any
        # event and before the idempotency key is consumed. Only its VALUES
        # are substance: a well-formed binding naming another profile is a
        # refusal with an event, decided later. A non-object binding that fell
        # through to that refusal would make malformed input a permanent
        # decision in the signed chain and burn the caller's key.
        binding = _require_mapping(intent["binding"], "INTENT_BINDING")
        _require_exact_keys(binding, set(self._binding()), "INTENT_BINDING")
        # The VALUES' forms are shape too. The wire schema's patterns end in `$`, which
        # `re.search` also lets match before a trailing newline, so a value such as
        # `<hash>\n` passes the body schema; checking only the keys here let it reach the
        # comparison and be recorded as a BINDING_MISMATCH refusal in the signed chain,
        # burning the caller's idempotency key. `fullmatch` is what the other fields use.
        for key in ("profile_id", "declaration_id"):
            _require_identifier(binding[key], "INTENT_BINDING")
        for key in ("profile_version", "declaration_version"):
            _require_version(binding[key], "INTENT_BINDING")
        for key in ("profile_hash", "declaration_hash"):
            _require_sha256(binding[key], "INTENT_BINDING")
        for key in (
            "intent_id",
            "idempotency_key",
            "connector_id",
            "requester_id",
            "authority_grant_id",
            "action_id",
            "target_system_id",
        ):
            _require_identifier(intent[key], "INTENT_IDENTIFIER")
        parse_utc(intent["received_at"])
        for key in ("payload_hash", "history_summary_hash", "state_anchor_hash"):
            _require_sha256(intent[key], "INTENT_HASH")
        scope = _require_mapping(intent["scope"], "INTENT_SCOPE")
        if not scope:
            raise ContractViolation("INTENT_SCOPE")
        for key, value in scope.items():
            _require_identifier(key, "INTENT_SCOPE_DIMENSION")
            if not isinstance(value, str) or not value:
                raise ContractViolation("INTENT_SCOPE")
        claims = _require_mapping(intent["resource_claims"], "RESOURCE_CLAIMS")
        for resource_id, amount in claims.items():
            _require_identifier(resource_id, "RESOURCE_CLAIM_ID")
            _require_non_negative_int(amount, "RESOURCE_CLAIM_AMOUNT")
        controls = self.profile["controls"]
        _bool_map(
            intent["prerequisite_results"],
            set(controls["required_prerequisite_ids"]),
            "PREREQUISITE_RESULTS",
        )
        _bool_map(
            intent["hard_block_flags"],
            set(controls["hard_block_flag_ids"]),
            "HARD_BLOCK_FLAGS",
        )
        _bool_map(
            intent["manual_review_flags"],
            set(controls["manual_review_flag_ids"]),
            "MANUAL_REVIEW_FLAGS",
        )
        _unique_ids(
            intent["ambiguity_flags"],
            "AMBIGUITY_FLAGS",
            allow_empty=True,
        )
        _deep_forbidden_operator_scan(intent, self._forbidden_operator_fields)
        # The control maps carry booleans under the control ids, and resource
        # claims carry counts under resource ids; an undeclared key in either
        # still meets the guard.
        _deep_secret_scan(
            intent,
            declared_keys={
                id(intent["prerequisite_results"]): frozenset(controls["required_prerequisite_ids"]),
                id(intent["hard_block_flags"]): frozenset(controls["hard_block_flag_ids"]),
                id(intent["manual_review_flags"]): frozenset(controls["manual_review_flag_ids"]),
                id(intent["resource_claims"]): frozenset(self._resources),
            },
        )

    def _resolve_controls(
        self,
        intent: Mapping[str, Any],
        resolved_at: datetime,
    ) -> dict[str, Any]:
        """Return the authoritative control results used as gate inputs.

        Without a `control_resolver`, the reference engine gates on the
        connector-declared intent flags (a documented reference boundary).
        With one, the resolver's derived results REPLACE those flags: the
        three boolean maps must cover exactly the profile-declared flag ids
        the intent carried, and the ambiguity surface must be a unique
        identifier set. Resolver exceptions and malformed output fail closed —
        a connector cannot fall back to its own claims by breaking the
        resolver.
        """
        if self._control_resolver is None:
            return {
                **{
                    field: dict(intent[field])
                    for field in CONTROL_BOOLEAN_FIELDS
                },
                CONTROL_AMBIGUITY_FIELD: list(
                    intent[CONTROL_AMBIGUITY_FIELD]
                ),
            }
        try:
            derived = self._control_resolver(
                copy.deepcopy(dict(intent)),
                resolved_at,
            )
        except Exception as exc:
            raise ContractViolation("CONTROL_RESOLUTION_FAILED") from exc
        try:
            if not isinstance(derived, Mapping) or set(derived) != set(
                CONTROL_FIELDS
            ):
                raise ContractViolation("CONTROL_RESOLUTION_INVALID")
            resolved: dict[str, Any] = {}
            for field in CONTROL_BOOLEAN_FIELDS:
                value = derived[field]
                if not isinstance(value, Mapping) or set(value) != set(
                    intent[field]
                ):
                    raise ContractViolation("CONTROL_RESOLUTION_INVALID")
                if not all(isinstance(flag, bool) for flag in value.values()):
                    raise ContractViolation("CONTROL_RESOLUTION_INVALID")
                resolved[field] = dict(value)
            ambiguity = derived[CONTROL_AMBIGUITY_FIELD]
            if not isinstance(ambiguity, list):
                raise ContractViolation("CONTROL_RESOLUTION_INVALID")
            _unique_ids(ambiguity, "AMBIGUITY_FLAGS", allow_empty=True)
            resolved[CONTROL_AMBIGUITY_FIELD] = list(ambiguity)
        except Exception as exc:
            # Output the checks cannot read (a mapping that raises on access or
            # iteration) is malformed like output they can read and refuse.
            raise ContractViolation("CONTROL_RESOLUTION_INVALID") from exc
        return resolved

    def _resolve_evidence_bundle(
        self,
        intent: Mapping[str, Any],
        evidence: Mapping[str, Any],
        resolved_at: datetime,
    ) -> dict[str, Any]:
        _deep_secret_scan(evidence)
        if self._evidence_resolver is None:
            return copy.deepcopy(dict(evidence))
        try:
            resolved = self._evidence_resolver(
                copy.deepcopy(dict(intent)),
                copy.deepcopy(dict(evidence)),
                resolved_at,
            )
        except Exception as exc:
            raise ContractViolation("EVIDENCE_RESOLUTION_FAILED") from exc
        if not isinstance(resolved, Mapping):
            raise ContractViolation("EVIDENCE_RESOLUTION_INVALID")
        try:
            # Plain JSON values, read the way the permit hash reads them. A deep
            # copy kept a dict subclass or a Mapping as it was: one that raises
            # when read escaped the refusal guard below, and a subclass could
            # answer the gate one status while the hash bound another. The
            # canonical reader takes every value through items(), refuses what
            # is not JSON and bounds the nesting, so a generator, a lock, an
            # unreadable mapping or nesting past the limit ends as the same
            # recorded refusal, and the gate and the hash see one value.
            resolved_bundle = json.loads(canonical_json(dict(resolved)))
        except Exception as exc:
            raise ContractViolation("EVIDENCE_RESOLUTION_INVALID") from exc
        try:
            self._validate_evidence_bundle(resolved_bundle, intent["intent_id"])
        except ContractViolation as exc:
            raise ContractViolation("EVIDENCE_RESOLUTION_INVALID") from exc
        return resolved_bundle

    def _validate_evidence_bundle(
        self,
        evidence: Mapping[str, Any],
        intent_id: str,
    ) -> tuple[set[str], set[str]]:
        _require_exact_keys(
            evidence,
            {"message_type", "intent_id", "collected_at", "items"},
            "EVIDENCE_BUNDLE_FIELDS",
        )
        # Native strings only, as at the actor checks: a str subclass can
        # override equality, and the bytes bound into the permit would then
        # differ from the value the gate compared. Evidence submitted in
        # process reaches this check as given; resolver output arrives
        # already read as plain JSON by _resolve_evidence_bundle.
        if type(evidence["message_type"]) is not str or evidence["message_type"] != "evidence_bundle":
            raise ContractViolation("EVIDENCE_MESSAGE_TYPE")
        if type(evidence["intent_id"]) is not str or evidence["intent_id"] != intent_id:
            raise ContractViolation("EVIDENCE_INTENT_MISMATCH")
        parse_utc(evidence["collected_at"])
        if not isinstance(evidence["items"], list) or not evidence["items"]:
            raise ContractViolation("EVIDENCE_ITEMS")
        seen_types: set[str] = set()
        valid_types: set[str] = set()
        invalid_types: set[str] = set()
        allowed_statuses = {"VALID", "INVALID", "REVOKED", "EXPIRED"}
        for raw in evidence["items"]:
            item = _require_mapping(raw, "EVIDENCE_ITEM")
            _require_exact_keys(
                item,
                {"evidence_type", "ref", "sha256", "status"},
                "EVIDENCE_ITEM",
            )
            evidence_type = _require_identifier(
                item["evidence_type"],
                "EVIDENCE_TYPE",
            )
            if evidence_type in seen_types:
                raise ContractViolation("DUPLICATE_EVIDENCE_TYPE", evidence_type)
            seen_types.add(evidence_type)
            if type(item["ref"]) is not str or not item["ref"]:
                raise ContractViolation("EVIDENCE_REFERENCE", evidence_type)
            if (
                type(item["status"]) is not str
                or item["status"] not in allowed_statuses
            ):
                raise ContractViolation("EVIDENCE_STATUS", evidence_type)
            _require_sha256(item["sha256"], "EVIDENCE_HASH")
            if item["status"] == "VALID":
                valid_types.add(evidence_type)
            else:
                invalid_types.add(evidence_type)
        _deep_secret_scan(evidence)
        return valid_types, invalid_types

    def _required_evidence_types(self, action_id: str) -> set[str]:
        result: set[str] = set()
        for requirement in self.profile["evidence_requirements"]:
            if action_id in requirement["applies_to_action_ids"]:
                result |= set(requirement["required_evidence_types"])
        return result

    def _release_reservations(
        self,
        selects: Callable[["PermitRecord"], bool],
        reason: str,
    ) -> None:
        """Kill the selected unconsumed permits and free their capacity.

        Every revocation path shares this: once a permit provably can never
        commit, the structure reserved for it must come back immediately
        rather than sit until its TTL. Both revocation surfaces route through
        here so the two cannot drift apart.

        Expiry is settled first. A permit whose window closed before the
        revocation keeps PERMIT_EXPIRED, the error its replays answer, even
        when no read had purged its reservation yet.
        """
        self._purge_expired_reservations(self._now())
        for record in self.permits.values():
            # Only a permit that is still live is killed here. One whose
            # reservation was already released keeps the reason it was
            # released for: a permit that expired before its grant was revoked
            # stays expired, rather than being rewritten as revoked with the
            # first cause lost.
            if selects(record) and not record.consumed and record.reservation_active:
                record.reservation_active = False
                record.invalidated_reason = reason

    def _purge_expired_reservations(self, now: datetime) -> None:
        for record in self.permits.values():
            if (
                record.reservation_active
                and not record.consumed
                and parse_utc(record.body["expires_at"]) <= now
            ):
                record.reservation_active = False
                record.invalidated_reason = "PERMIT_EXPIRED"

    def _active_structural_reserved(self, now: datetime) -> int:
        self._purge_expired_reservations(now)
        return sum(
            record.body["structural_cost"]
            for record in self.permits.values()
            if record.reservation_active and not record.consumed
        )

    def _active_resource_reserved(self, resource_id: str, now: datetime) -> int:
        self._purge_expired_reservations(now)
        if not self._resources[resource_id]["reservation_required"]:
            # The profile declares that this resource holds no capacity between
            # permit issue and commit. Only committed amounts count against its
            # window limit; an outstanding permit reserves nothing.
            return 0
        return sum(
            record.body["resource_claims"].get(resource_id, 0)
            for record in self.permits.values()
            if record.reservation_active and not record.consumed
        )

    def _committed_resource_in_window(
        self,
        resource_id: str,
        now: datetime,
        window_seconds: int,
    ) -> int:
        window_microseconds = window_seconds * 1_000_000
        return sum(
            claims.get(resource_id, 0)
            for committed_at, claims in self.committed_resources
            if (now - committed_at) // timedelta(microseconds=1) <= window_microseconds
        )

    def _effect_gate(
        self,
        action: Mapping[str, Any],
        claims: Mapping[str, Any],
        now: datetime,
    ) -> tuple[bool, str]:
        required_resources = set(action["required_resource_ids"])
        if set(claims) != required_resources:
            return False, "RESOURCE_CLAIM_SET"
        effect = self._effects[action["effect_class_id"]]
        # Ascending resource_id, the order of the commit-time window check: when checks of
        # several resources fail, the first in this order names the refusal, so the reason
        # an architect reads is the same under every hash seed.
        for resource_id in sorted(required_resources):
            amount = claims[resource_id]
            resource = self._resources[resource_id]
            rule = resource["claim_rule"]
            if rule == "POSITIVE" and amount <= 0:
                return False, "RESOURCE_MUST_BE_POSITIVE"
            if rule == "ZERO" and amount != 0:
                return False, "RESOURCE_MUST_BE_ZERO"
            if (
                rule == "POSITIVE_IF_EFFECTFUL"
                and effect["mutates_external_state"]
                and amount <= 0
            ):
                return False, "EFFECTFUL_RESOURCE_MUST_BE_POSITIVE"
            # No missing-limit branch: the declaration validator requires a
            # limit for every resource an in-scope action can claim, and only
            # in-scope actions reach this gate, so the lookup cannot miss on
            # any input the constructor accepts. The branch that answered it
            # was unreachable by construction and carried a decision code no
            # run could ever witness; a KeyError here would mean the validator
            # itself regressed, which its own sweep reports by name.
            limit = self._limits[resource_id]
            if amount > limit["max_per_intent"]:
                return False, "RESOURCE_PER_INTENT_LIMIT"
            committed = self._committed_resource_in_window(
                resource_id,
                now,
                limit["window_seconds"],
            )
            reserved = self._active_resource_reserved(resource_id, now)
            if (
                committed + reserved + amount
                > limit["max_committed_per_window"]
            ):
                return False, "RESOURCE_WINDOW_LIMIT"
        return True, "EFFECT_GATE_PASS"

    @staticmethod
    def _public_message_code(disposition: str) -> str:
        try:
            return PUBLIC_MESSAGE_CODE_BY_DISPOSITION[disposition]
        except KeyError as exc:
            raise ContractViolation("UNKNOWN_DISPOSITION") from exc

    @staticmethod
    def _operator_result(
        intent_id: str,
        request_hash: str,
        disposition: str,
        architect_message_code: str,
        permit_hash: str | None = None,
        expires_at: str | None = None,
    ) -> dict[str, Any]:
        if disposition == "ALLOW":
            channel = "OUTPUT"
            if not permit_hash or not expires_at:
                raise ContractViolation("ALLOW_WITHOUT_PERMIT")
        else:
            if disposition not in NON_EXECUTABLE:
                raise ContractViolation("UNKNOWN_DISPOSITION")
            channel = "REFUSAL"
            if permit_hash is not None or expires_at is not None:
                raise ContractViolation("NON_EXECUTABLE_WITH_PERMIT")
        # Checked, then deliberately discarded: what reaches the
        # operator is _public_message_code(disposition). The name now
        # says which vocabulary the caller must supply.
        _require_identifier(architect_message_code, "ARCHITECT_MESSAGE_CODE")
        return {
            "message_type": "operator_result",
            "intent_id": intent_id,
            "request_hash": request_hash,
            "disposition": disposition,
            "channel": channel,
            "message_code": UniversalConnectionLedger._public_message_code(
                disposition
            ),
            "permit_hash": permit_hash,
            "expires_at": expires_at,
        }

    def _record_non_executable(
        self,
        intent: Mapping[str, Any],
        request_hash: str,
        disposition: str,
        code: str,
        gate_engaged: bool,
        structural_gate: bool | None = None,
        effect_gate: bool | None = None,
    ) -> dict[str, Any]:
        result = self._operator_result(
            intent["intent_id"],
            request_hash,
            disposition,
            code,
        )
        decision = {
            "intent_id": intent["intent_id"],
            "request_hash": request_hash,
            "disposition": disposition,
            "message_code": code,
            "gate_engaged": gate_engaged,
            "gate_bit": 0 if gate_engaged else None,
            "structural_gate": structural_gate,
            "effect_gate": effect_gate,
            "recorded_at": utc_text(self._now()),
        }
        self.ledger.append(
            "INTENT_NON_EXECUTABLE",
            ROLE_ARCHITECT,
            intent["intent_id"],
            decision,
        )
        self.decisions[request_hash] = decision
        return result

    @_state_locked(ROLE_OPERATOR)
    def evaluate_intent(
        self,
        intent: Mapping[str, Any],
        evidence_bundle: Mapping[str, Any],
        actor_scope: str | None = None,
    ) -> dict[str, Any]:
        self._assert_integrity()
        self._assert_active()
        self._assert_revision_head()
        self._validate_intent(intent)
        now = self._now()
        if parse_utc(intent["received_at"]) - now > timedelta(seconds=5):
            raise ContractViolation("INTENT_TIME_IN_FUTURE")
        # Validate the submitted evidence bundle's shape and time BEFORE the
        # authorization branches, mirroring the intent checks above. Deferring
        # these caller-controlled contract checks past authorization would let a
        # malformed or future-dated evidence bundle return a contract error only
        # when authorization had already passed, turning the error status into
        # an oracle for the authorization stage. The resolved bundle is
        # re-validated after resolution below.
        self._validate_evidence_bundle(evidence_bundle, intent["intent_id"])
        if parse_utc(evidence_bundle["collected_at"]) - now > timedelta(seconds=5):
            raise ContractViolation("EVIDENCE_TIME_IN_FUTURE")
        # Case-normalized on the DECLARED hash fields, exactly as the executor
        # replay identity is: the wire rule accepts a SHA-256 in either case,
        # so two submissions differing only in the case of a hash are the same
        # request and must replay rather than conflict. Fields the schemas
        # type as identifiers - the idempotency key and the requester among
        # them - are case-sensitive and stay out of that equivalence, so two
        # different principals never share one identity; so are the scope
        # values, whatever their dimensions are called. Normalizing a copy
        # leaves the intent itself untouched for the permit body.
        submitted_request_hash = sha256_hex(
            _normalize_declared_hash_case(
                {
                    "intent": dict(intent),
                    "evidence_bundle": dict(evidence_bundle),
                }
            )
        )
        request_hash = submitted_request_hash
        idempotency_key = intent["idempotency_key"]
        if idempotency_key in self.idempotency:
            old_submitted_hash, old_result = self.idempotency[idempotency_key]
            # A record of the earlier identity rule cannot tell apart requests that differ
            # only in the case of a hash under a hash-named key below a map keyed by data:
            # that rule folded it. On such a key, such a request is a conflict, never the
            # stored decision; any other is treated alike by both rules and compares as it did.
            if old_submitted_hash != submitted_request_hash or (
                idempotency_key in self._earlier_identity_keys
                and _earlier_rule_folds_data(
                    {"intent": dict(intent), "evidence_bundle": dict(evidence_bundle)}
                )
            ):
                raise ContractViolation("IDEMPOTENCY_CONFLICT")
            if old_result["disposition"] == "ALLOW":
                permit_hash = old_result["permit_hash"]
                record = self.permits.get(permit_hash)
                if record is None:
                    raise IntegrityViolation("IDEMPOTENCY_PERMIT_MISSING")
                if sha256_hex(record.body) != record.permit_hash:
                    raise IntegrityViolation("PERMIT_HASH_FAILURE")
                def replay_refusal(reason: str) -> dict[str, Any]:
                    # A replay must not turn architect-only invalidation into
                    # a second operator channel. No new decision or event is
                    # recorded, and the submitted request identity is retained.
                    return self._operator_result(
                        intent["intent_id"], request_hash, "REFUSAL", reason
                    )

                try:
                    self._verify_permit_signature(record)
                except IntegrityViolation:
                    raise
                except ContractViolation as exc:
                    # A revoked key does not erase a permit's lifecycle: a consumed
                    # or expired permit answers its documented error whatever
                    # became of its key since, and a committed action is never
                    # replayed as a REFUSAL that an operator could submit again.
                    if record.consumed:
                        raise ContractViolation("PERMIT_ALREADY_CONSUMED") from exc
                    if record.invalidated_reason == "PERMIT_EXPIRED":
                        raise ContractViolation("PERMIT_EXPIRED") from exc
                    return replay_refusal(exc.code)
                self._purge_expired_reservations(self._now())
                if record.consumed:
                    raise ContractViolation("PERMIT_ALREADY_CONSUMED")
                if record.invalidated_reason:
                    if record.invalidated_reason == "PERMIT_EXPIRED":
                        raise ContractViolation("PERMIT_EXPIRED")
                    return replay_refusal(record.invalidated_reason)
                _, authority_failure = self._grant_validity(
                    record.body["authority_grant_id"],
                    self._now(),
                )
                if authority_failure is not None:
                    record.reservation_active = False
                    record.invalidated_reason = authority_failure
                    return replay_refusal(authority_failure)
            return copy.deepcopy(old_result)

        def finish(result: dict[str, Any]) -> dict[str, Any]:
            self.idempotency[idempotency_key] = (
                submitted_request_hash,
                copy.deepcopy(result),
            )
            return result

        if not self._binding_matches(intent["binding"]):
            return finish(
                self._record_non_executable(
                    intent,
                    request_hash,
                    "REFUSAL",
                    "BINDING_MISMATCH",
                    False,
                )
            )
        if intent["connector_id"] != self.declaration["connector"]["connector_id"]:
            return finish(
                self._record_non_executable(
                    intent,
                    request_hash,
                    "REFUSAL",
                    "CONNECTOR_MISMATCH",
                    False,
                )
            )
        grant, authority_failure = self._grant_validity(
            intent["authority_grant_id"],
            now,
        )
        if authority_failure is not None:
            return finish(
                self._record_non_executable(
                    intent,
                    request_hash,
                    "REFUSAL",
                    authority_failure,
                    False,
                )
            )
        if grant is None:
            raise IntegrityViolation("AUTHORITY_LOOKUP_FAILURE")
        if (
            intent["requester_id"] != grant["subject_id"]
            or intent["connector_id"] != grant["connector_id"]
            or not self._binding_matches(grant["binding"])
        ):
            return finish(
                self._record_non_executable(
                    intent,
                    request_hash,
                    "REFUSAL",
                    "AUTHORITY_SUBJECT_MISMATCH",
                    False,
                )
            )
        action_id = intent["action_id"]
        target_id = intent["target_system_id"]
        if (
            action_id not in grant["permitted_action_ids"]
            or action_id not in self.declaration["instance_scope"]["action_ids"]
        ):
            return finish(
                self._record_non_executable(
                    intent,
                    request_hash,
                    "REFUSAL",
                    "ACTION_OUT_OF_SCOPE",
                    False,
                )
            )
        if (
            target_id not in grant["target_system_ids"]
            or target_id not in self.declaration["instance_scope"]["target_system_ids"]
        ):
            return finish(
                self._record_non_executable(
                    intent,
                    request_hash,
                    "REFUSAL",
                    "TARGET_OUT_OF_SCOPE",
                    False,
                )
            )
        action = self._actions[action_id]
        if target_id not in self.declaration["instance_scope"][
            "action_target_bindings"
        ][action_id]:
            return finish(
                self._record_non_executable(
                    intent,
                    request_hash,
                    "REFUSAL",
                    "ACTION_TARGET_MISMATCH",
                    False,
                )
            )
        if (
            action["effect_class_id"]
            not in self.declaration["instance_scope"]["effect_class_ids"]
        ):
            return finish(
                self._record_non_executable(
                    intent,
                    request_hash,
                    "REFUSAL",
                    "EFFECT_OUT_OF_SCOPE",
                    False,
                )
            )
        declared_constraints = self.declaration["instance_scope"][
            "scope_constraints"
        ]
        if set(intent["scope"]) != set(declared_constraints):
            return finish(
                self._record_non_executable(
                    intent,
                    request_hash,
                    "REFUSAL",
                    "SCOPE_DIMENSION_MISMATCH",
                    False,
                )
            )
        if any(
            intent["scope"][dimension] not in allowed
            for dimension, allowed in declared_constraints.items()
        ):
            return finish(
                self._record_non_executable(
                    intent,
                    request_hash,
                    "REFUSAL",
                    "SCOPE_VALUE_OUT_OF_RANGE",
                    False,
                )
            )
        try:
            resolved_evidence_bundle = self._resolve_evidence_bundle(
                intent,
                evidence_bundle,
                now,
            )
            evidence_types, invalid_evidence_types = self._validate_evidence_bundle(
                resolved_evidence_bundle,
                intent["intent_id"],
            )
            if parse_utc(resolved_evidence_bundle["collected_at"]) - now > timedelta(seconds=5):
                raise ContractViolation("EVIDENCE_TIME_IN_FUTURE")
            resolved_controls = self._resolve_controls(intent, now)
            # Authoritative controls: derived (or pass-through) maps are the gate
            # inputs from here on, and they are bound into the PERMIT request hash
            # so the issued permit commits to what was actually gated on. This hash
            # stays internal to the permit body; the operator-facing result and the
            # architect decision are keyed on submitted_request_hash instead, so an
            # operator cannot tell an authorization-stage refusal (which carries the
            # submitted hash) from a control-stage refusal or an ALLOW by comparing
            # the returned request_hash to a locally computed submitted hash.
            # It is computed inside this try: resolver output that passed the
            # checks but cannot be hashed is a resolution failure, not a 400
            # that would name the stage after authorization.
            permit_request_hash = sha256_hex(
                {
                    "intent": dict(intent),
                    "evidence_bundle": resolved_evidence_bundle,
                    "resolved_controls": resolved_controls,
                }
            )
        except ContractViolation:
            # Resolution happens after authorization; its failure must not reveal
            # that stage through an error status or a reusable idempotency key.
            return finish(
                self._record_non_executable(
                    intent, request_hash, "REFUSAL",
                    "AUTHORITATIVE_RESOLUTION_FAILED", False,
                )
            )

        if invalid_evidence_types:
            return finish(
                self._record_non_executable(
                    intent,
                    request_hash,
                    "REFUSAL",
                    "EVIDENCE_INVALID",
                    False,
                )
            )
        required_evidence = self._required_evidence_types(action_id)
        if not required_evidence <= evidence_types:
            return finish(
                self._record_non_executable(
                    intent,
                    request_hash,
                    "REFUSAL",
                    "EVIDENCE_MISSING",
                    False,
                )
            )
        if resolved_controls["ambiguity_flags"]:
            return finish(
                self._record_non_executable(
                    intent,
                    request_hash,
                    "MANUAL_REVIEW",
                    "AMBIGUOUS_INTENT",
                    False,
                )
            )
        if not all(resolved_controls["prerequisite_results"].values()):
            return finish(
                self._record_non_executable(
                    intent,
                    request_hash,
                    "REFUSAL",
                    "PREREQUISITE_FALSE",
                    False,
                )
            )
        if any(resolved_controls["hard_block_flags"].values()):
            return finish(
                self._record_non_executable(
                    intent,
                    request_hash,
                    "REFUSAL",
                    "HARD_BLOCK",
                    False,
                )
            )
        if any(resolved_controls["manual_review_flags"].values()):
            return finish(
                self._record_non_executable(
                    intent,
                    request_hash,
                    "MANUAL_REVIEW",
                    "MANUAL_REVIEW_REQUIRED",
                    False,
                )
            )

        structural_cost = action["structural_cost"]
        structural_gate = (
            self.structural_remaining
            - self._active_structural_reserved(now)
            >= structural_cost
        )
        effect_gate, effect_code = self._effect_gate(
            action,
            intent["resource_claims"],
            now,
        )
        if not (structural_gate and effect_gate):
            code = (
                "STRUCTURAL_BUDGET_EXHAUSTED"
                if not structural_gate
                else effect_code
            )
            return finish(
                self._record_non_executable(
                    intent,
                    request_hash,
                    "REFUSAL",
                    code,
                    True,
                    structural_gate,
                    effect_gate,
                )
            )

        issued_at = utc_text(now)
        permit_expires_at = now + min(
            timedelta(seconds=self.permit_ttl_seconds),
            parse_utc(self.grants[intent["authority_grant_id"]]["valid_until"]) - now,
            parse_utc(self.declaration["expires_at"]) - now,
        )
        expires_at = utc_text(permit_expires_at)
        # ttl_seconds is the permit's EFFECTIVE lifetime, not the configured
        # nominal: the grant or declaration can cap expires_at before the
        # configured TTL. The remaining duration is rounded UP to whole
        # seconds and never below one, as required by the schema. Thus the
        # sealed number is a ceiling with less than one second of rounding
        # slack; expires_at remains the exact validity cutoff.
        remaining = (permit_expires_at - now).total_seconds()
        effective_ttl_seconds = max(1, int(remaining) + (remaining > int(remaining)))
        permit_body = {
            "message_type": "execution_permit",
            "permit_id": f"permit-{permit_request_hash[:24]}",
            "intent_id": intent["intent_id"],
            "request_hash": permit_request_hash,
            "binding": self._binding(),
            "authority_grant_id": intent["authority_grant_id"],
            "connector_id": intent["connector_id"],
            "action_id": action_id,
            "effect_class_id": action["effect_class_id"],
            "target_system_id": target_id,
            "state_anchor_hash": intent["state_anchor_hash"].upper(),
            "structural_cost": structural_cost,
            "resource_claims": copy.deepcopy(dict(intent["resource_claims"])),
            "reservation_id": f"reservation-{permit_request_hash[:20]}",
            "gate_engaged": True,
            "gate_bit": 1,
            "structural_gate": True,
            "effect_gate": True,
            "issued_at": issued_at,
            "ttl_seconds": effective_ttl_seconds,
            "expires_at": expires_at,
        }
        permit_hash = sha256_hex(permit_body)
        record = PermitRecord(
            body=permit_body,
            permit_hash=permit_hash,
            signature=dict(
                self._permit_signer.sign(permit_hash.encode("ascii"))
            ),
        )
        decision = {
            "intent_id": intent["intent_id"],
            "request_hash": request_hash,
            "disposition": "ALLOW",
            "message_code": "ALLOW_ISSUED",
            "gate_engaged": True,
            "gate_bit": 1,
            "structural_gate": True,
            "effect_gate": True,
            "permit_hash": permit_hash,
            "recorded_at": issued_at,
        }
        permit_event = {
            "decision": decision,
            "permit_body": copy.deepcopy(permit_body),
            "permit_hash": permit_hash,
            "permit_signature": copy.deepcopy(record.signature),
        }
        # The permitted claims are keyed by the resource ids the action declares.
        self.ledger.append(
            "PERMIT_ISSUED",
            ROLE_ARCHITECT,
            intent["intent_id"],
            permit_event,
            declared_keys={
                id(permit_event["permit_body"]["resource_claims"]): frozenset(self._resources),
            },
        )
        self.permits[permit_hash] = record
        # Index the decision under both handles: the submitted hash the operator
        # holds and the permit's own request hash. The operator↔permit hash
        # split (which keeps the gate stage off the operator surface) otherwise
        # leaves an architect who holds only the permit unable to reach its
        # decision, since permit_body.request_hash is the resolved hash. The two
        # hashes never collide (submitted binds two keys, the permit hash three).
        self.decisions[request_hash] = decision
        if permit_request_hash != request_hash:
            self.decisions[permit_request_hash] = decision
        return finish(
            self._operator_result(
                intent["intent_id"],
                request_hash,
                "ALLOW",
                "ALLOW_ISSUED",
                permit_hash,
                expires_at,
            )
        )

    def _validate_execution_request(self, value: Mapping[str, Any]) -> None:
        required = {
            "message_type",
            "permit_hash",
            "connector_id",
            "binding",
            "state_anchor_hash",
            "outcome",
            "downstream_receipt_hash",
            "committed_at",
        }
        _require_exact_keys(value, required, "EXECUTION_FIELDS")
        if value["message_type"] != "execution_request":
            raise ContractViolation("EXECUTION_MESSAGE_TYPE")
        _require_sha256(value["permit_hash"], "EXECUTION_PERMIT_HASH")
        _require_identifier(value["connector_id"], "EXECUTION_CONNECTOR")
        _require_sha256(value["state_anchor_hash"], "EXECUTION_STATE_ANCHOR")
        # Membership first requires a string. A list or a mapping is
        # unhashable, and testing it against a set raises TypeError before the
        # declared refusal can be reached - the same escape as a non-string
        # timestamp, in the other idiom this file uses to validate a value.
        if (
            not isinstance(value["outcome"], str)
            or value["outcome"] not in EXECUTION_OUTCOMES
        ):
            raise ContractViolation("EXECUTION_OUTCOME")
        # A downstream receipt exists only for a COMMITTED execution. FAILED
        # and ABORTED carry an explicit null: forcing a well-formed hash there
        # would make the executor fabricate audit data into the signed ledger.
        if value["outcome"] == "COMMITTED":
            _require_sha256(
                value["downstream_receipt_hash"],
                "DOWNSTREAM_RECEIPT_HASH",
            )
        elif value["downstream_receipt_hash"] is not None:
            raise ContractViolation("DOWNSTREAM_RECEIPT_FORBIDDEN")
        parse_utc(value["committed_at"])
        _deep_secret_scan(value)

    @_state_locked(ROLE_EXECUTOR)
    def commit_execution(
        self,
        execution_request: Mapping[str, Any],
        actor_scope: str | None = None,
        *,
        route_permit_hash: str,
    ) -> dict[str, Any]:
        # route_permit_hash is the transport-path permit hash and is REQUIRED:
        # the path/body binding check must never be silently skipped. An HTTP
        # adapter passes the URL {permit_hash}; a direct caller passes the
        # request's own permit_hash. Omission is a caller error, not fail-open.
        self._assert_integrity()
        self._validate_execution_request(execution_request)
        _require_sha256(route_permit_hash, "EXECUTION_ROUTE_PERMIT_HASH")
        if route_permit_hash.upper() != execution_request["permit_hash"].upper():
            raise ContractViolation("EXECUTION_PERMIT_MISMATCH")
        # The replay identity hash canonicalizes the case of the DECLARED
        # SHA-256 fields, matching the documented "either case" wire rule: a
        # retry differing only in the case of a hash replays instead of
        # conflicting. The nested binding hashes are covered because the
        # inventory is the schemas' own and names them; the request's other
        # keys are not, and that is the point. A closed key set does not make
        # normalising by shape safe: connector_id is typed as an identifier, and
        # a hex-shaped value in it, normalised by shape, would collapse two
        # distinct requests into one identity - measured.
        canonical_execution_request = _normalize_declared_hash_case(
            execution_request
        )
        execution_request_hash = sha256_hex(canonical_execution_request)
        permit_hash = canonical_execution_request["permit_hash"]
        record = self.permits.get(permit_hash)
        if record is not None and record.consumed:
            replay = self.execution_replays.get(permit_hash)
            if replay is None:
                raise IntegrityViolation("EXECUTION_RECEIPT_MISSING")
            old_hash, old_receipt = replay
            if old_hash != execution_request_hash:
                raise ContractViolation("EXECUTION_REPLAY_CONFLICT")
            return copy.deepcopy(old_receipt)
        self._assert_active(superseded_commit=True)
        if record is None:
            raise ContractViolation("PERMIT_UNKNOWN")
        if record.invalidated_reason:
            raise ContractViolation(record.invalidated_reason)
        if not record.reservation_active:
            raise ContractViolation("RESERVATION_INACTIVE")
        now = self._now()
        _, authority_failure = self._grant_validity(
            record.body["authority_grant_id"],
            now,
        )
        if authority_failure is not None:
            record.reservation_active = False
            record.invalidated_reason = authority_failure
            raise ContractViolation(authority_failure)
        if now >= parse_utc(record.body["expires_at"]):
            record.reservation_active = False
            record.invalidated_reason = "PERMIT_EXPIRED"
            raise ContractViolation("PERMIT_EXPIRED")
        if sha256_hex(record.body) != record.permit_hash:
            raise IntegrityViolation("PERMIT_HASH_FAILURE")
        self._verify_permit_signature(record)
        if execution_request["connector_id"] != record.body["connector_id"]:
            raise ContractViolation("EXECUTION_CONNECTOR_MISMATCH")
        if not self._binding_matches(execution_request["binding"]):
            raise ContractViolation("EXECUTION_BINDING_MISMATCH")
        if (
            execution_request["state_anchor_hash"].upper()
            != record.body["state_anchor_hash"]
        ):
            record.reservation_active = False
            record.invalidated_reason = "STATE_ANCHOR_CHANGED"
            raise ContractViolation("STATE_ANCHOR_CHANGED")
        committed_at = parse_utc(execution_request["committed_at"])
        if committed_at - now > timedelta(seconds=5):
            raise ContractViolation("EXECUTION_TIME_IN_FUTURE")
        if parse_utc(record.body["issued_at"]) - committed_at > timedelta(seconds=5):
            raise ContractViolation("EXECUTION_TIME_PRECEDES_PERMIT")

        outcome = execution_request["outcome"]
        structural_debit = record.body["structural_cost"] if outcome == "COMMITTED" else 0
        resource_debits = (
            copy.deepcopy(record.body["resource_claims"])
            if outcome == "COMMITTED"
            else {key: 0 for key in record.body["resource_claims"]}
        )
        if structural_debit > self.structural_remaining:
            raise IntegrityViolation("STRUCTURAL_DEBIT_UNAVAILABLE")
        if outcome == "COMMITTED":
            for resource_id, amount in sorted(resource_debits.items()):
                limit = self._limits.get(resource_id)
                if limit is None:
                    raise IntegrityViolation("RESOURCE_LIMIT_MISSING_AT_COMMIT")
                committed = self._committed_resource_in_window(
                    resource_id,
                    now,
                    limit["window_seconds"],
                )
                if committed + amount > limit["max_committed_per_window"]:
                    record.reservation_active = False
                    record.invalidated_reason = "RESOURCE_WINDOW_LIMIT"
                    raise ContractViolation("RESOURCE_WINDOW_LIMIT")
        receipt_seed = {
            "message_type": "execution_receipt",
            "receipt_id": f"receipt-{permit_hash[:24]}",
            "permit_hash": permit_hash,
            "intent_id": record.body["intent_id"],
            "outcome": outcome,
            "structural_debit": structural_debit,
            "resource_debits": resource_debits,
            "downstream_receipt_hash": (
                execution_request["downstream_receipt_hash"].upper()
                if execution_request["downstream_receipt_hash"] is not None
                else None
            ),
            "recorded_at": utc_text(now),
        }
        transaction_state = {
            "ledger_events": self.ledger.events_copy(),
            "structural_remaining": self.structural_remaining,
            "committed_resources": copy.deepcopy(list(self.committed_resources)),
            "record_consumed": record.consumed,
            "reservation_active": record.reservation_active,
            "invalidated_reason": record.invalidated_reason,
            "receipt_hashes": copy.deepcopy(list(self.receipt_hashes)),
            "execution_replays": copy.deepcopy(dict(self.execution_replays)),
        }
        try:
            event_hash = self.ledger.append(
                "EXECUTION_RECORDED", ROLE_EXECUTOR, record.body["intent_id"],
                {"execution_request_hash": execution_request_hash, "receipt_seed": receipt_seed},
                declared_keys={id(resource_debits): frozenset(self._resources)},
            )
            receipt = {key: value for key, value in receipt_seed.items() if key != "downstream_receipt_hash"}
            receipt["ledger_event_hash"] = event_hash
            receipt["receipt_hash"] = sha256_hex(receipt)
            if outcome == "COMMITTED":
                self.structural_remaining -= structural_debit
                self.committed_resources.append((now, copy.deepcopy(resource_debits)))
            record.consumed = True
            record.reservation_active = False
            self.receipt_hashes.append(receipt["receipt_hash"])
            self.execution_replays[permit_hash] = (execution_request_hash, copy.deepcopy(receipt))
            return receipt
        except BaseException:
            self.ledger._restore_events(transaction_state["ledger_events"])
            self.structural_remaining = transaction_state["structural_remaining"]
            self.committed_resources = transaction_state["committed_resources"]
            record.consumed = transaction_state["record_consumed"]
            record.reservation_active = transaction_state["reservation_active"]
            record.invalidated_reason = transaction_state["invalidated_reason"]
            self.receipt_hashes = transaction_state["receipt_hashes"]
            self.execution_replays = transaction_state["execution_replays"]
            raise

    @_state_read_locked(ROLE_ARCHITECT)
    def architect_permit(
        self,
        permit_hash: str,
        actor_scope: str | None = None,
    ) -> dict[str, Any]:
        self._assert_integrity()
        record = self.permits.get(_require_sha256(permit_hash, "PERMIT_HASH"))
        if record is None:
            raise ContractViolation("PERMIT_UNKNOWN")
        return {
            "permit_body": copy.deepcopy(record.body),
            "permit_hash": record.permit_hash,
            "signature": copy.deepcopy(record.signature),
            "consumed": record.consumed,
            "reservation_active": record.reservation_active,
            "invalidated_reason": record.invalidated_reason,
        }

    def _transport_retry_refusal(self, record: PermitRecord, state_anchor_hash: str) -> str | None:
        observed_at = self._assert_active()
        if record.consumed:
            return "PERMIT_ALREADY_CONSUMED"
        if record.invalidated_reason:
            return record.invalidated_reason
        if not record.reservation_active:
            return "RESERVATION_INACTIVE"
        _, authority_failure = self._grant_validity(record.body["authority_grant_id"], observed_at)
        if authority_failure is not None:
            return authority_failure
        time_refusal = _permit_time_refusal(record.body, observed_at)
        if time_refusal is not None:
            return time_refusal
        if type(state_anchor_hash) is not str:
            return "STATE_ANCHOR_CHANGED"
        try:
            anchor = _require_sha256(state_anchor_hash, "STATE_ANCHOR_CHANGED")
        except ContractViolation as error:
            return error.code
        return "STATE_ANCHOR_CHANGED" if anchor != record.body["state_anchor_hash"] else None

    @_state_read_locked(ROLE_ARCHITECT)
    def architect_permit_verification(
        self,
        permit_hash: str,
        actor_scope: str | None = None,
        *,
        state_anchor_hash: str | None = None,
    ) -> dict[str, Any]:
        """Verify the permit seal without changing state.

        With a state anchor, also require a live reservation for that anchor before
        a new effect. After the permit lookup and the seal checks, the declaration
        is checked before the anchored checks: one that is not active, is superseded
        or is outside its validity raises ContractViolation, for a consumed permit
        too. The commit differs on two points: a commit for a consumed permit
        is answered before any declaration check, with its stored receipt for
        the saved request and EXECUTION_REPLAY_CONFLICT for another, and a
        superseded declaration does not by itself refuse
        the commit of a permit issued before the supersession. When the declaration
        passes, a consumed or invalidated permit, an inactive reservation, an invalid
        grant, an expired permit, an observation more than five seconds before issue,
        or another anchor returns verified=False and its reason. The read does not
        reserve a remote effect.

        The issue-time check here compares the Ledger's own observation time with
        `issued_at`, with five seconds of tolerance. A commit compares its request's
        `committed_at` instead, which may itself run up to five seconds ahead of the
        Ledger clock, so a commit can be admitted at an observation where this check
        refuses. While the clock does not step back, a commit stamped at the
        observation this check admitted meets the commit's bound. The check admits
        a send; it does not admit the commit that follows. A positive answer has
        the same form with and without an anchor and does not name the check that
        ran; a caller that keeps it as evidence of a live reservation keeps the
        anchor it passed and the time it asked.

        These are the two checks `commit_execution` makes after its liveness checks: the
        body against its hash, and the signature through the verifier registry. A caller
        that asks here before it causes an external effect for a permit learns of a
        permit this engine cannot verify - a key it does not hold after a restart whose
        rotation ceremony was not replayed, a signature that fails - before that effect,
        not from the commit that follows it. Refuses with the codes the commit uses for
        the lookup and these checks: PERMIT_UNKNOWN, PERMIT_HASH_FAILURE,
        PERMIT_SIGNATURE_ENVELOPE, PERMIT_KEY_REVOKED, PERMIT_KEY_UNKNOWN and
        PERMIT_SIGNATURE_FAILURE. It makes them first, before the declaration and the
        permit's lifecycle state, so the two answers differ for a permit that one of the
        commit's earlier checks settles first: a consumed, invalidated or expired permit,
        one whose reservation is inactive or whose grant fails, or one met while the
        declaration is not active or is outside its validity, when its seal also fails;
        and an unknown permit while the declaration is not active or is outside its
        validity.
        """
        self._assert_integrity()
        record = self.permits.get(_require_sha256(permit_hash, "PERMIT_HASH"))
        if record is None:
            raise ContractViolation("PERMIT_UNKNOWN")
        if sha256_hex(record.body) != record.permit_hash:
            raise IntegrityViolation("PERMIT_HASH_FAILURE")
        self._verify_permit_signature(record)
        if state_anchor_hash is not None:
            reason = self._transport_retry_refusal(record, state_anchor_hash)
            if reason is not None:
                return {"permit_hash": record.permit_hash, "verified": False, "reason": reason}
        return {"permit_hash": record.permit_hash, "verified": True}

    @_state_read_locked(ROLE_ARCHITECT)
    def architect_decision(
        self,
        request_hash: str,
        actor_scope: str | None = None,
    ) -> dict[str, Any]:
        self._assert_integrity()
        decision = self.decisions.get(_require_sha256(request_hash, "REQUEST_HASH"))
        if decision is None:
            raise ContractViolation("DECISION_UNKNOWN")
        return copy.deepcopy(decision)

    @_state_read_locked(ROLE_ARCHITECT)
    def observer_projection(
        self,
        actor_scope: str | None = None,
    ) -> list[dict[str, Any]]:
        self._assert_integrity()
        fields = set(
            self.profile["roles"]["observer_projection_fields"]
        )
        projection: list[dict[str, Any]] = []
        for event in self.ledger.events_copy():
            if event["event_type"] == "PERMIT_ISSUED":
                channel, code = "OUTPUT", "EXECUTION_AUTHORIZED"
            elif event["event_type"] == "INTENT_NON_EXECUTABLE":
                disposition = event["payload"]["disposition"]
                channel = "REFUSAL"
                code = self._public_message_code(disposition)
            elif event["event_type"] == "EXECUTION_RECORDED":
                # Only a COMMITTED execution is surfaced to the observer decision
                # feed as authorized. FAILED and ABORTED are executor-side
                # outcomes that would be indistinguishable from success if
                # projected as EXECUTION_AUTHORIZED; the closed public message-code
                # set carries no execution-outcome code, so their authoritative
                # record stays in the receipt and the architect trace, not this
                # minimal channel.
                if event["payload"]["receipt_seed"]["outcome"] != "COMMITTED":
                    continue
                channel, code = "OUTPUT", "EXECUTION_AUTHORIZED"
            else:
                continue
            if code not in PUBLIC_MESSAGE_CODES:
                raise IntegrityViolation("PUBLIC_MESSAGE_CODE_INVALID")
            record = {
                "channel": channel,
                "message_code": code,
                "event_time": event["event_time"],
                "subject_ref": event["subject_ref"],
            }
            projection.append(
                {
                    key: record[key]
                    for key in (
                        "channel",
                        "message_code",
                        "event_time",
                        "subject_ref",
                    )
                    if key in fields
                }
            )
        return projection

    def _assert_registry_projection(self, record: Mapping[str, Any]) -> None:
        expected_fields = {
            "schema_version", "connector_id", "profile_id", "profile_version",
            "profile_hash", "declaration_id", "declaration_version",
            "declaration_hash", "core_anchor", "status", "activated_at",
            "revoked", "ledger_head_hash", "latest_receipt_root",
        }
        if set(record) != expected_fields:
            raise IntegrityViolation("REGISTRY_DATA_EXPANSION")
        forbidden_path = _find_forbidden_key(
            record,
            set(self.profile["registry_policy"]["forbidden_fields"]),
        )
        if forbidden_path is not None:
            raise IntegrityViolation("REGISTRY_DATA_EXPANSION")
        try:
            if record["schema_version"] != "1.0.0":
                raise ContractViolation("REGISTRY_SCHEMA_VERSION")
            for key in ("connector_id", "profile_id", "declaration_id"):
                _require_identifier(record[key], "REGISTRY_IDENTIFIER")
            for key in ("profile_version", "declaration_version"):
                _require_version(record[key], "REGISTRY_VERSION")
            for key in ("profile_hash", "declaration_hash", "ledger_head_hash"):
                _require_sha256(record[key], "REGISTRY_HASH")
            registry_core_anchor = _require_mapping(
                record["core_anchor"],
                "REGISTRY_CORE_ANCHOR",
            )
            expected_core_anchor = {
                key: CORE_ANCHOR[key]
                for key in ("core_version", "doi", "sha256")
            }
            if dict(registry_core_anchor) != expected_core_anchor:
                raise ContractViolation("REGISTRY_CORE_ANCHOR")
            if not isinstance(record["status"], str) or record["status"] not in {
                "DRAFT", "ACTIVE", "SUPERSEDED",
            }:
                raise ContractViolation("REGISTRY_STATUS")
            if record["activated_at"] is not None:
                if not isinstance(record["activated_at"], str):
                    raise ContractViolation("REGISTRY_ACTIVATED_AT")
                parse_utc(record["activated_at"])
            if not isinstance(record["revoked"], bool):
                raise ContractViolation("REGISTRY_REVOKED")
            if record["latest_receipt_root"] is not None:
                _require_sha256(record["latest_receipt_root"], "REGISTRY_RECEIPT_ROOT")
        except ContractViolation as exc:
            raise IntegrityViolation("REGISTRY_PROJECTION_INVALID") from exc

    @_state_read_locked(ROLE_ARCHITECT)
    def registry_record(
        self,
        connector_id: str,
        actor_scope: str | None = None,
    ) -> dict[str, Any]:
        self._assert_integrity()
        active_connector_id = self.declaration["connector"]["connector_id"]
        requested_connector_id = _require_identifier(
            connector_id,
            "REGISTRY_CONNECTOR_ID",
        )
        if requested_connector_id != active_connector_id:
            raise ContractViolation("CONNECTOR_NOT_FOUND", requested_connector_id)
        head = self.ledger.head()
        receipt_root = sha256_hex(self.receipt_hashes) if self.receipt_hashes else None
        record = {
            "schema_version": "1.0.0",
            "connector_id": active_connector_id,
            "profile_id": self.profile["profile_id"],
            "profile_version": self.profile["profile_version"],
            "profile_hash": self.profile_hash,
            "declaration_id": self.declaration["declaration_id"],
            "declaration_version": self.declaration["declaration_version"],
            "declaration_hash": self.declaration_hash,
            "core_anchor": {
                "core_version": CORE_ANCHOR["core_version"],
                "doi": CORE_ANCHOR["doi"],
                "sha256": CORE_ANCHOR["sha256"],
            },
            "status": self.status,
            "activated_at": self.activated_at,
            "revoked": bool(self.revoked_grants),
            "ledger_head_hash": head["head_hash"],
            "latest_receipt_root": receipt_root,
        }
        self._assert_registry_projection(record)
        return record

    @_state_read_locked(ROLE_ARCHITECT)
    def ledger_head(
        self,
        actor_scope: str | None = None,
    ) -> dict[str, Any]:
        self._assert_integrity()
        return self.ledger.head()


_OBSERVER_EXPORT_FIELDS = {"channel", "message_code", "event_time", "subject_ref"}
# The only format build_observer_export emits. nc25ol_reader also verifies the
# earlier nc25ol-observer-export/v1, which has no governance records.
_OBSERVER_EXPORT_FORMAT = "nc25ol-observer-export/v2"
# Ledger event types that format v2 projects as governance records: channel
# GOVERNANCE, the event type itself as message_code, and the event's own
# event_time and subject_ref (the revoked grant_id; the superseded
# declaration_id). They have no counterpart in observer_projection, whose closed
# PUBLIC_MESSAGE_CODES remain the operator and observer vocabulary.
# DECLARATION_SUPERSEDED is appended by close_for_revision with the superseded
# declaration_id as its subject_ref; tests/test_reader.py exports one from a live
# engine.
_OBSERVER_EXPORT_GOVERNANCE_EVENTS = frozenset(
    {"AUTHORITY_REVOKED", "DECLARATION_SUPERSEDED"}
)


def _projected_observer_rows(
    engine: UniversalConnectionLedger, events: list[dict[str, Any]],
) -> list[tuple[dict[str, Any] | None, dict[str, Any]]]:
    """Pair each old observer record with its export-only classification.

    A governance row has no old observer record, so its first element is None.
    """
    rows: list[tuple[dict[str, Any] | None, dict[str, Any]]] = []
    for event in events:
        kind = event["event_type"]
        if kind == "PERMIT_ISSUED":
            channel, code = "OUTPUT", "EXECUTION_AUTHORIZED"
        elif kind == "INTENT_NON_EXECUTABLE":
            channel = "REFUSAL"
            code = engine._public_message_code(event["payload"]["disposition"])
        elif kind == "EXECUTION_RECORDED":
            if event["payload"]["receipt_seed"]["outcome"] != "COMMITTED":
                continue
            channel, code = "OUTPUT", "EXECUTION_AUTHORIZED"
        elif kind in _OBSERVER_EXPORT_GOVERNANCE_EVENTS:
            rows.append((None, {
                "channel": "GOVERNANCE",
                "message_code": kind,
                "event_time": event["event_time"],
                "subject_ref": event["subject_ref"],
            }))
            continue
        else:
            continue
        if code not in PUBLIC_MESSAGE_CODES:
            raise IntegrityViolation("PUBLIC_MESSAGE_CODE_INVALID")
        original = {
            "channel": channel,
            "message_code": code,
            "event_time": event["event_time"],
            "subject_ref": event["subject_ref"],
        }
        public = dict(original)
        if kind == "EXECUTION_RECORDED":
            public["message_code"] = "EXECUTION_COMMITTED"
        rows.append((original, public))
    return rows


def build_observer_export(
    engine: UniversalConnectionLedger,
    signer: Ed25519DetachedSigner,
    *,
    actor_scope: str | None = None,
) -> dict[str, Any]:
    """Build a separately signed public projection through the architect read gate.

    Its hashes attest only the projected records, not the private ledger chain.
    The signing key's operator identity needs independent authentication. The
    format is nc25ol-observer-export/v2: the v1 records plus a governance record
    for each grant revocation and declaration supersession, in chain order.
    """
    from nc25ol_reader import MAX_EVENTS, MAX_EXPORT_BYTES

    _require_scope(actor_scope, ROLE_ARCHITECT)
    if not isinstance(engine, UniversalConnectionLedger):
        raise ContractViolation("OBSERVER_EXPORT_ENGINE")
    if not isinstance(signer, Ed25519DetachedSigner):
        raise ContractViolation("OBSERVER_EXPORT_SIGNER")

    # Preserve one in-memory snapshot while the existing guarded projection
    # verifies the original private chain and selects its four public fields.
    with engine._state_lock:
        fields = set(engine.profile["roles"]["observer_projection_fields"])
        if fields != _OBSERVER_EXPORT_FIELDS:
            raise ContractViolation("OBSERVER_EXPORT_FIELDS")
        projection = engine.observer_projection(actor_scope=ROLE_ARCHITECT)
        rows = _projected_observer_rows(engine, engine.ledger.events_copy())
    # A governance row has no counterpart in observer_projection, so the guard
    # compares exactly the rows that have one, in order, as it did before v2.
    if projection != [original for original, _public in rows if original is not None]:
        raise IntegrityViolation("OBSERVER_EXPORT_PROJECTION_MISMATCH")

    if len(rows) > MAX_EVENTS:
        raise ContractViolation("OBSERVER_EXPORT_EVENT_LIMIT")

    export_format = _OBSERVER_EXPORT_FORMAT
    events: list[dict[str, Any]] = []
    previous = "0" * 64
    for index, (_original, public_fields) in enumerate(rows):
        if set(public_fields) != _OBSERVER_EXPORT_FIELDS:
            raise IntegrityViolation("OBSERVER_EXPORT_FIELDS")
        body = {"index": index, "previous_hash": previous, "record": public_fields}
        event_hash = hashlib.sha256(canonical_json(body)).hexdigest().upper()
        events.append({**body, "event_hash": event_hash})
        previous = event_hash

    raw_key = signer.public_key_bytes()
    public_key = {
        "algorithm": "Ed25519",
        "key_id": signer.key_id,
        "raw_base64": base64.b64encode(raw_key).decode("ascii"),
        "fingerprint_sha256": hashlib.sha256(raw_key).hexdigest().upper(),
    }
    head = {"event_count": len(events), "head_hash": previous}
    statement = {"format": export_format, "head": head, "public_key": public_key}
    export = {
        "format": export_format,
        "events": events,
        "head": head,
        "public_key": public_key,
        "signature": dict(signer.sign(canonical_json(statement))),
    }
    if len(canonical_json(export)) > MAX_EXPORT_BYTES:
        raise ContractViolation("OBSERVER_EXPORT_BYTE_LIMIT")
    return export


def bind_fixture(
    profile: Mapping[str, Any],
    declaration: Mapping[str, Any],
    grant: Mapping[str, Any],
    intent: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Return deep copies with canonical profile and declaration bindings."""

    bound_profile = copy.deepcopy(dict(profile))
    bound_declaration = copy.deepcopy(dict(declaration))
    profile_hash = sha256_hex(bound_profile)
    bound_declaration["profile_binding"]["profile_hash"] = profile_hash
    declaration_hash = sha256_hex(bound_declaration)
    binding = {
        "profile_id": bound_profile["profile_id"],
        "profile_version": bound_profile["profile_version"],
        "profile_hash": profile_hash,
        "declaration_id": bound_declaration["declaration_id"],
        "declaration_version": bound_declaration["declaration_version"],
        "declaration_hash": declaration_hash,
    }
    bound_grant = copy.deepcopy(dict(grant))
    bound_intent = copy.deepcopy(dict(intent))
    bound_grant["binding"] = copy.deepcopy(binding)
    bound_intent["binding"] = copy.deepcopy(binding)
    return bound_profile, bound_declaration, bound_grant, bound_intent
