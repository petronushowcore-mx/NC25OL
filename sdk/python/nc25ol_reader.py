"""Independent verifier for the public NC25OL observer export, versions 1 and 2.

This module deliberately does not import the ledger engine. It verifies a
separate chain of projected public records, not the engine's private ledger.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any


FORMAT_V1 = "nc25ol-observer-export/v1"
# The format the shipped exporter emits; v1 exports remain readable.
FORMAT_V2 = "nc25ol-observer-export/v2"
GENESIS = "0" * 64
MAX_EXPORT_BYTES = 32 * 1024 * 1024
MAX_EVENTS = 100_000
_HEX64 = re.compile(r"[0-9A-F]{64}\Z")
_RECORD_FIELDS = {"channel", "message_code", "event_time", "subject_ref"}
_MESSAGE_CHANNELS = {
    "EXECUTION_AUTHORIZED": "OUTPUT",
    "EXECUTION_COMMITTED": "OUTPUT",
    "EXECUTION_DENIED": "REFUSAL",
    "HUMAN_REVIEW_REQUIRED": "REFUSAL",
}
# Format v2 also publishes governance records. Their subject_ref is the revoked
# grant_id or the superseded declaration_id, never an intent identifier.
GOVERNANCE_CHANNEL = "GOVERNANCE"
_GOVERNANCE_CHANNELS = {
    "AUTHORITY_REVOKED": GOVERNANCE_CHANNEL,
    "DECLARATION_SUPERSEDED": GOVERNANCE_CHANNEL,
}
# The only (message_code, channel) pairs each format allows.
_FORMAT_CHANNELS = {
    FORMAT_V1: _MESSAGE_CHANNELS,
    FORMAT_V2: {**_MESSAGE_CHANNELS, **_GOVERNANCE_CHANNELS},
}


class ReaderError(ValueError):
    """A stable public refusal code; details are not needed to decide validity."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _object(value: Any, code: str) -> dict[str, Any]:
    if type(value) is not dict:
        raise ReaderError(code)
    return value


def _exact(value: Any, fields: set[str], code: str) -> dict[str, Any]:
    obj = _object(value, code)
    if set(obj) != fields:
        raise ReaderError(code)
    return obj


def _hex(value: Any, code: str) -> str:
    if type(value) is not str or _HEX64.fullmatch(value) is None:
        raise ReaderError(code)
    return value


def _text(value: Any, code: str) -> str:
    if type(value) is not str or not value:
        raise ReaderError(code)
    return value


def _canonical(value: Any) -> bytes:
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except UnicodeEncodeError as exc:
        # Half of a surrogate pair, which JSON can escape. The checks before let nothing else through that fails here.
        raise ReaderError("CANONICAL_JSON_INVALID") from exc


def _sha(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest().upper()


def _record(value: Any, channels: dict[str, str]) -> dict[str, Any]:
    record = _exact(value, _RECORD_FIELDS, "RECORD_FIELDS_INVALID")
    actual_channel = _text(record["channel"], "RECORD_DECISION_INVALID")
    actual_message = _text(record["message_code"], "RECORD_DECISION_INVALID")
    if channels.get(actual_message) != actual_channel:
        raise ReaderError("RECORD_DECISION_INVALID")
    _text(record["event_time"], "RECORD_TIME_INVALID")
    _text(record["subject_ref"], "RECORD_SUBJECT_INVALID")
    return record


def _key(value: Any, expected_fingerprint: str | None) -> tuple[dict[str, Any], bytes]:
    key = _exact(
        value,
        {"algorithm", "key_id", "raw_base64", "fingerprint_sha256"},
        "PUBLIC_KEY_FIELDS_INVALID",
    )
    if key["algorithm"] != "Ed25519":
        raise ReaderError("PUBLIC_KEY_ALGORITHM_INVALID")
    _text(key["key_id"], "PUBLIC_KEY_ID_INVALID")
    _hex(key["fingerprint_sha256"], "KEY_FINGERPRINT_INVALID")
    try:
        raw = base64.b64decode(_text(key["raw_base64"], "PUBLIC_KEY_BYTES_INVALID"), validate=True)
    except ValueError as exc:
        raise ReaderError("PUBLIC_KEY_BYTES_INVALID") from exc
    if len(raw) != 32:
        raise ReaderError("PUBLIC_KEY_BYTES_INVALID")
    if hashlib.sha256(raw).hexdigest().upper() != key["fingerprint_sha256"]:
        raise ReaderError("KEY_FINGERPRINT_MISMATCH")
    if expected_fingerprint is not None:
        if type(expected_fingerprint) is not str:
            raise ReaderError("EXPECTED_FINGERPRINT_INVALID")
        expected = _hex(expected_fingerprint.upper(), "EXPECTED_FINGERPRINT_INVALID")
        if key["fingerprint_sha256"] != expected:
            raise ReaderError("KEY_UNEXPECTED")
    return key, raw


def verify_export(
    value: Any, *, expected_fingerprint: str | None = None
) -> dict[str, Any]:
    """Verify the projected chain and signed head; return public counts only.

    A caller must pin expected_fingerprint out of band to authenticate a known
    operator key. Without that pin, this proves only control of the included key.
    Both formats share every rule except the record pairs they allow. A v2 result
    also counts the governance records; a v1 result has no such keys, because v1
    does not project governance events and a zero would claim an absence it cannot
    show.
    """
    bundle = _exact(
        value, {"format", "events", "head", "public_key", "signature"},
        "EXPORT_FIELDS_INVALID",
    )
    export_format = bundle["format"]
    if type(export_format) is not str or export_format not in _FORMAT_CHANNELS:
        raise ReaderError("FORMAT_UNSUPPORTED")
    channels = _FORMAT_CHANNELS[export_format]
    key, raw_key = _key(bundle["public_key"], expected_fingerprint)
    head = _exact(bundle["head"], {"event_count", "head_hash"}, "HEAD_FIELDS_INVALID")
    count = head["event_count"]
    if type(count) is not int or count < 0 or count > MAX_EVENTS:
        raise ReaderError("HEAD_COUNT_INVALID")
    _hex(head["head_hash"], "HEAD_HASH_INVALID")
    events = bundle["events"]
    if type(events) is not list:
        raise ReaderError("EVENTS_INVALID")
    if len(events) != count:
        raise ReaderError("EVENT_COUNT_MISMATCH")
    indexes = []
    for event in events:
        item = _exact(
            event, {"index", "previous_hash", "record", "event_hash"},
            "EVENT_FIELDS_INVALID",
        )
        if type(item["index"]) is not int:
            raise ReaderError("EVENT_INDEX_INVALID")
        indexes.append(item["index"])
    if indexes != list(range(count)):
        if sorted(indexes) == list(range(count)):
            raise ReaderError("EVENT_ORDER_INVALID")
        raise ReaderError("EVENT_INDEX_INVALID")

    previous = GENESIS
    codes: Counter[str] = Counter()
    for event in events:
        record = _record(event["record"], channels)
        _hex(event["previous_hash"], "EVENT_PREVIOUS_HASH_INVALID")
        _hex(event["event_hash"], "EVENT_HASH_INVALID")
        if event["previous_hash"] != previous:
            raise ReaderError("EVENT_LINK_MISMATCH")
        body = {
            "index": event["index"],
            "previous_hash": event["previous_hash"],
            "record": record,
        }
        if event["event_hash"] != _sha(body):
            raise ReaderError("EVENT_HASH_MISMATCH")
        previous = event["event_hash"]
        codes[record["message_code"]] += 1
    if head["head_hash"] != previous:
        raise ReaderError("HEAD_HASH_MISMATCH")

    envelope = _exact(
        bundle["signature"], {"version", "algorithm", "key_id", "signature"},
        "SIGNATURE_FIELDS_INVALID",
    )
    if (envelope["version"] != "1" or envelope["algorithm"] != "Ed25519"
            or envelope["key_id"] != key["key_id"]):
        raise ReaderError("SIGNATURE_IDENTITY_INVALID")
    try:
        signature = base64.b64decode(envelope["signature"], validate=True)
    except (TypeError, ValueError) as exc:
        raise ReaderError("SIGNATURE_BYTES_INVALID") from exc
    # The last character carries bits the decoder drops, so the text is held to the one spelling its bytes have.
    if len(signature) != 64 or base64.b64encode(signature).decode("ascii") != envelope["signature"]:
        raise ReaderError("SIGNATURE_BYTES_INVALID")
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise ReaderError("CRYPTO_UNAVAILABLE") from exc
    statement = _canonical({"format": export_format, "head": head, "public_key": key})
    try:
        Ed25519PublicKey.from_public_bytes(raw_key).verify(signature, statement)
    except InvalidSignature as exc:
        raise ReaderError("HEAD_SIGNATURE_INVALID") from exc
    _require_authorized_commits(events)
    result = {
        "signature_valid": True,
        "verified": expected_fingerprint is not None,
        "format": export_format,
        "event_count": count,
        "head_hash": previous,
        "key_fingerprint_sha256": key["fingerprint_sha256"],
        "authorized": codes["EXECUTION_AUTHORIZED"],
        "executed": codes["EXECUTION_COMMITTED"],
        "refused_by_code": {
            code: codes[code] for code in ("EXECUTION_DENIED", "HUMAN_REVIEW_REQUIRED")
            if codes[code]
        },
    }
    if export_format == FORMAT_V2:
        result["revoked_grants"] = codes["AUTHORITY_REVOKED"]
        result["superseded_declarations"] = codes["DECLARATION_SUPERSEDED"]
    return result


def _require_authorized_commits(events: list[dict[str, Any]]) -> None:
    """Refuse a signed export in which a commit has no earlier authorization.

    The exporter projects a permit issue as EXECUTION_AUTHORIZED and its committed
    execution as EXECUTION_COMMITTED under the same subject_ref (the intent
    identifier), and the permit is always issued earlier in the same chain. So in
    every export the exporter produces, for each subject and at every position, the
    commits so far never outnumber the authorizations so far. A signed export that
    breaks this was not produced from one append-only ledger by the shipped
    exporter. The check runs after the signature, so it reports an inconsistent
    signed statement, not a forgery. It is a necessary condition only: a key holder
    who rewrites the projection consistently is not detected by it. Governance
    records (v2) take no part: their subject_ref names a grant or a declaration,
    not an intent, so one never counts as an authorization or a commit, even when
    its identifier happens to equal an intent identifier.
    """
    authorized: Counter[str] = Counter()
    committed: Counter[str] = Counter()
    for event in events:
        record = event["record"]
        subject = record["subject_ref"]
        if record["message_code"] == "EXECUTION_AUTHORIZED":
            authorized[subject] += 1
        elif record["message_code"] == "EXECUTION_COMMITTED":
            committed[subject] += 1
            if committed[subject] > authorized[subject]:
                raise ReaderError("RECORD_COMMIT_WITHOUT_AUTHORIZATION")


def verify_extension(
    previous: Any, current: Any, *, expected_fingerprint: str
) -> dict[str, Any]:
    """Verify that a later export extends an earlier export of the same key.

    The exporter always rebuilds the projected chain from genesis and has no
    pagination, so the export of an honestly appended ledger is a prefix extension
    of every earlier export: the first event_count events are identical and the
    later chain passes through the earlier head. A retained earlier export is
    therefore an external record against which a rolled-back or forked private
    ledger becomes visible, provided the divergence touches a projected event.
    Format v2 projects grant revocations, so a rollback that removes one is
    visible between two v2 exports. Ledger events neither format projects (grants,
    activation, event key rotations, failed or aborted executions, refused execution
    reports) are not covered, nor are permit signing-key revocations, which append no
    ledger event: a rollback that only removes them is invisible here. Both exports
    must verify under the same pinned
    key and carry the same format: the two formats chain different record
    sequences once the ledger holds a grant revocation or a supersession, which only
    v2 projects, so a comparison across them could not tell a format change from a fork.
    """
    if expected_fingerprint is None:
        raise ReaderError("EXPECTED_FINGERPRINT_INVALID")
    older = verify_export(previous, expected_fingerprint=expected_fingerprint)
    newer = verify_export(current, expected_fingerprint=expected_fingerprint)
    if older["format"] != newer["format"]:
        raise ReaderError("EXTENSION_FORMAT_MISMATCH")
    count = older["event_count"]
    if newer["event_count"] < count:
        raise ReaderError("EXTENSION_SHORTER_THAN_PREVIOUS")
    if count and current["events"][count - 1]["event_hash"] != older["head_hash"]:
        raise ReaderError("EXTENSION_FORKS_PREVIOUS")
    return {
        **newer,
        "extends_previous": True,
        "previous_event_count": count,
        "previous_head_hash": older["head_hash"],
    }


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ReaderError("JSON_DUPLICATE_KEY")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise ReaderError("JSON_CONSTANT_INVALID")


def read_export(
    path: str | Path, *, expected_fingerprint: str | None = None
) -> dict[str, Any]:
    return verify_export(
        _load_export(path), expected_fingerprint=expected_fingerprint
    )


def read_extension(
    previous_path: str | Path, path: str | Path, *, expected_fingerprint: str
) -> dict[str, Any]:
    return verify_extension(
        _load_export(previous_path), _load_export(path),
        expected_fingerprint=expected_fingerprint,
    )


def _load_export(path: str | Path) -> Any:
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_EXPORT_BYTES + 1)
    if len(raw) > MAX_EXPORT_BYTES:
        raise ReaderError("EXPORT_TOO_LARGE")
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_pairs,
            parse_constant=_reject_constant,
        )
    except ReaderError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ReaderError("JSON_INVALID") from exc
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path)
    parser.add_argument("--expect-fingerprint", required=True)
    parser.add_argument(
        "--previous", type=Path,
        help="an earlier export of the same key and format that this export must extend",
    )
    args = parser.parse_args()
    try:
        if args.previous is None:
            result = read_export(
                args.export, expected_fingerprint=args.expect_fingerprint
            )
        else:
            result = read_extension(
                args.previous, args.export,
                expected_fingerprint=args.expect_fingerprint,
            )
        print(json.dumps(result, sort_keys=True))
        return 0
    except (ReaderError, OSError) as exc:
        code = exc.code if isinstance(exc, ReaderError) else "EXPORT_READ_FAILED"
        print(json.dumps({"verified": False, "code": code}, sort_keys=True))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
