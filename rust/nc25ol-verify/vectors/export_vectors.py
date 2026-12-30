"""Write the test vectors the Rust verifier is held to, from the Python reference engine.

Run it as `python -B export_vectors.py`, with `--check` to compare instead of writing. It writes canonical.json and
chain.json beside this file. With --check it writes neither file and exits 1 when either file differs from what the
reference produces now, so a change of the reference shows as a stale vector.

canonical.json holds JSON texts, each with the canonical bytes (hex) and the SHA-256 the reference gives it, or the
code it refuses it with. chain.json holds an HMAC-signed event chain with one key rotation, the key history that
verifies it, and variants, each with the verdict AppendOnlyLedger.verify gives: "verified", "not_verified", or the
code it raises. Key material here is test material and signs nothing else.
"""
import copy
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "sdk" / "python"))

from nc25_universal_ledger import (  # noqa: E402
    AppendOnlyLedger,
    ContractViolation,
    FixedClock,
    HmacDetachedSigner,
    IntegrityViolation,
    canonical_json,
    hmac_hex,
    sha256_hex,
)

DEEP_OK = "[" * 65 + "]" * 65
DEEP_SCALAR_OK = "[" * 64 + "1" + "]" * 64
DEEP_PAST = "[" * 65 + "1" + "]" * 65

CANONICAL_INPUTS = [
    ("null", "null"),
    ("booleans", "[true, false]"),
    ("empty containers", '{"a": [], "b": {}}'),
    ("keys sorted by code point", '{"b": 1, "a": 2, "\\u00e9": 3, "Z": 4, "aa": 5, "\\ud83d\\ude00": 6}'),
    ("duplicate key keeps the last value", '{"k": 1, "k": 2}'),
    ("integers", "[0, -0, 7, -7, 12345678901234567890123, -98765432109876543210]"),
    ("floats in fixed notation", "[1.0, -2.5, 0.0001, 123.456, 1e15, 1E2, 2.50]"),
    ("floats in exponent notation", "[1e16, 1.5e16, 0.00001, 1.5e-7, 5e-324, 1.7976931348623157e308]"),
    ("negative zero float", "-0.0"),
    ("float rounding", "[0.1, 0.2, 0.30000000000000004, 1.00000000000000011102230246251565]"),
    ("floats halfway between two shortest texts",
     "[618914218023524.25, 618914218023524.75, -28670065268320.0625, 2421317257008.78125]"),
    ("escapes", '"quote \\" backslash \\\\ slash \\/ nl \\n cr \\r tab \\t bs \\b ff \\f"'),
    ("control characters", '"\\u0000\\u0001\\u001f\\u007f"'),
    ("non-ascii kept as UTF-8", '"Ledger \\u2014 \\u0436 \\u4e2d \\u2028 \\ud83d\\ude00 raw \u00fc"'),
    ("whitespace between tokens", ' { "a" : [ 1 , 2 ] , "b" : null } '),
    ("nested structure", '{"outer": {"list": [{"x": 1}, {"y": [true, null, "s"]}], "n": -3.25}}'),
    ("depth 64 container", DEEP_OK),
    ("depth 64 scalar", DEEP_SCALAR_OK),
    ("depth 65 scalar", DEEP_PAST),
    ("NaN", "NaN"),
    ("Infinity", "[Infinity]"),
    ("minus Infinity", '{"a": -Infinity}'),
    ("float overflow", "1e400"),
    ("lone high surrogate", '"\\ud800"'),
    ("lone low surrogate", '"x\\udc00y"'),
]


NAMED_DEPTHS = {"depth 64 container": 64, "depth 64 scalar": 64, "depth 65 scalar": 65}


def deepest(value, depth=0):
    """Return the depth of the deepest value inside a parsed JSON value, the root being at depth 0."""
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, list):
        return max([depth, *(deepest(item, depth + 1) for item in value)])
    return depth


def canonical_vectors():
    out = []
    for name, text in CANONICAL_INPUTS:
        value = json.loads(text)
        if name in NAMED_DEPTHS and deepest(value) != NAMED_DEPTHS[name]:
            # A vector that names a depth holds a value at exactly that depth.
            raise SystemExit(f"VECTOR_NAME_DEPTH {name!r} holds depth {deepest(value)}")
        try:
            data = canonical_json(value)
            out.append({"name": name, "input": text, "canonical_hex": data.hex(), "sha256": sha256_hex(value),
                        "error": None})
        except ContractViolation as exc:
            out.append({"name": name, "input": text, "canonical_hex": None, "sha256": None, "error": exc.code})
    return out


KEY0 = (b"rust-vector-event-key-zero", "event-key-0")
KEY1 = (b"rust-vector-event-key-one", "event-key-1")


def keys_entry(material, key_id):
    return {"algorithm": "HMAC-SHA256", "key_id": key_id, "key_hex": material.hex()}


def build_chain():
    clock = FixedClock(datetime(2026, 8, 1, 10, 0, 0, tzinfo=timezone.utc))
    ledger = AppendOnlyLedger(b"rust-vector-ledger-key", clock, event_signers=[HmacDetachedSigner(*KEY0),
                                                                             HmacDetachedSigner(*KEY1)])
    ledger.append("DECLARATION_ACTIVATED", "governance", "connector-1",
                  {"declaration_hash": "A" * 64, "note": "Activation § 1 \u2014 ok", "weights": [0.5, 1e16, -0.0]})
    clock.advance(seconds=5)
    ledger.append("INTENT_EVALUATED", "operator", "intent-1",
                  {"disposition": "REFUSAL", "message_code": "RESOURCE_WINDOW_LIMIT",
                   "failed_checks": [{"code": "RESOURCE_WINDOW_LIMIT", "resource_id": "document_units"}]})
    clock.advance(seconds=5)
    ledger.append("EVENT_SIGNER_ROTATED", "governance", "connector-1",
                  {"algorithm": "HMAC-SHA256", "key_id": KEY1[1]})
    clock.advance(seconds=5)
    ledger.append("EXECUTION_COMMITTED", "executor", "permit-1", {"amount": 12, "nested": {"deep": [1, [2, [3]]]}})
    return ledger


def verdict(events, keys):
    signers = [HmacDetachedSigner(bytes.fromhex(item["key_hex"]), item["key_id"]) for item in keys]
    ledger = AppendOnlyLedger(b"unused", FixedClock(datetime(2026, 8, 1, tzinfo=timezone.utc)),
                              event_signers=signers)
    ledger._restore_events(copy.deepcopy(events))
    try:
        return "verified" if ledger.verify() else "not_verified"
    except IntegrityViolation as exc:
        return exc.code
    except ContractViolation as exc:
        return exc.code


def resealed(event, key):
    """The event with its hash and HMAC signature taken anew over its current body."""
    body = {name: value for name, value in event.items() if name not in {"event_hash", "signature"}}
    fresh = dict(body, event_hash=sha256_hex(body))
    fresh["signature"] = {"version": "1", "algorithm": "HMAC-SHA256", "key_id": key[1],
                          "signature": hmac_hex(key[0], fresh["event_hash"])}
    return fresh


def chain_vectors():
    ledger = build_chain()
    events = ledger.events_copy()
    keys = [keys_entry(*KEY0), keys_entry(*KEY1)]
    assert ledger.verify(), "the reference chain does not verify"
    variants = []

    def add(name, changed_events, changed_keys=None):
        used_keys = keys if changed_keys is None else changed_keys
        variants.append({"name": name, "events": changed_events, "keys": used_keys,
                         "expected": verdict(changed_events, used_keys)})

    add("the chain as written", copy.deepcopy(events))
    changed = copy.deepcopy(events)
    changed[1]["payload"]["message_code"] = "OTHER"
    add("a payload changed", changed)
    changed = copy.deepcopy(events)
    changed[0]["event_hash"] = "B" + changed[0]["event_hash"][1:]
    add("a stored hash changed", changed)
    changed = copy.deepcopy(events)
    changed[3] = resealed(dict(changed[3], previous_event_hash="C" * 64), KEY1)
    add("a back-link broken under a fresh hash and signature", changed)
    changed = copy.deepcopy(events)
    changed[2] = resealed(dict(changed[2], event_index=7), KEY0)
    # The next event links to the changed one, so the index is the only check that fails.
    changed[3] = resealed(dict(changed[3], previous_event_hash=changed[2]["event_hash"]), KEY1)
    add("an index out of sequence", changed)
    changed = copy.deepcopy(events)
    signature = changed[1]["signature"]["signature"]
    changed[1]["signature"]["signature"] = ("0" if signature[0] != "0" else "1") + signature[1:]
    add("a signature changed", changed)
    changed = copy.deepcopy(events)
    changed[1]["signature"]["extra"] = "x"
    add("a signature envelope with another field", changed)
    changed = copy.deepcopy(events)
    changed[0]["signature"]["key_id"] = "event-key-9"
    add("the first envelope under an undeclared key", changed)
    add("a history without the rotated key", copy.deepcopy(events), [keys_entry(*KEY0)])
    changed = copy.deepcopy(events)
    changed[3] = resealed(changed[3], KEY0)
    add("an event after the rotation under the earlier key", changed)
    changed = copy.deepcopy(events)
    changed[2] = resealed(dict(changed[2], payload={"algorithm": "HMAC-SHA256", "key_id": KEY0[1]}), KEY0)
    changed[3] = resealed(dict(changed[3], previous_event_hash=changed[2]["event_hash"]), KEY0)
    add("a rotation back to a key the chain used", changed)
    changed = copy.deepcopy(events)
    changed[2] = resealed(dict(changed[2], payload={"algorithm": "HMAC-SHA256"}), KEY0)
    changed[3] = resealed(dict(changed[3], previous_event_hash=changed[2]["event_hash"]), KEY1)
    add("a rotation payload without a key", changed)
    add("an empty chain", [])
    return {"keys": keys, "events": events, "variants": variants}


def main() -> int:
    check = "--check" in sys.argv
    stale = 0
    for name, value in (("canonical.json", canonical_vectors()), ("chain.json", chain_vectors())):
        text = json.dumps(value, ensure_ascii=True, indent=1, sort_keys=True) + "\n"
        target = HERE / name
        if check:
            same = target.exists() and target.read_bytes() == text.encode("utf-8")
            stale += not same
            print("SAME" if same else "STALE", name)  # measured: exempt compares the file with the reference output
        else:
            target.write_bytes(text.encode("utf-8"))
            print("WROTE", name, len(text))  # measured: exempt names the file written
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
