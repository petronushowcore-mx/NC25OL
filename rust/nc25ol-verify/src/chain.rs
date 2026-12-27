//! The event chain check of the reference's `AppendOnlyLedger.verify`, step for step.
//!
//! Each event carries its index, the hash of the event before it, its own hash (SHA-256 of the canonical JSON of the
//! event without `event_hash` and `signature`, upper-case hex) and a detached signature envelope over that hash. The
//! key history is fixed by configuration; an EVENT_SIGNER_ROTATED event names the next key, which signs the events
//! after it up to and including the next rotation. Three answers stay apart, as in the reference: the chain verifies,
//! it does not, or nothing here can answer, because the history lacks a key the chain needs (EVENT_SIGNER_REQUIRED) or
//! breaks the rule of `verify_chain`. A body that cannot be canonicalised answers with the canonicalisation's code.

use crate::canonical::{canonical_json, CanonicalError};
use crate::json::{Number, Value};
use crate::sha256::{hex_upper, hmac_sha256, sha256};

pub const HMAC_ALGORITHM: &str = "HMAC-SHA256";
pub const EVENT_SIGNER_ROTATED: &str = "EVENT_SIGNER_ROTATED";
pub const EVENT_SIGNER_REQUIRED: &str = "EVENT_SIGNER_REQUIRED";
pub const EVENT_SIGNER_HISTORY: &str = "EVENT_SIGNER_HISTORY";
pub const ALGORITHM_UNSUPPORTED: &str = "ALGORITHM_UNSUPPORTED";
/// The longest key id a signer of the reference takes, in characters.
pub const MAX_KEY_ID_LENGTH: usize = 200;
const ENVELOPE_FIELDS: [&str; 4] = ["version", "algorithm", "key_id", "signature"];

#[derive(Debug, Clone, PartialEq)]
pub struct Key {
    pub algorithm: String,
    pub key_id: String,
    pub material: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    Verified { events: usize, head: String },
    NotVerified { index: usize, reason: &'static str },
    CannotVerify { index: usize, code: &'static str },
    Invalid { index: usize, code: &'static str },
}

impl Verdict {
    /// The answer as the shared vectors write it.
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Verified { .. } => "verified",
            Verdict::NotVerified { .. } => "not_verified",
            Verdict::CannotVerify { code, .. } | Verdict::Invalid { code, .. } => *code,
        }
    }
}

pub fn member<'v>(members: &'v [(Vec<u8>, Value)], name: &str) -> Option<&'v Value> {
    members.iter().find(|(key, _)| key.as_slice() == name.as_bytes()).map(|(_, value)| value)
}

fn is_text(value: Option<&Value>, text: &str) -> bool {
    matches!(value, Some(Value::Str(bytes)) if bytes.as_slice() == text.as_bytes())
}

/// Python's `==` between a stored value and an int: 2.0 and True compare equal to 2 and 1.
fn equals_index(value: Option<&Value>, index: usize) -> bool {
    match value {
        Some(Value::Number(Number::Int(digits))) => *digits == index.to_string(),
        Some(Value::Number(Number::Float(number))) => *number == index as f64,
        Some(Value::Bool(flag)) => usize::from(*flag) == index,
        _ => false,
    }
}

fn rotation_target(payload: Option<&Value>) -> Option<(Vec<u8>, Vec<u8>)> {
    let members = match payload {
        Some(Value::Object(members)) if members.len() == 2 => members,
        _ => return None,
    };
    match (member(members, "algorithm"), member(members, "key_id")) {
        (Some(Value::Str(algorithm)), Some(Value::Str(key_id))) if !algorithm.is_empty() && !key_id.is_empty() => {
            Some((algorithm.clone(), key_id.clone()))
        }
        _ => None,
    }
}

fn signature_holds(key: &Key, envelope: &[(Vec<u8>, Value)], message: &str) -> bool {
    if !is_text(member(envelope, "version"), "1")
        || !is_text(member(envelope, "algorithm"), HMAC_ALGORITHM)
        || !is_text(member(envelope, "key_id"), &key.key_id)
    {
        return false;
    }
    let expected = hex_upper(&hmac_sha256(&key.material, message.as_bytes()));
    is_text(member(envelope, "signature"), &expected)
}

fn not_verified(index: usize, reason: &'static str) -> Verdict {
    Verdict::NotVerified { index, reason }
}

/// The rule of a key history, asked for one key after the keys before it. Only HMAC-SHA256 is read, and a key id is
/// not empty, is no longer than a signer of the reference takes and occurs once.
fn key_refusal(before: &[Key], algorithm: &str, key_id: &str) -> Option<&'static str> {
    if algorithm != HMAC_ALGORITHM {
        return Some(ALGORITHM_UNSUPPORTED);
    }
    if key_id.is_empty()
        || key_id.chars().count() > MAX_KEY_ID_LENGTH
        || before.iter().any(|known| known.key_id == key_id)
    {
        return Some(EVENT_SIGNER_HISTORY);
    }
    None
}

/// The answer for a list of events under a key history. A history that breaks the rule of `keys_from` on algorithms
/// and key ids answers `CannotVerify` at index 0, also when the list of events is empty. That the key material is not
/// empty is a rule of `keys_from` alone; this function takes the bytes it is given.
pub fn verify_chain(events: &Value, keys: &[Key]) -> Verdict {
    let events = match events {
        Value::Array(events) => events,
        _ => return not_verified(0, "the events are not a list"),
    };
    if keys.is_empty() {
        return Verdict::CannotVerify { index: 0, code: EVENT_SIGNER_REQUIRED };
    }
    for (place, key) in keys.iter().enumerate() {
        if let Some(code) = key_refusal(&keys[..place], &key.algorithm, &key.key_id) {
            return Verdict::CannotVerify { index: 0, code };
        }
    }
    let mut previous = "0".repeat(64);
    let mut position = 0usize;
    for (index, event) in events.iter().enumerate() {
        let members = match event {
            Value::Object(members) => members,
            _ => return not_verified(index, "the event is not an object"),
        };
        if !equals_index(member(members, "event_index"), index) {
            return not_verified(index, "event_index");
        }
        if !is_text(member(members, "previous_event_hash"), &previous) {
            return not_verified(index, "previous_event_hash");
        }
        let body = Value::Object(
            members
                .iter()
                .filter(|(key, _)| key.as_slice() != b"event_hash" && key.as_slice() != b"signature")
                .cloned()
                .collect(),
        );
        let expected = match canonical_json(&body) {
            Ok(bytes) => hex_upper(&sha256(&bytes)),
            Err(CanonicalError(code)) => return Verdict::Invalid { index, code },
        };
        if !is_text(member(members, "event_hash"), &expected) {
            return not_verified(index, "event_hash");
        }
        let envelope = match member(members, "signature") {
            Some(Value::Object(envelope))
                if envelope.len() == ENVELOPE_FIELDS.len()
                    && ENVELOPE_FIELDS.iter().all(|field| member(envelope, field).is_some()) =>
            {
                envelope
            }
            _ => return not_verified(index, "signature envelope"),
        };
        let key = &keys[position];
        if !is_text(member(envelope, "algorithm"), &key.algorithm) || !is_text(member(envelope, "key_id"), &key.key_id) {
            if position > 0 {
                // A verified rotation named the key that signs here.
                return not_verified(index, "signature under a key the rotation did not name");
            }
            return Verdict::CannotVerify { index, code: EVENT_SIGNER_REQUIRED };
        }
        if !signature_holds(key, envelope, &expected) {
            return not_verified(index, "signature");
        }
        if is_text(member(members, "event_type"), EVENT_SIGNER_ROTATED) {
            let (algorithm, key_id) = match rotation_target(member(members, "payload")) {
                Some(target) => target,
                None => return not_verified(index, "rotation payload"),
            };
            if keys[..=position].iter().any(|used| used.key_id.as_bytes() == key_id.as_slice()) {
                return not_verified(index, "rotation to a key the chain used");
            }
            match keys.get(position + 1) {
                Some(next) if next.algorithm.as_bytes() == algorithm.as_slice() && next.key_id.as_bytes() == key_id.as_slice() => {
                    position += 1
                }
                _ => return Verdict::CannotVerify { index, code: EVENT_SIGNER_REQUIRED },
            }
        }
        previous = expected;
    }
    Verdict::Verified { events: events.len(), head: previous }
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    // from_str_radix also reads a leading plus sign, so every character is checked first.
    if text.len() % 2 != 0 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|start| u8::from_str_radix(text.get(start..start + 2)?, 16).ok())
        .collect()
}

/// The key history from a list of `{"algorithm", "key_id", "key_hex"}`. Only HMAC-SHA256 is read in this step;
/// key ids are unique and at most 200 characters long, as the reference requires of a history and of its signers.
pub fn keys_from(value: &Value) -> Result<Vec<Key>, String> {
    let items = match value {
        Value::Array(items) if !items.is_empty() => items,
        _ => return Err("the key history is a non-empty list".to_string()),
    };
    let mut keys: Vec<Key> = Vec::new();
    for item in items {
        let members = match item {
            Value::Object(members) => members,
            _ => return Err("each key is an object".to_string()),
        };
        let text = |name: &str| match member(members, name) {
            Some(Value::Str(bytes)) => String::from_utf8(bytes.clone()).ok(),
            _ => None,
        };
        let algorithm = text("algorithm").ok_or("a key without algorithm")?;
        let key_id = text("key_id").filter(|id| !id.is_empty()).ok_or("a key without key_id")?;
        let refusal = key_refusal(&keys, &algorithm, &key_id);
        if refusal == Some(ALGORITHM_UNSUPPORTED) {
            return Err(format!("ALGORITHM_UNSUPPORTED {algorithm} (this step reads HMAC-SHA256 keys only)"));
        }
        let material = text("key_hex").and_then(|hex| decode_hex(&hex)).filter(|bytes| !bytes.is_empty());
        let material = material.ok_or("a key without key_hex material")?;
        if key_id.chars().count() > MAX_KEY_ID_LENGTH {
            return Err(format!("EVENT_SIGNER_HISTORY a key_id is longer than {MAX_KEY_ID_LENGTH} characters"));
        }
        if refusal.is_some() {
            return Err(format!("EVENT_SIGNER_HISTORY key_id {key_id} appears twice"));
        }
        keys.push(Key { algorithm, key_id, material });
    }
    Ok(keys)
}
