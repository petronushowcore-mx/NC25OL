//! The shared vectors the Python reference writes: canonical bytes and hashes, and chain verdicts.

use nc25ol_verify::canonical::canonical_json;
use nc25ol_verify::chain::{keys_from, member, verify_chain, Key, Verdict, HMAC_ALGORITHM};
use nc25ol_verify::json::{parse, Value};
use nc25ol_verify::sha256::{hex_upper, sha256};

fn load(name: &str) -> Value {
    let path = format!("{}/vectors/{}", env!("CARGO_MANIFEST_DIR"), name);
    parse(&std::fs::read(&path).expect("the vector file reads")).expect("the vector file is JSON")
}

fn field<'v>(value: &'v Value, name: &str) -> &'v Value {
    match value {
        Value::Object(members) => member(members, name).unwrap_or_else(|| panic!("field {name}")),
        _ => panic!("an object was expected around {name}"),
    }
}

fn text(value: &Value) -> Option<String> {
    match value {
        Value::Str(bytes) => Some(String::from_utf8(bytes.clone()).expect("UTF-8 in the vectors")),
        Value::Null => None,
        _ => panic!("a string or null was expected"),
    }
}

fn list(value: &Value) -> &Vec<Value> {
    match value {
        Value::Array(items) => items,
        _ => panic!("a list was expected"),
    }
}

#[test]
fn canonical_bytes_hashes_and_refusals_match_the_reference() {
    let document = load("canonical.json");
    let cases = list(&document);
    let mut failures = Vec::new();
    for case in cases {
        let name = text(field(case, "name")).unwrap();
        let input = text(field(case, "input")).unwrap();
        let value = parse(input.as_bytes()).unwrap_or_else(|error| panic!("{name}: {error:?}"));
        match (text(field(case, "error")), canonical_json(&value)) {
            (None, Ok(bytes)) => {
                let hex: String = bytes.iter().map(|byte| format!("{:02x}", byte)).collect();
                let digest = hex_upper(&sha256(&bytes));
                if Some(hex) != text(field(case, "canonical_hex")) || Some(digest) != text(field(case, "sha256")) {
                    failures.push(format!("{name}: {}", String::from_utf8_lossy(&bytes)));
                }
            }
            (Some(code), Err(error)) if error.0 == code => {}
            (expected, got) => failures.push(format!("{name}: expected {expected:?}, got {got:?}")),
        }
    }
    assert!(failures.is_empty(), "canonical vectors that differ: {failures:#?}");
    assert_eq!(cases.len(), 25, "the vector file's population");
}

#[test]
fn chain_verdicts_match_the_reference() {
    let document = load("chain.json");
    let variants = list(field(&document, "variants"));
    let mut failures = Vec::new();
    for variant in variants {
        let name = text(field(variant, "name")).unwrap();
        let keys = keys_from(field(variant, "keys")).unwrap_or_else(|error| panic!("{name}: {error}"));
        let verdict = verify_chain(field(variant, "events"), &keys);
        if Some(verdict.label().to_string()) != text(field(variant, "expected")) {
            failures.push(format!("{name}: {verdict:?}"));
        }
    }
    assert!(failures.is_empty(), "chain variants that differ: {failures:#?}");
    assert_eq!(variants.len(), 13, "the vector file's population");
}

fn keys_text(entries: &[(&str, &str, &str)]) -> Result<Vec<Key>, String> {
    let items: Vec<String> = entries
        .iter()
        .map(|(algorithm, id, hex)| format!(r#"{{"algorithm":"{algorithm}","key_id":"{id}","key_hex":"{hex}"}}"#))
        .collect();
    keys_from(&parse(format!("[{}]", items.join(",")).as_bytes()).expect("the keys are JSON"))
}

#[test]
fn key_material_is_pairs_of_hex_digits() {
    for hex in ["0a", "0A"] {
        let keys = keys_text(&[(HMAC_ALGORITHM, "k1", hex)]).expect("hex digits in either case are read");
        assert_eq!(keys[0].material, [10]);
    }
    for hex in ["+A", "0a+A", "-1", " a", "0a0", "0g", ""] {
        let refused = keys_text(&[(HMAC_ALGORITHM, "k1", hex)]);
        assert_eq!(refused, Err("a key without key_hex material".to_string()), "key_hex {hex:?} was not refused");
    }
}

#[test]
fn the_library_entry_refuses_the_algorithms_and_key_ids_the_loader_refuses() {
    let key = |algorithm: &str, id: &str| Key {
        algorithm: algorithm.to_string(),
        key_id: id.to_string(),
        material: vec![10],
    };
    let empty = Value::Array(Vec::new());
    let sound = [key(HMAC_ALGORITHM, "k1"), key(HMAC_ALGORITHM, "k2")];
    assert!(matches!(verify_chain(&empty, &sound), Verdict::Verified { events: 0, .. }));
    // The length is counted in characters, as the reference counts it, and not in bytes.
    let longest = [key(HMAC_ALGORITHM, &"\u{e9}".repeat(200))];
    assert!(matches!(verify_chain(&empty, &longest), Verdict::Verified { events: 0, .. }));
    let cases = [
        ("an unsupported key", vec![key("Ed25519", "k1")], "ALGORITHM_UNSUPPORTED"),
        ("an unsupported later key", vec![key(HMAC_ALGORITHM, "k1"), key("Ed25519", "k2")], "ALGORITHM_UNSUPPORTED"),
        ("a repeated key id", vec![key(HMAC_ALGORITHM, "k1"), key(HMAC_ALGORITHM, "k1")], "EVENT_SIGNER_HISTORY"),
        ("an empty key id", vec![key(HMAC_ALGORITHM, "")], "EVENT_SIGNER_HISTORY"),
        ("a key id too long", vec![key(HMAC_ALGORITHM, &"k".repeat(201))], "EVENT_SIGNER_HISTORY"),
    ];
    for (name, keys, code) in cases {
        let verdict = verify_chain(&empty, &keys);
        assert_eq!(verdict, Verdict::CannotVerify { index: 0, code }, "the empty chain under {name}");
    }
}

#[test]
fn the_loader_of_the_keys_names_the_first_defect_of_a_history() {
    let unsupported = "ALGORITHM_UNSUPPORTED Ed25519 (this step reads HMAC-SHA256 keys only)";
    let long = "k".repeat(201);
    let cases = [
        (vec![("Ed25519", "k1", "")], unsupported),
        (vec![("Ed25519", "", "0a")], "a key without key_id"),
        (vec![(HMAC_ALGORITHM, "k1", "0a"), (HMAC_ALGORITHM, "k1", "0b")], "EVENT_SIGNER_HISTORY key_id k1 appears twice"),
        (vec![(HMAC_ALGORITHM, "k1", "0a"), (HMAC_ALGORITHM, "k1", "")], "a key without key_hex material"),
        (vec![(HMAC_ALGORITHM, long.as_str(), "0a")], "EVENT_SIGNER_HISTORY a key_id is longer than 200 characters"),
    ];
    for (entries, message) in cases {
        assert_eq!(keys_text(&entries), Err(message.to_string()), "the message for {entries:?}");
    }
}

#[cfg(unix)]
fn place(name: &[u8]) -> std::path::PathBuf {
    use std::os::unix::ffi::OsStrExt;
    std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(std::ffi::OsStr::from_bytes(name))
}

#[cfg(unix)]
fn run(word: &str, paths: &[&std::path::Path]) -> (Option<i32>, String) {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_nc25ol-verify"));
    let done = command.arg(word).args(paths).output().expect("the command starts");
    (done.status.code(), String::from_utf8(done.stdout).expect("the output is UTF-8"))
}

#[cfg(unix)]
#[test]
fn a_message_about_a_file_name_with_a_line_break_is_one_line() {
    let missing = place(b"two\nlines.json");
    for (word, paths) in [("chain", vec![missing.as_path(); 2]), ("canonical", vec![missing.as_path()])] {
        let (code, output) = run(word, &paths);
        let one = output.lines().count() == 1 && output.contains("two\\nlines.json");
        assert!(code == Some(2) && one, "one line from {word}: {code:?} {output:?}");
    }
}

#[cfg(unix)]
#[test]
fn both_commands_read_a_file_name_that_is_not_unicode() {
    let document = load("chain.json");
    let written = list(field(&document, "variants"))
        .iter()
        .find(|variant| text(field(variant, "name")).as_deref() == Some("the chain as written"))
        .expect("the chain as written is a variant");
    let (events, keys, missing) = (place(b"events-\xff.json"), place(b"keys-\xff.json"), place(b"missing-\xff.json"));
    std::fs::write(&events, canonical_json(field(written, "events")).unwrap()).unwrap();
    std::fs::write(&keys, canonical_json(field(written, "keys")).unwrap()).unwrap();

    let (code, output) = run("chain", &[&events, &keys]);
    assert!(code == Some(0) && output.starts_with("CHAIN VERIFIED "), "chain under a non-Unicode name: {code:?} {output}");
    let (code, output) = run("canonical", &[&keys]);
    assert!(code == Some(0) && output.contains("\nSHA256 "), "canonical under a non-Unicode name: {code:?} {output}");
    let (code, output) = run("canonical", &[&missing]);
    assert!(code == Some(2) && output.contains("missing-\u{fffd}.json"), "a missing non-Unicode name: {code:?} {output}");
}
