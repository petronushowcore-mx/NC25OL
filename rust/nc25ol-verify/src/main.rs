//! nc25ol-verify chain <events.json> <keys.json>
//! nc25ol-verify canonical <value.json>
//!
//! `chain` prints one line and exits 0 when the chain verifies, 1 when it does not, 2 when nothing here can answer
//! or the input cannot be read. `canonical` prints the canonical JSON and its upper-case SHA-256. A control character
//! in a path or a key id stands in a message as its escape, so a message is one line.

use nc25ol_verify::canonical::canonical_json;
use nc25ol_verify::chain::{keys_from, verify_chain, Verdict};
use nc25ol_verify::json::{parse, Value};
use nc25ol_verify::sha256::{hex_upper, sha256};
use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

/// The message with its control characters escaped, since a file name may hold a line break.
fn one_line(message: &str) -> String {
    message.chars().map(|c| if c.is_control() { c.escape_default().to_string() } else { c.to_string() }).collect()
}

fn read(path: &Path) -> Result<Value, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    parse(&bytes).map_err(|error| format!("{}: {} at byte {}", path.display(), error.message, error.offset))
}

fn chain(events_path: &Path, keys_path: &Path) -> ExitCode {
    let loaded = read(events_path).and_then(|events| Ok((events, keys_from(&read(keys_path)?)?)));
    let (events, keys) = match loaded {
        Ok(loaded) => loaded,
        Err(error) => {
            println!("CHAIN INPUT_INVALID {}", one_line(&error));
            return ExitCode::from(2);
        }
    };
    match verify_chain(&events, &keys) {
        Verdict::Verified { events, head } => {
            println!("CHAIN VERIFIED events={events} head={head}");
            ExitCode::SUCCESS
        }
        Verdict::NotVerified { index, reason } => {
            println!("CHAIN NOT_VERIFIED at={index} reason={reason}");
            ExitCode::from(1)
        }
        Verdict::CannotVerify { index, code } | Verdict::Invalid { index, code } => {
            println!("CHAIN CANNOT_ANSWER at={index} code={code}");
            ExitCode::from(2)
        }
    }
}

fn canonical(path: &Path) -> ExitCode {
    let value = match read(path) {
        Ok(value) => value,
        Err(error) => {
            println!("CANONICAL INPUT_INVALID {}", one_line(&error));
            return ExitCode::from(2);
        }
    };
    match canonical_json(&value) {
        Ok(bytes) => {
            println!("{}", String::from_utf8_lossy(&bytes));
            println!("SHA256 {}", hex_upper(&sha256(&bytes)));
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!("CANONICAL REFUSED {}", error.0);
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    // A file name need not be Unicode, so the arguments are taken as the system gives them.
    let args: Vec<OsString> = std::env::args_os().collect();
    match (args.get(1).and_then(|word| word.to_str()), args.len()) {
        (Some("chain"), 4) => chain(Path::new(&args[2]), Path::new(&args[3])),
        (Some("canonical"), 3) => canonical(Path::new(&args[2])),
        _ => {
            eprintln!("usage: nc25ol-verify chain <events.json> <keys.json> | canonical <value.json>");
            ExitCode::from(64)
        }
    }
}
