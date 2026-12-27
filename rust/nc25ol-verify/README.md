# nc25ol-verify

A second reader of the NC25OL event chain, written in Rust with the standard library only. It reads the events the
reference engine writes and the key history that signs them, and answers what `AppendOnlyLedger.verify` answers. The
chain verifies, it does not, or nothing here can answer. The last happens when the configured history lacks a key the
chain needs (`EVENT_SIGNER_REQUIRED`), when this reader does not take the history, and when an event has no canonical
JSON form.

Build and run it with Cargo, for example `cargo test --locked` and
`cargo run --locked --release -- chain events.json keys.json`. Inside the NC25OL package, pass a target directory
outside the package (`--target-dir <path>`), since the package manifest covers every file of the package and build
output is not one of them. `Cargo.lock` ships with the crate, so `--locked` creates no file either. The
events are the JSON list the engine's `events_copy` returns, and the keys are a list of objects with `algorithm`,
`key_id` and `key_hex`. The command exits 0 when the chain verifies, 1 when it does not, and 2 when it cannot answer
or cannot read its input. `cargo run --release -- canonical value.json` prints the canonical JSON of a value and its
SHA-256.

The expected bytes, hashes and verdicts come from shared vectors in `vectors/`, which the Python reference writes with
`vectors/export_vectors.py`. Running `python -B vectors/export_vectors.py --check` reports a vector file that no
longer matches the reference.

This is a first step with named limits. It reads HMAC-SHA256 event keys only and refuses an Ed25519 history by name.
The library function `verify_chain` refuses such a history too, with the code `ALGORITHM_UNSUPPORTED`, and a history
with an empty or repeated key id, or with one longer than 200 characters, with the code `EVENT_SIGNER_HISTORY`, even
when the chain is empty.
It does not read receipts or the SQLite store. It answers about the events it was given, and a chain cut at its end
still verifies, so compare the number of events and the head it prints with those you hold. Agreement between two
implementations does not by itself prove either of them right.
