//! A second, independent reader of the NC25OL event chain.
//!
//! It reads the events the reference engine writes (a JSON list) and the key history that signs them, and answers
//! what `AppendOnlyLedger.verify` answers. The canonical JSON, SHA-256 and HMAC-SHA256 are written here with the
//! standard library only, so a build needs no network. The shared vectors in `vectors/` fix the expected bytes,
//! hashes and verdicts; the Python reference writes them (`vectors/export_vectors.py`).
//!
//! Limits of this first step. Only HMAC-SHA256 event keys are read; an Ed25519 history is refused by name. Receipts
//! and the stored SQLite state are not read. Agreement of two implementations does not by itself prove either right.

pub mod canonical;
pub mod chain;
pub mod json;
pub mod sha256;
