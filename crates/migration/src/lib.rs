//! Import planning. Everything here runs on the client, never on the server.
//!
//! The output is a dry-run plan plus a list of everything that needs attention.
//! Nothing is imported, encrypted or written by this crate.

mod bitwarden;
mod codes;
mod csv;
mod cyphrnex;
mod keepass;
mod plan;
pub mod psono;

use serde_json::Value;

pub use codes::{plan_codes, read_codes};
pub use cyphrnex::write_export;
pub use plan::{Issue, IssueKind, MAX_RECORDS, ParseError, Plan, PlannedItem, Severity, Source};

/// Reading takes a multiple of this in memory.
pub const MAX_EXPORT_BYTES: usize = 32 * 1024 * 1024;
/// What a database of KeePass starts with. It has to be exported first.
const KEEPASS_DATABASE: [u8; 4] = [0x03, 0xd9, 0xa2, 0x9a];

/// Recognizes the format of an export and plans its import without side effects.
pub fn plan_import(export: &[u8]) -> Result<Plan, ParseError> {
    if export.len() > MAX_EXPORT_BYTES {
        return Err(ParseError::TooLarge);
    }
    if export.starts_with(&KEEPASS_DATABASE) {
        return Err(ParseError::Encrypted);
    }
    let text = std::str::from_utf8(export).map_err(|_| ParseError::UnknownFormat)?;
    let text = text.trim_start_matches('\u{feff}').trim_start();
    let mut plan = match text.as_bytes().first() {
        None => Err(ParseError::UnknownFormat),
        Some(b'{') => read_json(text),
        Some(b'<') => keepass::read(text),
        Some(_) => csv::read(text),
    }?;
    plan.report_duplicate_otps();
    Ok(plan)
}

fn read_json(text: &str) -> Result<Plan, ParseError> {
    // serde_json limits nesting to 128 levels, which also bounds every recursion.
    let root: Value = serde_json::from_str(text).map_err(|_| ParseError::Malformed)?;
    let root = root.as_object().ok_or(ParseError::UnknownFormat)?;
    if root.contains_key("format") {
        cyphrnex::read(root)
    } else if let Some(encrypted) = root.get("encrypted") {
        if encrypted == &Value::Bool(false) {
            bitwarden::read(root)
        } else {
            Err(ParseError::Encrypted)
        }
    } else if root.contains_key("items") || root.contains_key("folders") {
        psono::read(root)
    } else if root.contains_key("nonce") && root.contains_key("text") {
        // Psono, if a password was entered for the export.
        Err(ParseError::Encrypted)
    } else {
        Err(ParseError::UnknownFormat)
    }
}
