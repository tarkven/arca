//! Migration importers for onboarding from Chrome, Bitwarden, Edge, and generic CSV.
//!
//! All importers perform automatic deduplication, reject duplicate logins,
//! and immediately zeroize raw plaintext buffers upon completion.

use crate::model::{document::VaultDocument, item::ItemData};
use serde::{Deserialize, Serialize};

pub mod bitwarden_json;
pub mod chrome_csv;
pub mod generic_csv;

pub use bitwarden_json::import_bitwarden_json;
pub use chrome_csv::import_chrome_csv;
pub use generic_csv::import_generic_csv;

/// Summary statistics for an import operation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    /// Number of items successfully created and added to the vault.
    pub imported: usize,
    /// Number of duplicate items skipped.
    pub skipped: usize,
    /// Non-fatal warnings encountered during parsing.
    pub warnings: Vec<String>,
}

/// Checks if an active login item already exists in `doc` with matching (title, username, url).
#[must_use]
pub fn is_duplicate_login(doc: &VaultDocument, title: &str, username: &str, url: &str) -> bool {
    let title_norm = title.trim().to_lowercase();
    let username_norm = username.trim().to_lowercase();
    let url_norm = url.trim().to_lowercase();

    for item in doc.active_items() {
        if item.title.trim().to_lowercase() == title_norm {
            if let ItemData::Login(login) = &item.data {
                let match_user = login.username.trim().to_lowercase() == username_norm;
                let match_url = if url_norm.is_empty() && login.uris.is_empty() {
                    true
                } else {
                    login
                        .uris
                        .iter()
                        .any(|u| u.uri.trim().to_lowercase() == url_norm)
                };
                if match_user && match_url {
                    return true;
                }
            }
        }
    }
    false
}

/// Parses raw CSV text into a matrix of fields, properly handling quoted values and newlines.
#[must_use]
pub fn parse_csv_rows(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut current_row = Vec::new();
    let mut current_field = String::new();
    let mut in_quotes = false;
    let mut chars = text.chars().peekable();

    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    current_field.push('"');
                    chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                current_row.push(current_field.trim().to_string());
                current_field = String::new();
            }
            '\r' if !in_quotes => {
                // Ignore CR
            }
            '\n' if !in_quotes => {
                current_row.push(current_field.trim().to_string());
                current_field = String::new();
                if !current_row.iter().all(|f| f.is_empty()) {
                    rows.push(current_row);
                }
                current_row = Vec::new();
            }
            _ => {
                current_field.push(c);
            }
        }
    }

    if !current_field.is_empty() || !current_row.is_empty() {
        current_row.push(current_field.trim().to_string());
        if !current_row.iter().all(|f| f.is_empty()) {
            rows.push(current_row);
        }
    }

    rows
}
