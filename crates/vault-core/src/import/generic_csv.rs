//! Generic CSV importer with flexible column matching.
//!
//! Automatically detects headers like `title/name`, `url/website`, `username/user/email`,
//! `password/pass`, and `note/notes/comments`.

use crate::{
    error::CoreError,
    import::{is_duplicate_login, parse_csv_rows, ImportReport},
    model::{
        document::VaultDocument,
        item::{ItemData, VaultItem},
        login::{LoginData, LoginUri, MatchType},
    },
    secret::SecretString,
};
use zeroize::Zeroize;

/// Imports credentials from a generic CSV with automatic column header detection.
///
/// Plaintext buffer `raw_csv` is zeroized immediately upon completion.
///
/// # Errors
/// Returns `CoreError::Import` if the CSV header is missing or unparseable.
pub fn import_generic_csv(
    doc: &mut VaultDocument,
    mut raw_csv: String,
) -> Result<ImportReport, CoreError> {
    let mut report = ImportReport::default();
    let rows = parse_csv_rows(&raw_csv);
    raw_csv.zeroize();

    if rows.is_empty() {
        return Ok(report);
    }

    let header = &rows[0];
    let mut title_idx = None;
    let mut url_idx = None;
    let mut user_idx = None;
    let mut pass_idx = None;
    let mut notes_idx = None;

    for (i, col) in header.iter().enumerate() {
        let lower = col.to_ascii_lowercase();
        if title_idx.is_none() && (lower.contains("title") || lower.contains("name")) {
            title_idx = Some(i);
        } else if url_idx.is_none()
            && (lower.contains("url") || lower.contains("web") || lower.contains("site"))
        {
            url_idx = Some(i);
        } else if user_idx.is_none()
            && (lower.contains("user") || lower.contains("login") || lower.contains("email"))
        {
            user_idx = Some(i);
        } else if pass_idx.is_none() && (lower.contains("pass") || lower.contains("secret")) {
            pass_idx = Some(i);
        } else if notes_idx.is_none()
            && (lower.contains("note") || lower.contains("comment") || lower.contains("desc"))
        {
            notes_idx = Some(i);
        }
    }

    let p_idx = pass_idx.ok_or_else(|| {
        CoreError::Import("Generic CSV must include a password/secret column".to_string())
    })?;

    for (row_num, row) in rows.iter().skip(1).enumerate() {
        if row.len() <= p_idx {
            report.warnings.push(format!(
                "Row {} skipped: missing password field",
                row_num + 2
            ));
            continue;
        }

        let password = row[p_idx].trim();
        let title_raw = title_idx
            .and_then(|i| row.get(i).map(|s| s.trim()))
            .unwrap_or("");
        let url = url_idx
            .and_then(|i| row.get(i).map(|s| s.trim()))
            .unwrap_or("");
        let username = user_idx
            .and_then(|i| row.get(i).map(|s| s.trim()))
            .unwrap_or("");
        let note = notes_idx
            .and_then(|i| row.get(i).map(|s| s.trim()))
            .unwrap_or("");

        let title = if !title_raw.is_empty() {
            title_raw.to_string()
        } else if !url.is_empty() {
            url.to_string()
        } else if !username.is_empty() {
            format!("Login ({username})")
        } else {
            format!("Imported Item {}", row_num + 1)
        };

        if is_duplicate_login(doc, &title, username, url) {
            report.skipped += 1;
            continue;
        }

        let mut uris = Vec::new();
        if !url.is_empty() {
            uris.push(LoginUri {
                uri: url.to_string(),
                match_type: MatchType::BaseDomain,
            });
        }

        let login = LoginData {
            username: username.to_string(),
            password: SecretString::new(password),
            uris,
            totp: None,
            recovery_codes: Vec::new(),
            passkeys: Vec::new(),
            custom_fields: Vec::new(),
        };

        let mut item = VaultItem::new(&title, ItemData::Login(login));
        if !note.is_empty() {
            item.notes = SecretString::new(note);
        }

        doc.add_item(item);
        report.imported += 1;
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_import_generic_csv() {
        let mut doc = VaultDocument::new();
        let csv_data = "Website,Email Address,Secret Passphrase,Comments\n\
            https://gitlab.com,bob@dev.io,gl-token-xyz,GitLab personal token\n"
            .to_string();

        let report = import_generic_csv(&mut doc, csv_data).unwrap();
        assert_eq!(report.imported, 1);
        assert_eq!(report.skipped, 0);

        let item = &doc.items[0];
        assert_eq!(item.title, "https://gitlab.com");
        if let ItemData::Login(l) = &item.data {
            assert_eq!(l.username, "bob@dev.io");
            assert_eq!(l.password.expose_secret(), "gl-token-xyz");
        } else {
            panic!("Expected Login");
        }
    }
}
