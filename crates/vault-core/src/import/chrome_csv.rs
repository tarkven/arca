//! Google Chrome / Edge / Brave password CSV importer.
//!
//! Standard format: `name,url,username,password,note`.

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

/// Imports credentials from Google Chrome / Microsoft Edge / Brave CSV export.
///
/// Plaintext buffer `raw_csv` is zeroized immediately upon completion.
///
/// # Errors
/// Returns `CoreError::Import` if the CSV header is missing or unparseable.
pub fn import_chrome_csv(
    doc: &mut VaultDocument,
    mut raw_csv: String,
) -> Result<ImportReport, CoreError> {
    let mut report = ImportReport::default();
    let rows = parse_csv_rows(&raw_csv);
    raw_csv.zeroize();

    if rows.is_empty() {
        return Ok(report);
    }

    // Inspect header row
    let header = &rows[0];
    let mut name_idx = None;
    let mut url_idx = None;
    let mut user_idx = None;
    let mut pass_idx = None;
    let mut note_idx = None;

    for (i, col) in header.iter().enumerate() {
        match col.to_ascii_lowercase().as_str() {
            "name" | "title" => name_idx = Some(i),
            "url" => url_idx = Some(i),
            "username" => user_idx = Some(i),
            "password" => pass_idx = Some(i),
            "note" | "notes" => note_idx = Some(i),
            _ => {}
        }
    }

    let (name_i, url_i, user_i, pass_i) = match (name_idx, url_idx, user_idx, pass_idx) {
        (Some(n), Some(u), Some(usr), Some(p)) => (n, u, usr, p),
        _ => {
            return Err(CoreError::Import(
                "Invalid Chrome CSV: missing required header columns (name, url, username, password)".to_string(),
            ));
        }
    };

    for (row_num, row) in rows.iter().skip(1).enumerate() {
        if row.len() <= name_i || row.len() <= pass_i {
            report.warnings.push(format!(
                "Row {} skipped: truncated column count ({})",
                row_num + 2,
                row.len()
            ));
            continue;
        }

        let name = row[name_i].trim();
        let url = if row.len() > url_i {
            row[url_i].trim()
        } else {
            ""
        };
        let username = if row.len() > user_i {
            row[user_i].trim()
        } else {
            ""
        };
        let password = row[pass_i].trim();
        let note = if let Some(ni) = note_idx {
            if row.len() > ni {
                row[ni].trim()
            } else {
                ""
            }
        } else {
            ""
        };

        if name.is_empty() && url.is_empty() {
            report
                .warnings
                .push(format!("Row {} skipped: empty title and URL", row_num + 2));
            continue;
        }

        let title = if !name.is_empty() {
            name.to_string()
        } else {
            url.to_string()
        };

        // Deduplication check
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

        let login_data = LoginData {
            username: username.to_string(),
            password: SecretString::new(password),
            uris,
            totp: None,
            recovery_codes: Vec::new(),
            passkeys: Vec::new(),
            custom_fields: Vec::new(),
        };

        let mut item = VaultItem::new(&title, ItemData::Login(login_data));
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
    fn test_import_chrome_csv_roundtrip_and_deduplication() {
        let mut doc = VaultDocument::new();
        let csv_data = "name,url,username,password,note\n\
            Google,https://accounts.google.com,alice@gmail.com,p@ssw0rd123,Personal account\n\
            GitHub,https://github.com,alice,gh-secret-token,Dev access\n"
            .to_string();

        let report = import_chrome_csv(&mut doc, csv_data).unwrap();
        assert_eq!(report.imported, 2);
        assert_eq!(report.skipped, 0);
        assert_eq!(doc.items.len(), 2);

        // Re-importing exact same content should skip all duplicates
        let dup_csv = "name,url,username,password,note\n\
            Google,https://accounts.google.com,alice@gmail.com,p@ssw0rd123,Personal account\n\
            NewSite,https://news.ycombinator.com,alice,hackernews99,\n"
            .to_string();

        let report2 = import_chrome_csv(&mut doc, dup_csv).unwrap();
        assert_eq!(report2.imported, 1);
        assert_eq!(report2.skipped, 1);
        assert_eq!(doc.items.len(), 3);
    }
}
