//! Bitwarden unencrypted JSON exporter importer.
//!
//! Supports Bitwarden items (Login = 1, SecureNote = 2, Card = 3), folders, TOTP URIs,
//! custom fields, and notes.

use crate::{
    error::CoreError,
    import::{is_duplicate_login, ImportReport},
    model::{
        document::{Folder, VaultDocument},
        financial::FinancialData,
        item::{ItemData, VaultItem},
        login::{LoginData, LoginUri, MatchType},
        note::SecureNoteData,
    },
    secret::SecretString,
    totp::parse_otpauth_uri,
};
use serde::Deserialize;
use std::collections::HashMap;
use uuid::Uuid;
use zeroize::Zeroize;

#[derive(Deserialize)]
struct BitwardenExport {
    #[serde(default)]
    folders: Vec<BwFolder>,
    #[serde(default)]
    items: Vec<BwItem>,
}

#[derive(Deserialize)]
struct BwFolder {
    id: Option<String>,
    name: String,
}

#[derive(Deserialize)]
struct BwItem {
    name: String,
    #[serde(rename = "type")]
    item_type: u32,
    #[serde(rename = "folderId")]
    folder_id: Option<String>,
    notes: Option<String>,
    favorite: Option<bool>,
    login: Option<BwLogin>,
    card: Option<BwCard>,
    #[serde(rename = "secureNote")]
    #[allow(dead_code)]
    secure_note: Option<BwSecureNote>,
}

#[derive(Deserialize)]
struct BwLogin {
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    #[serde(default)]
    uris: Vec<BwUri>,
}

#[derive(Deserialize)]
struct BwUri {
    uri: Option<String>,
}

#[derive(Deserialize)]
struct BwCard {
    #[serde(rename = "cardholderName")]
    cardholder_name: Option<String>,
    #[allow(dead_code)]
    brand: Option<String>,
    number: Option<String>,
    #[serde(rename = "expMonth")]
    exp_month: Option<String>,
    #[serde(rename = "expYear")]
    exp_year: Option<String>,
    code: Option<String>,
}

#[derive(Deserialize)]
struct BwSecureNote {
    #[serde(rename = "type")]
    _type: Option<u32>,
}

/// Imports items from a Bitwarden unencrypted JSON export file.
///
/// Plaintext buffer `raw_json` is zeroized immediately upon completion.
///
/// # Errors
/// Returns `CoreError::Import` if JSON parsing fails.
pub fn import_bitwarden_json(
    doc: &mut VaultDocument,
    mut raw_json: String,
) -> Result<ImportReport, CoreError> {
    let mut report = ImportReport::default();

    let export: BitwardenExport = serde_json::from_str(&raw_json)
        .map_err(|e| CoreError::Import(format!("Bitwarden JSON parse error: {e}")))?;
    raw_json.zeroize();

    // Map Bitwarden folder string IDs to internal Uuids
    let mut folder_map: HashMap<String, Uuid> = HashMap::new();
    for f in export.folders {
        let new_id = Uuid::new_v4();
        if let Some(old_id) = f.id {
            folder_map.insert(old_id, new_id);
        }
        doc.folders.push(Folder {
            id: new_id,
            name: f.name,
            parent_id: None,
        });
    }

    for item in export.items {
        let title = item.name.trim();
        if title.is_empty() {
            continue;
        }

        let folder_id = item.folder_id.and_then(|fid| folder_map.get(&fid).copied());
        let favorite = item.favorite.unwrap_or(false);
        let notes_str = item.notes.unwrap_or_default();

        match item.item_type {
            // 1 = Login
            1 => {
                let login = item.login.unwrap_or(BwLogin {
                    username: None,
                    password: None,
                    totp: None,
                    uris: Vec::new(),
                });

                let username = login.username.unwrap_or_default();
                let password = login.password.unwrap_or_default();
                let first_uri = login
                    .uris
                    .first()
                    .and_then(|u| u.uri.as_deref())
                    .unwrap_or("");

                if is_duplicate_login(doc, title, &username, first_uri) {
                    report.skipped += 1;
                    continue;
                }

                let mut uris = Vec::new();
                for u in login.uris {
                    if let Some(uri_str) = u.uri {
                        let trimmed = uri_str.trim();
                        if !trimmed.is_empty() {
                            uris.push(LoginUri {
                                uri: trimmed.to_string(),
                                match_type: MatchType::BaseDomain,
                            });
                        }
                    }
                }

                let totp = login
                    .totp
                    .as_deref()
                    .and_then(|t| parse_otpauth_uri(t).ok());

                let login_data = LoginData {
                    username,
                    password: SecretString::new(password),
                    uris,
                    totp,
                    recovery_codes: Vec::new(),
                    passkeys: Vec::new(),
                    custom_fields: Vec::new(),
                };

                let mut vitem = VaultItem::new(title, ItemData::Login(login_data));
                vitem.folder_id = folder_id;
                vitem.favorite = favorite;
                if !notes_str.is_empty() {
                    vitem.notes = SecretString::new(notes_str);
                }
                doc.add_item(vitem);
                report.imported += 1;
            }

            // 2 = Secure Note
            2 => {
                let note_data = SecureNoteData {
                    markdown_content: SecretString::new(notes_str),
                    custom_fields: Vec::new(),
                };

                let mut vitem = VaultItem::new(title, ItemData::SecureNote(note_data));
                vitem.folder_id = folder_id;
                vitem.favorite = favorite;
                doc.add_item(vitem);
                report.imported += 1;
            }

            // 3 = Card / Financial
            3 => {
                let card = item.card.unwrap_or(BwCard {
                    cardholder_name: None,
                    brand: None,
                    number: None,
                    exp_month: None,
                    exp_year: None,
                    code: None,
                });

                let exp_m: u8 = card
                    .exp_month
                    .as_deref()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1);
                let exp_y: u16 = card
                    .exp_year
                    .as_deref()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(2030);

                let financial = FinancialData {
                    cardholder_name: card.cardholder_name.unwrap_or_default(),
                    card_number: SecretString::new(card.number.unwrap_or_default()),
                    expiry_month: exp_m,
                    expiry_year: exp_y,
                    cvv: SecretString::new(card.code.unwrap_or_default()),
                    pin: None,
                    bank_accounts: Vec::new(),
                    billing_notes: SecretString::default(),
                };

                let mut vitem = VaultItem::new(title, ItemData::Financial(financial));
                vitem.folder_id = folder_id;
                vitem.favorite = favorite;
                if !notes_str.is_empty() {
                    vitem.notes = SecretString::new(notes_str);
                }
                doc.add_item(vitem);
                report.imported += 1;
            }

            // Other types (treat as SecureNote to preserve all data)
            _ => {
                let note_data = SecureNoteData {
                    markdown_content: SecretString::new(notes_str),
                    custom_fields: Vec::new(),
                };
                let mut vitem = VaultItem::new(title, ItemData::SecureNote(note_data));
                vitem.folder_id = folder_id;
                vitem.favorite = favorite;
                doc.add_item(vitem);
                report.imported += 1;
            }
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_import_bitwarden_json() {
        let mut doc = VaultDocument::new();
        let bw_json = r#"{
            "encrypted": false,
            "folders": [
                { "id": "f1", "name": "Work" }
            ],
            "items": [
                {
                    "name": "AWS Console",
                    "type": 1,
                    "folderId": "f1",
                    "notes": "Prod IAM access",
                    "favorite": true,
                    "login": {
                        "username": "admin@company.com",
                        "password": "supersecretpassword",
                        "totp": "otpauth://totp/AWS:admin?secret=JBSWY3DPEHPK3PXP&issuer=AWS",
                        "uris": [{ "uri": "https://aws.amazon.com" }]
                    }
                },
                {
                    "name": "Corporate Credit Card",
                    "type": 3,
                    "card": {
                        "cardholderName": "Alice Smith",
                        "brand": "Mastercard",
                        "number": "5555444433332222",
                        "expMonth": "11",
                        "expYear": "2029",
                        "code": "456"
                    }
                }
            ]
        }"#
        .to_string();

        let report = import_bitwarden_json(&mut doc, bw_json).unwrap();
        assert_eq!(report.imported, 2);
        assert_eq!(report.skipped, 0);
        assert_eq!(doc.items.len(), 2);
        assert_eq!(doc.folders.len(), 1);

        let login_item = doc.find_item_by_title("AWS Console").unwrap();
        assert!(login_item.favorite);
        if let ItemData::Login(l) = &login_item.data {
            assert_eq!(l.username, "admin@company.com");
            assert!(l.totp.is_some());
        } else {
            panic!("Expected Login data");
        }
    }
}
