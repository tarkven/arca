//! IPC command implementations for the ARCA desktop application.
//!
//! Enforces zero-leak security boundaries:
//! - Item summaries NEVER contain secrets (passwords, seeds, keys, .env values).
//! - Secrets are copied to clipboard directly inside Rust via `arboard` + BLAKE3 auto-clear.
//! - Lock operations explicitly zeroize all decrypted state in RAM.

use crate::clipboard::copy_and_schedule_clear;
use crate::state::{AppState, UnlockedSession};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tauri::{Emitter, State};
use uuid::Uuid;
use vault_core::model::dev::DevSecretData;
use vault_core::model::document::VaultDocument;
use vault_core::model::file::SecureFileData;
use vault_core::model::financial::FinancialData;
use vault_core::model::item::{ItemData, VaultItem};
use vault_core::model::login::{LoginData, LoginUri, MatchType, TotpConfig};
use vault_core::model::note::SecureNoteData;
use vault_core::model::wallet::{CryptoAddress, CryptoWalletData};
use vault_core::secret::SecretString;
use vault_format::container::VaultContainer;

/// Summary of an item for the scannable list. Zero secrets included!
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemSummary {
    pub id: Uuid,
    pub item_type: String,
    pub title: String,
    pub subtitle: String,
    pub tags: Vec<String>,
    pub folder_id: Option<Uuid>,
    pub is_favorite: bool,
    pub updated_at: i64,
    pub trashed_at: Option<i64>,
}

/// Detailed item view for the inspector pane.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemDetail {
    pub id: Uuid,
    pub item_type: String,
    pub title: String,
    pub tags: Vec<String>,
    pub folder_id: Option<Uuid>,
    pub is_favorite: bool,
    pub notes: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub trashed_at: Option<i64>,
    pub revisions_count: usize,
    pub login: Option<LoginDetail>,
    pub dev_secret: Option<DevSecretDetail>,
    pub crypto_wallet: Option<CryptoWalletDetail>,
    pub secure_file: Option<SecureFileDetail>,
    pub financial: Option<FinancialDetail>,
    pub secure_note: Option<SecureNoteDetail>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasskeyDetail {
    pub credential_id_hex: String,
    pub rp_id: String,
    pub user_handle_hex: String,
    pub sign_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginDetail {
    pub uris: Vec<String>,
    pub username: String,
    pub password: String,
    pub has_totp: bool,
    pub totp_uri: Option<String>,
    pub recovery_codes: Vec<String>,
    pub passkeys: Vec<PasskeyDetail>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DevSecretDetail {
    pub project: String,
    pub environment: String,
    pub env_vars: Vec<EnvVarPair>,
    pub api_tokens: Vec<EnvVarPair>,
    pub ssh_public_key: Option<String>,
    pub ssh_private_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvVarPair {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CryptoWalletDetail {
    pub wallet_name: String,
    pub blockchain: String,
    pub seed_words: Vec<String>,
    pub public_addresses: Vec<String>,
    pub derivation_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecureFileDetail {
    pub file_name: String,
    pub mime_type: String,
    pub file_size: u64,
    pub blake3_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinancialDetail {
    pub cardholder_name: String,
    pub card_number: String,
    pub expiry_month: u8,
    pub expiry_year: u16,
    pub cvv: String,
    pub pin: Option<String>,
    pub bank_name: Option<String>,
    pub iban: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecureNoteDetail {
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpSnapshot {
    pub code: String,
    pub remaining_seconds: u64,
    pub total_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CopyResult {
    pub success: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultInfo {
    pub vault_name: String,
    pub vault_path: String,
    pub item_count: usize,
}

fn default_true() -> bool {
    true
}

fn default_quick_search_shortcut() -> String {
    "Ctrl+Shift+Space".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    pub theme: String,
    pub auto_lock_minutes: u64,
    pub clipboard_clear_seconds: u64,
    pub last_vault_path: Option<String>,
    #[serde(default)]
    pub paired_clients: Vec<vault_core::pairing::PairedClientRecord>,
    #[serde(default = "default_true")]
    pub screen_capture_protection: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default = "default_quick_search_shortcut")]
    pub quick_search_shortcut: String,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: "system".to_string(),
            auto_lock_minutes: 5,
            clipboard_clear_seconds: 15,
            last_vault_path: None,
            paired_clients: Vec::new(),
            screen_capture_protection: true,
            minimize_to_tray: true,
            quick_search_shortcut: default_quick_search_shortcut(),
        }
    }
}

/// Loads `AppSettings` from disk, returning defaults if missing or invalid.
pub fn load_settings_from_disk(path: &Path) -> AppSettings {
    if path.exists() {
        if let Ok(content) = fs::read_to_string(path) {
            if let Ok(settings) = serde_json::from_str::<AppSettings>(&content) {
                return settings;
            }
        }
    }
    AppSettings::default()
}

// Helper to format bytes cleanly
fn format_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

// Converts a VaultItem to ItemSummary with zero secret leakage
pub fn item_to_summary(item: &VaultItem) -> ItemSummary {
    let (item_type, subtitle) = match &item.data {
        ItemData::Login(l) => ("login", l.username.clone()),
        ItemData::DevSecret(d) => ("dev_secret", format!("{}: {}", d.project, d.environment)),
        ItemData::CryptoWallet(w) => ("crypto_wallet", format!("{} ({})", item.title, w.network)),
        ItemData::SecureFile(f) => (
            "secure_file",
            format!("{} ({})", f.filename, format_size(f.size_bytes)),
        ),
        ItemData::Financial(fin) => {
            let last4 = if fin.card_number.expose_secret().len() >= 4 {
                let s = fin.card_number.expose_secret();
                s[s.len() - 4..].to_string()
            } else {
                "****".to_string()
            };
            (
                "financial",
                format!("{} (..{})", fin.cardholder_name, last4),
            )
        }
        ItemData::SecureNote(_) => ("secure_note", "Encrypted Note".to_string()),
    };

    ItemSummary {
        id: item.id,
        item_type: item_type.to_string(),
        title: item.title.clone(),
        subtitle,
        tags: item.tags.clone(),
        folder_id: item.folder_id,
        is_favorite: item.favorite,
        updated_at: item.updated_at,
        trashed_at: item.trashed_at,
    }
}

// Saves the document atomically back into the container
pub(crate) fn save_session_document(session: &mut UnlockedSession) -> Result<(), String> {
    let new_plaintext = session
        .document
        .to_cbor()
        .map_err(|e| format!("Serialization error: {e}"))?;
    let updated_bytes = VaultContainer::save_to_file(
        &session.unlocked,
        &new_plaintext,
        &session.vault_path,
        &session.container_bytes,
    )
    .map_err(|e| format!("Save vault error: {e}"))?;

    session.unlocked.container_hash = *blake3::hash(&updated_bytes).as_bytes();
    session.container_bytes = updated_bytes;
    session.is_dirty = false;
    Ok(())
}

// ======================== IPC COMMANDS ========================

#[tauri::command]
pub fn check_vault_status(state: State<'_, AppState>) -> Result<bool, String> {
    Ok(state.is_unlocked())
}

#[tauri::command]
pub fn unlock_vault(
    vault_path: String,
    password: Option<String>,
    keyfile_path: Option<String>,
    state: State<'_, AppState>,
) -> Result<VaultInfo, String> {
    let path = PathBuf::from(&vault_path);
    if !path.exists() {
        return Err(format!("Vault file not found at: {vault_path}"));
    }

    let keyfile_bytes = if let Some(kf) = keyfile_path {
        if !kf.trim().is_empty() {
            Some(fs::read(&kf).map_err(|e| format!("Failed to read keyfile: {e}"))?)
        } else {
            None
        }
    } else {
        None
    };

    let pass_str = password.unwrap_or_default();
    let container_bytes = fs::read(&path).map_err(|e| format!("Failed to read vault file: {e}"))?;

    let unlocked = VaultContainer::unlock(
        &container_bytes,
        pass_str.as_bytes(),
        keyfile_bytes.as_deref(),
    )
    .map_err(|e| format!("Failed to unlock vault: {e}"))?;

    let document = VaultDocument::from_cbor(&unlocked.plaintext)
        .map_err(|e| format!("Failed to parse vault document: {e}"))?;

    let item_count = document.items.len();
    let vault_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.vlt")
        .to_string();

    let auto_lock_duration = Duration::from_secs(5 * 60); // 5 min default
    let session = UnlockedSession::new(
        unlocked,
        container_bytes,
        document,
        path,
        auto_lock_duration,
    );

    {
        let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
        *guard = Some(session);
    }

    Ok(VaultInfo {
        vault_name,
        vault_path,
        item_count,
    })
}

#[tauri::command]
pub fn create_vault(
    vault_path: String,
    password: Option<String>,
    keyfile_path: Option<String>,
    dual: Option<bool>,
    hidden_password: Option<String>,
    generate_keyfile_path: Option<String>,
    state: State<'_, AppState>,
) -> Result<VaultInfo, String> {
    let path = PathBuf::from(&vault_path);
    if path.exists() {
        return Err(format!("File already exists at: {vault_path}"));
    }

    let keyfile_bytes = if let Some(gen_kf_path) = generate_keyfile_path {
        if !gen_kf_path.trim().is_empty() {
            use rand_core::{OsRng, RngCore};
            let mut kf_buf = [0u8; 64];
            OsRng.fill_bytes(&mut kf_buf);
            let kf_target = PathBuf::from(gen_kf_path.trim());
            if let Some(parent) = kf_target.parent() {
                let _ = fs::create_dir_all(parent);
            }
            fs::write(&kf_target, kf_buf)
                .map_err(|e| format!("Failed to write generated keyfile: {e}"))?;
            Some(kf_buf.to_vec())
        } else {
            None
        }
    } else if let Some(kf) = keyfile_path {
        if !kf.trim().is_empty() {
            Some(fs::read(&kf).map_err(|e| format!("Failed to read keyfile: {e}"))?)
        } else {
            None
        }
    } else {
        None
    };

    let pass_str = password.unwrap_or_default();
    let initial_doc = VaultDocument::new();
    let initial_plaintext = initial_doc
        .to_cbor()
        .map_err(|e| format!("Serialization error: {e}"))?;

    let kdf_params = vault_crypto::kdf::KdfParams::default();
    let container_bytes = if dual.unwrap_or(false) {
        let hidden_pass = hidden_password.unwrap_or_default();
        if hidden_pass.trim().is_empty() {
            return Err("Hidden vault passphrase cannot be empty".to_string());
        }
        if hidden_pass == pass_str {
            return Err("Hidden vault passphrase must differ from primary passphrase".to_string());
        }
        VaultContainer::create_dual(
            pass_str.as_bytes(),
            keyfile_bytes.as_deref(),
            65_536,
            &initial_plaintext,
            hidden_pass.as_bytes(),
            None,
            65_536,
            &initial_plaintext,
            &kdf_params,
        )
        .map_err(|e| format!("Failed to create dual vault container: {e}"))?
    } else {
        VaultContainer::create_single(
            pass_str.as_bytes(),
            keyfile_bytes.as_deref(),
            &initial_plaintext,
            &kdf_params,
        )
        .map_err(|e| format!("Failed to create vault container: {e}"))?
    };

    vault_format::atomic_write_vault(&path, &container_bytes)
        .map_err(|e| format!("Failed to write vault container: {e}"))?;

    let unlocked = VaultContainer::unlock(
        &container_bytes,
        pass_str.as_bytes(),
        keyfile_bytes.as_deref(),
    )
    .map_err(|e| format!("Failed to unlock new vault: {e}"))?;

    let vault_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.vlt")
        .to_string();

    let session = UnlockedSession::new(
        unlocked,
        container_bytes,
        initial_doc,
        path,
        Duration::from_secs(5 * 60),
    );

    {
        let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
        *guard = Some(session);
    }

    Ok(VaultInfo {
        vault_name,
        vault_path,
        item_count: 0,
    })
}

#[tauri::command]
pub fn lock_vault(app: tauri::AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    state.lock();
    let _ = app.emit("arca://vault-locked", ());
    Ok(())
}

#[tauri::command]
pub fn list_items(
    filter: Option<String>,
    query: Option<String>,
    state: State<'_, AppState>,
) -> Result<Vec<ItemSummary>, String> {
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };

    let filter_str = filter.unwrap_or_else(|| "all".to_string());
    let query_str = query.unwrap_or_default().trim().to_lowercase();

    let mut summaries: Vec<ItemSummary> = Vec::new();

    for item in &session.document.items {
        let is_trashed = item.trashed_at.is_some();
        if filter_str == "trash" {
            if !is_trashed {
                continue;
            }
        } else {
            if is_trashed {
                continue;
            }
            if filter_str == "favorites" && !item.favorite {
                continue;
            }
            if filter_str == "login" && !matches!(item.data, ItemData::Login(_)) {
                continue;
            }
            if filter_str == "dev_secret" && !matches!(item.data, ItemData::DevSecret(_)) {
                continue;
            }
            if filter_str == "crypto_wallet" && !matches!(item.data, ItemData::CryptoWallet(_)) {
                continue;
            }
            if filter_str == "secure_file" && !matches!(item.data, ItemData::SecureFile(_)) {
                continue;
            }
            if filter_str == "financial" && !matches!(item.data, ItemData::Financial(_)) {
                continue;
            }
            if filter_str == "secure_note" && !matches!(item.data, ItemData::SecureNote(_)) {
                continue;
            }
        }

        let summary = item_to_summary(item);

        if !query_str.is_empty() {
            let matches_title = summary.title.to_lowercase().contains(&query_str);
            let matches_subtitle = summary.subtitle.to_lowercase().contains(&query_str);
            let matches_tag = summary
                .tags
                .iter()
                .any(|t| t.to_lowercase().contains(&query_str));
            if !matches_title && !matches_subtitle && !matches_tag {
                continue;
            }
        }

        summaries.push(summary);
    }

    summaries.sort_by_key(|b| std::cmp::Reverse(b.updated_at));
    Ok(summaries)
}

#[tauri::command]
pub fn get_item_detail(id: String, state: State<'_, AppState>) -> Result<ItemDetail, String> {
    let uuid = Uuid::parse_str(&id).map_err(|e| format!("Invalid UUID: {e}"))?;
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };

    let item = session
        .document
        .items
        .iter()
        .find(|i| i.id == uuid)
        .ok_or_else(|| "Item not found".to_string())?;

    let mut login = None;
    let mut dev_secret = None;
    let mut crypto_wallet = None;
    let mut secure_file = None;
    let mut financial = None;
    let mut secure_note = None;
    let item_type = match &item.data {
        ItemData::Login(l) => {
            login = Some(LoginDetail {
                uris: l.uris.iter().map(|u| u.uri.clone()).collect(),
                username: l.username.clone(),
                password: l.password.expose_secret().to_string(),
                has_totp: l.totp.is_some(),
                totp_uri: l.totp.as_ref().map(|c| {
                    format!(
                        "otpauth://totp/{}?secret={}&issuer={}",
                        l.username,
                        c.secret.expose_secret(),
                        item.title
                    )
                }),
                recovery_codes: l
                    .recovery_codes
                    .iter()
                    .map(|c| c.expose_secret().to_string())
                    .collect(),
                passkeys: l
                    .passkeys
                    .iter()
                    .map(|p| PasskeyDetail {
                        credential_id_hex: p
                            .credential_id
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect(),
                        rp_id: p.rp_id.clone(),
                        user_handle_hex: p.user_handle.iter().map(|b| format!("{b:02x}")).collect(),
                        sign_count: p.sign_count,
                    })
                    .collect(),
            });
            "login"
        }
        ItemData::DevSecret(d) => {
            dev_secret = Some(DevSecretDetail {
                project: d.project.clone(),
                environment: d.environment.clone(),
                env_vars: d
                    .parsed_vars
                    .iter()
                    .map(|(k, v)| EnvVarPair {
                        key: k.clone(),
                        value: v.expose_secret().to_string(),
                    })
                    .collect(),
                api_tokens: d
                    .api_tokens
                    .iter()
                    .map(|tok| EnvVarPair {
                        key: tok.service.clone(),
                        value: tok.token.expose_secret().to_string(),
                    })
                    .collect(),
                ssh_public_key: d.ssh_keys.first().map(|k| k.public_key.clone()),
                ssh_private_key: d
                    .ssh_keys
                    .first()
                    .map(|k| k.private_key.expose_secret().to_string()),
            });
            "dev_secret"
        }
        ItemData::CryptoWallet(w) => {
            crypto_wallet = Some(CryptoWalletDetail {
                wallet_name: item.title.clone(),
                blockchain: w.network.clone(),
                seed_words: w
                    .seed_phrase
                    .expose_secret()
                    .split_whitespace()
                    .map(|s| s.to_string())
                    .collect(),
                public_addresses: w.addresses.iter().map(|a| a.address.clone()).collect(),
                derivation_path: if w.derivation_path.is_empty() {
                    None
                } else {
                    Some(w.derivation_path.clone())
                },
            });
            "crypto_wallet"
        }
        ItemData::SecureFile(f) => {
            secure_file = Some(SecureFileDetail {
                file_name: f.filename.clone(),
                mime_type: f.mime_type.clone(),
                file_size: f.size_bytes,
                blake3_hash: blake3::Hash::from_bytes(f.checksum).to_hex().to_string(),
            });
            "secure_file"
        }
        ItemData::Financial(fin) => {
            financial = Some(FinancialDetail {
                cardholder_name: fin.cardholder_name.clone(),
                card_number: fin.card_number.expose_secret().to_string(),
                expiry_month: fin.expiry_month,
                expiry_year: fin.expiry_year,
                cvv: fin.cvv.expose_secret().to_string(),
                pin: fin.pin.as_ref().map(|p| p.expose_secret().to_string()),
                bank_name: fin.bank_accounts.first().map(|b| b.bank_name.clone()),
                iban: fin
                    .bank_accounts
                    .first()
                    .and_then(|b| b.iban.as_ref().map(|i| i.expose_secret().to_string())),
            });
            "financial"
        }
        ItemData::SecureNote(n) => {
            secure_note = Some(SecureNoteDetail {
                content: n.markdown_content.expose_secret().to_string(),
            });
            "secure_note"
        }
    };

    Ok(ItemDetail {
        id: item.id,
        item_type: item_type.to_string(),
        title: item.title.clone(),
        tags: item.tags.clone(),
        folder_id: item.folder_id,
        is_favorite: item.favorite,
        notes: item.notes.expose_secret().to_string(),
        created_at: item.created_at,
        updated_at: item.updated_at,
        trashed_at: item.trashed_at,
        revisions_count: item.revisions.len(),
        login,
        dev_secret,
        crypto_wallet,
        secure_file,
        financial,
        secure_note,
    })
}

#[tauri::command]
pub fn copy_secret_field(
    id: String,
    field_key: String,
    state: State<'_, AppState>,
) -> Result<CopyResult, String> {
    let uuid = Uuid::parse_str(&id).map_err(|e| format!("Invalid UUID: {e}"))?;
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };

    let item = session
        .document
        .items
        .iter()
        .find(|i| i.id == uuid)
        .ok_or_else(|| "Item not found".to_string())?;

    let text_to_copy = match &item.data {
        ItemData::Login(l) => {
            if field_key == "password" {
                l.password.expose_secret().to_string()
            } else if field_key == "username" {
                l.username.clone()
            } else if field_key == "totp" {
                if let Some(cfg) = &l.totp {
                    let now = chrono::Utc::now().timestamp() as u64;
                    vault_core::totp::generate_totp(cfg, now)
                        .map_err(|e| format!("TOTP generation error: {e}"))?
                } else {
                    return Err("No TOTP configured for this item".to_string());
                }
            } else {
                return Err(format!("Unknown login field key: {field_key}"));
            }
        }
        ItemData::DevSecret(d) => {
            if field_key == "all_env" {
                let mut lines = Vec::new();
                for (k, v) in &d.parsed_vars {
                    lines.push(format!("{k}=\"{}\"", v.expose_secret()));
                }
                lines.join("\n")
            } else if let Some(var_name) = field_key.strip_prefix("env:") {
                d.parsed_vars
                    .get(var_name)
                    .map(|v| v.expose_secret().to_string())
                    .ok_or_else(|| format!("Env var not found: {var_name}"))?
            } else if field_key == "ssh_private" {
                d.ssh_keys
                    .first()
                    .map(|k| k.private_key.expose_secret().to_string())
                    .ok_or_else(|| "No SSH private key".to_string())?
            } else {
                return Err(format!("Unknown dev secret field: {field_key}"));
            }
        }
        ItemData::CryptoWallet(w) => {
            if field_key == "seed" {
                w.seed_phrase.expose_secret().to_string()
            } else {
                return Err(format!("Unknown crypto field: {field_key}"));
            }
        }
        ItemData::Financial(fin) => {
            if field_key == "card_number" {
                fin.card_number.expose_secret().to_string()
            } else if field_key == "cvv" {
                fin.cvv.expose_secret().to_string()
            } else {
                return Err(format!("Unknown financial field: {field_key}"));
            }
        }
        ItemData::SecureNote(n) => {
            if field_key == "content" {
                n.markdown_content.expose_secret().to_string()
            } else {
                return Err(format!("Unknown note field: {field_key}"));
            }
        }
        ItemData::SecureFile(_) => {
            return Err("Cannot copy binary file contents as text".to_string());
        }
    };

    let delay = 15;
    copy_and_schedule_clear(&text_to_copy, delay, state.clipboard_op_id.clone())?;

    Ok(CopyResult {
        success: true,
        message: format!("Copied · clears in {delay}s"),
    })
}

#[tauri::command]
pub fn get_totp_code(id: String, state: State<'_, AppState>) -> Result<TotpSnapshot, String> {
    let uuid = Uuid::parse_str(&id).map_err(|e| format!("Invalid UUID: {e}"))?;
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };

    let item = session
        .document
        .items
        .iter()
        .find(|i| i.id == uuid)
        .ok_or_else(|| "Item not found".to_string())?;

    if let ItemData::Login(l) = &item.data {
        if let Some(cfg) = &l.totp {
            let now = chrono::Utc::now().timestamp() as u64;
            let code = vault_core::totp::generate_totp(cfg, now)
                .map_err(|e| format!("TOTP generation error: {e}"))?;
            let remaining = vault_core::totp::remaining_seconds(cfg.period, now) as u64;
            return Ok(TotpSnapshot {
                code,
                remaining_seconds: remaining,
                total_seconds: cfg.period as u64,
            });
        }
    }

    Err("No TOTP configuration found on item".to_string())
}

#[tauri::command]
pub fn delete_item(id: String, state: State<'_, AppState>) -> Result<(), String> {
    let uuid = Uuid::parse_str(&id).map_err(|e| format!("Invalid UUID: {e}"))?;
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };

    let now = chrono::Utc::now().timestamp();
    if let Some(item) = session.document.items.iter_mut().find(|i| i.id == uuid) {
        item.trashed_at = Some(now);
        item.updated_at = now;
        session.document.updated_at = now;
        save_session_document(session)?;
        Ok(())
    } else {
        Err("Item not found".to_string())
    }
}

#[tauri::command]
pub fn restore_item(id: String, state: State<'_, AppState>) -> Result<(), String> {
    let uuid = Uuid::parse_str(&id).map_err(|e| format!("Invalid UUID: {e}"))?;
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };

    let now = chrono::Utc::now().timestamp();
    if let Some(item) = session.document.items.iter_mut().find(|i| i.id == uuid) {
        item.trashed_at = None;
        item.updated_at = now;
        session.document.updated_at = now;
        save_session_document(session)?;
        Ok(())
    } else {
        Err("Item not found".to_string())
    }
}

#[tauri::command]
pub fn purge_item(id: String, state: State<'_, AppState>) -> Result<(), String> {
    let uuid = Uuid::parse_str(&id).map_err(|e| format!("Invalid UUID: {e}"))?;
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };

    let len_before = session.document.items.len();
    session.document.items.retain(|i| i.id != uuid);
    if session.document.items.len() < len_before {
        session.document.updated_at = chrono::Utc::now().timestamp();
        save_session_document(session)?;
        Ok(())
    } else {
        Err("Item not found".to_string())
    }
}

#[tauri::command]
pub fn empty_trash(state: State<'_, AppState>) -> Result<usize, String> {
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };

    let len_before = session.document.items.len();
    session.document.items.retain(|i| i.trashed_at.is_none());
    let removed = len_before.saturating_sub(session.document.items.len());
    if removed > 0 {
        session.document.updated_at = chrono::Utc::now().timestamp();
        save_session_document(session)?;
    }
    Ok(removed)
}

#[tauri::command]
pub fn toggle_favorite(id: String, state: State<'_, AppState>) -> Result<bool, String> {
    let uuid = Uuid::parse_str(&id).map_err(|e| format!("Invalid UUID: {e}"))?;
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };

    let now = chrono::Utc::now().timestamp();
    if let Some(item) = session.document.items.iter_mut().find(|i| i.id == uuid) {
        item.favorite = !item.favorite;
        item.updated_at = now;
        session.document.updated_at = now;
        let new_fav = item.favorite;
        save_session_document(session)?;
        Ok(new_fav)
    } else {
        Err("Item not found".to_string())
    }
}

// Request payload for creating / editing items
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertItemRequest {
    pub id: Option<String>,
    pub item_type: String,
    pub title: String,
    pub tags: Vec<String>,
    pub is_favorite: bool,
    pub notes: Option<String>,
    // Login
    pub login_username: Option<String>,
    pub login_password: Option<String>,
    pub login_uri: Option<String>,
    pub login_totp_secret: Option<String>,
    // DevSecret
    pub dev_project: Option<String>,
    pub dev_env: Option<String>,
    pub dev_env_vars: Option<Vec<EnvVarPair>>,
    // CryptoWallet
    pub wallet_name: Option<String>,
    pub wallet_blockchain: Option<String>,
    pub wallet_seed: Option<String>,
    pub wallet_address: Option<String>,
    // Financial
    pub cardholder_name: Option<String>,
    pub card_number: Option<String>,
    pub expiry_month: Option<u8>,
    pub expiry_year: Option<u16>,
    pub cvv: Option<String>,
    // SecureNote
    pub note_content: Option<String>,
}

#[tauri::command]
pub fn upsert_item(
    req: UpsertItemRequest,
    state: State<'_, AppState>,
) -> Result<ItemSummary, String> {
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };

    let now = chrono::Utc::now().timestamp();
    let is_edit = req.id.is_some();
    let item_id = if let Some(id_str) = &req.id {
        Uuid::parse_str(id_str).map_err(|e| format!("Invalid UUID: {e}"))?
    } else {
        Uuid::new_v4()
    };

    let item_data = match req.item_type.as_str() {
        "login" => {
            let mut login = LoginData {
                username: req.login_username.unwrap_or_default(),
                password: SecretString::new(req.login_password.unwrap_or_default()),
                ..Default::default()
            };
            if let Some(uri) = req.login_uri {
                if !uri.trim().is_empty() {
                    login.uris.push(LoginUri {
                        uri,
                        match_type: MatchType::BaseDomain,
                    });
                }
            }
            if let Some(totp) = req.login_totp_secret {
                if !totp.trim().is_empty() {
                    login.totp = Some(TotpConfig {
                        secret: SecretString::new(totp),
                        ..Default::default()
                    });
                }
            }
            ItemData::Login(login)
        }
        "dev_secret" => {
            let mut dev = DevSecretData {
                project: req.dev_project.unwrap_or_else(|| "default".to_string()),
                environment: req.dev_env.unwrap_or_else(|| "prod".to_string()),
                ..Default::default()
            };
            if let Some(pairs) = req.dev_env_vars {
                let mut map = HashMap::new();
                for p in pairs {
                    if !p.key.trim().is_empty() {
                        map.insert(p.key, SecretString::new(p.value));
                    }
                }
                dev.parsed_vars = map;
            }
            ItemData::DevSecret(dev)
        }
        "crypto_wallet" => {
            let mut wallet = CryptoWalletData {
                network: req
                    .wallet_blockchain
                    .unwrap_or_else(|| "Ethereum".to_string()),
                seed_phrase: SecretString::new(req.wallet_seed.unwrap_or_default()),
                ..Default::default()
            };
            if let Some(addr) = req.wallet_address {
                if !addr.trim().is_empty() {
                    wallet.addresses.push(CryptoAddress {
                        label: "Primary".to_string(),
                        address: addr,
                    });
                }
            }
            ItemData::CryptoWallet(wallet)
        }
        "financial" => {
            let fin = FinancialData {
                cardholder_name: req.cardholder_name.unwrap_or_default(),
                card_number: SecretString::new(req.card_number.unwrap_or_default()),
                expiry_month: req.expiry_month.unwrap_or(1),
                expiry_year: req.expiry_year.unwrap_or(2028),
                cvv: SecretString::new(req.cvv.unwrap_or_default()),
                ..Default::default()
            };
            ItemData::Financial(fin)
        }
        "secure_note" => {
            let note = SecureNoteData {
                markdown_content: SecretString::new(req.note_content.unwrap_or_default()),
                ..Default::default()
            };
            ItemData::SecureNote(note)
        }
        _ => return Err(format!("Unsupported item type: {}", req.item_type)),
    };

    let summary = if is_edit {
        let existing = session
            .document
            .items
            .iter_mut()
            .find(|i| i.id == item_id)
            .ok_or_else(|| "Item not found for editing".to_string())?;

        existing.title = req.title;
        existing.tags = req.tags;
        existing.favorite = req.is_favorite;
        if let Some(n) = req.notes {
            existing.notes = SecretString::new(n);
        }
        existing.archive_current_revision();
        existing.data = item_data;
        existing.updated_at = now;
        session.document.updated_at = now;
        item_to_summary(existing)
    } else {
        let mut new_item = VaultItem::new(&req.title, item_data);
        new_item.tags = req.tags;
        new_item.favorite = req.is_favorite;
        if let Some(n) = req.notes {
            new_item.notes = SecretString::new(n);
        }
        let summary = item_to_summary(&new_item);
        session.document.items.push(new_item);
        session.document.updated_at = now;
        summary
    };

    save_session_document(session)?;
    Ok(summary)
}

#[tauri::command]
pub fn set_screen_capture_protection(
    enabled: bool,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    use tauri::Manager;
    for label in ["main", "quick-search"] {
        if let Some(window) = app.get_webview_window(label) {
            window
                .set_content_protected(enabled)
                .map_err(|e| format!("Failed to update screen capture protection: {e}"))?;
        }
    }
    let mut settings = load_settings_from_disk(&state.settings_path);
    settings.screen_capture_protection = enabled;
    let json = serde_json::to_string_pretty(&settings)
        .map_err(|e| format!("Failed to serialize settings: {e}"))?;
    fs::write(&state.settings_path, json).map_err(|e| format!("Failed to save settings: {e}"))?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordStrengthResult {
    pub score: u8,
    pub crack_time_display: String,
    pub feedback: String,
}

#[tauri::command]
pub fn check_password_strength(password: String) -> PasswordStrengthResult {
    let res = vault_core::evaluate_password_strength(&password, &["arca"]);
    PasswordStrengthResult {
        score: res.score,
        crack_time_display: res.crack_time_display,
        feedback: res.feedback,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserIntegrationInfo {
    pub extension_dir: String,
    pub manifest_status: HashMap<String, bool>,
}

#[tauri::command]
pub fn get_browser_integration_info() -> BrowserIntegrationInfo {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let portable_ext = exe_dir.join("browser-extension");
    let extension_dir = if portable_ext.exists() {
        portable_ext.to_string_lossy().to_string()
    } else {
        exe_dir
            .join("apps")
            .join("browser-ext")
            .join("dist")
            .to_string_lossy()
            .to_string()
    };

    let mut manifest_status = HashMap::new();
    for browser in ["chrome", "edge", "brave", "firefox"] {
        let installed = vault_nmh::manifest::get_manifest_storage_path(browser)
            .map(|p| p.exists())
            .unwrap_or(false);
        manifest_status.insert(browser.to_string(), installed);
    }

    BrowserIntegrationInfo {
        extension_dir,
        manifest_status,
    }
}

#[tauri::command]
pub fn hide_quick_search(app: tauri::AppHandle) {
    use tauri::Manager;
    if let Some(win) = app.get_webview_window("quick-search") {
        let _ = win.hide();
    }
}

#[tauri::command]
pub fn focus_main_window(app: tauri::AppHandle) {
    use tauri::Manager;
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
    }
}

#[tauri::command]
pub fn update_quick_search_shortcut(
    shortcut: String,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    use tauri_plugin_global_shortcut::GlobalShortcutExt;

    let old_settings = load_settings_from_disk(&state.settings_path);
    let trimmed = shortcut.trim().to_string();
    if trimmed.is_empty() {
        return Err("Shortcut cannot be empty".to_string());
    }

    let gs = app.global_shortcut();
    let _ = gs.unregister(old_settings.quick_search_shortcut.as_str());
    gs.register(trimmed.as_str())
        .map_err(|e| format!("Failed to register global shortcut '{trimmed}': {e}"))?;

    let mut settings = old_settings;
    settings.quick_search_shortcut = trimmed;
    let json = serde_json::to_string_pretty(&settings)
        .map_err(|e| format!("Failed to serialize settings: {e}"))?;
    fs::write(&state.settings_path, json).map_err(|e| format!("Failed to save settings: {e}"))?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfBenchmarkItem {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub duration_ms: u64,
    pub recommended: bool,
}

#[tauri::command]
pub fn benchmark_kdf() -> Result<Vec<KdfBenchmarkItem>, String> {
    let results =
        vault_crypto::benchmark_kdf_profiles().map_err(|e| format!("KDF benchmark failed: {e}"))?;
    Ok(results
        .into_iter()
        .map(|r| KdfBenchmarkItem {
            memory_kib: r.memory_kib,
            iterations: r.iterations,
            parallelism: r.parallelism,
            duration_ms: r.duration_ms,
            recommended: r.recommended,
        })
        .collect())
}

#[tauri::command]
pub fn upgrade_kdf_params(
    current_password: String,
    keyfile_path: Option<String>,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    confirm_dual_vault_risk: bool,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if !confirm_dual_vault_risk {
        return Err(
            "Please acknowledge the dual-vault KDF upgrade notice before proceeding.".to_string(),
        );
    }
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };

    let keyfile_bytes = if let Some(kf) = keyfile_path {
        if !kf.trim().is_empty() {
            Some(fs::read(&kf).map_err(|e| format!("Failed to read keyfile: {e}"))?)
        } else {
            None
        }
    } else {
        None
    };

    let new_params = vault_crypto::KdfParams {
        iterations,
        memory_kib,
        parallelism,
    };

    let (updated_bytes, new_header_bytes) = VaultContainer::upgrade_kdf_params(
        &session.container_bytes,
        &session.unlocked,
        current_password.as_bytes(),
        keyfile_bytes.as_deref(),
        &new_params,
    )
    .map_err(|e| format!("Failed to upgrade KDF parameters: {e}"))?;

    vault_format::atomic_write_vault(&session.vault_path, &updated_bytes)
        .map_err(|e| format!("Failed to save upgraded vault: {e}"))?;

    session.unlocked.header_bytes = new_header_bytes;
    session.unlocked.container_hash = *blake3::hash(&updated_bytes).as_bytes();
    session.container_bytes = updated_bytes;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordGenRequest {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordGenResult {
    pub password: String,
    pub entropy_bits: f64,
}

#[tauri::command]
pub fn generate_password(req: PasswordGenRequest) -> Result<PasswordGenResult, String> {
    let opts = vault_core::generator::PasswordOptions {
        length: req.length.clamp(8, 128),
        use_uppercase: req.uppercase,
        use_lowercase: req.lowercase,
        use_digits: req.digits,
        use_symbols: req.symbols,
        exclude_ambiguous: req.exclude_ambiguous,
    };
    let pass = vault_core::generator::generate_password(&opts)
        .map_err(|e| format!("Password generator error: {e}"))?;
    let entropy = vault_core::generator::estimate_entropy_bits(opts.length, 64);
    Ok(PasswordGenResult {
        password: pass.expose_secret().to_string(),
        entropy_bits: entropy,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassphraseGenRequest {
    pub word_count: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassphraseGenResult {
    pub passphrase: String,
    pub entropy_bits: f64,
}

#[tauri::command]
pub fn generate_passphrase(req: PassphraseGenRequest) -> Result<PassphraseGenResult, String> {
    let phrase =
        vault_core::generator::generate_passphrase(req.word_count.clamp(4, 12), &req.separator);
    let entropy = (req.word_count as f64) * 11.0;
    Ok(PassphraseGenResult {
        passphrase: phrase.expose_secret().to_string(),
        entropy_bits: entropy,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshKeyGenResult {
    pub public_key: String,
    pub private_key: String,
    pub fingerprint: String,
}

#[tauri::command]
pub fn generate_ssh_key(comment: Option<String>) -> Result<SshKeyGenResult, String> {
    let comm = comment.unwrap_or_else(|| "arca-ed25519".to_string());
    let generated = vault_core::generator::generate_ed25519_ssh_key(&comm);
    Ok(SshKeyGenResult {
        public_key: generated.public_key,
        private_key: generated.private_key.expose_secret().to_string(),
        fingerprint: generated.fingerprint,
    })
}

// ======================== CREDENTIAL ROTATION & RECOVERY ========================

#[tauri::command]
pub fn rotate_master_credentials(
    new_password: Option<String>,
    new_keyfile_path: Option<String>,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };

    let keyfile_bytes = if let Some(kf) = new_keyfile_path {
        if !kf.trim().is_empty() {
            Some(fs::read(&kf).map_err(|e| format!("Failed to read keyfile: {e}"))?)
        } else {
            None
        }
    } else {
        None
    };

    let pass_str = new_password.unwrap_or_default();
    let updated = VaultContainer::rotate_slot_credentials(
        &session.container_bytes,
        &session.unlocked,
        pass_str.as_bytes(),
        keyfile_bytes.as_deref(),
        None,
    )
    .map_err(|e| format!("Slot rotation error: {e}"))?;

    VaultContainer::verify_concurrency(&session.vault_path, &session.unlocked.container_hash)
        .map_err(|e| format!("Concurrency verification error: {e}"))?;
    vault_format::atomic_write_vault(&session.vault_path, &updated)
        .map_err(|e| format!("Atomic write error: {e}"))?;

    session.unlocked.container_hash = *blake3::hash(&updated).as_bytes();
    session.container_bytes = updated;

    Ok(())
}

#[tauri::command]
pub fn generate_shamir_shards(
    threshold: u8,
    total: u8,
    state: State<'_, AppState>,
) -> Result<Vec<String>, String> {
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };

    let vek = &session.unlocked.slot_data.vek;
    vault_core::shamir::split_secret(vek, threshold, total)
        .map_err(|e| format!("Shamir split error: {e}"))
}

// ======================== SETTINGS COMMANDS ========================

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    if state.settings_path.exists() {
        let content = fs::read_to_string(&state.settings_path).unwrap_or_default();
        if let Ok(settings) = serde_json::from_str::<AppSettings>(&content) {
            return Ok(settings);
        }
    }
    Ok(AppSettings::default())
}

#[tauri::command]
pub fn save_settings(
    settings: AppSettings,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let json = serde_json::to_string_pretty(&settings).map_err(|e| e.to_string())?;
    let _ = fs::write(&state.settings_path, json);
    let _ = app.emit("arca://theme-changed", settings.theme);
    Ok(())
}

// ======================== BIOMETRIC COMMANDS ========================

#[tauri::command]
pub fn biometric_is_available() -> Result<bool, String> {
    let provider = crate::biometric::get_biometric_provider();
    Ok(provider.is_available())
}

#[tauri::command]
pub fn biometric_has_enrollment(
    vault_path: Option<String>,
    state: State<'_, AppState>,
) -> Result<bool, String> {
    let target_path = if let Some(p) = vault_path {
        PathBuf::from(p)
    } else {
        let guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(s) = guard.as_ref() {
            s.vault_path.clone()
        } else {
            let settings = load_settings_from_disk(&state.settings_path);
            match settings.last_vault_path {
                Some(p) => PathBuf::from(p),
                None => return Ok(false),
            }
        }
    };
    let provider = crate::biometric::get_biometric_provider();
    Ok(provider.has_enrollment(&target_path))
}

#[tauri::command]
pub fn biometric_clear(state: State<'_, AppState>) -> Result<(), String> {
    let target_path = {
        let guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
        match guard.as_ref() {
            Some(s) => s.vault_path.clone(),
            None => return Err("Vault must be unlocked to clear biometric enrollment".to_string()),
        }
    };
    let provider = crate::biometric::get_biometric_provider();
    provider.clear_enrollment(&target_path)
}

#[tauri::command]
pub async fn biometric_enroll(
    password: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let (vault_path, container_bytes) = {
        let guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
        match guard.as_ref() {
            Some(s) if !s.is_expired() => (s.vault_path.clone(), s.container_bytes.clone()),
            _ => return Err("Vault must be unlocked to enroll biometric".to_string()),
        }
    };

    #[cfg(windows)]
    let hwnd_raw: isize = window.hwnd().map(|h| h.0 as isize).unwrap_or(0);
    #[cfg(not(windows))]
    let hwnd_raw: isize = {
        let _ = &window;
        0
    };

    tauri::async_runtime::spawn_blocking(move || {
        // Verify the entered passphrase actually unlocks this vault before enrolling
        VaultContainer::unlock(&container_bytes, password.as_bytes(), None)
            .map_err(|_| "Incorrect master passphrase for this vault.".to_string())?;

        let provider = crate::biometric::get_biometric_provider();
        provider.verify_consent_for_window(hwnd_raw)?;
        provider.enroll(&vault_path, password.as_bytes())
    })
    .await
    .map_err(|e| format!("Biometric enrollment task failed: {e}"))?
}

#[tauri::command]
pub async fn biometric_unlock(
    vault_path: String,
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<VaultInfo, String> {
    let path = PathBuf::from(&vault_path);
    if !path.exists() {
        return Err(format!("Vault not found: {vault_path}"));
    }

    #[cfg(windows)]
    let hwnd_raw: isize = window.hwnd().map(|h| h.0 as isize).unwrap_or(0);
    #[cfg(not(windows))]
    let hwnd_raw: isize = {
        let _ = &window;
        0
    };

    let path_clone = path.clone();
    let cred_bytes = tauri::async_runtime::spawn_blocking(move || {
        let provider = crate::biometric::get_biometric_provider();
        provider.authenticate_and_retrieve(&path_clone, hwnd_raw)
    })
    .await
    .map_err(|e| format!("Biometric unlock task failed: {e}"))??;

    let pass_str = String::from_utf8(cred_bytes)
        .map_err(|_| "Invalid UTF-8 in stored biometric credential".to_string())?;

    unlock_vault(vault_path, Some(pass_str), None, state)
}

// ======================== FILE ATTACHMENT & EXTRACTION ========================

#[tauri::command]
pub fn attach_file(
    file_path: String,
    title: Option<String>,
    state: State<'_, AppState>,
) -> Result<ItemSummary, String> {
    let p = Path::new(&file_path);
    if !p.exists() {
        return Err(format!("File does not exist: {file_path}"));
    }

    let file_bytes = fs::read(p).map_err(|e| format!("Failed to read file: {e}"))?;
    let file_name = p
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("attachment.bin")
        .to_string();

    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };

    let vek = &session.unlocked.slot_data.vek;
    let secure_file =
        SecureFileData::encrypt_file(&file_name, "application/octet-stream", &file_bytes, vek)
            .map_err(|e| format!("Attachment encryption error: {e}"))?;

    let item_title = title.unwrap_or_else(|| file_name.clone());
    let new_item = VaultItem::new(&item_title, ItemData::SecureFile(secure_file));
    let summary = item_to_summary(&new_item);

    session.document.items.push(new_item);
    session.document.updated_at = chrono::Utc::now().timestamp();
    save_session_document(session)?;

    Ok(summary)
}

#[tauri::command]
pub fn extract_file(
    id: String,
    destination_path: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let uuid = Uuid::parse_str(&id).map_err(|e| format!("Invalid UUID: {e}"))?;
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };

    let item = session
        .document
        .items
        .iter()
        .find(|i| i.id == uuid)
        .ok_or_else(|| "Item not found".to_string())?;

    if let ItemData::SecureFile(f) = &item.data {
        let vek = &session.unlocked.slot_data.vek;
        let decrypted = f
            .decrypt_file(vek)
            .map_err(|e| format!("Decrypt file error: {e}"))?;
        fs::write(&destination_path, decrypted)
            .map_err(|e| format!("Failed to write file to disk: {e}"))?;
        Ok(())
    } else {
        Err("Selected item is not a secure file attachment".to_string())
    }
}

// ======================== BROWSER EXTENSION COMMANDS ========================

#[tauri::command]
pub fn get_paired_clients(
    state: State<'_, AppState>,
) -> Result<Vec<vault_core::pairing::PairedClientRecord>, String> {
    let settings = get_settings(state)?;
    Ok(settings.paired_clients)
}

#[tauri::command]
pub fn revoke_paired_client(
    client_id: String,
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let mut settings = get_settings(state.clone())?;
    settings.paired_clients.retain(|c| c.client_id != client_id);
    save_settings(settings, app, state)?;
    Ok(())
}

#[tauri::command]
pub fn approve_pairing(client_id: String, state: State<'_, AppState>) -> Result<(), String> {
    let mut pending_guard = state
        .pending_pairing
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(pending) = pending_guard.take() {
        if pending.client_id == client_id {
            let _ = pending.response_tx.send(true);
            return Ok(());
        }
        *pending_guard = Some(pending);
    }
    Err("No matching pending pairing request found".to_string())
}

#[tauri::command]
pub fn reject_pairing(client_id: String, state: State<'_, AppState>) -> Result<(), String> {
    let mut pending_guard = state
        .pending_pairing
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(pending) = pending_guard.take() {
        if pending.client_id == client_id {
            let _ = pending.response_tx.send(false);
            return Ok(());
        }
        *pending_guard = Some(pending);
    }
    Err("No matching pending pairing request found".to_string())
}

#[tauri::command]
pub fn install_native_manifest(
    browser: String,
    custom_extension_id: Option<String>,
) -> Result<String, String> {
    let exe_dir = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));

    let mut nmh_path = exe_dir.join("arca-nmh.exe");
    if !nmh_path.exists() {
        nmh_path = exe_dir.join("arca-nmh");
    }
    if !nmh_path.exists() {
        let dev_target = PathBuf::from("target/debug/arca-nmh.exe");
        if dev_target.exists() {
            nmh_path = std::fs::canonicalize(dev_target).unwrap_or(nmh_path);
        }
    }

    let installed_path =
        vault_nmh::manifest::install_manifest(&browser, &nmh_path, custom_extension_id.as_deref())
            .map_err(|e| format!("Failed to install native messaging manifest: {e}"))?;

    Ok(installed_path.to_string_lossy().to_string())
}

#[tauri::command]
pub fn uninstall_native_manifest(browser: String) -> Result<(), String> {
    vault_nmh::manifest::uninstall_manifest(&browser)
        .map_err(|e| format!("Failed to uninstall manifest: {e}"))
}

// ======================== PHASE 4 SYNC, IMPORT & SSH AGENT COMMANDS ========================

#[tauri::command]
pub fn merge_vault(
    other_vault_path: String,
    other_password: Option<String>,
    other_keyfile_path: Option<String>,
    state: State<'_, AppState>,
) -> Result<vault_sync::MergeReport, String> {
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Active vault is locked".to_string());
        }
    };

    let other_path = PathBuf::from(&other_vault_path);
    if !other_path.exists() {
        return Err(format!("Remote vault not found at {}", other_vault_path));
    }
    let other_bytes =
        fs::read(&other_path).map_err(|e| format!("Failed to read remote vault file: {e}"))?;

    let other_pass = other_password.unwrap_or_default();
    let other_kf = other_keyfile_path
        .map(|p| fs::read(&p).map_err(|e| format!("Failed to read other keyfile: {e}")))
        .transpose()?;

    let other_unlocked =
        VaultContainer::unlock(&other_bytes, other_pass.as_bytes(), other_kf.as_deref())
            .map_err(|e| format!("Failed to unlock remote vault: {e}"))?;

    let other_doc = VaultDocument::from_cbor(&other_unlocked.plaintext)
        .map_err(|e| format!("Failed to decode remote vault document: {e}"))?;

    let report = vault_sync::merge_documents(&mut session.document, &other_doc);
    session.document.updated_at = chrono::Utc::now().timestamp();
    save_session_document(session)?;

    Ok(report)
}

#[tauri::command]
pub fn import_data(
    format: String,
    content: String,
    state: State<'_, AppState>,
) -> Result<vault_core::ImportReport, String> {
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Active vault is locked".to_string());
        }
    };

    let report = match format.to_ascii_lowercase().as_str() {
        "chrome" | "chromecsv" | "chrome-csv" => {
            vault_core::import_chrome_csv(&mut session.document, content)
                .map_err(|e| format!("Chrome CSV import error: {e}"))?
        }
        "bitwarden" | "bitwardenjson" | "bitwarden-json" => {
            vault_core::import_bitwarden_json(&mut session.document, content)
                .map_err(|e| format!("Bitwarden JSON import error: {e}"))?
        }
        "generic" | "genericcsv" | "generic-csv" => {
            vault_core::import_generic_csv(&mut session.document, content)
                .map_err(|e| format!("Generic CSV import error: {e}"))?
        }
        other => return Err(format!("Unsupported import format: {other}")),
    };

    session.document.updated_at = chrono::Utc::now().timestamp();
    save_session_document(session)?;

    Ok(report)
}

#[tauri::command]
pub fn import_data_file(
    format: String,
    file_path: String,
    state: State<'_, AppState>,
) -> Result<vault_core::ImportReport, String> {
    let content = fs::read_to_string(&file_path)
        .map_err(|e| format!("Failed to read import file at {file_path}: {e}"))?;
    import_data(format, content, state)
}

/// Result returned from a successful P2P pull sync operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct P2pPullResult {
    /// 6-digit SAS verification code.
    pub sas_code: String,
    /// Detailed report of items added, updated, deleted, or conflicted.
    pub report: vault_sync::MergeReport,
}

#[tauri::command]
pub fn pull_p2p_sync(
    ticket_str: String,
    state: State<'_, AppState>,
) -> Result<P2pPullResult, String> {
    let ticket = vault_sync::SyncTicket::from_string_repr(&ticket_str)
        .map_err(|e| format!("Invalid sync ticket: {e}"))?;

    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Active vault is locked".to_string());
        }
    };

    let (sas_code, report) = vault_sync::pull_sync(&mut session.document, &ticket)
        .map_err(|e| format!("P2P Sync failed: {e}"))?;

    session.document.updated_at = chrono::Utc::now().timestamp();
    save_session_document(session)?;

    Ok(P2pPullResult {
        sas_code: format!("{:06}", sas_code),
        report,
    })
}

#[tauri::command]
pub fn audit_vault(state: State<'_, AppState>) -> Result<vault_core::AuditReport, String> {
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };
    let now = chrono::Utc::now().timestamp();
    Ok(vault_core::audit_document(&session.document, now))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryShardRender {
    pub index: usize,
    pub total: u8,
    pub shard_string: String,
    pub svg_qr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverySheetData {
    pub vault_name: String,
    pub threshold: u8,
    pub total: u8,
    pub created_date: String,
    pub shards: Vec<RecoveryShardRender>,
}

#[tauri::command]
pub fn generate_recovery_sheet_data(
    threshold: u8,
    total: u8,
    state: State<'_, AppState>,
) -> Result<RecoverySheetData, String> {
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };

    let shard_strings =
        vault_core::shamir::split_secret(&session.unlocked.slot_data.vek, threshold, total)
            .map_err(|e| format!("Failed to generate Shamir shards: {e}"))?;

    let mut shards = Vec::with_capacity(shard_strings.len());
    for (idx, s) in shard_strings.into_iter().enumerate() {
        let svg_qr = vault_core::render_shard_svg(&s)
            .map_err(|e| format!("Failed to generate QR code: {e}"))?;
        shards.push(RecoveryShardRender {
            index: idx + 1,
            total,
            shard_string: s,
            svg_qr,
        });
    }

    let vault_name = session
        .vault_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.vlt")
        .to_string();
    let created_date = chrono::Utc::now().format("%Y-%m-%d").to_string();

    Ok(RecoverySheetData {
        vault_name,
        threshold,
        total,
        created_date,
        shards,
    })
}

#[tauri::command]
pub fn export_recovery_sheet_html(
    path: String,
    threshold: u8,
    total: u8,
    shards: Vec<String>,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };

    let vault_name = session
        .vault_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.vlt")
        .to_string();
    let created_date = chrono::Utc::now().format("%Y-%m-%d").to_string();

    let html = vault_core::render_recovery_sheet_html(
        &vault_name,
        threshold,
        total,
        &created_date,
        &shards,
    )
    .map_err(|e| format!("Failed to render recovery sheet: {e}"))?;

    fs::write(&path, html.as_bytes())
        .map_err(|e| format!("Failed to write recovery sheet HTML: {e}"))?;
    Ok(())
}

#[tauri::command]
pub fn render_recovery_sheet_html_cmd(
    threshold: u8,
    total: u8,
    shards: Vec<String>,
    state: State<'_, AppState>,
) -> Result<String, String> {
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };

    let vault_name = session
        .vault_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.vlt")
        .to_string();
    let created_date = chrono::Utc::now().format("%Y-%m-%d").to_string();

    vault_core::render_recovery_sheet_html(&vault_name, threshold, total, &created_date, &shards)
        .map(|z| z.to_string())
        .map_err(|e| format!("Failed to render recovery sheet: {e}"))
}

#[tauri::command]
pub fn recover_vault_with_shards(
    vault_path: String,
    shards: Vec<String>,
    new_password: String,
    state: State<'_, AppState>,
) -> Result<VaultInfo, String> {
    if new_password.is_empty() {
        return Err("New master passphrase cannot be empty".to_string());
    }
    let path = PathBuf::from(&vault_path);
    if !path.exists() {
        return Err(format!("Vault file not found: {vault_path}"));
    }

    let container_bytes = fs::read(&path).map_err(|e| format!("Failed to read vault file: {e}"))?;
    if container_bytes.len() < vault_format::constants::TOTAL_HEADER_REGION {
        return Err("Vault container is truncated or corrupted".to_string());
    }

    let header_bytes: [u8; vault_format::constants::HEADER_SIZE] = container_bytes
        [0..vault_format::constants::HEADER_SIZE]
        .try_into()
        .map_err(|_| "Invalid vault header".to_string())?;
    let header = vault_format::FileHeader::from_bytes(&header_bytes)
        .map_err(|e| format!("Failed to parse vault header: {e}"))?;
    let kdf_params = vault_crypto::KdfParams {
        memory_kib: header.kdf_memory_kib,
        iterations: header.kdf_iterations,
        parallelism: header.kdf_parallelism,
    };

    let recovered_bytes = vault_core::reconstruct_secret(&shards)
        .map_err(|e| format!("Failed to reconstruct VEK from shards: {e}"))?;
    let recovered_vek: [u8; 32] = recovered_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "Reconstructed secret is not a valid 32-byte VEK".to_string())?;

    let updated_bytes = VaultContainer::recover_with_vek(
        &container_bytes,
        0,
        &recovered_vek,
        new_password.as_bytes(),
        None,
        &kdf_params,
    )
    .map_err(|e| format!("Failed to re-wrap vault slot with recovered VEK: {e}"))?;

    vault_format::atomic_write_vault(&path, &updated_bytes)
        .map_err(|e| format!("Failed to write recovered vault: {e}"))?;

    unlock_vault(vault_path, Some(new_password), None, state)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultDiagnosticsReport {
    pub file_size_bytes: u64,
    pub extent_aligned: bool,
    pub checksum_matches_disk: bool,
    pub cbor_roundtrip_ok: bool,
    pub total_items: usize,
    pub trashed_items: usize,
    pub attachment_count: usize,
    pub kdf_memory_kib: u32,
    pub kdf_iterations: u32,
    pub kdf_parallelism: u32,
}

#[tauri::command]
pub fn verify_vault_integrity(
    state: State<'_, AppState>,
) -> Result<VaultDiagnosticsReport, String> {
    let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
    let session = match guard.as_mut() {
        Some(s) if !s.is_expired() => {
            s.touch();
            s
        }
        _ => {
            *guard = None;
            return Err("Vault is locked".to_string());
        }
    };

    let disk_bytes = fs::read(&session.vault_path)
        .map_err(|e| format!("Failed to read vault file on disk: {e}"))?;
    let file_size_bytes = disk_bytes.len() as u64;
    let extent_aligned = disk_bytes.len() >= vault_format::constants::TOTAL_HEADER_REGION
        && (disk_bytes.len() - vault_format::constants::TOTAL_HEADER_REGION) % 65_536 == 0;
    let disk_hash = *blake3::hash(&disk_bytes).as_bytes();
    let checksum_matches_disk = disk_hash == session.unlocked.container_hash;

    let cbor_roundtrip_ok = session
        .document
        .to_cbor()
        .ok()
        .and_then(|bytes| VaultDocument::from_cbor(&bytes).ok())
        .is_some();

    let total_items = session.document.items.len();
    let trashed_items = session
        .document
        .items
        .iter()
        .filter(|i| i.trashed_at.is_some())
        .count();
    let attachment_count = session
        .document
        .items
        .iter()
        .filter(|i| matches!(i.data, ItemData::SecureFile(_)))
        .count();

    let header_bytes: [u8; vault_format::constants::HEADER_SIZE] = session.unlocked.header_bytes;
    let header = vault_format::FileHeader::from_bytes(&header_bytes)
        .map_err(|e| format!("Failed to parse header: {e}"))?;

    Ok(VaultDiagnosticsReport {
        file_size_bytes,
        extent_aligned,
        checksum_matches_disk,
        cbor_roundtrip_ok,
        total_items,
        trashed_items,
        attachment_count,
        kdf_memory_kib: header.kdf_memory_kib,
        kdf_iterations: header.kdf_iterations,
        kdf_parallelism: header.kdf_parallelism,
    })
}

#[tauri::command]
pub fn manage_windows_shortcut(target: String, action: String) -> Result<bool, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let lnk_path = match target.as_str() {
            "start_menu" => {
                let appdata = std::env::var("APPDATA")
                    .map_err(|_| "APPDATA environment variable not set".to_string())?;
                PathBuf::from(appdata)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs")
                    .join("ARCA.lnk")
            }
            "desktop" => {
                let profile = std::env::var("USERPROFILE")
                    .map_err(|_| "USERPROFILE environment variable not set".to_string())?;
                PathBuf::from(profile).join("Desktop").join("ARCA.lnk")
            }
            _ => return Err(format!("Unknown shortcut target: {target}")),
        };

        match action.as_str() {
            "status" => Ok(lnk_path.exists()),
            "remove" => {
                if lnk_path.exists() {
                    fs::remove_file(&lnk_path)
                        .map_err(|e| format!("Failed to remove shortcut: {e}"))?;
                }
                Ok(false)
            }
            "create" => {
                let exe = std::env::current_exe()
                    .map_err(|e| format!("Failed to resolve executable path: {e}"))?;
                let exe_dir = exe
                    .parent()
                    .ok_or_else(|| "Failed to resolve executable directory".to_string())?;
                if let Some(parent) = lnk_path.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("Failed to create shortcut directory: {e}"))?;
                }
                let esc = |p: &Path| p.to_string_lossy().replace('\'', "''");
                let ps_script = format!(
                    "$s = (New-Object -ComObject WScript.Shell).CreateShortcut('{}'); $s.TargetPath = '{}'; $s.WorkingDirectory = '{}'; $s.Description = 'ARCA Universal Secrets Vault'; $s.Save()",
                    esc(&lnk_path),
                    esc(&exe),
                    esc(exe_dir),
                );
                let out = std::process::Command::new("powershell.exe")
                    .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                    .map_err(|e| format!("Failed to invoke PowerShell for shortcut: {e}"))?;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    return Err(format!("Failed to create Windows shortcut: {stderr}"));
                }
                Ok(lnk_path.exists())
            }
            _ => Err(format!("Unknown shortcut action: {action}")),
        }
    }

    #[cfg(not(windows))]
    {
        let _ = (target, action);
        Ok(false)
    }
}
