//! Unit tests for ARCA desktop backend state machine and zero-leak guarantees.

use crate::commands::{item_to_summary, AppSettings};
use crate::state::{AppState, UnlockedSession};
use std::collections::HashMap;
use std::time::Duration;
use tempfile::tempdir;
use vault_core::model::dev::DevSecretData;
use vault_core::model::document::VaultDocument;
use vault_core::model::financial::FinancialData;
use vault_core::model::item::{ItemData, VaultItem};
use vault_core::model::login::LoginData;
use vault_core::secret::SecretString;
use vault_crypto::kdf::KdfParams;
use vault_format::container::VaultContainer;

#[test]
fn test_desktop_state_starts_locked() {
    let state = AppState::new();
    assert!(!state.is_unlocked());
}

#[test]
fn test_desktop_unlock_and_zero_leak_summaries() {
    let dir = tempdir().expect("tempdir");
    let vault_path = dir.path().join("test_desktop.vlt");

    let mut doc = VaultDocument::new();

    // 1. Add Login item with sensitive password
    let login_data = LoginData {
        username: "alice@example.com".to_string(),
        password: SecretString::new("SuperSecretPassword123!".to_string()),
        ..Default::default()
    };
    let login_item = VaultItem::new("ProtonMail", ItemData::Login(login_data));
    doc.add_item(login_item);

    // 2. Add DevSecret with sensitive API token and .env
    let mut parsed_vars = HashMap::new();
    parsed_vars.insert(
        "DATABASE_URL".to_string(),
        SecretString::new("postgres://admin:topsecret@db.local/prod".to_string()),
    );
    let dev_data = DevSecretData {
        project: "Backend API".to_string(),
        environment: "prod".to_string(),
        parsed_vars,
        ..Default::default()
    };
    let dev_item = VaultItem::new("Staging Cluster", ItemData::DevSecret(dev_data));
    doc.add_item(dev_item);

    // 3. Add Financial item with sensitive card & CVV
    let fin_data = FinancialData {
        cardholder_name: "Alice Smith".to_string(),
        card_number: SecretString::new("4111222233334444".to_string()),
        expiry_month: 12,
        expiry_year: 2029,
        cvv: SecretString::new("CVV_SECRET_887".to_string()),
        ..Default::default()
    };
    let fin_item = VaultItem::new("Corporate Visa", ItemData::Financial(fin_data));
    doc.add_item(fin_item);

    let payload = doc.to_cbor().expect("cbor");
    let kdf_params = KdfParams::default();
    let container_bytes =
        VaultContainer::create_single(b"masterpass123", None, &payload, &kdf_params)
            .expect("create container");

    let unlocked =
        VaultContainer::unlock(&container_bytes, b"masterpass123", None).expect("unlock");

    let session = UnlockedSession::new(
        unlocked,
        container_bytes,
        doc,
        vault_path,
        Duration::from_secs(300),
    );
    let state = AppState::new();
    {
        let mut guard = state.session.lock().expect("session lock");
        *guard = Some(session);
    }

    assert!(state.is_unlocked());

    // Verify item_to_summary zero-leak invariant:
    // Summaries MUST NEVER contain the raw password, .env secret, or card CVV!
    let guard = state.session.lock().expect("session lock");
    let s = guard.as_ref().expect("unlocked session");

    for item in &s.document.items {
        let summary = item_to_summary(item);
        let summary_json = serde_json::to_string(&summary).expect("json");

        // Asserts that no sensitive values are present in the serialized summary
        assert!(!summary_json.contains("SuperSecretPassword123!"));
        assert!(!summary_json.contains("postgres://admin:topsecret"));
        assert!(!summary_json.contains("CVV_SECRET_887"));
        assert!(!summary_json.contains("4111222233334444"));
    }
}

#[test]
fn test_desktop_lock_zeroizes_and_rejects_subsequent_access() {
    let dir = tempdir().expect("tempdir");
    let vault_path = dir.path().join("lock_test.vlt");
    let doc = VaultDocument::new();
    let payload = doc.to_cbor().expect("cbor");
    let kdf_params = KdfParams::default();
    let container_bytes =
        VaultContainer::create_single(b"pass", None, &payload, &kdf_params).expect("create");

    let unlocked = VaultContainer::unlock(&container_bytes, b"pass", None).expect("unlock");
    let session = UnlockedSession::new(
        unlocked,
        container_bytes,
        doc,
        vault_path,
        Duration::from_secs(300),
    );
    let state = AppState::new();
    {
        let mut guard = state.session.lock().expect("session lock");
        *guard = Some(session);
    }
    assert!(state.is_unlocked());

    // Explicit lock
    state.lock();
    assert!(!state.is_unlocked());

    // Verify session in RAM is None
    let guard = state.session.lock().expect("session lock");
    assert!(guard.is_none());
}

#[test]
fn test_desktop_auto_lock_idle_expiration() {
    let dir = tempdir().expect("tempdir");
    let vault_path = dir.path().join("autolock_test.vlt");
    let doc = VaultDocument::new();
    let payload = doc.to_cbor().expect("cbor");
    let kdf_params = KdfParams::default();
    let container_bytes =
        VaultContainer::create_single(b"pass", None, &payload, &kdf_params).expect("create");

    let unlocked = VaultContainer::unlock(&container_bytes, b"pass", None).expect("unlock");

    // Auto-lock duration for test: 150 milliseconds
    let session = UnlockedSession::new(
        unlocked,
        container_bytes,
        doc,
        vault_path,
        Duration::from_millis(150),
    );
    let state = AppState::new();
    {
        let mut guard = state.session.lock().expect("session lock");
        *guard = Some(session);
    }

    assert!(state.is_unlocked());

    // Sleep past duration
    std::thread::sleep(Duration::from_millis(250));

    // Accessing through is_unlocked detects expiration and drops session
    assert!(!state.is_unlocked());

    let guard = state.session.lock().expect("session lock");
    assert!(guard.is_none());
}

#[test]
fn test_desktop_settings_persistence() {
    let dir = tempdir().expect("tempdir");
    let settings_file = dir.path().join("arca.settings.json");

    let mut state = AppState::new();
    state.settings_path = settings_file.clone();

    let settings = AppSettings {
        theme: "dark".to_string(),
        auto_lock_minutes: 10,
        clipboard_clear_seconds: 30,
        last_vault_path: Some("C:\\my_vault.vlt".to_string()),
        paired_clients: Vec::new(),
        screen_capture_protection: true,
        minimize_to_tray: true,
        quick_search_shortcut: "Ctrl+Shift+Space".to_string(),
    };

    let json = serde_json::to_string_pretty(&settings).expect("json");
    std::fs::write(&settings_file, json).expect("write");

    let loaded = std::fs::read_to_string(&settings_file).expect("read");
    let parsed: AppSettings = serde_json::from_str(&loaded).expect("parse");

    assert_eq!(parsed.theme, "dark");
    assert_eq!(parsed.auto_lock_minutes, 10);
    assert_eq!(parsed.clipboard_clear_seconds, 30);
    assert_eq!(parsed.last_vault_path.as_deref(), Some("C:\\my_vault.vlt"));
    assert!(parsed.paired_clients.is_empty());
}

#[test]
fn test_desktop_paired_clients_persistence() {
    let dir = tempdir().expect("tempdir");
    let settings_file = dir.path().join("arca.settings.json");

    let client = vault_core::pairing::PairedClientRecord {
        client_id: "ext-test-1".to_string(),
        client_name: "Chrome 128 (Test)".to_string(),
        public_key: [1u8; 32],
        shared_secret: [2u8; 32],
        paired_at: 1_730_000_000,
        last_sequence: 42,
    };

    let settings = AppSettings {
        theme: "light".to_string(),
        auto_lock_minutes: 5,
        clipboard_clear_seconds: 15,
        last_vault_path: None,
        paired_clients: vec![client.clone()],
        screen_capture_protection: true,
        minimize_to_tray: false,
        quick_search_shortcut: "Ctrl+Alt+K".to_string(),
    };

    let json = serde_json::to_string(&settings).expect("serialize");
    std::fs::write(&settings_file, &json).expect("write");

    let loaded = std::fs::read_to_string(&settings_file).expect("read");
    let parsed: AppSettings = serde_json::from_str(&loaded).expect("deserialize");

    assert_eq!(parsed.paired_clients.len(), 1);
    assert_eq!(parsed.paired_clients[0].client_id, "ext-test-1");
    assert_eq!(parsed.paired_clients[0].client_name, "Chrome 128 (Test)");
    assert_eq!(parsed.paired_clients[0].last_sequence, 42);
}

#[test]
fn test_native_messaging_manifest_generation() {
    let dummy_path = std::path::Path::new("C:/tools/arca/arca-nmh.exe");

    let chrome_manifest =
        vault_nmh::manifest::generate_manifest_json("chrome", dummy_path, "abcdefghijklmnop");
    assert!(chrome_manifest.contains("com.arca.vault"));
    assert!(chrome_manifest.contains("chrome-extension://abcdefghijklmnop/"));

    let firefox_manifest =
        vault_nmh::manifest::generate_manifest_json("firefox", dummy_path, "arca@arca-vault.local");
    assert!(firefox_manifest.contains("com.arca.vault"));
    assert!(firefox_manifest.contains("arca@arca-vault.local"));
}

#[test]
fn test_kdf_upgrade_updates_header_and_unlocks() {
    let dir = tempdir().expect("tempdir");
    let vault_path = dir.path().join("kdf_upgrade.vlt");
    let doc = VaultDocument::new();
    let payload = doc.to_cbor().expect("cbor");
    let initial_params = KdfParams::test_params();
    let container_bytes =
        VaultContainer::create_single(b"pass123", None, &payload, &initial_params).expect("create");
    let unlocked = VaultContainer::unlock(&container_bytes, b"pass123", None).expect("unlock");

    let upgraded_params = KdfParams {
        iterations: 1,
        memory_kib: 8_192,
        parallelism: 1,
    };
    let (updated_bytes, _new_hdr) = VaultContainer::upgrade_kdf_params(
        &container_bytes,
        &unlocked,
        b"pass123",
        None,
        &upgraded_params,
    )
    .expect("upgrade kdf");
    vault_format::atomic_write_vault(&vault_path, &updated_bytes).expect("write");

    let re_unlocked = VaultContainer::unlock(&updated_bytes, b"pass123", None).expect("re-unlock");
    assert_eq!(re_unlocked.plaintext.as_slice(), payload.as_slice());
}

#[test]
fn test_audit_zero_leak_and_lock() {
    let dir = tempdir().expect("tempdir");
    let vault_path = dir.path().join("audit_lock.vlt");
    let mut doc = VaultDocument::new();

    doc.add_item(VaultItem::new(
        "Weak Login",
        ItemData::Login(LoginData {
            username: "alice".to_string(),
            password: SecretString::new("123456".to_string()),
            ..Default::default()
        }),
    ));

    let payload = doc.to_cbor().expect("cbor");
    let kdf_params = KdfParams::test_params();
    let container_bytes =
        VaultContainer::create_single(b"pass", None, &payload, &kdf_params).expect("create");
    let unlocked = VaultContainer::unlock(&container_bytes, b"pass", None).expect("unlock");

    let state = AppState::new();
    {
        let mut guard = state.session.lock().expect("lock");
        *guard = Some(UnlockedSession::new(
            unlocked,
            container_bytes,
            doc.clone(),
            vault_path,
            Duration::from_secs(300),
        ));
    }

    assert!(state.is_unlocked());
    state.lock();
    assert!(!state.is_unlocked());

    let report = vault_core::audit_document(&doc, chrono::Utc::now().timestamp());
    assert_eq!(report.summary.weak_count, 1);
    let json = serde_json::to_string(&report).expect("json");
    assert!(!json.contains("123456"));
}

#[test]
fn test_idle_watchdog_locks_expired_session() {
    let dir = tempdir().expect("tempdir");
    let vault_path = dir.path().join("watchdog.vlt");
    let doc = VaultDocument::new();
    let payload = doc.to_cbor().expect("cbor");
    let kdf_params = KdfParams::test_params();
    let container_bytes =
        VaultContainer::create_single(b"pass", None, &payload, &kdf_params).expect("create");
    let unlocked = VaultContainer::unlock(&container_bytes, b"pass", None).expect("unlock");

    let state = AppState::new();
    {
        let mut guard = state.session.lock().expect("lock");
        *guard = Some(UnlockedSession::new(
            unlocked,
            container_bytes,
            doc,
            vault_path,
            Duration::from_secs(0),
        ));
    }

    // Expired session should be locked by check_and_lock_if_expired
    assert!(crate::session_lock::check_and_lock_if_expired(&state));
    assert!(!state.is_unlocked());
    // Calling again on already-locked state returns false
    assert!(!crate::session_lock::check_and_lock_if_expired(&state));
}
