//! Local IPC server listening on Named Pipe (Windows) or Unix Domain Socket (Unix).
//!
//! Provides the authenticated communication bridge for the `arca-nmh` relay.
//! Uses end-to-end authenticated encryption via X25519 pairing and XChaCha20-Poly1305 framing.

use crate::commands::AppSettings;
use crate::state::{AppState, PendingPairing};
use std::fs;
use std::sync::Arc;
use std::time::Duration;
use tauri::{Emitter, Manager};
use vault_core::domain::{match_login_domain, MatchOutcome};
use vault_core::model::item::{ItemData, VaultItem};
use vault_core::model::login::{LoginData, LoginUri, MatchType};
use vault_core::pairing::{
    compute_sas_code, decrypt_frame, derive_session_key, encrypt_frame, EncryptedFrame,
    PairedClientRecord,
};
use vault_core::secret::SecretString;

/// Starts the background IPC server.
pub fn start_ipc_server(app_handle: tauri::AppHandle, state: Arc<AppState>) {
    std::thread::spawn(move || {
        #[cfg(windows)]
        run_named_pipe_server(app_handle, state);

        #[cfg(not(windows))]
        run_unix_socket_server(app_handle, state);
    });
}

#[cfg(windows)]
fn run_named_pipe_server(app_handle: tauri::AppHandle, state: Arc<AppState>) {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{FromRawHandle, IntoRawHandle};
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };

    let pipe_name = vault_nmh::get_ipc_channel_name();
    let wide_name: Vec<u16> = std::ffi::OsStr::new(&pipe_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    loop {
        // SAFETY: `wide_name` is null-terminated UTF-16 and outlives `CreateNamedPipeW`.
        let handle = unsafe {
            CreateNamedPipeW(
                wide_name.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                std::ptr::null_mut(),
            )
        };

        if handle == INVALID_HANDLE_VALUE {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }

        // SAFETY: `handle` is a valid named pipe handle returned by `CreateNamedPipeW`.
        let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
        // SAFETY: `GetLastError` reads the calling thread's last-error code.
        let last_err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        // ConnectNamedPipe returns non-zero on success, or 0 with ERROR_PIPE_CONNECTED (535)
        if connected != 0 || last_err == 535 {
            let app_clone = app_handle.clone();
            let state_clone = Arc::clone(&state);
            let raw_handle = handle as usize;
            std::thread::spawn(move || {
                // SAFETY: `raw_handle` is a connected named pipe handle transferred exclusively
                // to this worker thread.
                let mut file = unsafe { std::fs::File::from_raw_handle(raw_handle as _) };
                while let Ok(Some(msg_bytes)) = vault_nmh::read_framed_message(&mut file) {
                    let resp_bytes = handle_ipc_message(&msg_bytes, &app_clone, &state_clone);
                    if vault_nmh::write_framed_message(&mut file, &resp_bytes).is_err() {
                        break;
                    }
                }
                let raw = file.into_raw_handle();
                // SAFETY: `raw` is the valid pipe handle extracted from `file`.
                unsafe {
                    DisconnectNamedPipe(raw as _);
                    CloseHandle(raw as _);
                }
            });
        } else {
            // SAFETY: `handle` is valid and failed to connect.
            unsafe {
                CloseHandle(handle);
            }
        }
    }
}

#[cfg(not(windows))]
fn run_unix_socket_server(app_handle: tauri::AppHandle, state: Arc<AppState>) {
    use std::os::unix::net::UnixListener;
    let socket_path = vault_nmh::get_ipc_channel_name();
    let _ = fs::remove_file(&socket_path);
    if let Some(parent) = std::path::Path::new(&socket_path).parent() {
        let _ = fs::create_dir_all(parent);
    }

    if let Ok(listener) = UnixListener::bind(&socket_path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600));
        }

        for mut stream in listener.incoming().flatten() {
            let app_clone = app_handle.clone();
            let state_clone = Arc::clone(&state);
            std::thread::spawn(move || {
                while let Ok(Some(msg_bytes)) = vault_nmh::read_framed_message(&mut stream) {
                    let resp = handle_ipc_message(&msg_bytes, &app_clone, &state_clone);
                    if vault_nmh::write_framed_message(&mut stream, &resp).is_err() {
                        break;
                    }
                }
            });
        }
    }
}

fn handle_ipc_message(msg: &[u8], app_handle: &tauri::AppHandle, state: &Arc<AppState>) -> Vec<u8> {
    let req: serde_json::Value = match serde_json::from_slice(msg) {
        Ok(v) => v,
        Err(e) => {
            return serde_json::to_vec(&serde_json::json!({
                "status": "error",
                "error": format!("Invalid JSON: {e}")
            }))
            .unwrap_or_default()
        }
    };

    let action = req["action"].as_str().unwrap_or_default();
    match action {
        "status" => {
            let is_unlocked = state.is_unlocked();
            serde_json::to_vec(&serde_json::json!({
                "status": if is_unlocked { "unlocked" } else { "locked" },
                "version": env!("CARGO_PKG_VERSION")
            }))
            .unwrap_or_default()
        }
        "focus_desktop" | "bring_to_front" => {
            if let Some(win) = app_handle.get_webview_window("main") {
                let _ = win.show();
                let _ = win.unminimize();
                let _ = win.set_focus();
            }
            serde_json::to_vec(&serde_json::json!({ "status": "focused" })).unwrap_or_default()
        }
        "pair" => handle_pair_request(&req, app_handle, state),
        "encrypted_msg" => handle_encrypted_message(&req, app_handle, state),
        _ => serde_json::to_vec(&serde_json::json!({
            "status": "error",
            "error": format!("Unknown action: {action}")
        }))
        .unwrap_or_default(),
    }
}

fn handle_pair_request(
    req: &serde_json::Value,
    app_handle: &tauri::AppHandle,
    state: &Arc<AppState>,
) -> Vec<u8> {
    let client_id = req["client_id"].as_str().unwrap_or_default();
    let client_name = req["client_name"].as_str().unwrap_or("Browser Extension");
    let Some(pubkey_arr) = req["public_key"].as_array() else {
        return serde_json::to_vec(&serde_json::json!({
            "status": "error",
            "error": "Missing public_key in pair request"
        }))
        .unwrap_or_default();
    };

    if client_id.is_empty() || pubkey_arr.len() != 32 {
        return serde_json::to_vec(&serde_json::json!({
            "status": "error",
            "error": "Invalid client_id or public_key length in pair request"
        }))
        .unwrap_or_default();
    }

    let mut client_pub_bytes = [0u8; 32];
    for (i, v) in pubkey_arr.iter().enumerate() {
        let Some(byte) = v.as_u64().and_then(|n| u8::try_from(n).ok()) else {
            return serde_json::to_vec(&serde_json::json!({
                "status": "error",
                "error": "Invalid public_key byte in pair request"
            }))
            .unwrap_or_default();
        };
        client_pub_bytes[i] = byte;
    }

    let desktop_kp = state
        .desktop_keypair
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let desktop_pub = desktop_kp.public_key_bytes();
    let shared_secret = desktop_kp.diffie_hellman(&client_pub_bytes);
    let sas_code = compute_sas_code(&shared_secret);
    drop(desktop_kp);

    let (tx, rx) = std::sync::mpsc::channel();
    {
        let mut pending = state
            .pending_pairing
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        *pending = Some(PendingPairing {
            client_id: client_id.to_string(),
            client_name: client_name.to_string(),
            public_key: client_pub_bytes,
            shared_secret: *shared_secret,
            desktop_public_key: desktop_pub,
            sas_code: sas_code.clone(),
            response_tx: tx,
        });
    }

    // Emit event to desktop UI
    let _ = app_handle.emit(
        "arca://pairing-requested",
        serde_json::json!({
            "client_id": client_id,
            "client_name": client_name,
            "sas_code": sas_code,
        }),
    );

    // Await user decision (up to 60 seconds)
    match rx.recv_timeout(Duration::from_secs(60)) {
        Ok(true) => {
            // Persist approved paired client into settings
            let record = PairedClientRecord {
                client_id: client_id.to_string(),
                client_name: client_name.to_string(),
                public_key: client_pub_bytes,
                shared_secret: *shared_secret,
                paired_at: chrono::Utc::now().timestamp(),
                last_sequence: 0,
            };

            let mut settings = read_settings_file(&state.settings_path);
            settings.paired_clients.retain(|c| c.client_id != client_id);
            settings.paired_clients.push(record);
            let _ = write_settings_file(&state.settings_path, &settings);

            serde_json::to_vec(&serde_json::json!({
                "status": "paired",
                "desktop_public_key": desktop_pub,
                "sas_code": sas_code,
            }))
            .unwrap_or_default()
        }
        _ => serde_json::to_vec(&serde_json::json!({
            "status": "rejected",
            "error": "Pairing was rejected or timed out"
        }))
        .unwrap_or_default(),
    }
}

fn handle_encrypted_message(
    req: &serde_json::Value,
    app_handle: &tauri::AppHandle,
    state: &Arc<AppState>,
) -> Vec<u8> {
    let client_id = req["client_id"].as_str().unwrap_or_default();
    let frame_val = &req["frame"];
    let frame: EncryptedFrame = match serde_json::from_value(frame_val.clone()) {
        Ok(f) => f,
        Err(e) => {
            return serde_json::to_vec(&serde_json::json!({
                "status": "error",
                "error": format!("Invalid encrypted frame format: {e}")
            }))
            .unwrap_or_default()
        }
    };

    let settings = read_settings_file(&state.settings_path);
    let client = match settings
        .paired_clients
        .iter()
        .find(|c| c.client_id == client_id)
    {
        Some(c) => c.clone(),
        None => {
            return serde_json::to_vec(&serde_json::json!({
                "status": "error",
                "error": "unpaired_client"
            }))
            .unwrap_or_default()
        }
    };

    let session_key = derive_session_key(&client.shared_secret);
    let decrypted_bytes = match decrypt_frame(&session_key, &frame, client_id, client.last_sequence)
    {
        Ok(p) => p,
        Err(e) => {
            return serde_json::to_vec(&serde_json::json!({
                "status": "error",
                "error": format!("Frame decryption failed: {e}")
            }))
            .unwrap_or_default()
        }
    };

    // Update sequence
    let mut updated_settings = read_settings_file(&state.settings_path);
    if let Some(c) = updated_settings
        .paired_clients
        .iter_mut()
        .find(|c| c.client_id == client_id)
    {
        c.last_sequence = frame.sequence;
        let _ = write_settings_file(&state.settings_path, &updated_settings);
    }

    let inner_req: serde_json::Value = match serde_json::from_slice(&decrypted_bytes) {
        Ok(v) => v,
        Err(e) => {
            return serde_json::to_vec(&serde_json::json!({
                "status": "error",
                "error": format!("Invalid inner JSON payload: {e}")
            }))
            .unwrap_or_default()
        }
    };

    let inner_resp = handle_inner_request(&inner_req, app_handle, state);
    let inner_resp_bytes = serde_json::to_vec(&inner_resp).unwrap_or_default();

    let resp_frame = match encrypt_frame(
        &session_key,
        client_id,
        frame.sequence + 1,
        &inner_resp_bytes,
    ) {
        Ok(f) => f,
        Err(e) => {
            return serde_json::to_vec(&serde_json::json!({
                "status": "error",
                "error": format!("Response encryption failed: {e}")
            }))
            .unwrap_or_default()
        }
    };

    serde_json::to_vec(&serde_json::json!({
        "action": "encrypted_msg",
        "frame": resp_frame
    }))
    .unwrap_or_default()
}

fn handle_inner_request(
    inner: &serde_json::Value,
    app_handle: &tauri::AppHandle,
    state: &Arc<AppState>,
) -> serde_json::Value {
    let req_type = inner["type"].as_str().unwrap_or_default();
    match req_type {
        "query_logins" => {
            let target_url = inner["url"].as_str().unwrap_or_default();
            let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
            let session = match guard.as_mut() {
                Some(s) if !s.is_expired() => {
                    s.touch();
                    s
                }
                _ => return serde_json::json!({ "type": "locked" }),
            };

            let mut matched_logins = Vec::new();
            for item in &session.document.items {
                if item.trashed_at.is_some() {
                    continue;
                }
                if let ItemData::Login(login) = &item.data {
                    let mut matched = false;
                    let mut insecure_http = false;

                    for uri in &login.uris {
                        match match_login_domain(target_url, &uri.uri, uri.match_type) {
                            MatchOutcome::Matched => {
                                matched = true;
                                break;
                            }
                            MatchOutcome::InsecureHttpScheme => {
                                insecure_http = true;
                            }
                            MatchOutcome::Rejected => {}
                        }
                    }

                    if matched {
                        matched_logins.push(serde_json::json!({
                            "id": item.id.to_string(),
                            "title": item.title,
                            "username": login.username,
                            "password": login.password.expose_secret(),
                            "has_totp": login.totp.is_some(),
                            "insecure_http_warning": insecure_http,
                        }));
                    }
                }
            }

            serde_json::json!({
                "type": "logins_result",
                "logins": matched_logins
            })
        }
        "get_totp" => {
            let item_id_str = inner["item_id"].as_str().unwrap_or_default();
            let uuid = match uuid::Uuid::parse_str(item_id_str) {
                Ok(u) => u,
                Err(_) => {
                    return serde_json::json!({
                        "type": "error",
                        "error": "Invalid item UUID"
                    })
                }
            };

            let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
            let session = match guard.as_mut() {
                Some(s) if !s.is_expired() => {
                    s.touch();
                    s
                }
                _ => return serde_json::json!({ "type": "locked" }),
            };

            let item = match session.document.items.iter().find(|i| i.id == uuid) {
                Some(i) => i,
                None => {
                    return serde_json::json!({
                        "type": "error",
                        "error": "Item not found"
                    })
                }
            };

            if let ItemData::Login(login) = &item.data {
                if let Some(totp) = &login.totp {
                    let now = chrono::Utc::now().timestamp() as u64;
                    let code = vault_core::totp::generate_totp(totp, now).unwrap_or_default();
                    let remaining = vault_core::totp::remaining_seconds(totp.period, now);

                    serde_json::json!({
                        "type": "totp_result",
                        "code": code,
                        "remaining_seconds": remaining
                    })
                } else {
                    serde_json::json!({
                        "type": "error",
                        "error": "Item has no TOTP configuration"
                    })
                }
            } else {
                serde_json::json!({
                    "type": "error",
                    "error": "Item is not a login"
                })
            }
        }
        "search_logins" => {
            let query = inner["query"].as_str().unwrap_or_default().to_lowercase();
            let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
            let session = match guard.as_mut() {
                Some(s) if !s.is_expired() => {
                    s.touch();
                    s
                }
                _ => return serde_json::json!({ "type": "locked" }),
            };

            let mut results = Vec::new();
            for item in &session.document.items {
                if item.trashed_at.is_some() {
                    continue;
                }
                if let ItemData::Login(login) = &item.data {
                    let matches_query = query.is_empty()
                        || item.title.to_lowercase().contains(&query)
                        || login.username.to_lowercase().contains(&query)
                        || login
                            .uris
                            .iter()
                            .any(|u| u.uri.to_lowercase().contains(&query));

                    if matches_query {
                        results.push(serde_json::json!({
                            "id": item.id.to_string(),
                            "title": item.title,
                            "username": login.username,
                            "password": login.password.expose_secret(),
                            "has_totp": login.totp.is_some(),
                            "insecure_http_warning": false,
                            "uri": login.uris.first().map(|u| u.uri.as_str()).unwrap_or(""),
                        }));
                        if results.len() >= 50 {
                            break;
                        }
                    }
                }
            }

            serde_json::json!({
                "type": "logins_result",
                "logins": results
            })
        }
        "save_login" => {
            let url = inner["url"].as_str().unwrap_or_default().trim();
            let username = inner["username"].as_str().unwrap_or_default().trim();
            let password = inner["password"].as_str().unwrap_or_default();
            let title_input = inner["title"].as_str().unwrap_or_default().trim();

            if url.is_empty() || password.is_empty() {
                return serde_json::json!({
                    "type": "error",
                    "error": "URL and password are required to save a login"
                });
            }

            let mut guard = state.session.lock().unwrap_or_else(|p| p.into_inner());
            let session = match guard.as_mut() {
                Some(s) if !s.is_expired() => {
                    s.touch();
                    s
                }
                _ => return serde_json::json!({ "type": "locked" }),
            };

            let now = chrono::Utc::now().timestamp();
            let mut updated_existing = false;
            let mut saved_id = String::new();

            for item in &mut session.document.items {
                if item.trashed_at.is_some() {
                    continue;
                }
                if let ItemData::Login(login) = &mut item.data {
                    let domain_matches = login.uris.iter().any(|u| {
                        matches!(
                            match_login_domain(url, &u.uri, u.match_type),
                            MatchOutcome::Matched
                        )
                    });
                    if domain_matches && login.username.eq_ignore_ascii_case(username) {
                        login.password = SecretString::new(password.to_string());
                        item.updated_at = now;
                        session.document.updated_at = now;
                        saved_id = item.id.to_string();
                        updated_existing = true;
                        break;
                    }
                }
            }

            if !updated_existing {
                let derived_title = if !title_input.is_empty() {
                    title_input.to_string()
                } else {
                    vault_core::parse_url_domain(url)
                        .map(|p| p.host)
                        .unwrap_or_else(|| url.to_string())
                };
                let login = LoginData {
                    uris: vec![LoginUri {
                        uri: url.to_string(),
                        match_type: MatchType::BaseDomain,
                    }],
                    username: username.to_string(),
                    password: SecretString::new(password.to_string()),
                    ..Default::default()
                };
                let item = VaultItem::new(&derived_title, ItemData::Login(login));
                saved_id = item.id.to_string();
                session.document.add_item(item);
            }

            if let Err(e) = crate::commands::save_session_document(session) {
                return serde_json::json!({
                    "type": "error",
                    "error": format!("Failed to persist vault: {e}")
                });
            }

            let _ = app_handle.emit("arca://vault-updated", ());

            serde_json::json!({
                "type": "login_saved",
                "id": saved_id,
                "updated": updated_existing
            })
        }
        "lock" => {
            state.lock();
            serde_json::json!({ "type": "locked" })
        }
        _ => serde_json::json!({
            "type": "error",
            "error": format!("Unknown inner request type: {req_type}")
        }),
    }
}

fn read_settings_file(path: &std::path::Path) -> AppSettings {
    if path.exists() {
        if let Ok(content) = fs::read_to_string(path) {
            if let Ok(settings) = serde_json::from_str::<AppSettings>(&content) {
                return settings;
            }
        }
    }
    AppSettings::default()
}

fn write_settings_file(path: &std::path::Path, settings: &AppSettings) -> std::io::Result<()> {
    let json = serde_json::to_string_pretty(settings).map_err(std::io::Error::other)?;
    fs::write(path, json)
}
