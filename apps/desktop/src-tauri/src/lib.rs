//! Core library for the ARCA desktop application.

pub mod biometric;
pub mod clipboard;
pub mod commands;
pub mod ipc_server;
pub mod session_lock;
pub mod state;

#[cfg(test)]
mod tests;

use commands::*;
use state::AppState;
use std::sync::Arc;
use tauri::Manager;

/// Initializes and launches the Tauri desktop application.
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::new())
        .setup(|app| {
            let state = app.state::<AppState>().inner().clone();
            let settings = load_settings_from_disk(&state.settings_path);
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_content_protected(settings.screen_capture_protection);
            }
            let shared_state = Arc::new(state);
            ipc_server::start_ipc_server(app.handle().clone(), Arc::clone(&shared_state));
            session_lock::start_session_lock_monitor(app.handle().clone(), shared_state);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            check_vault_status,
            unlock_vault,
            create_vault,
            lock_vault,
            list_items,
            get_item_detail,
            copy_secret_field,
            get_totp_code,
            delete_item,
            restore_item,
            purge_item,
            toggle_favorite,
            upsert_item,
            generate_password,
            generate_passphrase,
            generate_ssh_key,
            rotate_master_credentials,
            generate_shamir_shards,
            get_settings,
            save_settings,
            biometric_is_available,
            biometric_enroll,
            biometric_unlock,
            attach_file,
            extract_file,
            get_paired_clients,
            revoke_paired_client,
            approve_pairing,
            reject_pairing,
            install_native_manifest,
            uninstall_native_manifest,
            get_ssh_agent_status,
            start_ssh_agent,
            stop_ssh_agent,
            merge_vault,
            import_data,
            import_data_file,
            pull_p2p_sync,
            set_screen_capture_protection,
            benchmark_kdf,
            upgrade_kdf_params,
        ])
        .run(tauri::generate_context!())
        .expect("error while running ARCA desktop application");
}
