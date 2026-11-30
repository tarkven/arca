//! Core library for the ARCA desktop application.

#[cfg(all(not(debug_assertions), not(feature = "custom-protocol")))]
compile_error!(
    "Release builds of arca-desktop must enable `--features custom-protocol` so frontend assets are embedded instead of loading devUrl."
);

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
use tauri::{
    menu::{MenuBuilder, MenuItemBuilder},
    tray::TrayIconBuilder,
    Emitter, Manager, WindowEvent,
};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, ShortcutState};

fn toggle_quick_search_window(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("quick-search") {
        if win.is_visible().unwrap_or(false) {
            let _ = win.hide();
        } else {
            let _ = win.center();
            let _ = win.show();
            let _ = win.set_focus();
            let _ = win.emit("arca://quick-search-opened", ());
        }
    }
}

/// Initializes and launches the Tauri desktop application.
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, _shortcut, event| {
                    if event.state() == ShortcutState::Pressed {
                        toggle_quick_search_window(app);
                    }
                })
                .build(),
        )
        .manage(AppState::new())
        .setup(|app| {
            let state = app.state::<AppState>().inner().clone();
            let settings = load_settings_from_disk(&state.settings_path);

            for label in ["main", "quick-search"] {
                if let Some(window) = app.get_webview_window(label) {
                    let _ = window.set_content_protected(settings.screen_capture_protection);
                }
            }

            // Register global Quick Search shortcut gracefully (do not crash if another app owns it)
            let _ = app
                .global_shortcut()
                .register(settings.quick_search_shortcut.as_str());

            // Build System Tray
            let open_item = MenuItemBuilder::with_id("open", "Open ARCA").build(app)?;
            let quick_item = MenuItemBuilder::with_id(
                "quick_search",
                format!("Quick Search ({})", settings.quick_search_shortcut),
            )
            .build(app)?;
            let lock_item = MenuItemBuilder::with_id("lock", "Lock Now").build(app)?;
            let quit_item = MenuItemBuilder::with_id("quit", "Quit ARCA").build(app)?;

            let tray_menu = MenuBuilder::new(app)
                .items(&[&open_item, &quick_item, &lock_item, &quit_item])
                .build()?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&tray_menu)
                .tooltip("ARCA Vault")
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "open" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.unminimize();
                            let _ = win.set_focus();
                        }
                    }
                    "quick_search" => {
                        toggle_quick_search_window(app);
                    }
                    "lock" => {
                        let st = app.state::<AppState>();
                        st.lock();
                        let _ = app.emit("arca://vault-locked", ());
                    }
                    "quit" => {
                        let st = app.state::<AppState>();
                        st.lock();
                        let _ = app.emit("arca://vault-locked", ());
                        app.exit(0);
                    }
                    _ => {}
                });

            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            let _ = tray_builder.build(app)?;

            let shared_state = Arc::new(state);
            ipc_server::start_ipc_server(app.handle().clone(), Arc::clone(&shared_state));
            session_lock::start_idle_watchdog(app.handle().clone(), Arc::clone(&shared_state));
            session_lock::start_session_lock_monitor(app.handle().clone(), shared_state);
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    let st = window.app_handle().state::<AppState>();
                    let settings = load_settings_from_disk(&st.settings_path);
                    if settings.minimize_to_tray {
                        api.prevent_close();
                        let _ = window.hide();
                    } else {
                        st.lock();
                    }
                }
            }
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
            empty_trash,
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
            biometric_has_enrollment,
            biometric_clear,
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
            merge_vault,
            import_data,
            import_data_file,
            pull_p2p_sync,
            set_screen_capture_protection,
            benchmark_kdf,
            upgrade_kdf_params,
            check_password_strength,
            get_browser_integration_info,
            hide_quick_search,
            focus_main_window,
            update_quick_search_shortcut,
            audit_vault,
            generate_recovery_sheet_data,
            export_recovery_sheet_html,
            render_recovery_sheet_html_cmd,
            recover_vault_with_shards,
            verify_vault_integrity,
            manage_windows_shortcut,
        ])
        .run(tauri::generate_context!())
        .expect("error while running ARCA desktop application");
}
