//! Browser Native Messaging manifest generation and portable OS registration.

use std::fs;
use std::path::{Path, PathBuf};

/// Host identifier recognized by browser extensions.
pub const HOST_NAME: &str = "com.arca.vault";

/// Default Firefox extension ID for ARCA.
pub const DEFAULT_FIREFOX_EXT_ID: &str = "arca@arca-vault.local";

/// Default Chromium extension ID derived deterministically from `apps/browser-ext/manifest.json` `"key"`.
/// Matches Chrome, Edge, and Brave unpacked or packed installs identically.
pub const DEFAULT_CHROMIUM_EXT_ID: &str = "dpkkjkcmhbpkndeknebilmalkboeicjh";

/// Generates the Native Messaging JSON manifest contents.
#[must_use]
pub fn generate_manifest_json(browser: &str, nmh_binary_path: &Path, extension_id: &str) -> String {
    let binary_str = nmh_binary_path.to_string_lossy().replace('\\', "/");
    let is_firefox = browser.eq_ignore_ascii_case("firefox");

    if is_firefox {
        serde_json::json!({
            "name": HOST_NAME,
            "description": "ARCA Password Manager Native Messaging Host",
            "path": binary_str,
            "type": "stdio",
            "allowed_extensions": [extension_id]
        })
        .to_string()
    } else {
        let origin = if extension_id == "*" {
            "chrome-extension://*/*".to_string()
        } else if extension_id.starts_with("chrome-extension://") {
            extension_id.to_string()
        } else {
            format!("chrome-extension://{extension_id}/")
        };

        serde_json::json!({
            "name": HOST_NAME,
            "description": "ARCA Password Manager Native Messaging Host",
            "path": binary_str,
            "type": "stdio",
            "allowed_origins": [origin]
        })
        .to_string()
    }
}

/// Returns the user-level manifest directory for the specified browser.
pub fn get_manifest_storage_path(browser: &str) -> std::io::Result<PathBuf> {
    #[cfg(windows)]
    {
        let local_app_data = std::env::var("LOCALAPPDATA")
            .or_else(|_| std::env::var("APPDATA"))
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "LOCALAPPDATA not found")
            })?;
        let dir = PathBuf::from(local_app_data)
            .join("arca")
            .join("native-messaging");
        fs::create_dir_all(&dir)?;
        Ok(dir.join(format!("{HOST_NAME}.{browser}.json")))
    }

    #[cfg(target_os = "macos")]
    {
        let home = std::env::var("HOME")
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::NotFound, "HOME not found"))?;
        let base = PathBuf::from(home).join("Library/Application Support");
        let dir = match browser.to_lowercase().as_str() {
            "firefox" => base.join("Mozilla/NativeMessagingHosts"),
            "edge" => base.join("Microsoft Edge/NativeMessagingHosts"),
            _ => base.join("Google/Chrome/NativeMessagingHosts"),
        };
        fs::create_dir_all(&dir)?;
        Ok(dir.join(format!("{HOST_NAME}.json")))
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let home = std::env::var("HOME")
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::NotFound, "HOME not found"))?;
        let base = PathBuf::from(home);
        let dir = match browser.to_lowercase().as_str() {
            "firefox" => base.join(".mozilla/native-messaging-hosts"),
            "edge" => base.join(".config/microsoft-edge/NativeMessagingHosts"),
            "brave" => base.join(".config/BraveSoftware/Brave-Browser/NativeMessagingHosts"),
            _ => base.join(".config/google-chrome/NativeMessagingHosts"),
        };
        fs::create_dir_all(&dir)?;
        Ok(dir.join(format!("{HOST_NAME}.json")))
    }
}

/// Registers the native messaging host manifest for the specified browser at user level.
///
/// On Windows, registers under `HKCU\Software\...` without administrative privileges.
pub fn install_manifest(
    browser: &str,
    nmh_binary_path: &Path,
    custom_extension_id: Option<&str>,
) -> std::io::Result<PathBuf> {
    let is_firefox = browser.eq_ignore_ascii_case("firefox");
    let ext_id = custom_extension_id.unwrap_or(if is_firefox {
        DEFAULT_FIREFOX_EXT_ID
    } else {
        DEFAULT_CHROMIUM_EXT_ID
    });

    let manifest_path = get_manifest_storage_path(browser)?;
    let content = generate_manifest_json(browser, nmh_binary_path, ext_id);
    fs::write(&manifest_path, content)?;

    #[cfg(windows)]
    {
        let reg_key = match browser.to_lowercase().as_str() {
            "firefox" => format!(r"HKCU\Software\Mozilla\NativeMessagingHosts\{HOST_NAME}"),
            "edge" => format!(r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts\{HOST_NAME}"),
            "brave" => format!(
                r"HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\{HOST_NAME}"
            ),
            _ => format!(r"HKCU\Software\Google\Chrome\NativeMessagingHosts\{HOST_NAME}"),
        };

        let status = std::process::Command::new("reg")
            .args([
                "add",
                &reg_key,
                "/ve",
                "/t",
                "REG_SZ",
                "/d",
                &manifest_path.to_string_lossy(),
                "/f",
            ])
            .status()?;

        if !status.success() {
            return Err(std::io::Error::other(format!(
                "Failed to register manifest in Windows Registry: {reg_key}"
            )));
        }
    }

    Ok(manifest_path)
}

/// Unregisters the native messaging host manifest for the specified browser.
pub fn uninstall_manifest(browser: &str) -> std::io::Result<()> {
    if let Ok(manifest_path) = get_manifest_storage_path(browser) {
        let _ = fs::remove_file(manifest_path);
    }

    #[cfg(windows)]
    {
        let reg_key = match browser.to_lowercase().as_str() {
            "firefox" => format!(r"HKCU\Software\Mozilla\NativeMessagingHosts\{HOST_NAME}"),
            "edge" => format!(r"HKCU\Software\Microsoft\Edge\NativeMessagingHosts\{HOST_NAME}"),
            "brave" => format!(
                r"HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\{HOST_NAME}"
            ),
            _ => format!(r"HKCU\Software\Google\Chrome\NativeMessagingHosts\{HOST_NAME}"),
        };

        let _ = std::process::Command::new("reg")
            .args(["delete", &reg_key, "/f"])
            .status();
    }

    Ok(())
}
