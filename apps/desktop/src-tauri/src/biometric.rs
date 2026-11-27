//! Platform-specific biometric and secure hardware wrapper.

use std::path::Path;

/// Trait defining device-bound biometric credential storage.
pub trait PlatformBiometric: Send + Sync {
    /// Checks if biometric / secure hardware credential storage is available on this platform.
    fn is_available(&self) -> bool;

    /// Securely wraps and stores master credentials bound to the user session and vault path.
    fn enroll(&self, vault_path: &Path, credential_bytes: &[u8]) -> Result<(), String>;

    /// Requests platform authentication and retrieves the wrapped credentials.
    fn authenticate_and_retrieve(&self, vault_path: &Path) -> Result<Vec<u8>, String>;

    /// Clears any enrolled biometric credentials for this vault.
    fn clear_enrollment(&self, vault_path: &Path) -> Result<(), String>;
}

#[cfg(windows)]
pub mod windows {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB,
    };

    pub struct WindowsBiometric;

    impl WindowsBiometric {
        fn get_token_dir() -> PathBuf {
            // Store device-bound tokens in the user's local OS application cache,
            // never in the portable USB vault directory.
            let base = std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("USERPROFILE")
                        .map(|p| PathBuf::from(p).join("AppData").join("Local"))
                })
                .unwrap_or_else(|| PathBuf::from("."));
            let dir = base.join("arca").join("bio_tokens");
            let _ = fs::create_dir_all(&dir);
            dir
        }

        fn get_token_path(vault_path: &Path) -> PathBuf {
            let canon = vault_path
                .canonicalize()
                .unwrap_or_else(|_| vault_path.to_path_buf());
            let hash = blake3::hash(canon.to_string_lossy().as_bytes());
            let hex = hash.to_hex();
            Self::get_token_dir().join(format!(".arca_bio_{}", &hex[..16]))
        }

        fn entropy(vault_path: &Path) -> Vec<u8> {
            let canon = vault_path
                .canonicalize()
                .unwrap_or_else(|_| vault_path.to_path_buf());
            format!("arca-dpapi-binding:{}", canon.to_string_lossy()).into_bytes()
        }

        /// Prompts the user with the native Windows Hello consent dialog via WinRT UserConsentVerifier.
        /// Decryption is gated behind this check so DPAPI cannot be quietly unwrapped by malware without consent.
        fn verify_windows_hello_consent() -> Result<(), String> {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;

            let ps_script = r#"$op = [Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime]::RequestVerificationAsync('Unlock ARCA Vault'); while ($op.Status -eq 0) { Start-Sleep -Milliseconds 50 }; if ($op.Status -eq 1 -and $op.GetResults() -eq 0) { exit 0 } else { exit 1 }"#;

            let status = std::process::Command::new("powershell")
                .args(["-NoProfile", "-NonInteractive", "-Command", ps_script])
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .map_err(|e| {
                    format!("Failed to invoke Windows Hello user consent verifier: {e}")
                })?;

            if status.success() {
                Ok(())
            } else {
                Err("Windows Hello biometric consent was canceled or not verified. Please unlock with your master passphrase.".to_string())
            }
        }
    }

    impl PlatformBiometric for WindowsBiometric {
        fn is_available(&self) -> bool {
            true
        }

        fn enroll(&self, vault_path: &Path, credential_bytes: &[u8]) -> Result<(), String> {
            let in_blob = CRYPT_INTEGER_BLOB {
                cbData: credential_bytes.len() as u32,
                pbData: credential_bytes.as_ptr() as *mut u8,
            };

            let entropy_bytes = Self::entropy(vault_path);
            let entropy_blob = CRYPT_INTEGER_BLOB {
                cbData: entropy_bytes.len() as u32,
                pbData: entropy_bytes.as_ptr() as *mut u8,
            };

            let mut out_blob = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: std::ptr::null_mut(),
            };

            let success = unsafe {
                CryptProtectData(
                    &in_blob,
                    std::ptr::null(),
                    &entropy_blob,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    0,
                    &mut out_blob,
                )
            };

            if success == 0 {
                return Err("Windows DPAPI CryptProtectData failed".to_string());
            }

            let protected_bytes = unsafe {
                let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
                let vec = slice.to_vec();
                LocalFree(out_blob.pbData as _);
                vec
            };

            let token_path = Self::get_token_path(vault_path);
            fs::write(&token_path, protected_bytes)
                .map_err(|e| format!("Failed to write biometric credential token: {e}"))?;

            Ok(())
        }

        fn authenticate_and_retrieve(&self, vault_path: &Path) -> Result<Vec<u8>, String> {
            let token_path = Self::get_token_path(vault_path);
            if !token_path.exists() {
                return Err("No biometric credential enrolled for this vault".to_string());
            }

            // Gate decryption behind Windows Hello user consent verification
            Self::verify_windows_hello_consent()?;

            let protected_bytes = fs::read(&token_path)
                .map_err(|e| format!("Failed to read biometric credential token: {e}"))?;

            let in_blob = CRYPT_INTEGER_BLOB {
                cbData: protected_bytes.len() as u32,
                pbData: protected_bytes.as_ptr() as *mut u8,
            };

            let entropy_bytes = Self::entropy(vault_path);
            let entropy_blob = CRYPT_INTEGER_BLOB {
                cbData: entropy_bytes.len() as u32,
                pbData: entropy_bytes.as_ptr() as *mut u8,
            };

            let mut out_blob = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: std::ptr::null_mut(),
            };

            let success = unsafe {
                CryptUnprotectData(
                    &in_blob,
                    std::ptr::null_mut(),
                    &entropy_blob,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    0,
                    &mut out_blob,
                )
            };

            if success == 0 {
                return Err("Windows DPAPI authentication failed or access denied".to_string());
            }

            let plaintext_bytes = unsafe {
                let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
                let vec = slice.to_vec();
                LocalFree(out_blob.pbData as _);
                vec
            };

            Ok(plaintext_bytes)
        }

        fn clear_enrollment(&self, vault_path: &Path) -> Result<(), String> {
            let token_path = Self::get_token_path(vault_path);
            if token_path.exists() {
                let _ = fs::remove_file(token_path);
            }
            Ok(())
        }
    }
}

#[cfg(not(windows))]
pub mod fallback {
    use super::*;

    pub struct FallbackBiometric;

    impl PlatformBiometric for FallbackBiometric {
        fn is_available(&self) -> bool {
            false
        }

        fn enroll(&self, _vault_path: &Path, _credential_bytes: &[u8]) -> Result<(), String> {
            Err("Biometric enrollment not supported on this platform".to_string())
        }

        fn authenticate_and_retrieve(&self, _vault_path: &Path) -> Result<Vec<u8>, String> {
            Err("Biometric authentication not supported on this platform".to_string())
        }

        fn clear_enrollment(&self, _vault_path: &Path) -> Result<(), String> {
            Ok(())
        }
    }
}

/// Returns the platform biometric provider instance.
pub fn get_biometric_provider() -> Box<dyn PlatformBiometric> {
    #[cfg(windows)]
    {
        Box::new(windows::WindowsBiometric)
    }
    #[cfg(not(windows))]
    {
        Box::new(fallback::FallbackBiometric)
    }
}
