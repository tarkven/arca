//! Zero-window crash-safe atomic persistence engine for ARCA.
//!
//! Implements out-of-place write, disk cache flush (`sync_all`), read-back verification,
//! non-destructive live backup rotation (`.bak`), and platform atomic replacement (`MoveFileExW` / `rename`).

use crate::error::FormatError;
use rand_core::{OsRng, RngCore};
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};

/// Writes data to `target_path` with full crash consistency and rolling backup.
///
/// # Procedure
/// 1. Writes out-of-place to `<vault>.tmp.<pid>.<rand>` in the target directory.
/// 2. Flushes file buffers to physical storage with `sync_all()`.
/// 3. Re-reads and verifies length and header integrity of the temporary file.
/// 4. Copies the existing live file to `<vault>.bak` (with `sync_all()`), keeping the live file intact.
/// 5. Atomically replaces the live file using platform atomic operations.
///
/// # Errors
/// Returns `FormatError` on I/O error, readback corruption, or rename failure.
pub fn atomic_write_vault(target_path: &Path, data: &[u8]) -> Result<(), FormatError> {
    let parent_dir = target_path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent_dir)?;

    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.vlt");

    let rand_suffix: u64 = OsRng.next_u64();
    let temp_name = format!("{file_name}.tmp.{}.{rand_suffix:016x}", std::process::id());
    let temp_path: PathBuf = parent_dir.join(temp_name);

    // Step 1: Write to temporary file
    {
        let mut temp_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;

        temp_file.write_all(data)?;

        // Step 2: Flush buffers to storage
        temp_file.sync_all()?;
    }

    // Step 3: Read back and verify temporary file
    {
        let readback = fs::read(&temp_path)?;
        if readback.len() != data.len() {
            let _ = fs::remove_file(&temp_path);
            return Err(FormatError::CorruptedContainer(
                "Read-back size mismatch during atomic write verification".to_string(),
            ));
        }
        if readback != data {
            let _ = fs::remove_file(&temp_path);
            return Err(FormatError::CorruptedContainer(
                "Read-back byte corruption detected during verification".to_string(),
            ));
        }
    }

    // Step 4: Non-destructive live backup rotation
    if target_path.exists() {
        let backup_name = format!("{file_name}.bak");
        let backup_path = parent_dir.join(backup_name);

        fs::copy(target_path, &backup_path)?;
        if let Ok(bak_file) = File::open(&backup_path) {
            let _ = bak_file.sync_all();
        }
    }

    // Step 5: Platform atomic replacement
    platform_atomic_rename(&temp_path, target_path)?;

    Ok(())
}

#[cfg(windows)]
fn platform_atomic_rename(from: &Path, to: &Path) -> Result<(), FormatError> {
    use std::os::windows::ffi::OsStrExt;

    let from_wide: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
    let to_wide: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();

    let flags = windows_sys::Win32::Storage::FileSystem::MOVEFILE_REPLACE_EXISTING
        | windows_sys::Win32::Storage::FileSystem::MOVEFILE_WRITE_THROUGH;

    let mut success = false;
    let mut last_err = 0;

    // Retry loop with exponential backoff for transient file locks (antivirus, indexer)
    for attempt in 0..5 {
        // SAFETY: `from_wide` and `to_wide` are null-terminated UTF-16 buffers that outlive the call.
        let res = unsafe {
            windows_sys::Win32::Storage::FileSystem::MoveFileExW(
                from_wide.as_ptr(),
                to_wide.as_ptr(),
                flags,
            )
        };
        if res != 0 {
            success = true;
            break;
        }
        // SAFETY: `GetLastError` reads the calling thread's last-error code with no pointer args.
        last_err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        std::thread::sleep(std::time::Duration::from_millis(10 * (1 << attempt)));
    }

    if !success {
        let _ = fs::remove_file(from);
        return Err(FormatError::AtomicWriteFailed(format!(
            "MoveFileExW failed after 5 attempts (Windows error code: {last_err})"
        )));
    }

    Ok(())
}

#[cfg(unix)]
fn platform_atomic_rename(from: &Path, to: &Path) -> Result<(), FormatError> {
    fs::rename(from, to).map_err(|e| {
        let _ = fs::remove_file(from);
        FormatError::AtomicWriteFailed(e.to_string())
    })?;

    if let Some(parent) = to.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }

    Ok(())
}

#[cfg(not(any(windows, unix)))]
fn platform_atomic_rename(from: &Path, to: &Path) -> Result<(), FormatError> {
    fs::rename(from, to).map_err(|e| {
        let _ = fs::remove_file(from);
        FormatError::AtomicWriteFailed(e.to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_atomic_write_creates_file_and_backup() {
        let dir = tempdir().unwrap();
        let vault_file = dir.path().join("test_vault.vlt");
        let initial_data = b"Initial vault bytes";

        // Initial creation
        atomic_write_vault(&vault_file, initial_data).unwrap();
        assert_eq!(fs::read(&vault_file).unwrap(), initial_data);

        // Subsequent update
        let updated_data = b"Updated vault bytes with more secrets";
        atomic_write_vault(&vault_file, updated_data).unwrap();

        // Target has updated bytes
        assert_eq!(fs::read(&vault_file).unwrap(), updated_data);

        // Backup has initial bytes
        let backup_file = dir.path().join("test_vault.vlt.bak");
        assert!(backup_file.exists());
        assert_eq!(fs::read(&backup_file).unwrap(), initial_data);
    }
}
