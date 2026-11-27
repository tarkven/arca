//! Safe clipboard auto-clear engine.

use anyhow::Result;
use arboard::Clipboard;
use std::{env, process::Command, thread, time::Duration};

/// Copies text to OS clipboard and spawns a background self-process to clear it after `delay_secs`.
///
/// The clipboard is cleared only if the clipboard contents still match the copied secret's hash.
pub fn copy_and_schedule_clear(text: &str, delay_secs: u64) -> Result<()> {
    let mut clipboard = Clipboard::new()?;
    clipboard.set_text(text)?;

    let hash = blake3::hash(text.as_bytes());
    let hash_hex = data_encoding::HEXLOWER.encode(hash.as_bytes());

    // Spawn detached self-process
    if let Ok(exe) = env::current_exe() {
        let _ = Command::new(exe)
            .arg("__clear-clipboard")
            .arg("--hash")
            .arg(hash_hex)
            .arg("--delay")
            .arg(delay_secs.to_string())
            .spawn();
    }

    Ok(())
}

/// Daemon worker that sleeps for `delay_secs` and clears the clipboard if its content
/// still matches `expected_hash_hex`.
pub fn run_clear_clipboard(expected_hash_hex: &str, delay_secs: u64) -> Result<()> {
    thread::sleep(Duration::from_secs(delay_secs));

    if let Ok(mut clipboard) = Clipboard::new() {
        if let Ok(current_text) = clipboard.get_text() {
            let current_hash = blake3::hash(current_text.as_bytes());
            let current_hex = data_encoding::HEXLOWER.encode(current_hash.as_bytes());
            if current_hex == expected_hash_hex {
                let _ = clipboard.clear();
            }
        }
    }

    Ok(())
}
