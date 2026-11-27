//! Secure clipboard operations with hash-verified auto-clearing.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Copies plaintext into the system clipboard and schedules an auto-clear
/// after `delay_secs` if the clipboard still contains the exact same content.
pub fn copy_and_schedule_clear(
    secret: &str,
    delay_secs: u64,
    op_counter: Arc<AtomicU64>,
) -> Result<(), String> {
    let mut clipboard =
        arboard::Clipboard::new().map_err(|e| format!("Clipboard access error: {e}"))?;
    clipboard
        .set_text(secret)
        .map_err(|e| format!("Failed to set clipboard text: {e}"))?;

    // Hash the secret with BLAKE3 to verify before clearing
    let target_hash = *blake3::hash(secret.as_bytes()).as_bytes();
    let current_op = op_counter.fetch_add(1, Ordering::SeqCst) + 1;

    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(delay_secs));

        // If another copy operation happened after this one, let that one handle it
        if op_counter.load(Ordering::SeqCst) != current_op {
            return;
        }

        if let Ok(mut cb) = arboard::Clipboard::new() {
            if let Ok(current_text) = cb.get_text() {
                let current_hash = *blake3::hash(current_text.as_bytes()).as_bytes();
                if current_hash == target_hash {
                    let _ = cb.clear();
                }
            }
        }
    });

    Ok(())
}
