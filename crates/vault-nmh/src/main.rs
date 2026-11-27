//! ARCA Native Messaging Host binary.
//!
//! Spawns under Chromium / Firefox, reads 4-byte LE length-prefixed JSON from `stdin`,
//! forwards through local IPC (Windows Named Pipe / Unix Socket) to `arca-desktop`,
//! and writes length-prefixed response back to `stdout`.
//!
//! Holds ZERO cryptographic keys and ZERO secret state.

use std::fs::OpenOptions;
use std::io::{stdin, stdout};
use vault_nmh::{get_ipc_channel_name, read_framed_message, write_framed_message};

fn fallback_locked_response() -> &'static [u8] {
    br#"{"status":"locked","error":"desktop_not_running"}"#
}

fn main() {
    let mut input = stdin().lock();
    let mut output = stdout().lock();
    let pipe_path = get_ipc_channel_name();

    while let Ok(Some(msg)) = read_framed_message(&mut input) {
        // Attempt connection to Desktop IPC
        let response_bytes = match OpenOptions::new().read(true).write(true).open(&pipe_path) {
            Ok(mut stream) => {
                // Forward request
                if write_framed_message(&mut stream, &msg).is_ok() {
                    match read_framed_message(&mut stream) {
                        Ok(Some(resp)) => resp,
                        _ => fallback_locked_response().to_vec(),
                    }
                } else {
                    fallback_locked_response().to_vec()
                }
            }
            Err(_) => fallback_locked_response().to_vec(),
        };

        if write_framed_message(&mut output, &response_bytes).is_err() {
            break;
        }
    }
}
