//! Native Messaging Host relay logic and length-prefixed framing.

pub mod manifest;

use std::io::{Read, Write};

/// Maximum message size allowed by Chromium and Firefox Native Messaging (1 MB).
pub const MAX_NATIVE_MSG_SIZE: usize = 1024 * 1024;

/// Computes the OS-specific local IPC channel identifier (Named Pipe name on Windows, socket path on Unix).
#[must_use]
pub fn get_ipc_channel_name() -> String {
    #[cfg(windows)]
    {
        let user_id = std::env::var("USERPROFILE")
            .or_else(|_| std::env::var("USERNAME"))
            .unwrap_or_else(|_| "default_arca_user".to_string());
        let hash = blake3::hash(user_id.as_bytes()).to_hex();
        format!(r"\\.\pipe\arca-browser-ipc-{}", &hash[..16])
    }
    #[cfg(not(windows))]
    {
        if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
            format!("{runtime_dir}/arca-browser.sock")
        } else {
            let user = std::env::var("USER").unwrap_or_else(|_| "default".to_string());
            let hash = blake3::hash(user.as_bytes()).to_hex();
            format!("/tmp/arca-browser-{}.sock", &hash[..16])
        }
    }
}

/// Reads a 4-byte LE length-prefixed message from a reader.
///
/// Returns `Ok(None)` on clean EOF before any bytes are read.
/// Returns `Err` if length exceeds `MAX_NATIVE_MSG_SIZE` or if payload is truncated.
pub fn read_framed_message<R: Read>(reader: &mut R) -> std::io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }

    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 {
        return Ok(Some(Vec::new()));
    }
    if len > MAX_NATIVE_MSG_SIZE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("message length {len} exceeds limit of {MAX_NATIVE_MSG_SIZE} bytes"),
        ));
    }

    let mut msg_buf = vec![0u8; len];
    reader.read_exact(&mut msg_buf)?;
    Ok(Some(msg_buf))
}

/// Writes a 4-byte LE length-prefixed message to a writer and flushes it.
pub fn write_framed_message<W: Write>(writer: &mut W, data: &[u8]) -> std::io::Result<()> {
    if data.len() > MAX_NATIVE_MSG_SIZE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "message length {} exceeds limit of {MAX_NATIVE_MSG_SIZE} bytes",
                data.len()
            ),
        ));
    }

    let len = (data.len() as u32).to_le_bytes();
    writer.write_all(&len)?;
    writer.write_all(data)?;
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_framing_roundtrip() {
        let original = b"{\"action\":\"status\",\"version\":1}";
        let mut buffer = Vec::new();

        write_framed_message(&mut buffer, original).unwrap();
        assert_eq!(buffer.len(), 4 + original.len());

        let mut cursor = Cursor::new(buffer);
        let decoded = read_framed_message(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn test_clean_eof() {
        let mut empty = Cursor::new(Vec::new());
        let res = read_framed_message(&mut empty).unwrap();
        assert_eq!(res, None);
    }

    #[test]
    fn test_oversized_message_rejected() {
        let mut buffer = Vec::new();
        let too_large = (MAX_NATIVE_MSG_SIZE + 1) as u32;
        buffer.extend_from_slice(&too_large.to_le_bytes());

        let mut cursor = Cursor::new(buffer);
        let res = read_framed_message(&mut cursor);
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn test_truncated_message_fails() {
        let mut buffer = Vec::new();
        let len: u32 = 100;
        buffer.extend_from_slice(&len.to_le_bytes());
        buffer.extend_from_slice(b"short");

        let mut cursor = Cursor::new(buffer);
        let res = read_framed_message(&mut cursor);
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().kind(), std::io::ErrorKind::UnexpectedEof);
    }
}
