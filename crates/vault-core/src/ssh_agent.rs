//! In-memory, RAM-only OpenSSH Agent protocol handler.
//!
//! Implements the OpenSSH agent protocol specification (RFC draft) for Ed25519 signing.
//! Exposes unlocked SSH keys from `DevSecret` items marked with `ssh_agent_enabled == true`.
//! When the vault locks or the agent is closed, all private keys are zeroized immediately
//! and all subsequent sign requests are rejected with `SSH_AGENT_FAILURE`.

use crate::{
    error::CoreError,
    model::{dev::DevSecretData, document::VaultDocument, item::ItemData},
};
use ed25519_dalek::{ed25519::signature::Signer, SigningKey, VerifyingKey};
use std::io::{Read, Write};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// SSH agent protocol message type: Failure.
pub const SSH_AGENT_FAILURE: u8 = 5;
/// SSH agent protocol message type: Success.
pub const SSH_AGENT_SUCCESS: u8 = 6;
/// SSH agent protocol message type: Request identities.
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
/// SSH agent protocol message type: Identities answer.
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
/// SSH agent protocol message type: Sign request.
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
/// SSH agent protocol message type: Sign response.
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

/// In-memory representation of an active SSH key in the agent.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SshAgentKey {
    /// 32-byte secret seed for Ed25519.
    seed: [u8; 32],
    /// Public OpenSSH wire blob (`string "ssh-ed25519" || string key`).
    #[zeroize(skip)]
    pub pub_wire: Vec<u8>,
    /// Comment or label associated with the key.
    #[zeroize(skip)]
    pub comment: String,
}

impl SshAgentKey {
    /// Creates a key entry from a 32-byte seed.
    #[must_use]
    pub fn from_seed(seed: [u8; 32], comment: String) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();

        let key_type = b"ssh-ed25519";
        let mut pub_wire = Vec::new();
        pub_wire.extend_from_slice(&(key_type.len() as u32).to_be_bytes());
        pub_wire.extend_from_slice(key_type);
        pub_wire.extend_from_slice(&(verifying_key.as_bytes().len() as u32).to_be_bytes());
        pub_wire.extend_from_slice(verifying_key.as_bytes());

        Self {
            seed,
            pub_wire,
            comment,
        }
    }

    /// Signs data using the underlying Ed25519 signing key.
    #[must_use]
    pub fn sign(&self, data: &[u8]) -> [u8; 64] {
        let signing_key = SigningKey::from_bytes(&self.seed);
        signing_key.sign(data).to_bytes()
    }

    /// Returns the public verifying key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        let signing_key = SigningKey::from_bytes(&self.seed);
        signing_key.verifying_key()
    }
}

/// In-memory OpenSSH agent session.
#[derive(Default)]
pub struct InMemorySshAgent {
    unlocked: bool,
    keys: Vec<SshAgentKey>,
}

impl InMemorySshAgent {
    /// Creates a new locked SSH agent.
    #[must_use]
    pub fn new() -> Self {
        Self {
            unlocked: false,
            keys: Vec::new(),
        }
    }

    /// Unlocks the agent and loads enabled SSH keys from the active document.
    pub fn load_from_document(&mut self, doc: &VaultDocument) {
        self.lock(); // zeroize any prior state

        let mut loaded_keys = Vec::new();

        for item in doc.active_items() {
            if let ItemData::DevSecret(DevSecretData { ssh_keys, .. }) = &item.data {
                for key_cred in ssh_keys {
                    if key_cred.ssh_agent_enabled
                        && key_cred.key_type.eq_ignore_ascii_case("ed25519")
                    {
                        // Decode private key base64 seed
                        let priv_raw = key_cred.private_key.expose_secret().trim();
                        if let Ok(bytes) = data_encoding::BASE64.decode(priv_raw.as_bytes()) {
                            if bytes.len() == 32 {
                                let mut seed = [0u8; 32];
                                seed.copy_from_slice(&bytes);
                                let comment = format!("{} ({})", item.title, key_cred.fingerprint);
                                loaded_keys.push(SshAgentKey::from_seed(seed, comment));
                            }
                        }
                    }
                }
            }
        }

        self.keys = loaded_keys;
        self.unlocked = true;
    }

    /// Immediately zeroizes all key material and marks the agent as locked.
    pub fn lock(&mut self) {
        self.keys.clear(); // ZeroizeOnDrop wipes seeds
        self.unlocked = false;
    }

    /// Returns whether the agent is currently unlocked and holding keys.
    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        self.unlocked
    }

    /// Number of active keys loaded in the agent.
    #[must_use]
    pub fn key_count(&self) -> usize {
        if self.unlocked {
            self.keys.len()
        } else {
            0
        }
    }

    /// Processes an OpenSSH agent request frame and returns the framed response.
    ///
    /// # Errors
    /// Returns `CoreError::Agent` if the frame is truncated.
    pub fn handle_message(&self, raw_frame: &[u8]) -> Result<Vec<u8>, CoreError> {
        if raw_frame.is_empty() {
            return Ok(Self::format_response(SSH_AGENT_FAILURE, &[]));
        }

        let msg_type = raw_frame[0];
        let payload = &raw_frame[1..];

        match msg_type {
            SSH_AGENTC_REQUEST_IDENTITIES => {
                if !self.unlocked {
                    // Agent locked: return 0 identities
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&0u32.to_be_bytes());
                    return Ok(Self::format_response(SSH_AGENT_IDENTITIES_ANSWER, &resp));
                }

                let mut resp = Vec::new();
                let count = self.keys.len() as u32;
                resp.extend_from_slice(&count.to_be_bytes());

                for key in &self.keys {
                    // key_blob: [len: u32] [blob]
                    let blob_len = key.pub_wire.len() as u32;
                    resp.extend_from_slice(&blob_len.to_be_bytes());
                    resp.extend_from_slice(&key.pub_wire);

                    // comment: [len: u32] [comment]
                    let comment_bytes = key.comment.as_bytes();
                    let comment_len = comment_bytes.len() as u32;
                    resp.extend_from_slice(&comment_len.to_be_bytes());
                    resp.extend_from_slice(comment_bytes);
                }

                Ok(Self::format_response(SSH_AGENT_IDENTITIES_ANSWER, &resp))
            }

            SSH_AGENTC_SIGN_REQUEST => {
                if !self.unlocked {
                    return Ok(Self::format_response(SSH_AGENT_FAILURE, &[]));
                }

                // Parse sign request:
                // [blob_len: u32] [blob] [data_len: u32] [data] [flags: u32]
                if payload.len() < 4 {
                    return Ok(Self::format_response(SSH_AGENT_FAILURE, &[]));
                }
                let blob_len =
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
                let offset = 4;
                if payload.len() < offset + blob_len + 4 {
                    return Ok(Self::format_response(SSH_AGENT_FAILURE, &[]));
                }
                let blob = &payload[offset..offset + blob_len];
                let offset2 = offset + blob_len;

                let data_len = u32::from_be_bytes([
                    payload[offset2],
                    payload[offset2 + 1],
                    payload[offset2 + 2],
                    payload[offset2 + 3],
                ]) as usize;
                let offset3 = offset2 + 4;
                if payload.len() < offset3 + data_len {
                    return Ok(Self::format_response(SSH_AGENT_FAILURE, &[]));
                }
                let data = &payload[offset3..offset3 + data_len];

                // Find matching key
                let key = self.keys.iter().find(|k| k.pub_wire.as_slice() == blob);
                let Some(matching_key) = key else {
                    return Ok(Self::format_response(SSH_AGENT_FAILURE, &[]));
                };

                let sig_bytes = matching_key.sign(data);

                // Construct OpenSSH signature blob:
                // string "ssh-ed25519" (4B + 11B) || string sig (4B + 64B)
                let sig_type = b"ssh-ed25519";
                let mut sig_blob = Vec::new();
                sig_blob.extend_from_slice(&(sig_type.len() as u32).to_be_bytes());
                sig_blob.extend_from_slice(sig_type);
                sig_blob.extend_from_slice(&(sig_bytes.len() as u32).to_be_bytes());
                sig_blob.extend_from_slice(&sig_bytes);

                // Response payload is string sig_blob
                let mut resp = Vec::new();
                resp.extend_from_slice(&(sig_blob.len() as u32).to_be_bytes());
                resp.extend_from_slice(&sig_blob);

                Ok(Self::format_response(SSH_AGENT_SIGN_RESPONSE, &resp))
            }

            _ => {
                // Unknown or unsupported message type
                Ok(Self::format_response(SSH_AGENT_FAILURE, &[]))
            }
        }
    }

    /// Formats an OpenSSH agent wire packet: `[length: u32 BE] [type: u8] [payload]`.
    fn format_response(msg_type: u8, payload: &[u8]) -> Vec<u8> {
        let len = (1 + payload.len()) as u32;
        let mut out = Vec::with_capacity(4 + 1 + payload.len());
        out.extend_from_slice(&len.to_be_bytes());
        out.push(msg_type);
        out.extend_from_slice(payload);
        out
    }

    /// Processes framed OpenSSH stream traffic from a bidirectional stream and writes responses.
    ///
    /// # Errors
    /// Returns `std::io::Error` on connection or transport failure.
    pub fn process_stream<S: Read + Write>(&self, mut stream: S) -> std::io::Result<()> {
        let mut len_buf = [0u8; 4];
        while stream.read_exact(&mut len_buf).is_ok() {
            let len = u32::from_be_bytes(len_buf) as usize;
            if len > 256 * 1024 {
                // Reject abnormally large frames (> 256 KiB)
                let failure = Self::format_response(SSH_AGENT_FAILURE, &[]);
                stream.write_all(&failure)?;
                stream.flush()?;
                break;
            }

            let mut frame = vec![0u8; len];
            stream.read_exact(&mut frame)?;

            let resp = self
                .handle_message(&frame)
                .unwrap_or_else(|_| Self::format_response(SSH_AGENT_FAILURE, &[]));

            stream.write_all(&resp)?;
            stream.flush()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generator::generate_ed25519_ssh_key;
    use crate::model::dev::SshKeyCredential;
    use crate::model::item::VaultItem;
    use ed25519_dalek::ed25519::signature::Verifier;

    #[test]
    fn test_ssh_agent_request_identities_locked_vs_unlocked() {
        let mut agent = InMemorySshAgent::new();
        assert!(!agent.is_unlocked());

        // When locked, requesting identities returns count = 0
        let req = [SSH_AGENTC_REQUEST_IDENTITIES];
        let resp = agent.handle_message(&req).unwrap();
        assert_eq!(resp[4], SSH_AGENT_IDENTITIES_ANSWER);
        let count = u32::from_be_bytes([resp[5], resp[6], resp[7], resp[8]]);
        assert_eq!(count, 0);

        // Create doc with DevSecret containing enabled SSH key
        let mut doc = VaultDocument::new();
        let keypair = generate_ed25519_ssh_key("user@arca.dev");
        let mut dev = DevSecretData::default();
        dev.ssh_keys.push(SshKeyCredential {
            key_type: "ed25519".to_string(),
            private_key: keypair.private_key,
            public_key: keypair.public_key,
            passphrase: None,
            fingerprint: keypair.fingerprint.clone(),
            ssh_agent_enabled: true,
        });
        doc.add_item(VaultItem::new("Dev Keys", ItemData::DevSecret(dev)));

        // Unlock agent
        agent.load_from_document(&doc);
        assert!(agent.is_unlocked());
        assert_eq!(agent.key_count(), 1);

        // Now requesting identities returns 1 identity
        let resp_unlocked = agent.handle_message(&req).unwrap();
        assert_eq!(resp_unlocked[4], SSH_AGENT_IDENTITIES_ANSWER);
        let count_unlocked = u32::from_be_bytes([
            resp_unlocked[5],
            resp_unlocked[6],
            resp_unlocked[7],
            resp_unlocked[8],
        ]);
        assert_eq!(count_unlocked, 1);
    }

    #[test]
    fn test_ssh_agent_signing_and_verification() {
        let mut doc = VaultDocument::new();
        let keypair = generate_ed25519_ssh_key("signer@arca.dev");
        let mut dev = DevSecretData::default();
        dev.ssh_keys.push(SshKeyCredential {
            key_type: "ed25519".to_string(),
            private_key: keypair.private_key,
            public_key: keypair.public_key,
            passphrase: None,
            fingerprint: keypair.fingerprint.clone(),
            ssh_agent_enabled: true,
        });
        doc.add_item(VaultItem::new("Signer Item", ItemData::DevSecret(dev)));

        let mut agent = InMemorySshAgent::new();
        agent.load_from_document(&doc);

        let key = &agent.keys[0];
        let pub_wire = &key.pub_wire;
        let verifying_key = key.verifying_key();

        // Build SSH_AGENTC_SIGN_REQUEST packet:
        // [type: 13] [blob_len: u32] [blob] [data_len: u32] [data] [flags: 0u32]
        let message_to_sign = b"git-commit-hash-abcdef123456";

        let mut req = Vec::new();
        req.push(SSH_AGENTC_SIGN_REQUEST);
        req.extend_from_slice(&(pub_wire.len() as u32).to_be_bytes());
        req.extend_from_slice(pub_wire);
        req.extend_from_slice(&(message_to_sign.len() as u32).to_be_bytes());
        req.extend_from_slice(message_to_sign);
        req.extend_from_slice(&0u32.to_be_bytes()); // flags

        let resp = agent.handle_message(&req).unwrap();
        assert_eq!(resp[4], SSH_AGENT_SIGN_RESPONSE);

        // Parse signature from response:
        // resp has [len: 4B] [type: 14] [sig_blob_len: 4B] [sig_blob...]
        // sig_blob has [type_len: 4B] ["ssh-ed25519"] [sig_len: 4B] [64B sig]
        let sig_blob_offset = 9;
        let type_len = u32::from_be_bytes([
            resp[sig_blob_offset],
            resp[sig_blob_offset + 1],
            resp[sig_blob_offset + 2],
            resp[sig_blob_offset + 3],
        ]) as usize;
        let sig_len_offset = sig_blob_offset + 4 + type_len;
        let sig_len = u32::from_be_bytes([
            resp[sig_len_offset],
            resp[sig_len_offset + 1],
            resp[sig_len_offset + 2],
            resp[sig_len_offset + 3],
        ]) as usize;
        assert_eq!(sig_len, 64);
        let sig_offset = sig_len_offset + 4;
        let signature_bytes = &resp[sig_offset..sig_offset + 64];

        let signature = ed25519_dalek::Signature::from_slice(signature_bytes).unwrap();
        // Cryptographically verify with verifying key
        verifying_key.verify(message_to_sign, &signature).unwrap();

        // Unknown key blob fails
        let mut bad_req = req.clone();
        bad_req[5] ^= 0xFF; // tamper pubkey blob
        let bad_resp = agent.handle_message(&bad_req).unwrap();
        assert_eq!(bad_resp[4], SSH_AGENT_FAILURE);

        // Lock agent: signing now fails
        agent.lock();
        assert!(!agent.is_unlocked());
        let locked_resp = agent.handle_message(&req).unwrap();
        assert_eq!(locked_resp[4], SSH_AGENT_FAILURE);
    }

    #[test]
    fn test_live_ssh_agent_pipe_socket_full_lifecycle() {
        use std::io::{Read, Write};
        use std::sync::{Arc, Mutex};

        // 1. Prepare VaultDocument with enabled Ed25519 SSH key
        let mut doc = VaultDocument::new();
        let keypair = generate_ed25519_ssh_key("live-pipe-tester@arca.dev");

        let mut dev = DevSecretData::default();
        dev.ssh_keys.push(SshKeyCredential {
            key_type: "ed25519".to_string(),
            private_key: keypair.private_key,
            public_key: keypair.public_key,
            passphrase: None,
            fingerprint: keypair.fingerprint.clone(),
            ssh_agent_enabled: true,
        });
        doc.add_item(VaultItem::new("SSH Key", ItemData::DevSecret(dev)));

        let agent = Arc::new(Mutex::new(InMemorySshAgent::new()));
        let (pub_wire_expected, verifying_key_expected) = {
            let mut g = agent.lock().unwrap();
            g.load_from_document(&doc);
            assert!(g.is_unlocked());
            assert_eq!(g.key_count(), 1);
            (g.keys[0].pub_wire.clone(), g.keys[0].verifying_key())
        };

        // 2. Setup platform transport (Windows Named Pipe / Unix Socket)
        #[cfg(windows)]
        let pipe_name = format!(r"\\.\pipe\arca-test-pipe-{}", uuid::Uuid::new_v4());
        #[cfg(not(windows))]
        let temp_dir = tempfile::tempdir().unwrap();
        #[cfg(not(windows))]
        let sock_path = temp_dir.path().join("test-ssh.sock");

        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();

        let server_agent = Arc::clone(&agent);
        #[cfg(windows)]
        let server_pipe_name = pipe_name.clone();
        #[cfg(not(windows))]
        let server_sock_path = sock_path.clone();

        let server_handle = std::thread::spawn(move || {
            #[cfg(windows)]
            {
                use std::os::windows::ffi::OsStrExt;
                use std::os::windows::io::{FromRawHandle, IntoRawHandle};
                use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
                use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
                use windows_sys::Win32::System::Pipes::{
                    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
                    PIPE_TYPE_BYTE, PIPE_WAIT,
                };

                let wide_name: Vec<u16> = std::ffi::OsStr::new(&server_pipe_name)
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();

                loop {
                    let handle = unsafe {
                        CreateNamedPipeW(
                            wide_name.as_ptr(),
                            PIPE_ACCESS_DUPLEX,
                            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                            2,
                            65536,
                            65536,
                            0,
                            std::ptr::null_mut(),
                        )
                    };
                    if handle == INVALID_HANDLE_VALUE {
                        break;
                    }
                    let _ = ready_tx.send(());

                    let connected = unsafe { ConnectNamedPipe(handle, std::ptr::null_mut()) };
                    if stop_rx.try_recv().is_ok() {
                        unsafe {
                            CloseHandle(handle);
                        }
                        break;
                    }

                    if connected != 0
                        || unsafe { windows_sys::Win32::Foundation::GetLastError() } == 535
                    {
                        let mut file = unsafe { std::fs::File::from_raw_handle(handle as _) };
                        {
                            let agent_ref = server_agent.lock().unwrap();
                            let _ = agent_ref.process_stream(&mut file);
                        }
                        let raw = file.into_raw_handle();
                        unsafe {
                            DisconnectNamedPipe(raw as _);
                            CloseHandle(raw as _);
                        }
                    } else {
                        unsafe {
                            CloseHandle(handle);
                        }
                    }

                    if stop_rx.try_recv().is_ok() {
                        break;
                    }
                }
            }

            #[cfg(not(windows))]
            {
                use std::os::unix::net::UnixListener;
                let listener = UnixListener::bind(&server_sock_path).unwrap();
                let _ = ready_tx.send(());
                for stream in listener.incoming() {
                    if stop_rx.try_recv().is_ok() {
                        break;
                    }
                    if let Ok(mut s) = stream {
                        let agent_ref = server_agent.lock().unwrap();
                        let _ = agent_ref.process_stream(&mut s);
                    }
                    if stop_rx.try_recv().is_ok() {
                        break;
                    }
                }
            }
        });

        ready_rx.recv().unwrap();

        // 3. Connect client stream session 1 (Unlocked)
        #[cfg(windows)]
        let mut client_stream = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&pipe_name)
            .unwrap();

        #[cfg(not(windows))]
        let mut client_stream = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();

        // 4. Send SSH_AGENTC_REQUEST_IDENTITIES over the live stream
        let mut req_identities = Vec::new();
        req_identities.extend_from_slice(&1u32.to_be_bytes());
        req_identities.push(SSH_AGENTC_REQUEST_IDENTITIES);
        client_stream.write_all(&req_identities).unwrap();
        client_stream.flush().unwrap();

        // Read response header: length u32
        let mut len_buf = [0u8; 4];
        client_stream.read_exact(&mut len_buf).unwrap();
        let resp_len = u32::from_be_bytes(len_buf) as usize;
        let mut resp = vec![0u8; resp_len];
        client_stream.read_exact(&mut resp).unwrap();

        assert_eq!(resp[0], SSH_AGENT_IDENTITIES_ANSWER);
        let key_count = u32::from_be_bytes([resp[1], resp[2], resp[3], resp[4]]);
        assert_eq!(key_count, 1);

        // Parse key blob and comment
        let blob_len = u32::from_be_bytes([resp[5], resp[6], resp[7], resp[8]]) as usize;
        let blob = &resp[9..9 + blob_len];
        assert_eq!(blob, pub_wire_expected.as_slice());

        let comment_len_offset = 9 + blob_len;
        let comment_len = u32::from_be_bytes([
            resp[comment_len_offset],
            resp[comment_len_offset + 1],
            resp[comment_len_offset + 2],
            resp[comment_len_offset + 3],
        ]) as usize;
        let comment_offset = comment_len_offset + 4;
        let comment =
            std::str::from_utf8(&resp[comment_offset..comment_offset + comment_len]).unwrap();
        let expected_comment = format!("SSH Key ({})", keypair.fingerprint);
        assert_eq!(comment, expected_comment);

        // 5. Send SSH_AGENTC_SIGN_REQUEST over the live stream
        let challenge = b"live-pipe-openssh-challenge-987654";
        let mut sign_req = Vec::new();
        sign_req.push(SSH_AGENTC_SIGN_REQUEST);
        sign_req.extend_from_slice(&(pub_wire_expected.len() as u32).to_be_bytes());
        sign_req.extend_from_slice(&pub_wire_expected);
        sign_req.extend_from_slice(&(challenge.len() as u32).to_be_bytes());
        sign_req.extend_from_slice(challenge);
        sign_req.extend_from_slice(&0u32.to_be_bytes()); // flags: 0

        let mut framed_sign_req = Vec::new();
        framed_sign_req.extend_from_slice(&(sign_req.len() as u32).to_be_bytes());
        framed_sign_req.extend_from_slice(&sign_req);
        client_stream.write_all(&framed_sign_req).unwrap();
        client_stream.flush().unwrap();

        // Read sign response
        client_stream.read_exact(&mut len_buf).unwrap();
        let sign_resp_len = u32::from_be_bytes(len_buf) as usize;
        let mut sign_resp = vec![0u8; sign_resp_len];
        client_stream.read_exact(&mut sign_resp).unwrap();

        assert_eq!(sign_resp[0], SSH_AGENT_SIGN_RESPONSE);
        let sig_blob_offset = 5;
        let type_len = u32::from_be_bytes([
            sign_resp[sig_blob_offset],
            sign_resp[sig_blob_offset + 1],
            sign_resp[sig_blob_offset + 2],
            sign_resp[sig_blob_offset + 3],
        ]) as usize;
        let sig_len_offset = sig_blob_offset + 4 + type_len;
        let sig_len = u32::from_be_bytes([
            sign_resp[sig_len_offset],
            sign_resp[sig_len_offset + 1],
            sign_resp[sig_len_offset + 2],
            sign_resp[sig_len_offset + 3],
        ]) as usize;
        assert_eq!(sig_len, 64);

        let sig_offset = sig_len_offset + 4;
        let signature_bytes = &sign_resp[sig_offset..sig_offset + 64];
        let signature = ed25519_dalek::Signature::from_slice(signature_bytes).unwrap();

        // Cryptographically verify signature using Dalek VerifyingKey!
        verifying_key_expected
            .verify(challenge, &signature)
            .expect("Cryptographic Ed25519 signature over live pipe stream verified");

        // Close session 1
        drop(client_stream);

        // 6. Test lock behavior: locking the agent drops all keys and zeroes RAM
        {
            let mut g = agent.lock().unwrap();
            g.lock();
            assert!(!g.is_unlocked());
            assert_eq!(g.key_count(), 0);
        }

        // Wait for server to recreate pipe instance
        let _ = ready_rx.recv();

        // Connect client session 2 (Locked)
        #[cfg(windows)]
        let mut locked_client_stream = {
            let start = std::time::Instant::now();
            loop {
                match std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&pipe_name)
                {
                    Ok(f) => break f,
                    Err(_e) if start.elapsed() < std::time::Duration::from_secs(2) => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(e) => panic!("Failed to open locked named pipe: {e}"),
                }
            }
        };

        #[cfg(not(windows))]
        let mut locked_client_stream = std::os::unix::net::UnixStream::connect(&sock_path).unwrap();

        // Send identities request over the pipe - must return 0 keys!
        locked_client_stream.write_all(&req_identities).unwrap();
        locked_client_stream.flush().unwrap();

        locked_client_stream.read_exact(&mut len_buf).unwrap();
        let locked_len = u32::from_be_bytes(len_buf) as usize;
        let mut locked_resp = vec![0u8; locked_len];
        locked_client_stream.read_exact(&mut locked_resp).unwrap();

        assert_eq!(locked_resp[0], SSH_AGENT_IDENTITIES_ANSWER);
        let locked_key_count = u32::from_be_bytes([
            locked_resp[1],
            locked_resp[2],
            locked_resp[3],
            locked_resp[4],
        ]);
        assert_eq!(locked_key_count, 0, "Locked agent must report 0 identities");

        // Also test sign request when locked - must return SSH_AGENT_FAILURE (5)
        locked_client_stream.write_all(&framed_sign_req).unwrap();
        locked_client_stream.flush().unwrap();

        locked_client_stream.read_exact(&mut len_buf).unwrap();
        let fail_len = u32::from_be_bytes(len_buf) as usize;
        let mut fail_resp = vec![0u8; fail_len];
        locked_client_stream.read_exact(&mut fail_resp).unwrap();
        assert_eq!(
            fail_resp[0], SSH_AGENT_FAILURE,
            "Locked agent must reject sign requests with SSH_AGENT_FAILURE"
        );

        drop(locked_client_stream);

        // Signal server to stop and unblock if waiting
        let _ = stop_tx.send(());
        #[cfg(windows)]
        {
            let _ = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&pipe_name);
        }
        #[cfg(not(windows))]
        {
            let _ = std::os::unix::net::UnixStream::connect(&sock_path);
        }

        let _ = server_handle.join();
    }
}
