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
                let offset = 4usize;
                let Some(offset2) = offset.checked_add(blob_len) else {
                    return Ok(Self::format_response(SSH_AGENT_FAILURE, &[]));
                };
                let Some(min_req_len) = offset2.checked_add(4) else {
                    return Ok(Self::format_response(SSH_AGENT_FAILURE, &[]));
                };
                if payload.len() < min_req_len {
                    return Ok(Self::format_response(SSH_AGENT_FAILURE, &[]));
                }
                let blob = &payload[offset..offset2];

                let data_len = u32::from_be_bytes([
                    payload[offset2],
                    payload[offset2 + 1],
                    payload[offset2 + 2],
                    payload[offset2 + 3],
                ]) as usize;
                let offset3 = offset2 + 4;
                let Some(data_end) = offset3.checked_add(data_len) else {
                    return Ok(Self::format_response(SSH_AGENT_FAILURE, &[]));
                };
                if payload.len() < data_end {
                    return Ok(Self::format_response(SSH_AGENT_FAILURE, &[]));
                }
                let data = &payload[offset3..data_end];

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
}
