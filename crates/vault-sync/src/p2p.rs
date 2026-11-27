//! Ephemeral peer-to-peer device-to-device synchronization engine.
//!
//! Provides zero-cloud, direct local-network synchronization between two running
//! instances of ARCA. Uses ephemeral X25519 Diffie-Hellman, BLAKE3 SAS verification,
//! and XChaCha20-Poly1305 authenticated encryption framing over a pluggable transport.

use crate::{
    error::SyncError,
    merge::{merge_documents, MergeReport},
};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use data_encoding::BASE64URL_NOPAD;
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::Duration,
};
use vault_core::model::document::VaultDocument;
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroize;

/// KDF context string for P2P sync shared secret derivation.
pub const P2P_SYNC_KDF_CONTEXT: &str = "arca-p2p-sync-kdf-v1";

/// Maximum allowed sync frame size (64 MiB) to prevent memory exhaustion attacks.
pub const MAX_SYNC_FRAME_SIZE: usize = 64 * 1024 * 1024;

/// Connection and read/write timeout for P2P sync operations.
pub const SYNC_NETWORK_TIMEOUT: Duration = Duration::from_secs(30);

/// One-time ephemeral sync pairing ticket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncTicket {
    /// Friendly device identifier.
    pub device_id: String,
    /// Server ephemeral X25519 public key bytes.
    pub ephemeral_pubkey: [u8; 32],
    /// Network listening address (IP and port).
    pub listening_addr: SocketAddr,
}

impl SyncTicket {
    /// Encodes this ticket into a portable base64 URL string prefixed with `arca-sync://`.
    ///
    /// # Errors
    /// Returns `SyncError::Serialization` if encoding fails.
    pub fn to_string_repr(&self) -> Result<String, SyncError> {
        let mut cbor = Vec::new();
        ciborium::into_writer(self, &mut cbor)
            .map_err(|e| SyncError::Serialization(e.to_string()))?;
        Ok(format!("arca-sync://{}", BASE64URL_NOPAD.encode(&cbor)))
    }

    /// Decodes a ticket from a string representation.
    ///
    /// # Errors
    /// Returns `SyncError::InvalidTicket` if the ticket is malformed or invalid.
    pub fn from_string_repr(s: &str) -> Result<Self, SyncError> {
        let trimmed = s.trim();
        let payload = if let Some(stripped) = trimmed.strip_prefix("arca-sync://") {
            stripped
        } else {
            trimmed
        };

        let decoded = BASE64URL_NOPAD
            .decode(payload.as_bytes())
            .map_err(|e| SyncError::InvalidTicket(format!("Base64 decode error: {e}")))?;

        let ticket: Self = ciborium::from_reader(decoded.as_slice())
            .map_err(|e| SyncError::InvalidTicket(format!("CBOR decode error: {e}")))?;

        Ok(ticket)
    }
}

/// Abstract transport trait for sending and receiving raw length-delimited byte frames.
pub trait SyncTransport {
    /// Sends a length-prefixed frame.
    ///
    /// # Errors
    /// Returns `SyncError::Io` on transmission failure.
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), SyncError>;

    /// Receives a length-prefixed frame.
    ///
    /// # Errors
    /// Returns `SyncError` on reception failure or if the frame exceeds `MAX_SYNC_FRAME_SIZE`.
    fn recv_frame(&mut self) -> Result<Vec<u8>, SyncError>;
}

impl<T: Read + Write> SyncTransport for T {
    fn send_frame(&mut self, frame: &[u8]) -> Result<(), SyncError> {
        let len = u32::try_from(frame.len())
            .map_err(|_| SyncError::Protocol("Frame size exceeds u32 limit".to_string()))?;
        self.write_all(&len.to_be_bytes())?;
        self.write_all(frame)?;
        self.flush()?;
        Ok(())
    }

    fn recv_frame(&mut self) -> Result<Vec<u8>, SyncError> {
        let mut len_buf = [0u8; 4];
        self.read_exact(&mut len_buf)?;
        let len = u32::from_be_bytes(len_buf) as usize;

        if len > MAX_SYNC_FRAME_SIZE {
            return Err(SyncError::Protocol(format!(
                "Frame size {len} exceeds limit of {MAX_SYNC_FRAME_SIZE} bytes"
            )));
        }

        let mut buf = vec![0u8; len];
        self.read_exact(&mut buf)?;
        Ok(buf)
    }
}

/// Encrypted session handler over a `SyncTransport` using XChaCha20-Poly1305.
pub struct EncryptedSyncSession<T: SyncTransport> {
    transport: T,
    cipher: XChaCha20Poly1305,
    send_nonce: u64,
    recv_nonce: u64,
}

impl<T: SyncTransport> EncryptedSyncSession<T> {
    /// Creates a new encrypted session from an underlying transport and 32-byte session key.
    pub fn new(transport: T, session_key: &[u8; 32]) -> Self {
        let cipher = XChaCha20Poly1305::new_from_slice(session_key)
            .expect("Valid 32-byte key for XChaCha20Poly1305");
        Self {
            transport,
            cipher,
            send_nonce: 0,
            recv_nonce: 0,
        }
    }

    fn make_nonce(counter: u64, is_sender: bool) -> [u8; 24] {
        let mut nonce = [0u8; 24];
        nonce[0] = if is_sender { 0x01 } else { 0x02 };
        nonce[16..24].copy_from_slice(&counter.to_le_bytes());
        nonce
    }

    /// Encrypts and transmits a plaintext payload.
    ///
    /// # Errors
    /// Returns `SyncError` on encryption or network failure.
    pub fn send(&mut self, plaintext: &[u8], is_server: bool) -> Result<(), SyncError> {
        let nonce_bytes = Self::make_nonce(self.send_nonce, is_server);
        self.send_nonce += 1;
        let nonce = XNonce::from_slice(&nonce_bytes);

        let ciphertext = self
            .cipher
            .encrypt(nonce, plaintext)
            .map_err(|e| SyncError::Crypto(format!("Encryption error: {e}")))?;

        self.transport.send_frame(&ciphertext)
    }

    /// Receives and decrypts a ciphertext payload.
    ///
    /// # Errors
    /// Returns `SyncError` on reception or authentication decryption failure.
    pub fn recv(&mut self, is_server: bool) -> Result<Vec<u8>, SyncError> {
        let ciphertext = self.transport.recv_frame()?;
        // Note: the sender of the incoming message used the opposite role
        let nonce_bytes = Self::make_nonce(self.recv_nonce, !is_server);
        self.recv_nonce += 1;
        let nonce = XNonce::from_slice(&nonce_bytes);

        self.cipher
            .decrypt(nonce, ciphertext.as_slice())
            .map_err(|_| {
                SyncError::Crypto("AEAD tag verification failed for sync frame".to_string())
            })
    }
}

/// Derives a 32-byte shared session key and 6-digit SAS code from an X25519 DH exchange.
pub fn derive_p2p_session(
    secret: EphemeralSecret,
    peer_pubkey_bytes: &[u8; 32],
) -> ([u8; 32], u32) {
    let peer_public = PublicKey::from(*peer_pubkey_bytes);
    let shared_point = secret.diffie_hellman(&peer_public);

    let session_key = blake3::derive_key(P2P_SYNC_KDF_CONTEXT, shared_point.as_bytes());

    // Compute 6-digit SAS verification code: (u32 % 900_000) + 100_000 -> 100000..999999
    let sas_raw = u32::from_le_bytes([
        session_key[0],
        session_key[1],
        session_key[2],
        session_key[3],
    ]);
    let sas_code = (sas_raw % 900_000) + 100_000;

    (session_key, sas_code)
}

/// Serves a single incoming P2P sync connection on a pre-bound `TcpListener`.
///
/// Modifies `doc` in-place with the merged result and returns `(sas_code, MergeReport)`.
///
/// # Errors
/// Returns `SyncError` on network, crypto, or merge failure.
pub fn serve_sync_connection(
    doc: &mut VaultDocument,
    stream: TcpStream,
    server_secret: EphemeralSecret,
    server_pubkey: &[u8; 32],
) -> Result<(u32, MergeReport), SyncError> {
    stream.set_read_timeout(Some(SYNC_NETWORK_TIMEOUT))?;
    stream.set_write_timeout(Some(SYNC_NETWORK_TIMEOUT))?;

    let mut transport = stream;

    // 1. Send server public key to client
    transport.send_frame(server_pubkey)?;

    // 2. Receive client public key
    let client_pub_bytes = transport.recv_frame()?;
    if client_pub_bytes.len() != 32 {
        return Err(SyncError::Protocol(
            "Client ephemeral public key must be exactly 32 bytes".to_string(),
        ));
    }
    let mut client_pub = [0u8; 32];
    client_pub.copy_from_slice(&client_pub_bytes);

    // 3. Derive session key and SAS code
    let (mut session_key, sas_code) = derive_p2p_session(server_secret, &client_pub);
    let mut session = EncryptedSyncSession::new(transport, &session_key);
    session_key.zeroize();

    // 4. Receive client's document
    let client_cbor = session.recv(true)?;
    let client_doc = VaultDocument::from_cbor(&client_cbor)?;

    // 5. Merge remote document into local document
    let report = merge_documents(doc, &client_doc);

    // 6. Send the merged document back to the client
    let merged_cbor = doc.to_cbor()?;
    session.send(&merged_cbor, true)?;

    Ok((sas_code, report))
}

/// Initiates a P2P sync pull/push connection to a peer specified by `ticket`.
///
/// Modifies `doc` in-place with the merged result and returns `(sas_code, MergeReport)`.
///
/// # Errors
/// Returns `SyncError` on network, crypto, or merge failure.
pub fn pull_sync(
    doc: &mut VaultDocument,
    ticket: &SyncTicket,
) -> Result<(u32, MergeReport), SyncError> {
    let stream = TcpStream::connect_timeout(&ticket.listening_addr, SYNC_NETWORK_TIMEOUT)?;
    stream.set_read_timeout(Some(SYNC_NETWORK_TIMEOUT))?;
    stream.set_write_timeout(Some(SYNC_NETWORK_TIMEOUT))?;

    let mut transport = stream;

    // 1. Receive server public key
    let server_pub_bytes = transport.recv_frame()?;
    if server_pub_bytes.len() != 32 {
        return Err(SyncError::Protocol(
            "Server ephemeral public key must be exactly 32 bytes".to_string(),
        ));
    }
    if server_pub_bytes.as_slice() != ticket.ephemeral_pubkey {
        return Err(SyncError::AuthenticationFailed(
            "Server public key does not match ticket public key".to_string(),
        ));
    }

    // 2. Generate client ephemeral keypair and send client public key
    let client_secret = EphemeralSecret::random_from_rng(OsRng);
    let client_public = PublicKey::from(&client_secret);
    transport.send_frame(client_public.as_bytes())?;

    // 3. Derive session key and SAS code
    let (mut session_key, sas_code) = derive_p2p_session(client_secret, &ticket.ephemeral_pubkey);
    let mut session = EncryptedSyncSession::new(transport, &session_key);
    session_key.zeroize();

    // 4. Send local document to server
    let local_cbor = doc.to_cbor()?;
    session.send(&local_cbor, false)?;

    // 5. Receive merged document from server
    let merged_cbor = session.recv(false)?;
    let merged_doc = VaultDocument::from_cbor(&merged_cbor)?;

    // 6. Merge into local document to update local state and calculate report
    let report = merge_documents(doc, &merged_doc);

    Ok((sas_code, report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;
    use vault_core::model::{item::ItemData, note::SecureNoteData, VaultItem};
    use vault_core::secret::SecretString;

    #[test]
    fn test_sync_ticket_encoding_roundtrip() {
        let ticket = SyncTicket {
            device_id: "laptop-thinkpad".to_string(),
            ephemeral_pubkey: [42u8; 32],
            listening_addr: "127.0.0.1:49152".parse().unwrap(),
        };

        let encoded = ticket.to_string_repr().unwrap();
        assert!(encoded.starts_with("arca-sync://"));

        let decoded = SyncTicket::from_string_repr(&encoded).unwrap();
        assert_eq!(ticket, decoded);
    }

    #[test]
    fn test_p2p_direct_sync_exchange() {
        let mut server_doc = VaultDocument::new();
        let item_server = VaultItem::new(
            "Server Note",
            ItemData::SecureNote(SecureNoteData {
                markdown_content: SecretString::new("Created on Server"),
                custom_fields: Vec::new(),
            }),
        );
        server_doc.add_item(item_server);

        let mut client_doc = VaultDocument::new();
        let item_client = VaultItem::new(
            "Client Note",
            ItemData::SecureNote(SecureNoteData {
                markdown_content: SecretString::new("Created on Client"),
                custom_fields: Vec::new(),
            }),
        );
        client_doc.add_item(item_client);

        // Bind listener on random local loopback port
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server_secret = EphemeralSecret::random_from_rng(OsRng);
        let server_public = PublicKey::from(&server_secret);
        let server_pub_bytes = *server_public.as_bytes();

        let ticket = SyncTicket {
            device_id: "test-server".to_string(),
            ephemeral_pubkey: server_pub_bytes,
            listening_addr: addr,
        };

        // Server thread
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            serve_sync_connection(&mut server_doc, stream, server_secret, &server_pub_bytes)
                .map(|res| (res, server_doc))
        });

        // Client pull
        let (client_sas, client_report) = pull_sync(&mut client_doc, &ticket).unwrap();

        let ((server_sas, server_report), final_server_doc) = handle.join().unwrap().unwrap();

        // Both sides must compute the exact same 6-digit SAS code
        assert_eq!(client_sas, server_sas);
        assert!((100_000..=999_999).contains(&client_sas));

        // Both docs should now have 2 items
        assert_eq!(client_doc.items.len(), 2);
        assert_eq!(final_server_doc.items.len(), 2);

        assert_eq!(client_report.items_added, 1);
        assert_eq!(server_report.items_added, 1);
    }
}
