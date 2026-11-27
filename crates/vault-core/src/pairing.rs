//! End-to-end encrypted pairing and authenticated session framing between browser extension and desktop.
//!
//! Implements KeePassXC-style X25519 Diffie-Hellman key exchange, 6-digit SAS verification,
//! and sequence-guarded AEAD frame encryption (XChaCha20-Poly1305) to prevent local spoofing.

use crate::error::CoreError;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use vault_crypto::aead::{decrypt_xchacha20poly1305, encrypt_xchacha20poly1305};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

/// Context string for deriving the symmetric session key from the Diffie-Hellman shared secret.
pub const BLAKE3_PAIRING_SESSION_CONTEXT: &str = "arca browser pairing channel v1";

/// Key for Short Authentication String (SAS) generation.
pub const BLAKE3_SAS_KEY_CONTEXT: &[u8; 32] = b"arca-pairing-sas-blake3-ctx-v1!!";

/// Keypair for X25519 key exchange.
pub struct PairingKeypair {
    secret: StaticSecret,
    public: PublicKey,
}

impl PairingKeypair {
    /// Generates a new random X25519 keypair using OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut secret_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut secret_bytes);
        let secret = StaticSecret::from(secret_bytes);
        secret_bytes.zeroize();
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    /// Reconstructs keypair from existing 32-byte secret.
    #[must_use]
    pub fn from_secret_bytes(bytes: [u8; 32]) -> Self {
        let secret = StaticSecret::from(bytes);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    /// Returns the 32-byte public key.
    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        *self.public.as_bytes()
    }

    /// Performs Diffie-Hellman exchange with a peer's public key to compute a 32-byte shared secret.
    pub fn diffie_hellman(&self, peer_public_bytes: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        let peer_pub = PublicKey::from(*peer_public_bytes);
        let shared = self.secret.diffie_hellman(&peer_pub);
        Zeroizing::new(*shared.as_bytes())
    }
}

/// Computes a 6-digit Short Authentication String (SAS) code from the shared secret.
/// Used to visually verify the pairing handshake between desktop and browser extension.
#[must_use]
pub fn compute_sas_code(shared_secret: &[u8; 32]) -> String {
    let hash = blake3::keyed_hash(BLAKE3_SAS_KEY_CONTEXT, shared_secret);
    let bytes = hash.as_bytes();
    let num = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let code = num % 1_000_000;
    format!("{code:06}")
}

/// Derives a 32-byte symmetric AEAD session key from the Diffie-Hellman shared secret.
#[must_use]
pub fn derive_session_key(shared_secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let key = blake3::derive_key(BLAKE3_PAIRING_SESSION_CONTEXT, shared_secret);
    Zeroizing::new(key)
}

/// Encrypted message frame exchanged between browser extension and desktop.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptedFrame {
    /// Client ID (identifies which paired client this frame belongs to).
    pub client_id: String,
    /// Monotonically increasing sequence number (anti-replay defense).
    pub sequence: u64,
    /// 24-byte CSPRNG nonce.
    pub nonce: [u8; 24],
    /// AEAD ciphertext || Poly1305 MAC tag.
    pub ciphertext: Vec<u8>,
}

/// Generates AAD binding sequence number and client ID to prevent tampering and reordering.
fn compute_frame_aad(client_id: &str, sequence: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(8 + client_id.len());
    aad.extend_from_slice(&sequence.to_le_bytes());
    aad.extend_from_slice(client_id.as_bytes());
    aad
}

/// Encrypts a message payload inside an authenticated, replay-protected frame.
///
/// # Errors
/// Returns `CoreError::Crypto` if encryption fails.
pub fn encrypt_frame(
    session_key: &[u8; 32],
    client_id: &str,
    sequence: u64,
    plaintext: &[u8],
) -> Result<EncryptedFrame, CoreError> {
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);

    let aad = compute_frame_aad(client_id, sequence);
    let ciphertext = encrypt_xchacha20poly1305(session_key, &nonce, plaintext, &aad)
        .map_err(CoreError::Crypto)?;

    Ok(EncryptedFrame {
        client_id: client_id.to_string(),
        sequence,
        nonce,
        ciphertext,
    })
}

/// Decrypts an authenticated frame and validates that sequence number is strictly greater than `last_sequence`.
///
/// # Errors
/// Returns `CoreError::Validation` if sequence is not monotonically increasing or client_id mismatches.
/// Returns `CoreError::Crypto` if MAC verification fails.
pub fn decrypt_frame(
    session_key: &[u8; 32],
    frame: &EncryptedFrame,
    expected_client_id: &str,
    last_sequence: u64,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if frame.client_id != expected_client_id {
        return Err(CoreError::Validation(format!(
            "client_id mismatch: expected '{expected_client_id}', got '{}'",
            frame.client_id
        )));
    }

    if frame.sequence <= last_sequence {
        return Err(CoreError::Validation(format!(
            "replay or reordered frame: sequence {} <= last_sequence {}",
            frame.sequence, last_sequence
        )));
    }

    let aad = compute_frame_aad(&frame.client_id, frame.sequence);
    let plaintext = decrypt_xchacha20poly1305(session_key, &frame.nonce, &frame.ciphertext, &aad)
        .map_err(CoreError::Crypto)?;

    Ok(plaintext)
}

/// Record of an approved browser client paired with this vault desktop.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairedClientRecord {
    /// Client identifier (e.g. extension instance ID).
    pub client_id: String,
    /// Friendly client display name (e.g. "Chrome 123 (Work Profile)").
    pub client_name: String,
    /// Client's 32-byte X25519 public key.
    pub public_key: [u8; 32],
    /// Shared 32-byte secret derived from pairing handshake.
    pub shared_secret: [u8; 32],
    /// Timestamp when pairing was approved by user.
    pub paired_at: i64,
    /// Highest processed sequence number received from this client.
    pub last_sequence: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_x25519_handshake_and_sas_symmetry() {
        let desktop_kp = PairingKeypair::generate();
        let client_kp = PairingKeypair::generate();

        let desktop_shared = desktop_kp.diffie_hellman(&client_kp.public_key_bytes());
        let client_shared = client_kp.diffie_hellman(&desktop_kp.public_key_bytes());

        assert_eq!(*desktop_shared, *client_shared);

        let desktop_sas = compute_sas_code(&desktop_shared);
        let client_sas = compute_sas_code(&client_shared);

        assert_eq!(desktop_sas, client_sas);
        assert_eq!(desktop_sas.len(), 6);
        assert!(desktop_sas.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn test_frame_encryption_and_decryption() {
        let desktop_kp = PairingKeypair::generate();
        let client_kp = PairingKeypair::generate();

        let shared = desktop_kp.diffie_hellman(&client_kp.public_key_bytes());
        let session_key = derive_session_key(&shared);

        let msg = b"{\"type\":\"query_logins\",\"url\":\"https://github.com/login\"}";
        let frame = encrypt_frame(&session_key, "ext-123", 1, msg).unwrap();

        assert_eq!(frame.sequence, 1);
        assert_eq!(frame.client_id, "ext-123");

        let decrypted = decrypt_frame(&session_key, &frame, "ext-123", 0).unwrap();
        assert_eq!(&*decrypted, msg);
    }

    #[test]
    fn test_frame_replay_defense() {
        let desktop_kp = PairingKeypair::generate();
        let client_kp = PairingKeypair::generate();

        let shared = desktop_kp.diffie_hellman(&client_kp.public_key_bytes());
        let session_key = derive_session_key(&shared);

        let msg = b"test payload";
        let frame = encrypt_frame(&session_key, "ext-123", 5, msg).unwrap();

        // Sequence 5 when last seen was 5 must fail
        let err = decrypt_frame(&session_key, &frame, "ext-123", 5).unwrap_err();
        assert!(err.to_string().contains("replay or reordered"));

        // Sequence 5 when last seen was 6 must fail
        let err2 = decrypt_frame(&session_key, &frame, "ext-123", 6).unwrap_err();
        assert!(err2.to_string().contains("replay or reordered"));

        // Sequence 5 when last seen was 4 succeeds
        let ok = decrypt_frame(&session_key, &frame, "ext-123", 4).unwrap();
        assert_eq!(&*ok, msg);
    }

    #[test]
    fn test_frame_tampering_defense() {
        let desktop_kp = PairingKeypair::generate();
        let client_kp = PairingKeypair::generate();

        let shared = desktop_kp.diffie_hellman(&client_kp.public_key_bytes());
        let session_key = derive_session_key(&shared);

        let msg = b"secure sensitive data";
        let mut frame = encrypt_frame(&session_key, "ext-123", 1, msg).unwrap();

        // Tamper with ciphertext
        frame.ciphertext[0] ^= 0x42;
        let err = decrypt_frame(&session_key, &frame, "ext-123", 0).unwrap_err();
        assert!(matches!(err, CoreError::Crypto(_)));
    }

    #[test]
    fn test_deterministic_pairing_fixture() {
        let desktop_secret = [0x01u8; 32];
        let client_secret = [0x02u8; 32];

        let desktop_kp = PairingKeypair::from_secret_bytes(desktop_secret);
        let client_kp = PairingKeypair::from_secret_bytes(client_secret);

        let desktop_pub = desktop_kp.public_key_bytes();
        let client_pub = client_kp.public_key_bytes();

        let shared_secret = desktop_kp.diffie_hellman(&client_pub);
        let sas_code = compute_sas_code(&shared_secret);
        let session_key = derive_session_key(&shared_secret);

        let client_id = "arca-client-parity-1";
        let sequence = 42u64;
        let nonce = [0x03u8; 24];
        let plaintext = b"{\"action\":\"ping\",\"data\":\"arca-parity-test-payload-12345\"}";

        let aad = compute_frame_aad(client_id, sequence);
        let ciphertext =
            vault_crypto::aead::encrypt_xchacha20poly1305(&session_key, &nonce, plaintext, &aad)
                .unwrap();

        let frame = EncryptedFrame {
            client_id: client_id.to_string(),
            sequence,
            nonce,
            ciphertext: ciphertext.clone(),
        };

        let decrypted = decrypt_frame(&session_key, &frame, client_id, 41).unwrap();
        assert_eq!(&*decrypted, plaintext);

        let fixture = serde_json::json!({
            "desktop_secret": desktop_secret,
            "desktop_public": desktop_pub,
            "client_secret": client_secret,
            "client_public": client_pub,
            "shared_secret": *shared_secret,
            "sas_code": sas_code,
            "session_key": *session_key,
            "client_id": client_id,
            "sequence": sequence,
            "nonce": nonce,
            "plaintext": String::from_utf8(plaintext.to_vec()).unwrap(),
            "ciphertext": ciphertext
        });

        println!("FIXTURE_JSON:{}", serde_json::to_string(&fixture).unwrap());
    }
}
