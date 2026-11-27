//! Authenticated Encryption with Associated Data (AEAD) using XChaCha20-Poly1305.
//!
//! Provides authenticated whole-container and key-slot encryption with 192-bit nonces.

use crate::error::CryptoError;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    Key, XChaCha20Poly1305, XNonce,
};
use zeroize::Zeroizing;

/// Nonce byte length for XChaCha20 (192 bits = 24 bytes).
pub const NONCE_SIZE: usize = 24;

/// Poly1305 MAC tag byte length (128 bits = 16 bytes).
pub const TAG_SIZE: usize = 16;

/// Symmetric key byte length (256 bits = 32 bytes).
pub const KEY_SIZE: usize = 32;

/// Encrypts plaintext using XChaCha20-Poly1305 with authenticated associated data (AAD).
///
/// # Arguments
/// - `key`: 32-byte symmetric key.
/// - `nonce`: 24-byte extended nonce.
/// - `plaintext`: Plaintext bytes to encrypt.
/// - `aad`: Additional authenticated data (authenticated but not encrypted).
///
/// # Returns
/// Combined `ciphertext || tag` bytes (length = plaintext.len() + 16).
///
/// # Errors
/// Returns `CryptoError::AeadVerificationFailed` if encryption fails.
pub fn encrypt_xchacha20poly1305(
    key: &[u8; 32],
    nonce: &[u8; 24],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let xnonce = XNonce::from_slice(nonce);
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    cipher
        .encrypt(xnonce, payload)
        .map_err(|_| CryptoError::AeadVerificationFailed)
}

/// Decrypts ciphertext and verifies integrity tag using XChaCha20-Poly1305.
///
/// # Arguments
/// - `key`: 32-byte symmetric key.
/// - `nonce`: 24-byte extended nonce.
/// - `ciphertext_with_tag`: Ciphertext with appended 16-byte Poly1305 MAC.
/// - `aad`: Additional authenticated data to verify.
///
/// # Returns
/// Decrypted plaintext wrapped in `Zeroizing<Vec<u8>>`.
///
/// # Errors
/// Returns `CryptoError::AeadVerificationFailed` if the tag does not verify or
/// if `ciphertext_with_tag` or `aad` was tampered with.
pub fn decrypt_xchacha20poly1305(
    key: &[u8; 32],
    nonce: &[u8; 24],
    ciphertext_with_tag: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if ciphertext_with_tag.len() < TAG_SIZE {
        return Err(CryptoError::LengthMismatch {
            expected: TAG_SIZE,
            actual: ciphertext_with_tag.len(),
        });
    }

    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let xnonce = XNonce::from_slice(nonce);
    let payload = Payload {
        msg: ciphertext_with_tag,
        aad,
    };
    let decrypted = cipher
        .decrypt(xnonce, payload)
        .map_err(|_| CryptoError::AeadVerificationFailed)?;

    Ok(Zeroizing::new(decrypted))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aead_roundtrip() {
        let key = [0x42u8; 32];
        let nonce = [0x17u8; 24];
        let plaintext = b"Top secret universal vault data!";
        let aad = b"FileHeaderAAD";

        let ciphertext = encrypt_xchacha20poly1305(&key, &nonce, plaintext, aad).unwrap();
        assert_eq!(ciphertext.len(), plaintext.len() + TAG_SIZE);

        let decrypted = decrypt_xchacha20poly1305(&key, &nonce, &ciphertext, aad).unwrap();
        assert_eq!(*decrypted, plaintext);
    }

    #[test]
    fn test_aead_tampered_ciphertext_fails() {
        let key = [0x42u8; 32];
        let nonce = [0x17u8; 24];
        let plaintext = b"Sensitive note";
        let aad = b"AAD123";

        let mut ciphertext = encrypt_xchacha20poly1305(&key, &nonce, plaintext, aad).unwrap();
        // Flip a bit in the ciphertext
        ciphertext[0] ^= 0x01;

        let err = decrypt_xchacha20poly1305(&key, &nonce, &ciphertext, aad).unwrap_err();
        assert_eq!(err, CryptoError::AeadVerificationFailed);
    }

    #[test]
    fn test_aead_tampered_aad_fails() {
        let key = [0x42u8; 32];
        let nonce = [0x17u8; 24];
        let plaintext = b"Sensitive note";
        let aad = b"AAD123";

        let ciphertext = encrypt_xchacha20poly1305(&key, &nonce, plaintext, aad).unwrap();

        let tampered_aad = b"AAD124";
        let err = decrypt_xchacha20poly1305(&key, &nonce, &ciphertext, tampered_aad).unwrap_err();
        assert_eq!(err, CryptoError::AeadVerificationFailed);
    }

    #[test]
    fn test_aead_wrong_key_fails() {
        let key = [0x42u8; 32];
        let wrong_key = [0x43u8; 32];
        let nonce = [0x17u8; 24];
        let plaintext = b"Sensitive note";
        let aad = b"AAD123";

        let ciphertext = encrypt_xchacha20poly1305(&key, &nonce, plaintext, aad).unwrap();
        let err = decrypt_xchacha20poly1305(&wrong_key, &nonce, &ciphertext, aad).unwrap_err();
        assert_eq!(err, CryptoError::AeadVerificationFailed);
    }
}
