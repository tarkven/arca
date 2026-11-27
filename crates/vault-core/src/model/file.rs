//! Encrypted binary file attachment model.

use crate::error::CoreError;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use vault_crypto::{decrypt_xchacha20poly1305, derive_attachment_key, encrypt_xchacha20poly1305};
use zeroize::Zeroizing;

/// Complete data for a Secure Binary File vault item.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureFileData {
    /// Original file name (e.g. "id_passport_scan.pdf", "private_key.p12").
    pub filename: String,
    /// MIME content type (e.g. "application/pdf", "image/png").
    pub mime_type: String,
    /// BLAKE3 checksum of the unencrypted file contents.
    pub checksum: [u8; 32],
    /// Byte length of the unencrypted file.
    pub size_bytes: u64,
    /// Encrypted file payload: `[Nonce (24B)] || AEAD_Ciphertext || [Tag (16B)]`.
    #[serde(with = "serde_bytes")]
    pub encrypted_bytes: Vec<u8>,
}

impl SecureFileData {
    /// Encrypts raw binary data using the dedicated attachment subkey derived from the VEK.
    ///
    /// # Arguments
    /// - `filename`: Human file name.
    /// - `mime_type`: File MIME type.
    /// - `plaintext`: Raw file contents to encrypt.
    /// - `vek`: 256-bit Vault Encryption Key.
    ///
    /// # Errors
    /// Returns `CoreError` if AEAD encryption fails.
    pub fn encrypt_file(
        filename: &str,
        mime_type: &str,
        plaintext: &[u8],
        vek: &[u8; 32],
    ) -> Result<Self, CoreError> {
        let k_attach = derive_attachment_key(vek);
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);

        let checksum = *blake3::hash(plaintext).as_bytes();
        let aad = b"arca v1 binary attachment";

        let ciphertext_and_tag = encrypt_xchacha20poly1305(&k_attach, &nonce, plaintext, aad)?;

        let mut encrypted_bytes = Vec::with_capacity(24 + ciphertext_and_tag.len());
        encrypted_bytes.extend_from_slice(&nonce);
        encrypted_bytes.extend_from_slice(&ciphertext_and_tag);

        Ok(Self {
            filename: filename.to_string(),
            mime_type: mime_type.to_string(),
            checksum,
            size_bytes: plaintext.len() as u64,
            encrypted_bytes,
        })
    }

    /// Decrypts the binary file contents and verifies BLAKE3 integrity.
    ///
    /// # Arguments
    /// - `vek`: 256-bit Vault Encryption Key.
    ///
    /// # Returns
    /// Decrypted file bytes wrapped in `Zeroizing<Vec<u8>>`.
    ///
    /// # Errors
    /// Returns `CoreError` if AEAD decryption or checksum verification fails.
    pub fn decrypt_file(&self, vek: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if self.encrypted_bytes.len() < 40 {
            return Err(CoreError::Serialization(
                "Attachment payload too small for AEAD envelope".to_string(),
            ));
        }

        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&self.encrypted_bytes[0..24]);
        let ciphertext_and_tag = &self.encrypted_bytes[24..];

        let k_attach = derive_attachment_key(vek);
        let aad = b"arca v1 binary attachment";

        let decrypted = decrypt_xchacha20poly1305(&k_attach, &nonce, ciphertext_and_tag, aad)?;

        let actual_checksum = *blake3::hash(&decrypted).as_bytes();
        if actual_checksum != self.checksum {
            return Err(CoreError::Crypto(
                vault_crypto::CryptoError::AeadVerificationFailed,
            ));
        }

        Ok(decrypted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secure_file_encryption_roundtrip() {
        let vek = [0x88u8; 32];
        let file_content = b"%PDF-1.4 Mock confidential scanned PDF document bytes";

        let attached =
            SecureFileData::encrypt_file("document.pdf", "application/pdf", file_content, &vek)
                .unwrap();

        assert_eq!(attached.filename, "document.pdf");
        assert_eq!(attached.size_bytes, file_content.len() as u64);

        let decrypted = attached.decrypt_file(&vek).unwrap();
        assert_eq!(decrypted.as_slice(), file_content);
    }
}
