//! Subkey hierarchy derivation using BLAKE3.
//!
//! Derives cryptographically isolated subkeys from the root Vault Encryption Key (VEK)
//! for payload encryption, attachment encryption, and search index integrity.

use zeroize::Zeroizing;

/// Context string for deriving the primary vault payload encryption subkey.
pub const PAYLOAD_KEY_CONTEXT: &str = "arca v1 payload encryption key";

/// Context string for deriving the binary attachment encryption subkey.
pub const ATTACHMENT_KEY_CONTEXT: &str = "arca v1 attachment encryption key";

/// Context string for deriving the metadata and search index integrity subkey.
pub const INDEX_KEY_CONTEXT: &str = "arca v1 metadata integrity key";

/// Derives the 32-byte payload encryption subkey from the VEK.
#[must_use]
pub fn derive_payload_key(vek: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let derived = blake3::derive_key(PAYLOAD_KEY_CONTEXT, vek);
    Zeroizing::new(derived)
}

/// Derives the 32-byte binary attachment encryption subkey from the VEK.
#[must_use]
pub fn derive_attachment_key(vek: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let derived = blake3::derive_key(ATTACHMENT_KEY_CONTEXT, vek);
    Zeroizing::new(derived)
}

/// Derives the 32-byte search index and metadata integrity subkey from the VEK.
#[must_use]
pub fn derive_index_key(vek: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let derived = blake3::derive_key(INDEX_KEY_CONTEXT, vek);
    Zeroizing::new(derived)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_subkeys_domain_separation() {
        let vek = [0x5Au8; 32];
        let k_payload = derive_payload_key(&vek);
        let k_attach = derive_attachment_key(&vek);
        let k_index = derive_index_key(&vek);

        assert_ne!(*k_payload, *k_attach);
        assert_ne!(*k_payload, *k_index);
        assert_ne!(*k_attach, *k_index);
        assert_ne!(*k_payload, vek);
    }
}
