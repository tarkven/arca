//! Composite Master Key Derivation.
//!
//! Uses domain-separated BLAKE3 hashing to combine a master passphrase, an optional
//! keyfile, and future hardware tokens before passing into the memory-hard KDF.
//!
//! This prevents length-extension, canonicalization, and delimiter ambiguity attacks.

use zeroize::Zeroizing;

/// Domain separation context string for composite key derivation.
pub const COMPOSITE_KEY_CONTEXT: &str = "arca vault v1 composite key derivation";

/// Tag for passphrase component.
const TAG_PASSPHRASE: u8 = 0x01;
/// Tag for keyfile component.
const TAG_KEYFILE: u8 = 0x02;
/// Tag for hardware token response component.
const TAG_HW_TOKEN: u8 = 0x03;

/// Derives a 32-byte Composite Master Key from user credentials.
///
/// Combines the master passphrase, an optional keyfile (e.g. 64 random bytes), and
/// optional hardware challenge-response data using domain-separated BLAKE3 key derivation.
///
/// # Arguments
/// - `passphrase`: User's master passphrase in UTF-8 bytes.
/// - `keyfile`: Optional keyfile bytes.
/// - `hw_token`: Optional hardware token challenge-response bytes.
///
/// # Returns
/// A 32-byte `Zeroizing<[u8; 32]>` representing the composite key.
#[must_use]
pub fn derive_composite_key(
    passphrase: &[u8],
    keyfile: Option<&[u8]>,
    hw_token: Option<&[u8]>,
) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(COMPOSITE_KEY_CONTEXT);

    // 1. Passphrase chunk: [0x01] || u32_le(len) || passphrase
    hasher.update(&[TAG_PASSPHRASE]);
    let pass_len = u32::try_from(passphrase.len()).unwrap_or(u32::MAX);
    hasher.update(&pass_len.to_le_bytes());
    hasher.update(passphrase);

    // 2. Keyfile chunk: [0x02] || u64_le(len) || keyfile
    if let Some(kf) = keyfile {
        hasher.update(&[TAG_KEYFILE]);
        let kf_len = kf.len() as u64;
        hasher.update(&kf_len.to_le_bytes());
        hasher.update(kf);
    }

    // 3. Hardware token chunk: [0x03] || u32_le(len) || hw_token
    if let Some(hw) = hw_token {
        hasher.update(&[TAG_HW_TOKEN]);
        let hw_len = u32::try_from(hw.len()).unwrap_or(u32::MAX);
        hasher.update(&hw_len.to_le_bytes());
        hasher.update(hw);
    }

    let mut output = Zeroizing::new([0u8; 32]);
    let output_slice = hasher.finalize();
    output.copy_from_slice(output_slice.as_bytes());
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_composite_key_determinism() {
        let pass = b"correct horse battery staple";
        let kf = b"random keyfile bytes 1234567890";
        let key1 = derive_composite_key(pass, Some(kf), None);
        let key2 = derive_composite_key(pass, Some(kf), None);
        assert_eq!(*key1, *key2);
    }

    #[test]
    fn test_composite_key_differentiation() {
        let pass = b"correct horse battery staple";
        let kf1 = b"keyfile A";
        let kf2 = b"keyfile B";

        let key_no_kf = derive_composite_key(pass, None, None);
        let key_kf1 = derive_composite_key(pass, Some(kf1), None);
        let key_kf2 = derive_composite_key(pass, Some(kf2), None);

        assert_ne!(*key_no_kf, *key_kf1);
        assert_ne!(*key_kf1, *key_kf2);
    }
}
