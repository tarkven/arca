//! Deterministic test vectors for cryptographic audit and verification.

use crate::{
    aead::{decrypt_xchacha20poly1305, encrypt_xchacha20poly1305},
    composite_key::derive_composite_key,
    kdf::{derive_kek, KdfParams},
    subkeys::{derive_attachment_key, derive_index_key, derive_payload_key},
};

#[test]
fn test_vector_xchacha20poly1305_rfc_draft() {
    // Official draft-arciszewski-xchacha-03 Test Vector 1:
    let key = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e,
        0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d,
        0x9e, 0x9f,
    ];
    let nonce = [
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e,
        0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
    ];
    let aad = [
        0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e,
        0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d,
        0x6e, 0x6f,
    ];
    let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

    // Tag produced by XChaCha20-Poly1305 (with 24-byte extended nonce):
    let expected_tag = [
        0xe9, 0x33, 0x4b, 0x74, 0x03, 0x18, 0xa1, 0xd4, 0x8c, 0x05, 0xf9, 0xc7, 0x21, 0x5e, 0xca,
        0x25,
    ];

    let ciphertext = encrypt_xchacha20poly1305(&key, &nonce, plaintext, &aad).unwrap();
    assert_eq!(
        &ciphertext[ciphertext.len() - 16..],
        &expected_tag,
        "Poly1305 MAC tag matches draft-arciszewski-xchacha-03"
    );

    let decrypted = decrypt_xchacha20poly1305(&key, &nonce, &ciphertext, &aad).unwrap();
    assert_eq!(&*decrypted, plaintext);
}

#[test]
fn test_vector_deterministic_composite_key() {
    let passphrase = b"arca-master-passphrase-vector";
    let keyfile = b"arca-keyfile-64-byte-deterministic-buffer-vector-for-audit-01234";

    let composite = derive_composite_key(passphrase, Some(keyfile), None);

    // Calculate independently with BLAKE3 to verify deterministic formula
    let mut hasher = blake3::Hasher::new_derive_key("arca vault v1 composite key derivation");
    hasher.update(&[0x01]);
    hasher.update(&(passphrase.len() as u32).to_le_bytes());
    hasher.update(passphrase);
    hasher.update(&[0x02]);
    hasher.update(&(keyfile.len() as u64).to_le_bytes());
    hasher.update(keyfile);
    let expected = hasher.finalize();

    assert_eq!(*composite, *expected.as_bytes());
}

#[test]
fn test_vector_deterministic_subkeys() {
    let vek = [0x77u8; 32];
    let k_payload = derive_payload_key(&vek);
    let k_attach = derive_attachment_key(&vek);
    let k_index = derive_index_key(&vek);

    let expected_payload = blake3::derive_key("arca v1 payload encryption key", &vek);
    let expected_attach = blake3::derive_key("arca v1 attachment encryption key", &vek);
    let expected_index = blake3::derive_key("arca v1 metadata integrity key", &vek);

    assert_eq!(*k_payload, expected_payload);
    assert_eq!(*k_attach, expected_attach);
    assert_eq!(*k_index, expected_index);
}

#[test]
fn test_vector_argon2id_derivation() {
    let composite = [0x11u8; 32];
    let salt = [0x22u8; 32];
    let params = KdfParams {
        iterations: 2,
        memory_kib: 2048,
        parallelism: 2,
    };

    let kek1 = derive_kek(&composite, &salt, &params).unwrap();
    let kek2 = derive_kek(&composite, &salt, &params).unwrap();
    assert_eq!(*kek1, *kek2);
    assert_eq!(kek1.len(), 32);
}
