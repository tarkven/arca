//! Exhaustive test suite for ARCA binary format, cryptography, and container integrity.
//!
//! Tests:
//! 1. Round-trip encrypt/decrypt (with and without keyfile).
//! 2. Wrong master password rejection.
//! 3. Wrong keyfile rejection.
//! 4. Missing keyfile rejection when keyfile was configured.
//! 5. Bit-flip tampering across:
//!    - File header magic, version, KDF params, master salt.
//!    - Key slot salt, nonce, ciphertext, and Poly1305 tag.
//!    - Payload nonce, ciphertext, and Poly1305 tag.
//! 6. Slot swapping attack rejection (swapping two key slots fails AAD authentication).
//! 7. Plausible deniability & hidden vault isolation.
//! 8. Extent capacity enforcement (fixed cap overflow protection).
//! 9. Crash-safe atomic persistence with non-destructive rolling backup (.bak).

use std::fs;
use tempfile::tempdir;
use vault_crypto::KdfParams;
use vault_format::{atomic_write_vault, constants::*, error::FormatError, VaultContainer};

const TEST_SECRET: &[u8] = b"ARCA Top Secret Universal Data: Logins, TOTP, Passkeys, SSH Keys";

#[test]
fn test_roundtrip_password_only() {
    let password = b"P@ssw0rd-Robust-2026";
    let params = KdfParams::test_params();

    let container = VaultContainer::create_single(password, None, TEST_SECRET, &params).unwrap();

    // Verify 64 KiB block padding: 4096 (header) + 65536 (payload) = 69632 bytes
    assert_eq!(
        container.len(),
        TOTAL_HEADER_REGION + PADDING_BLOCK_SIZE,
        "Total container length must equal 64 KiB block boundary"
    );

    let unlocked = VaultContainer::unlock(&container, password, None).unwrap();
    assert_eq!(unlocked.plaintext.as_slice(), TEST_SECRET);
    assert_eq!(unlocked.slot_index, 0);
}

#[test]
fn test_roundtrip_password_and_keyfile() {
    let password = b"MasterPassphraseWithKeyfile";
    let keyfile = [0x5Au8; 64];
    let params = KdfParams::test_params();

    let container =
        VaultContainer::create_single(password, Some(&keyfile), TEST_SECRET, &params).unwrap();

    let unlocked = VaultContainer::unlock(&container, password, Some(&keyfile)).unwrap();
    assert_eq!(unlocked.plaintext.as_slice(), TEST_SECRET);
}

#[test]
fn test_wrong_password_rejected() {
    let password = b"CorrectPassword";
    let wrong_password = b"IncorrectPassword";
    let params = KdfParams::test_params();

    let container = VaultContainer::create_single(password, None, TEST_SECRET, &params).unwrap();

    let err = VaultContainer::unlock(&container, wrong_password, None).unwrap_err();
    assert!(matches!(err, FormatError::InvalidCredentials));
}

#[test]
fn test_wrong_keyfile_rejected() {
    let password = b"CorrectPassword";
    let keyfile = [0x11u8; 64];
    let wrong_keyfile = [0x22u8; 64];
    let params = KdfParams::test_params();

    let container =
        VaultContainer::create_single(password, Some(&keyfile), TEST_SECRET, &params).unwrap();

    // Wrong keyfile
    let err = VaultContainer::unlock(&container, password, Some(&wrong_keyfile)).unwrap_err();
    assert!(matches!(err, FormatError::InvalidCredentials));

    // Missing keyfile
    let err_missing = VaultContainer::unlock(&container, password, None).unwrap_err();
    assert!(matches!(err_missing, FormatError::InvalidCredentials));
}

#[test]
fn test_header_bit_flips() {
    let password = b"SecurityTestPassphrase";
    let params = KdfParams::test_params();
    let container = VaultContainer::create_single(password, None, TEST_SECRET, &params).unwrap();

    // 1. Bit flip in Magic Bytes (offsets 0..8)
    let mut bad_magic = container.clone();
    bad_magic[0] ^= 0x01;
    let err = VaultContainer::unlock(&bad_magic, password, None).unwrap_err();
    assert!(matches!(err, FormatError::InvalidMagic));

    // 2. Bit flip in Version (offsets 8..10)
    let mut bad_version = container.clone();
    bad_version[8] ^= 0x01;
    let err = VaultContainer::unlock(&bad_version, password, None).unwrap_err();
    assert!(matches!(err, FormatError::UnsupportedVersion(_)));

    // 3. Bit flip in KDF Iterations (offsets 14..18)
    // Changing header bytes modifies AAD or fails KDF sanity, so unlock fails
    let mut bad_kdf_iter = container.clone();
    bad_kdf_iter[14] ^= 0x01;
    let err = VaultContainer::unlock(&bad_kdf_iter, password, None).unwrap_err();
    assert!(matches!(
        err,
        FormatError::InvalidCredentials | FormatError::CorruptedContainer(_)
    ));

    // 4. Bit flip in KDF Memory (offsets 18..22)
    let mut bad_kdf_mem = container.clone();
    bad_kdf_mem[18] ^= 0x01;
    let err = VaultContainer::unlock(&bad_kdf_mem, password, None).unwrap_err();
    assert!(matches!(
        err,
        FormatError::InvalidCredentials | FormatError::CorruptedContainer(_)
    ));

    // 5. Bit flip in Master Salt (offsets 26..58)
    let mut bad_salt = container.clone();
    bad_salt[26] ^= 0x01;
    let err = VaultContainer::unlock(&bad_salt, password, None).unwrap_err();
    assert!(matches!(err, FormatError::InvalidCredentials));
}

#[test]
fn test_slot_bit_flips() {
    let password = b"SlotTamperPassword";
    let params = KdfParams::test_params();
    let container = VaultContainer::create_single(password, None, TEST_SECRET, &params).unwrap();

    let slot_start = HEADER_SIZE; // 128

    // 1. Bit flip in Slot Salt (offset 128..160)
    let mut bad_slot_salt = container.clone();
    bad_slot_salt[slot_start] ^= 0x01;
    let err = VaultContainer::unlock(&bad_slot_salt, password, None).unwrap_err();
    assert!(matches!(err, FormatError::InvalidCredentials));

    // 2. Bit flip in Slot Nonce (offset 160..184)
    let mut bad_slot_nonce = container.clone();
    bad_slot_nonce[slot_start + 32] ^= 0x01;
    let err = VaultContainer::unlock(&bad_slot_nonce, password, None).unwrap_err();
    assert!(matches!(err, FormatError::InvalidCredentials));

    // 3. Bit flip in Slot Ciphertext (offset 184..248)
    let mut bad_slot_ct = container.clone();
    bad_slot_ct[slot_start + 56] ^= 0x01;
    let err = VaultContainer::unlock(&bad_slot_ct, password, None).unwrap_err();
    assert!(matches!(err, FormatError::InvalidCredentials));

    // 4. Bit flip in Slot Poly1305 MAC tag (offset 248..264)
    let mut bad_slot_tag = container.clone();
    bad_slot_tag[slot_start + 120] ^= 0x01;
    let err = VaultContainer::unlock(&bad_slot_tag, password, None).unwrap_err();
    assert!(matches!(err, FormatError::InvalidCredentials));
}

#[test]
fn test_payload_bit_flips() {
    let password = b"PayloadTamperPassword";
    let params = KdfParams::test_params();
    let container = VaultContainer::create_single(password, None, TEST_SECRET, &params).unwrap();

    let payload_start = TOTAL_HEADER_REGION; // 4096

    // 1. Bit flip in Payload Nonce (offset 4096..4120)
    let mut bad_nonce = container.clone();
    bad_nonce[payload_start] ^= 0x01;
    let err = VaultContainer::unlock(&bad_nonce, password, None).unwrap_err();
    assert!(matches!(err, FormatError::Crypto(_)));

    // 2. Bit flip in Payload Ciphertext (offset 4120..end-16)
    let mut bad_ct = container.clone();
    bad_ct[payload_start + 24] ^= 0x01;
    let err = VaultContainer::unlock(&bad_ct, password, None).unwrap_err();
    assert!(matches!(err, FormatError::Crypto(_)));

    // 3. Bit flip in Payload Poly1305 MAC tag (at the end of ciphertext)
    let mut bad_tag = container.clone();
    let last_idx = bad_tag.len() - 1;
    bad_tag[last_idx] ^= 0x01;
    let err = VaultContainer::unlock(&bad_tag, password, None).unwrap_err();
    assert!(matches!(err, FormatError::Crypto(_)));
}

#[test]
fn test_slot_swapping_attack_fails() {
    let primary_pass = b"primary-pass-slot0";
    let hidden_pass = b"hidden-pass-slot1";
    let primary_cap = 65_536;
    let hidden_cap = 65_536;
    let params = KdfParams::test_params();

    let mut container = VaultContainer::create_dual(
        primary_pass,
        None,
        primary_cap,
        b"Primary Data",
        hidden_pass,
        None,
        hidden_cap,
        b"Hidden Data",
        &params,
    )
    .unwrap();

    let slot_0_start = HEADER_SIZE;
    let slot_1_start = HEADER_SIZE + SLOT_SIZE;

    // Swap Slot 0 and Slot 1 in the container table
    let slot_0_bytes = container[slot_0_start..slot_0_start + SLOT_SIZE].to_vec();
    let slot_1_bytes = container[slot_1_start..slot_1_start + SLOT_SIZE].to_vec();

    container[slot_0_start..slot_0_start + SLOT_SIZE].copy_from_slice(&slot_1_bytes);
    container[slot_1_start..slot_1_start + SLOT_SIZE].copy_from_slice(&slot_0_bytes);

    // Unlocking with primary credentials must FAIL because Slot 0's bytes are now tested at slot_index=1,
    // which fails AAD authentication!
    let err_primary = VaultContainer::unlock(&container, primary_pass, None).unwrap_err();
    assert!(matches!(err_primary, FormatError::InvalidCredentials));

    // Unlocking with hidden credentials must also FAIL
    let err_hidden = VaultContainer::unlock(&container, hidden_pass, None).unwrap_err();
    assert!(matches!(err_hidden, FormatError::InvalidCredentials));
}

#[test]
fn test_hidden_vault_isolation_and_extent_cap() {
    let primary_pass = b"primary-duress-pass";
    let hidden_pass = b"real-secret-hidden-pass";
    let primary_cap = 65_536; // 64 KiB
    let hidden_cap = 65_536; // 64 KiB
    let primary_plain = b"Decoy bank account with $42";
    let hidden_plain = b"Real offshore crypto seed and GPG identity";
    let params = KdfParams::test_params();

    let container = VaultContainer::create_dual(
        primary_pass,
        None,
        primary_cap,
        primary_plain,
        hidden_pass,
        None,
        hidden_cap,
        hidden_plain,
        &params,
    )
    .unwrap();

    // 1. Primary unlock
    let unlocked_primary = VaultContainer::unlock(&container, primary_pass, None).unwrap();
    assert_eq!(unlocked_primary.plaintext.as_slice(), primary_plain);
    assert_eq!(unlocked_primary.slot_index, 0);
    assert_eq!(unlocked_primary.slot_data.slot_flags, FLAG_PRIMARY);

    // 2. Hidden unlock
    let unlocked_hidden = VaultContainer::unlock(&container, hidden_pass, None).unwrap();
    assert_eq!(unlocked_hidden.plaintext.as_slice(), hidden_plain);
    assert_eq!(unlocked_hidden.slot_index, 1);
    assert_eq!(unlocked_hidden.slot_data.slot_flags, FLAG_HIDDEN);

    // 3. Extent capacity overflow test:
    // If primary vault tries to save payload larger than primary_cap, it must be rejected!
    let huge_payload = vec![0x42u8; primary_cap as usize]; // Exceeds cap when 50B overhead is added
    let err =
        VaultContainer::save_payload(&unlocked_primary, &huge_payload, &container).unwrap_err();
    assert!(matches!(err, FormatError::ExtentCapacityExceeded { .. }));
}

#[test]
fn test_atomic_write_zero_window_durability() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("production_vault.vlt");
    let password = b"ProductionMasterSecret";
    let params = KdfParams::test_params();

    let v1_data = b"Vault Version 1 Secrets";
    let v1_container = VaultContainer::create_single(password, None, v1_data, &params).unwrap();

    // 1. Initial write
    atomic_write_vault(&vault_path, &v1_container).unwrap();
    assert!(vault_path.exists());

    // Verify unlocked
    let unlocked_v1 =
        VaultContainer::unlock(&fs::read(&vault_path).unwrap(), password, None).unwrap();
    assert_eq!(unlocked_v1.plaintext.as_slice(), v1_data);

    // 2. Modify and write updated vault
    let v2_data = b"Vault Version 2 Updated Secrets with SSH private keys";
    let v2_container = VaultContainer::save_payload(&unlocked_v1, v2_data, &v1_container).unwrap();

    atomic_write_vault(&vault_path, &v2_container).unwrap();

    // Verify live file has V2
    let live_bytes = fs::read(&vault_path).unwrap();
    let unlocked_v2 = VaultContainer::unlock(&live_bytes, password, None).unwrap();
    assert_eq!(unlocked_v2.plaintext.as_slice(), v2_data);

    // Verify rolling backup (.bak) has V1
    let backup_path = dir.path().join("production_vault.vlt.bak");
    assert!(
        backup_path.exists(),
        "Backup file must be created on replace"
    );
    let backup_bytes = fs::read(&backup_path).unwrap();
    let unlocked_backup = VaultContainer::unlock(&backup_bytes, password, None).unwrap();
    assert_eq!(unlocked_backup.plaintext.as_slice(), v1_data);
}

#[test]
fn test_vault_compaction_on_payload_shrink() {
    let dir = tempdir().unwrap();
    let vault_path = dir.path().join("compact.vlt");
    let password = b"CompactionPass!";
    let params = KdfParams::test_params();

    let small_payload = b"baseline-small-vault";
    let baseline_bytes =
        VaultContainer::create_single(password, None, small_payload, &params).unwrap();
    atomic_write_vault(&vault_path, &baseline_bytes).unwrap();
    let baseline_size = fs::metadata(&vault_path).unwrap().len();

    // Grow vault with a ~2 MiB payload (simulating a SecureFile attachment)
    let unlocked_1 = VaultContainer::unlock(&baseline_bytes, password, None).unwrap();
    let large_payload = vec![0xABu8; 2 * 1024 * 1024];
    let grown_bytes =
        VaultContainer::save_to_file(&unlocked_1, &large_payload, &vault_path, &baseline_bytes)
            .unwrap();
    let grown_size = fs::metadata(&vault_path).unwrap().len();
    assert!(
        grown_size > 2 * 1024 * 1024,
        "Grown vault should exceed 2 MiB, got {grown_size}"
    );

    // Purge large payload and save small baseline payload again
    let unlocked_2 = VaultContainer::unlock(&grown_bytes, password, None).unwrap();
    assert_eq!(unlocked_2.plaintext.as_slice(), large_payload.as_slice());
    let compacted_bytes =
        VaultContainer::save_to_file(&unlocked_2, small_payload, &vault_path, &grown_bytes)
            .unwrap();
    let compacted_size = fs::metadata(&vault_path).unwrap().len();

    assert_eq!(
        compacted_size, baseline_size,
        "Compacted .vlt size ({compacted_size}) must shrink back to baseline ({baseline_size})"
    );
    assert_eq!((compacted_size as usize - 4096) % 65_536, 0);

    let unlocked_3 = VaultContainer::unlock(&compacted_bytes, password, None).unwrap();
    assert_eq!(unlocked_3.plaintext.as_slice(), small_payload);
}
