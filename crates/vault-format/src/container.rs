//! High-level vault container operations: creation, unlocking, and payload updates.

use crate::{
    constants::{
        FLAG_HIDDEN, FLAG_PRIMARY, HEADER_ALIGN_PADDING, HEADER_SIZE, NUM_SLOTS, SLOT_SIZE,
        TOTAL_HEADER_REGION,
    },
    error::FormatError,
    header::FileHeader,
    payload::{pack_payload_extent, unpack_payload_extent},
    slot::{create_random_slot, encrypt_slot, try_decrypt_slot, DecryptedSlotData},
};
use rand_core::{OsRng, RngCore};
use vault_crypto::{derive_composite_key, derive_kek, KdfParams};
use zeroize::{Zeroize, Zeroizing};

/// Represents an unlocked vault session holding the decrypted VEK and plaintext.
pub struct UnlockedVault {
    /// Physical index of the key slot that unlocked this vault (0..3).
    pub slot_index: u16,
    /// Decrypted slot parameters (containing VEK, extent offset, and capacity).
    pub slot_data: DecryptedSlotData,
    /// Authenticated 128-byte file header bytes.
    pub header_bytes: [u8; HEADER_SIZE],
    /// Decrypted payload plaintext.
    pub plaintext: Zeroizing<Vec<u8>>,
    /// BLAKE3 digest of the container file when it was unlocked, for optimistic concurrency checks.
    pub container_hash: [u8; 32],
}

impl std::fmt::Debug for UnlockedVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockedVault")
            .field("slot_index", &self.slot_index)
            .field("slot_flags", &self.slot_data.slot_flags)
            .field("extent_offset", &self.slot_data.extent_offset)
            .field("extent_capacity", &self.slot_data.extent_capacity)
            .finish()
    }
}

/// In-memory representation of an ARCA container file.
#[derive(Debug, Clone)]
pub struct VaultContainer;

impl VaultContainer {
    /// Creates a standard single-vault container.
    ///
    /// # Arguments
    /// - `passphrase`: User master passphrase.
    /// - `keyfile`: Optional keyfile bytes.
    /// - `initial_plaintext`: Plaintext bytes to store (e.g. empty or initial vault CBOR).
    /// - `kdf_params`: Argon2id parameters.
    ///
    /// # Returns
    /// Complete serialized container byte vector ready to write to disk.
    pub fn create_single(
        passphrase: &[u8],
        keyfile: Option<&[u8]>,
        initial_plaintext: &[u8],
        kdf_params: &KdfParams,
    ) -> Result<Vec<u8>, FormatError> {
        let flags = if keyfile.is_some() { 0x0001 } else { 0x0000 };
        let header = FileHeader::new(kdf_params, flags);
        let header_bytes = header.to_bytes();

        // 1. Setup Slot 0 (Primary)
        let slot_0_data =
            DecryptedSlotData::new_random(TOTAL_HEADER_REGION as u64, 0, FLAG_PRIMARY);

        let mut composite_key = derive_composite_key(passphrase, keyfile, None);
        let mut slot_0_salt = [0u8; 32];
        OsRng.fill_bytes(&mut slot_0_salt);

        let kek = derive_kek(&composite_key, &slot_0_salt, kdf_params)?;
        composite_key.zeroize();

        let slot_0_record = encrypt_slot(&slot_0_data, &kek, &slot_0_salt, &header_bytes, 0)?;

        // Immediately zeroize KEK
        let mut kek_to_drop = kek;
        kek_to_drop.zeroize();

        // 2. Setup Slots 1..3 with indistinguishable CSPRNG noise
        let slot_1_record = create_random_slot();
        let slot_2_record = create_random_slot();
        let slot_3_record = create_random_slot();

        // 3. Header Sector Alignment Padding (2944 bytes)
        let mut align_padding = vec![0u8; HEADER_ALIGN_PADDING];
        OsRng.fill_bytes(&mut align_padding);

        // 4. Pack Primary Payload
        let payload_extent =
            pack_payload_extent(initial_plaintext, &slot_0_data, &header_bytes, 0)?;

        // 5. Assemble on-disk wire format
        let mut container = Vec::with_capacity(TOTAL_HEADER_REGION + payload_extent.len());
        container.extend_from_slice(&header_bytes);
        container.extend_from_slice(&slot_0_record);
        container.extend_from_slice(&slot_1_record);
        container.extend_from_slice(&slot_2_record);
        container.extend_from_slice(&slot_3_record);
        container.extend_from_slice(&align_padding);
        container.extend_from_slice(&payload_extent);

        Ok(container)
    }

    /// Creates a dual-vault container with an independent hidden/duress vault.
    ///
    /// # Arguments
    /// - `primary_passphrase`: Credentials for primary vault.
    /// - `primary_keyfile`: Optional primary keyfile.
    /// - `primary_cap`: Fixed byte cap for primary extent (must be multiple of 64 KiB).
    /// - `primary_plain`: Initial primary plaintext.
    /// - `hidden_passphrase`: Credentials for hidden vault.
    /// - `hidden_keyfile`: Optional hidden keyfile.
    /// - `hidden_cap`: Fixed byte cap for hidden extent (must be multiple of 64 KiB).
    /// - `hidden_plain`: Initial hidden plaintext.
    /// - `kdf_params`: Argon2id parameters.
    #[allow(clippy::too_many_arguments)]
    pub fn create_dual(
        primary_passphrase: &[u8],
        primary_keyfile: Option<&[u8]>,
        primary_cap: u64,
        primary_plain: &[u8],
        hidden_passphrase: &[u8],
        hidden_keyfile: Option<&[u8]>,
        hidden_cap: u64,
        hidden_plain: &[u8],
        kdf_params: &KdfParams,
    ) -> Result<Vec<u8>, FormatError> {
        let flags = if primary_keyfile.is_some() || hidden_keyfile.is_some() {
            0x0001
        } else {
            0x0000
        };
        let header = FileHeader::new(kdf_params, flags);
        let header_bytes = header.to_bytes();

        let primary_offset = TOTAL_HEADER_REGION as u64;
        let hidden_offset = primary_offset + primary_cap;

        // Primary Slot (Slot 0)
        let slot_0_data = DecryptedSlotData::new_random(primary_offset, primary_cap, FLAG_PRIMARY);
        let mut comp_primary = derive_composite_key(primary_passphrase, primary_keyfile, None);
        let mut slot_0_salt = [0u8; 32];
        OsRng.fill_bytes(&mut slot_0_salt);
        let kek_primary = derive_kek(&comp_primary, &slot_0_salt, kdf_params)?;
        comp_primary.zeroize();
        let slot_0_record =
            encrypt_slot(&slot_0_data, &kek_primary, &slot_0_salt, &header_bytes, 0)?;

        // Hidden Slot (Slot 1)
        let slot_1_data = DecryptedSlotData::new_random(hidden_offset, hidden_cap, FLAG_HIDDEN);
        let mut comp_hidden = derive_composite_key(hidden_passphrase, hidden_keyfile, None);
        let mut slot_1_salt = [0u8; 32];
        OsRng.fill_bytes(&mut slot_1_salt);
        let kek_hidden = derive_kek(&comp_hidden, &slot_1_salt, kdf_params)?;
        comp_hidden.zeroize();
        let slot_1_record =
            encrypt_slot(&slot_1_data, &kek_hidden, &slot_1_salt, &header_bytes, 1)?;

        // Slots 2 and 3: CSPRNG noise
        let slot_2_record = create_random_slot();
        let slot_3_record = create_random_slot();

        // Header Alignment Padding
        let mut align_padding = vec![0u8; HEADER_ALIGN_PADDING];
        OsRng.fill_bytes(&mut align_padding);

        // Pack both extents
        let primary_extent = pack_payload_extent(primary_plain, &slot_0_data, &header_bytes, 0)?;
        let hidden_extent = pack_payload_extent(hidden_plain, &slot_1_data, &header_bytes, 1)?;

        let mut container =
            Vec::with_capacity(TOTAL_HEADER_REGION + primary_extent.len() + hidden_extent.len());
        container.extend_from_slice(&header_bytes);
        container.extend_from_slice(&slot_0_record);
        container.extend_from_slice(&slot_1_record);
        container.extend_from_slice(&slot_2_record);
        container.extend_from_slice(&slot_3_record);
        container.extend_from_slice(&align_padding);
        container.extend_from_slice(&primary_extent);
        container.extend_from_slice(&hidden_extent);

        Ok(container)
    }

    /// Attempts to unlock a vault container with user credentials.
    ///
    /// Iterates through key slots 0..3 until a valid slot MAC is authenticated.
    ///
    /// # Errors
    /// Returns `FormatError::InvalidCredentials` if no slot unlocks or credentials fail.
    pub fn unlock(
        container_bytes: &[u8],
        passphrase: &[u8],
        keyfile: Option<&[u8]>,
    ) -> Result<UnlockedVault, FormatError> {
        if container_bytes.len() < TOTAL_HEADER_REGION {
            return Err(FormatError::CorruptedContainer(
                "Container size is smaller than header region".to_string(),
            ));
        }

        let mut header_bytes = [0u8; HEADER_SIZE];
        header_bytes.copy_from_slice(&container_bytes[0..HEADER_SIZE]);
        let header = FileHeader::from_bytes(&header_bytes)?;
        let kdf_params = header.kdf_params();

        let mut composite_key = derive_composite_key(passphrase, keyfile, None);

        // Try slots 0..3
        for slot_idx in 0..NUM_SLOTS {
            let slot_offset = HEADER_SIZE + slot_idx * SLOT_SIZE;
            let mut record = [0u8; SLOT_SIZE];
            record.copy_from_slice(&container_bytes[slot_offset..slot_offset + SLOT_SIZE]);

            let mut salt = [0u8; 32];
            salt.copy_from_slice(&record[0..32]);

            // Derive KEK for this slot
            if let Ok(kek) = derive_kek(&composite_key, &salt, &kdf_params) {
                if let Ok(slot_data) =
                    try_decrypt_slot(&record, &kek, &header_bytes, slot_idx as u16)
                {
                    // Clean up sensitive memory immediately
                    composite_key.zeroize();

                    // Read payload extent
                    let offset = usize::try_from(slot_data.extent_offset).map_err(|_| {
                        FormatError::CorruptedContainer(
                            "Extent offset exceeds platform usize".to_string(),
                        )
                    })?;
                    if offset < TOTAL_HEADER_REGION || offset > container_bytes.len() {
                        return Err(FormatError::CorruptedContainer(
                            "Invalid extent offset in slot".to_string(),
                        ));
                    }

                    let extent_len = if slot_data.extent_capacity > 0 {
                        usize::try_from(slot_data.extent_capacity).map_err(|_| {
                            FormatError::CorruptedContainer(
                                "Extent capacity exceeds platform usize".to_string(),
                            )
                        })?
                    } else {
                        container_bytes.len() - offset
                    };

                    let extent_end = offset.checked_add(extent_len).ok_or_else(|| {
                        FormatError::CorruptedContainer("Payload extent end overflow".to_string())
                    })?;
                    if extent_end > container_bytes.len() {
                        return Err(FormatError::CorruptedContainer(
                            "Payload extent overflows container boundary".to_string(),
                        ));
                    }

                    let raw_extent = &container_bytes[offset..extent_end];
                    let plaintext = unpack_payload_extent(
                        raw_extent,
                        &slot_data,
                        &header_bytes,
                        slot_idx as u16,
                    )?;

                    let container_hash = *blake3::hash(container_bytes).as_bytes();

                    return Ok(UnlockedVault {
                        slot_index: slot_idx as u16,
                        slot_data,
                        header_bytes,
                        plaintext,
                        container_hash,
                    });
                }
            }
        }

        composite_key.zeroize();
        Err(FormatError::InvalidCredentials)
    }

    /// Rotates credentials for the active key slot.
    ///
    /// Re-wraps the in-RAM VEK with a freshly derived KEK (fresh salt + fresh nonce).
    /// The encrypted payload extent is left completely untouched.
    ///
    /// # Arguments
    /// - `container_bytes`: Current container file bytes.
    /// - `unlocked`: Active unlocked vault session.
    /// - `new_passphrase`: New master passphrase.
    /// - `new_keyfile`: Optional new keyfile bytes.
    /// - `new_kdf_params`: Optional custom KDF parameters (defaults to current header params).
    pub fn rotate_slot_credentials(
        container_bytes: &[u8],
        unlocked: &UnlockedVault,
        new_passphrase: &[u8],
        new_keyfile: Option<&[u8]>,
        new_kdf_params: Option<&KdfParams>,
    ) -> Result<Vec<u8>, FormatError> {
        let header = FileHeader::from_bytes(&unlocked.header_bytes)?;
        let kdf_params = new_kdf_params
            .copied()
            .unwrap_or_else(|| header.kdf_params());

        let mut comp = derive_composite_key(new_passphrase, new_keyfile, None);
        let mut new_salt = [0u8; 32];
        OsRng.fill_bytes(&mut new_salt);

        let mut kek = derive_kek(&comp, &new_salt, &kdf_params)?;
        comp.zeroize();

        let new_slot_record = encrypt_slot(
            &unlocked.slot_data,
            &kek,
            &new_salt,
            &unlocked.header_bytes,
            unlocked.slot_index,
        )?;
        kek.zeroize();

        let mut updated = Vec::from(container_bytes);
        let slot_offset = HEADER_SIZE + (unlocked.slot_index as usize) * SLOT_SIZE;
        updated[slot_offset..slot_offset + SLOT_SIZE].copy_from_slice(&new_slot_record);

        Ok(updated)
    }

    /// Upgrades the container's Argon2id KDF parameters in `FileHeader` and re-authenticates
    /// the active key slot and payload extent against the new header AAD.
    ///
    /// Returns `(updated_container_bytes, updated_header_bytes)`.
    ///
    /// # Errors
    /// Returns `FormatError` if KDF validation, slot encryption, or payload packing fails.
    pub fn upgrade_kdf_params(
        container_bytes: &[u8],
        unlocked: &UnlockedVault,
        passphrase: &[u8],
        keyfile: Option<&[u8]>,
        new_kdf_params: &KdfParams,
    ) -> Result<(Vec<u8>, [u8; HEADER_SIZE]), FormatError> {
        new_kdf_params.validate(false)?;
        let mut header = FileHeader::from_bytes(&unlocked.header_bytes)?;
        header.kdf_iterations = new_kdf_params.iterations;
        header.kdf_memory_kib = new_kdf_params.memory_kib;
        header.kdf_parallelism = new_kdf_params.parallelism;
        let new_header_bytes = header.to_bytes();

        let mut comp = derive_composite_key(passphrase, keyfile, None);
        let mut new_salt = [0u8; 32];
        OsRng.fill_bytes(&mut new_salt);

        let mut kek = derive_kek(&comp, &new_salt, new_kdf_params)?;
        comp.zeroize();

        let new_slot_record = encrypt_slot(
            &unlocked.slot_data,
            &kek,
            &new_salt,
            &new_header_bytes,
            unlocked.slot_index,
        )?;
        kek.zeroize();

        let new_extent = pack_payload_extent(
            &unlocked.plaintext,
            &unlocked.slot_data,
            &new_header_bytes,
            unlocked.slot_index,
        )?;

        let mut updated = Vec::from(container_bytes);
        updated[0..HEADER_SIZE].copy_from_slice(&new_header_bytes);
        let slot_offset = HEADER_SIZE + (unlocked.slot_index as usize) * SLOT_SIZE;
        updated[slot_offset..slot_offset + SLOT_SIZE].copy_from_slice(&new_slot_record);

        let offset = usize::try_from(unlocked.slot_data.extent_offset).map_err(|_| {
            FormatError::CorruptedContainer("Extent offset exceeds platform usize".to_string())
        })?;
        if unlocked.slot_data.extent_capacity > 0 {
            let cap = usize::try_from(unlocked.slot_data.extent_capacity).map_err(|_| {
                FormatError::CorruptedContainer(
                    "Extent capacity exceeds platform usize".to_string(),
                )
            })?;
            let end = offset.checked_add(cap).ok_or_else(|| {
                FormatError::CorruptedContainer("Extent bounds overflow".to_string())
            })?;
            if end > updated.len() {
                return Err(FormatError::CorruptedContainer(
                    "Extent bounds out of file range".to_string(),
                ));
            }
            updated[offset..end].copy_from_slice(&new_extent);
        } else {
            updated.truncate(offset);
            updated.extend_from_slice(&new_extent);
        }

        Ok((updated, new_header_bytes))
    }

    /// Recovers a vault slot using a reconstructed Vault Encryption Key (VEK)
    /// (e.g. from Shamir's Secret Sharing) and re-wraps it under new master credentials.
    ///
    /// # Arguments
    /// - `container_bytes`: Raw container file bytes.
    /// - `slot_index`: Physical slot index (0..3) to rewrite.
    /// - `recovered_vek`: 32-byte VEK reconstructed via Shamir SSS.
    /// - `new_passphrase`: New master passphrase.
    /// - `new_keyfile`: Optional new keyfile.
    /// - `kdf_params`: Argon2id parameters.
    pub fn recover_with_vek(
        container_bytes: &[u8],
        slot_index: u16,
        recovered_vek: &[u8; 32],
        new_passphrase: &[u8],
        new_keyfile: Option<&[u8]>,
        kdf_params: &KdfParams,
    ) -> Result<Vec<u8>, FormatError> {
        if (slot_index as usize) >= NUM_SLOTS {
            return Err(FormatError::CorruptedContainer(
                "Invalid slot index for recovery".to_string(),
            ));
        }

        let mut header_bytes = [0u8; HEADER_SIZE];
        header_bytes.copy_from_slice(&container_bytes[0..HEADER_SIZE]);

        // Auto-detect the extent layout by verifying against the actual container payload
        let mut detected_layout: Option<(u64, u64, u32)> = None;

        let mut candidate_offsets = vec![TOTAL_HEADER_REGION as u64];
        if slot_index > 0 {
            let mut off = (TOTAL_HEADER_REGION + 65_536) as u64;
            while (off as usize) < container_bytes.len() {
                candidate_offsets.push(off);
                off += 65_536;
            }
        }

        let mut candidate_capacities = vec![0u64];
        let mut cap = 65_536u64;
        while (cap as usize) <= container_bytes.len().saturating_sub(TOTAL_HEADER_REGION) {
            candidate_capacities.push(cap);
            cap += 65_536;
        }

        let candidate_flags = if slot_index == 0 {
            vec![FLAG_PRIMARY]
        } else {
            vec![FLAG_HIDDEN, FLAG_PRIMARY]
        };

        'outer: for &offset in &candidate_offsets {
            for &capacity in &candidate_capacities {
                for &flags in &candidate_flags {
                    let off = offset as usize;
                    let extent_len = if capacity > 0 {
                        capacity as usize
                    } else {
                        container_bytes.len().saturating_sub(off)
                    };

                    if off + extent_len > container_bytes.len()
                        || extent_len < crate::payload::PAYLOAD_OVERHEAD
                    {
                        continue;
                    }

                    let test_slot_data = DecryptedSlotData {
                        vek: *recovered_vek,
                        extent_offset: offset,
                        extent_capacity: capacity,
                        slot_flags: flags,
                        reserved: [0u8; 12],
                    };

                    let raw_extent = &container_bytes[off..off + extent_len];
                    if crate::payload::unpack_payload_extent(
                        raw_extent,
                        &test_slot_data,
                        &header_bytes,
                        slot_index,
                    )
                    .is_ok()
                    {
                        detected_layout = Some((offset, capacity, flags));
                        break 'outer;
                    }
                }
            }
        }

        let (extent_offset, extent_capacity, slot_flags) = detected_layout.ok_or_else(|| {
            FormatError::CorruptedContainer(
                "Unable to verify payload extent matching recovered VEK".to_string(),
            )
        })?;

        let slot_data = DecryptedSlotData {
            vek: *recovered_vek,
            extent_offset,
            extent_capacity,
            slot_flags,
            reserved: [0u8; 12],
        };

        let mut comp = derive_composite_key(new_passphrase, new_keyfile, None);
        let mut slot_salt = [0u8; 32];
        OsRng.fill_bytes(&mut slot_salt);

        let mut kek = derive_kek(&comp, &slot_salt, kdf_params)?;
        comp.zeroize();

        let new_record = encrypt_slot(&slot_data, &kek, &slot_salt, &header_bytes, slot_index)?;
        kek.zeroize();

        let mut updated = Vec::from(container_bytes);
        let slot_offset = HEADER_SIZE + (slot_index as usize) * SLOT_SIZE;
        updated[slot_offset..slot_offset + SLOT_SIZE].copy_from_slice(&new_record);

        Ok(updated)
    }

    /// Verifies that the on-disk file has not been modified since it was unlocked.
    ///
    /// # Errors
    /// Returns `FormatError::ConcurrentModification` if the file hash changed.
    pub fn verify_concurrency(
        target_path: &std::path::Path,
        expected_hash: &[u8; 32],
    ) -> Result<(), FormatError> {
        if target_path.exists() {
            let current = std::fs::read(target_path)?;
            let current_hash = blake3::hash(&current);
            if current_hash.as_bytes() != expected_hash {
                return Err(FormatError::ConcurrentModification);
            }
        }
        Ok(())
    }

    /// Atomically saves an updated vault container to disk with concurrency verification.
    pub fn save_to_file(
        unlocked: &UnlockedVault,
        new_plaintext: &[u8],
        target_path: &std::path::Path,
        container_bytes: &[u8],
    ) -> Result<Vec<u8>, FormatError> {
        Self::verify_concurrency(target_path, &unlocked.container_hash)?;
        let updated_bytes = Self::save_payload(unlocked, new_plaintext, container_bytes)?;
        crate::atomic::atomic_write_vault(target_path, &updated_bytes)?;
        Ok(updated_bytes)
    }

    /// Saves updated plaintext into a container byte buffer.
    ///
    /// Preserves existing key slots completely untouched. Re-encrypts the payload extent
    /// using subkeys derived from the in-RAM VEK (no KEK required).
    pub fn save_payload(
        unlocked: &UnlockedVault,
        new_plaintext: &[u8],
        container_bytes: &[u8],
    ) -> Result<Vec<u8>, FormatError> {
        let new_extent = pack_payload_extent(
            new_plaintext,
            &unlocked.slot_data,
            &unlocked.header_bytes,
            unlocked.slot_index,
        )?;

        let offset = unlocked.slot_data.extent_offset as usize;
        let mut updated = Vec::from(container_bytes);

        if unlocked.slot_data.extent_capacity > 0 {
            let cap = unlocked.slot_data.extent_capacity as usize;
            if offset + cap > updated.len() {
                return Err(FormatError::CorruptedContainer(
                    "Extent bounds out of file range".to_string(),
                ));
            }
            updated[offset..offset + cap].copy_from_slice(&new_extent);
        } else {
            // Auto-grow to EOF
            updated.truncate(offset);
            updated.extend_from_slice(&new_extent);
        }

        Ok(updated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::PADDING_BLOCK_SIZE;

    #[test]
    fn test_container_single_vault_lifecycle() {
        let pass = b"my-master-password";
        let kf = b"64-byte-random-keyfile-material-12345678901234567890123456789012";
        let initial_data = b"Encrypted secrets data version 1";
        let params = KdfParams::test_params();

        // 1. Create container
        let container_bytes =
            VaultContainer::create_single(pass, Some(kf), initial_data, &params).unwrap();

        // Container size must be 4096 (header) + 65536 (payload) = 69632
        assert_eq!(
            container_bytes.len(),
            TOTAL_HEADER_REGION + PADDING_BLOCK_SIZE
        );

        // 2. Unlock container
        let unlocked = VaultContainer::unlock(&container_bytes, pass, Some(kf)).unwrap();
        assert_eq!(unlocked.plaintext.as_slice(), initial_data);
        assert_eq!(unlocked.slot_index, 0);

        // 3. Save modified payload without touching key slot
        let updated_data = b"Updated secrets: added AWS keys and bank login";
        let updated_container =
            VaultContainer::save_payload(&unlocked, updated_data, &container_bytes).unwrap();

        // Size remains padded
        assert_eq!(
            updated_container.len(),
            TOTAL_HEADER_REGION + PADDING_BLOCK_SIZE
        );

        // Header and slots must be 100% byte-for-byte identical to original
        assert_eq!(
            &container_bytes[0..TOTAL_HEADER_REGION],
            &updated_container[0..TOTAL_HEADER_REGION],
            "Key slots and header must remain immutable on save"
        );

        // 4. Re-unlock and verify updated data
        let re_unlocked = VaultContainer::unlock(&updated_container, pass, Some(kf)).unwrap();
        assert_eq!(re_unlocked.plaintext.as_slice(), updated_data);
    }

    #[test]
    fn test_container_dual_vault_hidden_isolation() {
        let primary_pass = b"primary-decoy-password";
        let hidden_pass = b"hidden-true-vault-password";
        let primary_cap = 65_536; // 64 KiB
        let hidden_cap = 65_536; // 64 KiB
        let primary_plain = b"Harmless decoy passwords for duress";
        let hidden_plain = b"Critical real Bitcoin wallet seed and API keys";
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

        // Unlock with primary credentials -> gets primary data
        let unlocked_primary = VaultContainer::unlock(&container, primary_pass, None).unwrap();
        assert_eq!(unlocked_primary.plaintext.as_slice(), primary_plain);
        assert_eq!(unlocked_primary.slot_index, 0);

        // Unlock with hidden credentials -> gets hidden data
        let unlocked_hidden = VaultContainer::unlock(&container, hidden_pass, None).unwrap();
        assert_eq!(unlocked_hidden.plaintext.as_slice(), hidden_plain);
        assert_eq!(unlocked_hidden.slot_index, 1);
    }

    #[test]
    fn test_rotate_slot_credentials() {
        let old_pass = b"old-passphrase";
        let new_pass = b"new-passphrase-2026";
        let new_kf = b"new-keyfile-material-64-bytes-random-noise-here-1234567890123456";
        let plaintext = b"Sensitive persistent secret notes";
        let params = KdfParams::test_params();

        let container = VaultContainer::create_single(old_pass, None, plaintext, &params).unwrap();

        let unlocked = VaultContainer::unlock(&container, old_pass, None).unwrap();

        // Rotate credentials to new passphrase + new keyfile
        let rotated = VaultContainer::rotate_slot_credentials(
            &container,
            &unlocked,
            new_pass,
            Some(new_kf),
            None,
        )
        .unwrap();

        // Old credentials must fail
        assert!(VaultContainer::unlock(&rotated, old_pass, None).is_err());

        // New credentials must succeed and decrypt identical plaintext
        let re_unlocked = VaultContainer::unlock(&rotated, new_pass, Some(new_kf)).unwrap();
        assert_eq!(re_unlocked.plaintext.as_slice(), plaintext);
        assert_eq!(re_unlocked.slot_data.vek, unlocked.slot_data.vek);
    }

    #[test]
    fn test_recover_with_vek() {
        let pass = b"original-pass";
        let plaintext = b"Vault payload to be recovered";
        let params = KdfParams::test_params();

        let container = VaultContainer::create_single(pass, None, plaintext, &params).unwrap();

        let unlocked = VaultContainer::unlock(&container, pass, None).unwrap();
        let original_vek = unlocked.slot_data.vek;

        // Simulate recovering VEK via Shamir SSS and resetting password to a new one
        let new_pass = b"brand-new-recovered-passphrase";
        let recovered_container =
            VaultContainer::recover_with_vek(&container, 0, &original_vek, new_pass, None, &params)
                .unwrap();

        // Unlocking with new passphrase succeeds and yields identical data
        let unlocked_recovered =
            VaultContainer::unlock(&recovered_container, new_pass, None).unwrap();
        assert_eq!(unlocked_recovered.plaintext.as_slice(), plaintext);
        assert_eq!(unlocked_recovered.slot_data.vek, original_vek);
    }

    #[test]
    fn test_verify_concurrency_detection() {
        use tempfile::tempdir;
        let dir = tempdir().unwrap();
        let vault_path = dir.path().join("concurrency_test.vlt");

        let pass = b"pass123";
        let params = KdfParams::test_params();
        let container = VaultContainer::create_single(pass, None, b"Data", &params).unwrap();

        crate::atomic::atomic_write_vault(&vault_path, &container).unwrap();

        let unlocked = VaultContainer::unlock(&container, pass, None).unwrap();

        // Concurrent process updates file
        let modified_container =
            VaultContainer::create_single(pass, None, b"ConcurrentData", &params).unwrap();
        crate::atomic::atomic_write_vault(&vault_path, &modified_container).unwrap();

        // Attempting to save with old session must fail with ConcurrentModification
        let err = VaultContainer::save_to_file(&unlocked, b"MyData", &vault_path, &container)
            .unwrap_err();

        assert!(matches!(err, FormatError::ConcurrentModification));
    }
}
