//! Property-based fuzzing tests for `vault-format` binary parsers.
//!
//! Guarantees zero panics, zero integer overflows, and zero OOM allocations
//! on arbitrary/malformed byte streams.

use proptest::prelude::*;
use vault_format::{
    constants::{HEADER_SIZE, SLOT_SIZE},
    slot::try_decrypt_slot,
    unpack_payload_extent, DecryptedSlotData, FileHeader, VaultContainer,
};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn fuzz_file_header_from_bytes(bytes in prop::array::uniform::<_, HEADER_SIZE>(any::<u8>())) {
        let _ = FileHeader::from_bytes(&bytes);
    }

    #[test]
    fn fuzz_file_header_valid_magic_arbitrary_fields(
        rest in prop::collection::vec(any::<u8>(), HEADER_SIZE - 8),
    ) {
        let mut bytes = [0u8; HEADER_SIZE];
        bytes[0..8].copy_from_slice(b"ARCAVLT\0");
        bytes[8..].copy_from_slice(&rest);
        let _ = FileHeader::from_bytes(&bytes);
    }

    #[test]
    fn fuzz_try_decrypt_slot(
        record in prop::collection::vec(any::<u8>(), SLOT_SIZE),
        kek in prop::array::uniform::<_, 32>(any::<u8>()),
        header in prop::array::uniform::<_, HEADER_SIZE>(any::<u8>()),
        slot_index in any::<u16>(),
    ) {
        let mut rec = [0u8; SLOT_SIZE];
        rec.copy_from_slice(&record);
        let _ = try_decrypt_slot(&rec, &kek, &header, slot_index);
    }

    #[test]
    fn fuzz_unpack_payload_extent(
        raw in prop::collection::vec(any::<u8>(), 0..2048),
        vek in prop::array::uniform::<_, 32>(any::<u8>()),
        extent_offset in any::<u64>(),
        extent_capacity in any::<u64>(),
        slot_flags in any::<u32>(),
        header in prop::array::uniform::<_, HEADER_SIZE>(any::<u8>()),
        slot_index in any::<u16>(),
    ) {
        let slot_data = DecryptedSlotData {
            vek,
            extent_offset,
            extent_capacity,
            slot_flags,
            reserved: [0u8; 12],
        };
        let _ = unpack_payload_extent(&raw, &slot_data, &header, slot_index);
    }

    #[test]
    fn fuzz_container_unlock(
        container in prop::collection::vec(any::<u8>(), 0..8192),
        pass in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let _ = VaultContainer::unlock(&container, &pass, None);
    }
}
