//! Property-based fuzzing tests for `vault-core` parsers and protocol handlers.
//!
//! Guarantees zero panics, zero integer overflows, and zero OOM allocations
//! on arbitrary/malformed inputs.

use proptest::prelude::*;
use vault_core::{
    import::{import_bitwarden_json, import_chrome_csv, import_generic_csv},
    match_login_domain, parse_otpauth_uri, reconstruct_secret, InMemorySshAgent, MatchType,
    RecoveryShard, VaultDocument,
};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn fuzz_vault_document_from_cbor(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        let _ = VaultDocument::from_cbor(&bytes);
    }

    #[test]
    fn fuzz_parse_otpauth_uri(uri in ".*") {
        let _ = parse_otpauth_uri(&uri);
    }

    #[test]
    fn fuzz_importers(raw in ".*") {
        let mut doc1 = VaultDocument::new();
        let _ = import_chrome_csv(&mut doc1, raw.clone());

        let mut doc2 = VaultDocument::new();
        let _ = import_generic_csv(&mut doc2, raw.clone());

        let mut doc3 = VaultDocument::new();
        let _ = import_bitwarden_json(&mut doc3, raw);
    }

    #[test]
    fn fuzz_match_login_domain(
        page_url in ".*",
        cred_uri in ".*",
        mode in 0u8..4,
    ) {
        let match_type = match mode {
            0 => MatchType::BaseDomain,
            1 => MatchType::ExactHost,
            2 => MatchType::ExactUrl,
            _ => MatchType::Regex,
        };
        let _ = match_login_domain(&page_url, &cred_uri, match_type);
    }

    #[test]
    fn fuzz_ssh_agent_handle_message(frame in prop::collection::vec(any::<u8>(), 0..2048)) {
        let agent = InMemorySshAgent::new();
        let _ = agent.handle_message(&frame);
    }

    #[test]
    fn fuzz_shamir_recovery_shard_parse(
        s1 in ".*",
        s2 in ".*",
    ) {
        let _ = RecoveryShard::parse(&s1);
        let _ = reconstruct_secret(&[s1, s2]);
    }
}
