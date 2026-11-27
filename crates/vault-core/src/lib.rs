//! `vault-core`: Universal item models, TOTP, password generators, Shamir secret sharing, and in-RAM search.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod domain;
pub mod error;
pub mod generator;
pub mod import;
pub mod model;
pub mod pairing;
pub mod search;
pub mod secret;
pub mod shamir;
pub mod ssh_agent;
pub mod totp;

pub use domain::{match_login_domain, parse_url_domain, MatchOutcome, ParsedDomain};
pub use error::CoreError;
pub use generator::{
    estimate_entropy_bits, evaluate_password_strength, generate_ed25519_ssh_key,
    generate_passphrase, generate_password, GeneratedSshKey, PasswordOptions, PasswordStrength,
};
pub use import::{import_bitwarden_json, import_chrome_csv, import_generic_csv, ImportReport};
pub use model::{
    ApiToken, BankAccount, CryptoAddress, CryptoWalletData, CustomField, CustomFieldType,
    DevSecretData, FinancialData, Folder, GpgKeyCredential, ItemData, ItemRevision, LoginData,
    LoginUri, MatchType, PasskeyCredential, SecureFileData, SecureNoteData, SshKeyCredential,
    TotpConfig, VaultDocument, VaultItem, CURRENT_SCHEMA_VERSION, MAX_REVISIONS,
};
pub use pairing::{
    compute_sas_code, decrypt_frame, derive_session_key, encrypt_frame, EncryptedFrame,
    PairedClientRecord, PairingKeypair,
};
pub use search::search_vault;
pub use secret::{SecretBytes, SecretString};
pub use shamir::{reconstruct_secret, split_secret, RecoveryShard};
pub use ssh_agent::{InMemorySshAgent, SshAgentKey};
pub use totp::{generate_totp, parse_otpauth_uri, remaining_seconds};
