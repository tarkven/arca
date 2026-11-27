//! Data models for the ARCA universal secrets container.

pub mod dev;
pub mod document;
pub mod file;
pub mod financial;
pub mod item;
pub mod login;
pub mod note;
pub mod wallet;

pub use dev::{ApiToken, DevSecretData, GpgKeyCredential, SshKeyCredential};
pub use document::{Folder, VaultDocument, CURRENT_SCHEMA_VERSION};
pub use file::SecureFileData;
pub use financial::{BankAccount, FinancialData};
pub use item::{ItemData, ItemRevision, VaultItem, MAX_REVISIONS};
pub use login::{
    CustomField, CustomFieldType, LoginData, LoginUri, MatchType, PasskeyCredential, TotpConfig,
};
pub use note::SecureNoteData;
pub use wallet::{CryptoAddress, CryptoWalletData};
