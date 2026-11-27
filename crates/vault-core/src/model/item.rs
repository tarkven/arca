//! Polymorphic item definitions and revision tracking.

use crate::{
    model::{
        dev::DevSecretData, file::SecureFileData, financial::FinancialData, login::LoginData,
        note::SecureNoteData, wallet::CryptoWalletData,
    },
    secret::SecretString,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Maximum number of revisions kept per item to prevent uncontrolled container growth.
pub const MAX_REVISIONS: usize = 20;

/// Snapshot of an item's data at a specific revision point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemRevision {
    /// Unique revision ID.
    pub revision_id: Uuid,
    /// Unix timestamp when this revision was archived.
    pub timestamp: i64,
    /// Previous state of the item's payload data.
    pub data: ItemData,
}

/// Polymorphic enum containing the specific data payload of a vault item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ItemData {
    /// Login credential.
    Login(LoginData),
    /// Developer environment secrets, API tokens, and SSH/GPG keys.
    DevSecret(DevSecretData),
    /// Cryptocurrency wallet and seed phrase.
    CryptoWallet(CryptoWalletData),
    /// Binary attachment file.
    SecureFile(SecureFileData),
    /// Financial card or bank account.
    Financial(FinancialData),
    /// Encrypted Markdown note.
    SecureNote(SecureNoteData),
}

/// Standardized universal item container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItem {
    /// Unique item identifier.
    pub id: Uuid,
    /// Human-readable title.
    pub title: String,
    /// Optional parent folder ID.
    pub folder_id: Option<Uuid>,
    /// Tags for categorization.
    pub tags: Vec<String>,
    /// Favorite flag.
    pub favorite: bool,
    /// General encrypted notes.
    pub notes: SecretString,
    /// Creation timestamp (Unix epoch seconds).
    pub created_at: i64,
    /// Last update timestamp (Unix epoch seconds).
    pub updated_at: i64,
    /// Soft-delete timestamp (None if active, Some(ts) if in trash).
    pub trashed_at: Option<i64>,
    /// Bounded revision history.
    pub revisions: Vec<ItemRevision>,
    /// Typed item payload.
    pub data: ItemData,
}

impl VaultItem {
    /// Creates a new vault item with the given title and payload.
    #[must_use]
    pub fn new(title: &str, data: ItemData) -> Self {
        let now = chrono::Utc::now().timestamp();
        Self {
            id: Uuid::new_v4(),
            title: title.to_string(),
            folder_id: None,
            tags: Vec::new(),
            favorite: false,
            notes: SecretString::default(),
            created_at: now,
            updated_at: now,
            trashed_at: None,
            revisions: Vec::new(),
            data,
        }
    }

    /// Archives the current data into the item's revision history before updating.
    pub fn archive_current_revision(&mut self) {
        let now = chrono::Utc::now().timestamp();
        let rev = ItemRevision {
            revision_id: Uuid::new_v4(),
            timestamp: now,
            data: self.data.clone(),
        };
        self.revisions.push(rev);
        if self.revisions.len() > MAX_REVISIONS {
            self.revisions.remove(0);
        }
        self.updated_at = now;
    }

    /// Returns human-readable item type name.
    #[must_use]
    pub fn type_name(&self) -> &'static str {
        match self.data {
            ItemData::Login(_) => "Login",
            ItemData::DevSecret(_) => "DevSecret",
            ItemData::CryptoWallet(_) => "CryptoWallet",
            ItemData::SecureFile(_) => "SecureFile",
            ItemData::Financial(_) => "Financial",
            ItemData::SecureNote(_) => "SecureNote",
        }
    }
}
