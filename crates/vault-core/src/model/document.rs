//! Root vault document model and CBOR serialization.

use crate::{error::CoreError, model::item::VaultItem};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

/// Current vault document schema version.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Folder for grouping vault items.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Folder {
    /// Folder ID.
    pub id: Uuid,
    /// Human-readable folder name.
    pub name: String,
    /// Parent folder ID if nested.
    pub parent_id: Option<Uuid>,
}

/// The root in-memory document containing all items, folders, and tags.
///
/// Encrypted as a single canonical CBOR document inside the container payload extent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultDocument {
    /// Document schema version.
    pub schema_version: u32,
    /// Creation timestamp (Unix epoch seconds).
    pub created_at: i64,
    /// Last update timestamp (Unix epoch seconds).
    pub updated_at: i64,
    /// All items (active and soft-deleted in trash).
    pub items: Vec<VaultItem>,
    /// Folder hierarchy.
    pub folders: Vec<Folder>,
    /// Global tag list.
    pub tags: Vec<String>,
    /// Permanently purged item tombstones to prevent resurrection during sync merges.
    #[serde(default)]
    pub purged_items: BTreeMap<Uuid, i64>,
}

impl Default for VaultDocument {
    fn default() -> Self {
        let now = chrono::Utc::now().timestamp();
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            created_at: now,
            updated_at: now,
            items: Vec::new(),
            folders: Vec::new(),
            tags: Vec::new(),
            purged_items: BTreeMap::new(),
        }
    }
}

impl VaultDocument {
    /// Creates a fresh empty document.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Serializes the entire document into canonical CBOR binary bytes.
    ///
    /// # Errors
    /// Returns `CoreError::Serialization` if CBOR encoding fails.
    pub fn to_cbor(&self) -> Result<Vec<u8>, CoreError> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf)
            .map_err(|e| CoreError::Serialization(e.to_string()))?;
        Ok(buf)
    }

    /// Deserializes a document from canonical CBOR bytes.
    ///
    /// # Errors
    /// Returns `CoreError::Deserialization` if CBOR decoding fails.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self, CoreError> {
        let doc: Self =
            ciborium::from_reader(bytes).map_err(|e| CoreError::Deserialization(e.to_string()))?;
        Ok(doc)
    }

    /// Adds a new item to the vault.
    pub fn add_item(&mut self, item: VaultItem) {
        self.purged_items.remove(&item.id);
        self.items.push(item);
        self.updated_at = chrono::Utc::now().timestamp();
    }

    /// Returns a reference to an item by its UUID.
    #[must_use]
    pub fn get_item(&self, id: &Uuid) -> Option<&VaultItem> {
        self.items.iter().find(|i| &i.id == id)
    }

    /// Returns a mutable reference to an item by its UUID.
    pub fn get_item_mut(&mut self, id: &Uuid) -> Option<&mut VaultItem> {
        self.updated_at = chrono::Utc::now().timestamp();
        self.items.iter_mut().find(|i| &i.id == id)
    }

    /// Finds the first active item matching the given title (case-insensitive).
    #[must_use]
    pub fn find_item_by_title(&self, title: &str) -> Option<&VaultItem> {
        self.active_items()
            .find(|i| i.title.eq_ignore_ascii_case(title))
    }

    /// Soft-deletes an item by moving it to the trash.
    ///
    /// # Errors
    /// Returns `CoreError::ItemNotFound` if the item ID does not exist.
    pub fn trash_item(&mut self, id: &Uuid) -> Result<(), CoreError> {
        let now = chrono::Utc::now().timestamp();
        let item = self
            .items
            .iter_mut()
            .find(|i| &i.id == id)
            .ok_or_else(|| CoreError::ItemNotFound(id.to_string()))?;

        item.trashed_at = Some(now);
        self.updated_at = now;
        Ok(())
    }

    /// Restores a soft-deleted item from the trash.
    ///
    /// # Errors
    /// Returns `CoreError::ItemNotFound` if the item ID does not exist.
    pub fn restore_item(&mut self, id: &Uuid) -> Result<(), CoreError> {
        let item = self
            .items
            .iter_mut()
            .find(|i| &i.id == id)
            .ok_or_else(|| CoreError::ItemNotFound(id.to_string()))?;

        item.trashed_at = None;
        self.purged_items.remove(id);
        self.updated_at = chrono::Utc::now().timestamp();
        Ok(())
    }

    /// Permanently removes a single item by ID and records a tombstone.
    ///
    /// # Errors
    /// Returns `CoreError::ItemNotFound` if the item ID does not exist.
    pub fn purge_item(&mut self, id: &Uuid) -> Result<(), CoreError> {
        let now = chrono::Utc::now().timestamp();
        let idx = self
            .items
            .iter()
            .position(|i| &i.id == id)
            .ok_or_else(|| CoreError::ItemNotFound(id.to_string()))?;

        self.items.remove(idx);
        self.purged_items.insert(*id, now);
        self.updated_at = now;
        Ok(())
    }

    /// Permanently removes all items in the trash and records tombstones. Returns the number of purged items.
    pub fn purge_trash(&mut self) -> usize {
        let now = chrono::Utc::now().timestamp();
        let mut purged_count = 0;
        self.items.retain(|i| {
            if i.trashed_at.is_some() {
                self.purged_items.insert(i.id, now);
                purged_count += 1;
                false
            } else {
                true
            }
        });
        if purged_count > 0 {
            self.updated_at = now;
        }
        purged_count
    }

    /// Returns an iterator over all active (non-trashed) items.
    pub fn active_items(&self) -> impl Iterator<Item = &VaultItem> {
        self.items.iter().filter(|i| i.trashed_at.is_none())
    }

    /// Returns an iterator over all soft-deleted items currently in the trash.
    pub fn trashed_items(&self) -> impl Iterator<Item = &VaultItem> {
        self.items.iter().filter(|i| i.trashed_at.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::item::ItemData;
    use crate::model::note::SecureNoteData;
    use crate::secret::SecretString;

    #[test]
    fn test_cbor_serialization_roundtrip() {
        let mut doc = VaultDocument::new();
        let item = VaultItem::new(
            "My Secret Note",
            ItemData::SecureNote(SecureNoteData {
                markdown_content: SecretString::new("# Secret Plan\nConfidential notes here."),
                custom_fields: Vec::new(),
            }),
        );
        doc.add_item(item);

        let bytes = doc.to_cbor().unwrap();
        let deserialized = VaultDocument::from_cbor(&bytes).unwrap();

        assert_eq!(doc.items.len(), deserialized.items.len());
        assert_eq!(doc.items[0].title, deserialized.items[0].title);
    }

    #[test]
    fn test_trash_and_purge() {
        let mut doc = VaultDocument::new();
        let item = VaultItem::new(
            "Temporary Note",
            ItemData::SecureNote(SecureNoteData::default()),
        );
        let id = item.id;
        doc.add_item(item);

        assert_eq!(doc.active_items().count(), 1);
        assert_eq!(doc.trashed_items().count(), 0);

        doc.trash_item(&id).unwrap();
        assert_eq!(doc.active_items().count(), 0);
        assert_eq!(doc.trashed_items().count(), 1);

        doc.restore_item(&id).unwrap();
        assert_eq!(doc.active_items().count(), 1);

        doc.trash_item(&id).unwrap();
        let purged = doc.purge_trash();
        assert_eq!(purged, 1);
        assert_eq!(doc.items.len(), 0);
        assert!(doc.purged_items.contains_key(&id));

        // Purge single item
        let item2 = VaultItem::new(
            "Direct Purge",
            ItemData::SecureNote(SecureNoteData::default()),
        );
        let id2 = item2.id;
        doc.add_item(item2);
        assert_eq!(doc.items.len(), 1);
        doc.purge_item(&id2).unwrap();
        assert_eq!(doc.items.len(), 0);
        assert!(doc.purged_items.contains_key(&id2));
    }
}
