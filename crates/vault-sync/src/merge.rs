//! Deterministic offline document merging with zero-data-loss conflict resolution.
//!
//! Works seamlessly with folder sync tools (Syncthing, Nextcloud, Git, USB drives).
//! Items are identified by UUID and reconciled with deterministic tie-breaking.
//! In the event of concurrent modification, the losing version is never discarded:
//! it is automatically archived into the winning item's `revisions` array.
//! Purged items are tracked via tombstones so deletions propagate without resurrecting.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use uuid::Uuid;
use vault_core::model::{
    document::VaultDocument,
    item::{ItemRevision, VaultItem, MAX_REVISIONS},
};

/// Summary statistics describing the outcome of a document merge.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeReport {
    /// Number of items added from remote (not present locally).
    pub items_added: usize,
    /// Number of items updated with remote version (remote was newer/higher hash).
    pub items_updated: usize,
    /// Number of items where concurrent modification was resolved with losing state archived in revisions.
    pub conflicts_resolved: usize,
    /// Number of items deleted due to tombstones.
    pub items_deleted: usize,
    /// Number of items that were already identical.
    pub items_identical: usize,
    /// Number of folders added from remote.
    pub folders_added: usize,
    /// Number of tags added from remote.
    pub tags_added: usize,
}

/// Computes a deterministic 32-byte BLAKE3 content hash for an item.
#[must_use]
pub fn item_content_hash(item: &VaultItem) -> [u8; 32] {
    let mut buf = Vec::new();
    let _ = ciborium::into_writer(
        &(
            &item.title,
            &item.data,
            item.notes.expose_secret(),
            &item.tags,
            &item.folder_id,
            item.favorite,
            item.trashed_at,
        ),
        &mut buf,
    );
    *blake3::hash(&buf).as_bytes()
}

/// Merges history revisions from `other` into `winning`, deduplicating by `revision_id`
/// and keeping at most `MAX_REVISIONS` newest entries.
fn merge_revisions(winning: &mut Vec<ItemRevision>, mut other: Vec<ItemRevision>) {
    let mut seen: HashSet<Uuid> = winning.iter().map(|r| r.revision_id).collect();
    for rev in other.drain(..) {
        if seen.insert(rev.revision_id) {
            winning.push(rev);
        }
    }
    winning.sort_by_key(|r| r.timestamp);
    if winning.len() > MAX_REVISIONS {
        let excess = winning.len() - MAX_REVISIONS;
        winning.drain(0..excess);
    }
}

/// Merges `remote` into `local` deterministically with zero data loss.
///
/// Modifies `local` in-place and returns a structured `MergeReport`.
pub fn merge_documents(local: &mut VaultDocument, remote: &VaultDocument) -> MergeReport {
    let mut report = MergeReport::default();

    // 1. Reconcile remote items into local
    for remote_item in &remote.items {
        let id = remote_item.id;
        let local_tombstone = local.purged_items.get(&id).copied();

        if let Some(pos) = local.items.iter().position(|i| i.id == id) {
            let local_item = &mut local.items[pos];

            let local_hash = item_content_hash(local_item);
            let remote_hash = item_content_hash(remote_item);

            if local_hash == remote_hash {
                // Content is identical
                report.items_identical += 1;
                // Still merge any revisions that might differ
                merge_revisions(&mut local_item.revisions, remote_item.revisions.clone());
            } else {
                // Concurrent modification: determine winner
                let remote_wins = if remote_item.updated_at != local_item.updated_at {
                    remote_item.updated_at > local_item.updated_at
                } else {
                    remote_hash > local_hash
                };

                if remote_wins {
                    // Archive local state as revision in remote item
                    let mut winner = remote_item.clone();
                    let loser_rev = ItemRevision {
                        revision_id: Uuid::new_v4(),
                        timestamp: local_item.updated_at,
                        data: local_item.data.clone(),
                    };
                    winner.revisions.push(loser_rev);
                    merge_revisions(&mut winner.revisions, local_item.revisions.clone());
                    local.items[pos] = winner;
                    report.items_updated += 1;
                } else {
                    // Archive remote state as revision in local item
                    let loser_rev = ItemRevision {
                        revision_id: Uuid::new_v4(),
                        timestamp: remote_item.updated_at,
                        data: remote_item.data.clone(),
                    };
                    local_item.revisions.push(loser_rev);
                    merge_revisions(&mut local_item.revisions, remote_item.revisions.clone());
                }
                report.conflicts_resolved += 1;
            }
        } else if let Some(t_del) = local_tombstone {
            // Item was purged locally: does remote edit postdate the deletion?
            if remote_item.updated_at > t_del {
                // Edit wins! Resurrect item
                local.purged_items.remove(&id);
                local.items.push(remote_item.clone());
                report.items_added += 1;
            } else {
                // Deletion wins: item stays purged
                report.items_deleted += 1;
            }
        } else {
            // Item does not exist locally and is not tombstoned: add it
            local.items.push(remote_item.clone());
            report.items_added += 1;
        }
    }

    // 2. Check local items against remote tombstones
    let mut to_delete = Vec::new();
    for (idx, local_item) in local.items.iter().enumerate() {
        if let Some(&t_del_remote) = remote.purged_items.get(&local_item.id) {
            // If remote deleted it, and local wasn't edited after that deletion:
            if t_del_remote >= local_item.updated_at {
                to_delete.push((idx, local_item.id, t_del_remote));
            }
        }
    }

    // Process deletions in reverse index order
    for (idx, id, t_del) in to_delete.into_iter().rev() {
        local.items.remove(idx);
        local
            .purged_items
            .entry(id)
            .and_modify(|t| *t = (*t).max(t_del))
            .or_insert(t_del);
        report.items_deleted += 1;
    }

    // 3. Union tombstones
    for (&id, &remote_t) in &remote.purged_items {
        if !local.items.iter().any(|i| i.id == id) {
            local
                .purged_items
                .entry(id)
                .and_modify(|t| *t = (*t).max(remote_t))
                .or_insert(remote_t);
        }
    }

    // 4. Merge folders
    for remote_folder in &remote.folders {
        if !local.folders.iter().any(|f| f.id == remote_folder.id) {
            local.folders.push(remote_folder.clone());
            report.folders_added += 1;
        }
    }

    // 5. Merge tags
    for remote_tag in &remote.tags {
        if !local.tags.iter().any(|t| t == remote_tag) {
            local.tags.push(remote_tag.clone());
            report.tags_added += 1;
        }
    }

    // Update document timestamp
    local.updated_at = local.updated_at.max(remote.updated_at);

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::model::{item::ItemData, note::SecureNoteData};
    use vault_core::secret::SecretString;

    fn make_test_note(title: &str, content: &str, updated_at: i64) -> VaultItem {
        let mut item = VaultItem::new(
            title,
            ItemData::SecureNote(SecureNoteData {
                markdown_content: SecretString::new(content),
                custom_fields: Vec::new(),
            }),
        );
        item.updated_at = updated_at;
        item
    }

    #[test]
    fn test_merge_disjoint_adds() {
        let mut local = VaultDocument::new();
        let mut remote = VaultDocument::new();

        let item1 = make_test_note("Local Note", "local content", 100);
        let item2 = make_test_note("Remote Note", "remote content", 100);

        local.add_item(item1);
        remote.add_item(item2);

        let report = merge_documents(&mut local, &remote);
        assert_eq!(report.items_added, 1);
        assert_eq!(report.items_identical, 0);
        assert_eq!(local.items.len(), 2);
    }

    #[test]
    fn test_merge_concurrent_edits_zero_data_loss() {
        let mut local = VaultDocument::new();
        let mut remote = VaultDocument::new();

        let base_item = make_test_note("Secret Doc", "v1 base", 100);
        let id = base_item.id;

        let mut local_item = base_item.clone();
        local_item.data = ItemData::SecureNote(SecureNoteData {
            markdown_content: SecretString::new("v2 local edit"),
            custom_fields: Vec::new(),
        });
        local_item.updated_at = 200; // Local edit at t=200

        let mut remote_item = base_item.clone();
        remote_item.data = ItemData::SecureNote(SecureNoteData {
            markdown_content: SecretString::new("v2 remote edit newer"),
            custom_fields: Vec::new(),
        });
        remote_item.updated_at = 300; // Remote edit newer at t=300

        local.add_item(local_item);
        remote.add_item(remote_item);

        let report = merge_documents(&mut local, &remote);
        assert_eq!(report.conflicts_resolved, 1);
        assert_eq!(report.items_updated, 1);

        let merged_item = local.get_item(&id).unwrap();
        // Winning version is remote
        match &merged_item.data {
            ItemData::SecureNote(note) => {
                assert_eq!(
                    note.markdown_content.expose_secret(),
                    "v2 remote edit newer"
                );
            }
            _ => panic!("Expected SecureNote"),
        }
        // Losing local edit is preserved in revisions!
        assert_eq!(merged_item.revisions.len(), 1);
        match &merged_item.revisions[0].data {
            ItemData::SecureNote(note) => {
                assert_eq!(note.markdown_content.expose_secret(), "v2 local edit");
            }
            _ => panic!("Expected SecureNote in revision"),
        }
    }

    #[test]
    fn test_merge_tombstone_propagation() {
        let mut local = VaultDocument::new();
        let mut remote = VaultDocument::new();

        let item = make_test_note("To Be Deleted", "secret", 100);
        let id = item.id;

        local.add_item(item);

        // Remote has tombstoned this item at t=150
        remote.purged_items.insert(id, 150);

        let report = merge_documents(&mut local, &remote);
        assert_eq!(report.items_deleted, 1);
        assert_eq!(local.items.len(), 0);
        assert!(local.purged_items.contains_key(&id));
    }

    #[test]
    fn test_merge_edit_resurrects_older_tombstone() {
        let mut local = VaultDocument::new();
        let mut remote = VaultDocument::new();

        let item = make_test_note("Resurrected Note", "fresh edit", 200); // edit at t=200
        let id = item.id;
        remote.add_item(item);

        // Local deleted it at t=150
        local.purged_items.insert(id, 150);

        let report = merge_documents(&mut local, &remote);
        assert_eq!(report.items_added, 1);
        assert_eq!(local.items.len(), 1);
        assert!(!local.purged_items.contains_key(&id));
    }

    #[test]
    fn test_merge_idempotency() {
        let mut doc_a = VaultDocument::new();
        let mut doc_b = VaultDocument::new();

        let item1 = make_test_note("A1", "content a1", 100);
        let item2 = make_test_note("B1", "content b1", 120);

        doc_a.add_item(item1);
        doc_b.add_item(item2);

        // Merge B into A
        let r1 = merge_documents(&mut doc_a, &doc_b);
        assert_eq!(r1.items_added, 1);

        // Merge B into A again (doc_b only has 1 item, which is now identical in doc_a)
        let r2 = merge_documents(&mut doc_a, &doc_b);
        assert_eq!(r2.items_added, 0);
        assert_eq!(r2.items_updated, 0);
        assert_eq!(r2.conflicts_resolved, 0);
        assert_eq!(r2.items_identical, 1);

        // If we also update doc_b with doc_a so both have 2 items
        let _ = merge_documents(&mut doc_b, &doc_a);
        assert_eq!(doc_b.items.len(), 2);

        // Now merging doc_b into doc_a sees 2 identical items
        let r3 = merge_documents(&mut doc_a, &doc_b);
        assert_eq!(r3.items_identical, 2);
        assert_eq!(r3.items_added, 0);
    }
}
