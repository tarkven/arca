//! In-RAM keyword and fuzzy search engine for unlocked vault items.

use crate::model::{document::VaultDocument, item::ItemData, item::VaultItem};

/// Search score used for ranking results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum MatchRank {
    ExactTitle = 4,
    TitlePrefix = 3,
    TitleSubstring = 2,
    TagOrFieldMatch = 1,
}

/// Searches the unlocked vault document for items matching the query.
///
/// Matches case-insensitively across titles, tags, usernames, projects, filenames,
/// and metadata. Trashed items are excluded.
///
/// # Returns
/// A sorted vector of references to matching `VaultItem`s, ranked by relevance.
#[must_use]
pub fn search_vault<'a>(doc: &'a VaultDocument, query: &str) -> Vec<&'a VaultItem> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return doc.active_items().collect();
    }

    let mut scored: Vec<(MatchRank, &'a VaultItem)> = Vec::new();

    for item in doc.active_items() {
        let title_lower = item.title.to_lowercase();

        if title_lower == q {
            scored.push((MatchRank::ExactTitle, item));
            continue;
        }

        if title_lower.starts_with(&q) {
            scored.push((MatchRank::TitlePrefix, item));
            continue;
        }

        if title_lower.contains(&q) {
            scored.push((MatchRank::TitleSubstring, item));
            continue;
        }

        // Tag matching
        if item.tags.iter().any(|t| t.to_lowercase().contains(&q)) {
            scored.push((MatchRank::TagOrFieldMatch, item));
            continue;
        }

        // Type-specific field matching
        let matches_field = match &item.data {
            ItemData::Login(l) => {
                l.username.to_lowercase().contains(&q)
                    || l.uris.iter().any(|u| u.uri.to_lowercase().contains(&q))
            }
            ItemData::DevSecret(d) => {
                d.project.to_lowercase().contains(&q)
                    || d.environment.to_lowercase().contains(&q)
                    || d.parsed_vars.keys().any(|k| k.to_lowercase().contains(&q))
            }
            ItemData::CryptoWallet(w) => {
                w.network.to_lowercase().contains(&q)
                    || w.addresses.iter().any(|a| {
                        a.label.to_lowercase().contains(&q) || a.address.to_lowercase().contains(&q)
                    })
            }
            ItemData::SecureFile(f) => {
                f.filename.to_lowercase().contains(&q) || f.mime_type.to_lowercase().contains(&q)
            }
            ItemData::Financial(fin) => {
                fin.cardholder_name.to_lowercase().contains(&q)
                    || fin
                        .bank_accounts
                        .iter()
                        .any(|b| b.bank_name.to_lowercase().contains(&q))
            }
            ItemData::SecureNote(_) => false,
        };

        if matches_field {
            scored.push((MatchRank::TagOrFieldMatch, item));
        }
    }

    // Sort by rank descending
    scored.sort_by_key(|b| std::cmp::Reverse(b.0));
    scored.into_iter().map(|(_, item)| item).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::login::LoginData;

    #[test]
    fn test_search_ranking() {
        let mut doc = VaultDocument::new();

        let item1 = VaultItem::new(
            "GitHub Personal",
            ItemData::Login(LoginData {
                username: "octocat".to_string(),
                ..Default::default()
            }),
        );
        let item2 = VaultItem::new(
            "GitHub Work",
            ItemData::Login(LoginData {
                username: "work-dev".to_string(),
                ..Default::default()
            }),
        );
        let item3 = VaultItem::new(
            "GitLab Internal",
            ItemData::Login(LoginData {
                username: "octocat".to_string(),
                ..Default::default()
            }),
        );

        doc.add_item(item1);
        doc.add_item(item2);
        doc.add_item(item3);

        // Search by username
        let results = search_vault(&doc, "octocat");
        assert_eq!(results.len(), 2);

        // Search by title prefix
        let results_github = search_vault(&doc, "github");
        assert_eq!(results_github.len(), 2);
    }
}
