//! 100% offline vault security health auditor.
//!
//! Analyzes active (non-trashed) items strictly in RAM with zero network calls:
//! - Reused passwords (domain-separated keyed BLAKE3 grouping)
//! - Weak passwords (`zxcvbn` score < 3)
//! - Missing TOTP 2FA on high-value domains (via PSL `eTLD+1`)
//! - Aged passwords (> 365 days without rotation)
//! - Expired or expiring financial cards (within 60 days)
//!
//! Zero-leak invariant: `AuditReport` NEVER contains plaintext passwords or card numbers.

use crate::{
    domain::parse_url_domain,
    generator::evaluate_password_strength,
    model::{document::VaultDocument, item::ItemData},
};
use chrono::{NaiveDate, TimeZone, Utc};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;
use zeroize::Zeroizing;

const HIGH_VALUE_DOMAINS: &[&str] = &[
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "google.com",
    "microsoft.com",
    "apple.com",
    "cloudflare.com",
    "amazon.com",
    "stripe.com",
    "npmjs.com",
    "discord.com",
    "x.com",
    "twitter.com",
    "binance.com",
    "coinbase.com",
    "kraken.com",
    "digitalocean.com",
    "hetzner.com",
    "vercel.com",
    "netlify.com",
    "proton.me",
    "fastmail.com",
    "paypal.com",
    "linear.app",
];

/// Finding severity level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSeverity {
    /// Critical risk (e.g. reused password, very weak password, expired card).
    High,
    /// Moderate risk (e.g. fair/weak password, missing 2FA on high-value site, card expiring soon).
    Medium,
    /// Informational hygiene issue (e.g. password older than 365 days).
    Low,
}

/// Finding category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditCategory {
    /// Password shared across multiple login items.
    ReusedPassword,
    /// Password scored below 3 by `zxcvbn`.
    WeakPassword,
    /// High-value login missing TOTP 2FA.
    MissingTotp,
    /// Password not rotated in over 365 days.
    AgedPassword,
    /// Financial card expired or expiring within 60 days.
    ExpiringCard,
}

/// A single actionable security health finding (contains zero plaintext secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFinding {
    /// UUID of the affected vault item.
    pub item_id: Uuid,
    /// Title of the affected vault item.
    pub item_title: String,
    /// Severity of the finding.
    pub severity: AuditSeverity,
    /// Category of the finding.
    pub category: AuditCategory,
    /// Concise, actionable reason.
    pub reason: String,
}

/// Aggregate counts for the security health audit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSummary {
    /// Total active items inspected.
    pub total_items_audited: usize,
    /// Count of High severity findings.
    pub high_count: usize,
    /// Count of Medium severity findings.
    pub medium_count: usize,
    /// Count of Low severity findings.
    pub low_count: usize,
    /// Count of reused password findings.
    pub reused_count: usize,
    /// Count of weak password findings.
    pub weak_count: usize,
    /// Count of missing TOTP findings.
    pub missing_totp_count: usize,
    /// Count of aged password findings.
    pub aged_count: usize,
    /// Count of expired/expiring card findings.
    pub expiring_card_count: usize,
}

/// Complete offline vault security health audit report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    /// Summary counters.
    pub summary: AuditSummary,
    /// Sorted actionable findings (High -> Medium -> Low).
    pub findings: Vec<AuditFinding>,
}

/// Audits all active (non-trashed) items in `doc` at Unix timestamp `now_unix`.
#[must_use]
pub fn audit_document(doc: &VaultDocument, now_unix: i64) -> AuditReport {
    let mut findings = Vec::new();
    let mut summary = AuditSummary::default();

    // Ephemeral per-audit keyed BLAKE3 key so password hashes cannot be correlated outside RAM.
    let mut hash_key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *hash_key);

    let mut pwd_groups: HashMap<[u8; 32], Vec<(Uuid, String)>> = HashMap::new();

    for item in doc.active_items() {
        summary.total_items_audited += 1;

        match &item.data {
            ItemData::Login(login) => {
                let pwd = login.password.expose_secret();
                if !pwd.is_empty() {
                    // 1. Group for password reuse detection
                    let digest = *blake3::keyed_hash(&hash_key, pwd.as_bytes()).as_bytes();
                    pwd_groups
                        .entry(digest)
                        .or_default()
                        .push((item.id, item.title.clone()));

                    // 2. Weak password detection via offline zxcvbn
                    let strength = evaluate_password_strength(
                        pwd,
                        &[item.title.as_str(), login.username.as_str()],
                    );
                    if strength.score < 3 {
                        let severity = if strength.score <= 1 {
                            AuditSeverity::High
                        } else {
                            AuditSeverity::Medium
                        };
                        let hint = if strength.feedback.is_empty() {
                            format!("Password strength score {}/4.", strength.score)
                        } else {
                            format!(
                                "Password strength {}/4: {}",
                                strength.score, strength.feedback
                            )
                        };
                        findings.push(AuditFinding {
                            item_id: item.id,
                            item_title: item.title.clone(),
                            severity,
                            category: AuditCategory::WeakPassword,
                            reason: hint,
                        });
                    }

                    // 4. Aged password (> 365 days)
                    let last_pwd_change = last_password_change_timestamp(item, pwd);
                    let age_days = (now_unix - last_pwd_change) / 86_400;
                    if age_days > 365 {
                        findings.push(AuditFinding {
                            item_id: item.id,
                            item_title: item.title.clone(),
                            severity: AuditSeverity::Low,
                            category: AuditCategory::AgedPassword,
                            reason: format!("Password has not been rotated in {age_days} days."),
                        });
                    }
                }

                // 3. Missing TOTP 2FA on high-value domains
                if login.totp.is_none() {
                    let matched_high_value = login.uris.iter().find_map(|u| {
                        parse_url_domain(&u.uri).and_then(|pd| {
                            pd.etld_plus_one
                                .filter(|etld| HIGH_VALUE_DOMAINS.contains(&etld.as_str()))
                        })
                    });
                    if let Some(domain) = matched_high_value {
                        findings.push(AuditFinding {
                            item_id: item.id,
                            item_title: item.title.clone(),
                            severity: AuditSeverity::Medium,
                            category: AuditCategory::MissingTotp,
                            reason: format!(
                                "No TOTP 2FA configured for high-value domain ({domain})."
                            ),
                        });
                    }
                }
            }
            ItemData::Financial(fin) => {
                if let Some((is_expired, days_left)) =
                    card_expiry_status(fin.expiry_year, fin.expiry_month, now_unix)
                {
                    if is_expired {
                        findings.push(AuditFinding {
                            item_id: item.id,
                            item_title: item.title.clone(),
                            severity: AuditSeverity::High,
                            category: AuditCategory::ExpiringCard,
                            reason: format!(
                                "Card expired ({:02}/{}).",
                                fin.expiry_month, fin.expiry_year
                            ),
                        });
                    } else if days_left <= 60 {
                        findings.push(AuditFinding {
                            item_id: item.id,
                            item_title: item.title.clone(),
                            severity: AuditSeverity::Medium,
                            category: AuditCategory::ExpiringCard,
                            reason: format!(
                                "Card expires in {days_left} days ({:02}/{}).",
                                fin.expiry_month, fin.expiry_year
                            ),
                        });
                    }
                }
            }
            _ => {}
        }
    }

    // Emit reused password findings
    for (_digest, group) in pwd_groups {
        if group.len() >= 2 {
            let count = group.len();
            for (item_id, item_title) in group {
                findings.push(AuditFinding {
                    item_id,
                    item_title,
                    severity: AuditSeverity::High,
                    category: AuditCategory::ReusedPassword,
                    reason: format!("Password is reused across {count} login items."),
                });
            }
        }
    }

    for f in &findings {
        match f.severity {
            AuditSeverity::High => summary.high_count += 1,
            AuditSeverity::Medium => summary.medium_count += 1,
            AuditSeverity::Low => summary.low_count += 1,
        }
        match f.category {
            AuditCategory::ReusedPassword => summary.reused_count += 1,
            AuditCategory::WeakPassword => summary.weak_count += 1,
            AuditCategory::MissingTotp => summary.missing_totp_count += 1,
            AuditCategory::AgedPassword => summary.aged_count += 1,
            AuditCategory::ExpiringCard => summary.expiring_card_count += 1,
        }
    }

    findings.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.item_title.cmp(&b.item_title))
    });

    AuditReport { summary, findings }
}

fn last_password_change_timestamp(item: &crate::model::item::VaultItem, current_pwd: &str) -> i64 {
    let mut last_change = item.updated_at;
    for rev in item.revisions.iter().rev() {
        if let ItemData::Login(rev_login) = &rev.data {
            if rev_login.password.expose_secret() != current_pwd {
                return last_change;
            }
            last_change = rev.timestamp;
        }
    }
    item.created_at.min(last_change)
}

fn card_expiry_status(expiry_year: u16, expiry_month: u8, now_unix: i64) -> Option<(bool, i64)> {
    if !(1..=12).contains(&expiry_month) || expiry_year < 1970 {
        return None;
    }
    let (next_year, next_month) = if expiry_month == 12 {
        (i32::from(expiry_year) + 1, 1u32)
    } else {
        (i32::from(expiry_year), u32::from(expiry_month) + 1)
    };
    let first_of_next = NaiveDate::from_ymd_opt(next_year, next_month, 1)?;
    let end_of_month = first_of_next.pred_opt()?;
    let now_dt = Utc.timestamp_opt(now_unix, 0).single()?.date_naive();
    let days_left = (end_of_month - now_dt).num_days();
    Some((days_left < 0, days_left))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        financial::FinancialData,
        item::VaultItem,
        login::{LoginData, LoginUri, MatchType, TotpConfig},
    };
    use crate::secret::SecretString;

    #[test]
    fn test_audit_detects_all_categories_and_leaks_zero_secrets() {
        let mut doc = VaultDocument::new();
        let now = Utc
            .with_ymd_and_hms(2026, 11, 27, 12, 0, 0)
            .unwrap()
            .timestamp();

        // 1. Reused + Weak + Missing TOTP + Aged (>365d)
        let mut login1 = VaultItem::new(
            "GitHub Work",
            ItemData::Login(LoginData {
                username: "alice".to_string(),
                password: SecretString::new("password123".to_string()),
                uris: vec![LoginUri {
                    uri: "https://github.com/login".to_string(),
                    match_type: MatchType::BaseDomain,
                }],
                ..Default::default()
            }),
        );
        login1.created_at = now - (400 * 86_400);
        login1.updated_at = now - (400 * 86_400);
        doc.add_item(login1);

        // 2. Reused password with login1, strong? No, same weak password
        let login2 = VaultItem::new(
            "Personal Blog",
            ItemData::Login(LoginData {
                username: "alice".to_string(),
                password: SecretString::new("password123".to_string()),
                uris: vec![LoginUri {
                    uri: "https://myblog.example.org".to_string(),
                    match_type: MatchType::BaseDomain,
                }],
                totp: Some(TotpConfig {
                    secret: SecretString::new("JBSWY3DPEHPK3PXP".to_string()),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        );
        doc.add_item(login2);

        // 3. Expired card
        let expired_card = VaultItem::new(
            "Old Visa",
            ItemData::Financial(FinancialData {
                cardholder_name: "Alice".to_string(),
                card_number: SecretString::new("4111222233339999".to_string()),
                expiry_month: 1,
                expiry_year: 2025,
                cvv: SecretString::new("999".to_string()),
                ..Default::default()
            }),
        );
        doc.add_item(expired_card);

        // 4. Trashed item should be ignored
        let mut trashed = VaultItem::new(
            "Trashed Login",
            ItemData::Login(LoginData {
                username: "bob".to_string(),
                password: SecretString::new("123456".to_string()),
                ..Default::default()
            }),
        );
        trashed.trashed_at = Some(now);
        doc.add_item(trashed);

        let report = audit_document(&doc, now);
        assert_eq!(report.summary.total_items_audited, 3);
        assert_eq!(report.summary.reused_count, 2);
        assert_eq!(report.summary.weak_count, 2);
        assert_eq!(report.summary.missing_totp_count, 1);
        assert_eq!(report.summary.aged_count, 1);
        assert_eq!(report.summary.expiring_card_count, 1);

        let json = serde_json::to_string(&report).expect("serialize audit");
        assert!(!json.contains("password123"));
        assert!(!json.contains("4111222233339999"));
        assert!(!json.contains("JBSWY3DPEHPK3PXP"));
    }
}
