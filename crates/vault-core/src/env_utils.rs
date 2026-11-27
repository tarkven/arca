//! Developer `.env` parsing, layered merging, and zero-leak variable checking.

use crate::{
    error::CoreError,
    model::{document::VaultDocument, item::ItemData},
    secret::SecretString,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Result of comparing `.env.example` required keys against stored `DevSecret` items.
/// Contains zero secret values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvCheckReport {
    /// Required keys that are present in the merged vault environment.
    pub present: Vec<String>,
    /// Required keys missing from the merged vault environment.
    pub missing: Vec<String>,
    /// Extra keys present in the vault environment but not in `.env.example`.
    pub extra: Vec<String>,
}

/// Parses variable names from a `.env.example` file.
///
/// Ignores blank lines and `#` comments, strips optional `export ` prefixes,
/// and extracts the key before `=`.
#[must_use]
pub fn parse_env_example_keys(content: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut seen = BTreeSet::new();

    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let without_export = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);

        let key = without_export
            .split_once('=')
            .map_or(without_export, |(k, _)| k)
            .trim();

        if !key.is_empty() && seen.insert(key.to_string()) {
            keys.push(key.to_string());
        }
    }

    keys
}

/// Merges `DevSecret` environment variables for `project` across ordered `envs` (left-to-right).
///
/// If `envs` is empty, selects the first active `DevSecret` matching `project`.
/// Later environments in `envs` override earlier ones deterministically.
///
/// # Errors
/// Returns `CoreError::ItemNotFound` if no matching `DevSecret` is found.
pub fn merge_dev_secrets(
    doc: &VaultDocument,
    project: &str,
    envs: &[&str],
) -> Result<BTreeMap<String, SecretString>, CoreError> {
    let mut merged: BTreeMap<String, SecretString> = BTreeMap::new();

    if envs.is_empty() {
        let dev_item = doc
            .active_items()
            .find_map(|i| match &i.data {
                ItemData::DevSecret(d) if d.project.eq_ignore_ascii_case(project) => Some(d),
                _ => None,
            })
            .ok_or_else(|| {
                CoreError::ItemNotFound(format!("No DevSecret found for project '{project}'"))
            })?;
        for (k, v) in &dev_item.parsed_vars {
            merged.insert(k.clone(), v.clone());
        }
        return Ok(merged);
    }

    let mut matched_any = false;
    for target_env in envs {
        if let Some(dev_data) = doc.active_items().find_map(|i| match &i.data {
            ItemData::DevSecret(d)
                if d.project.eq_ignore_ascii_case(project)
                    && d.environment.eq_ignore_ascii_case(target_env) =>
            {
                Some(d)
            }
            _ => None,
        }) {
            matched_any = true;
            for (k, v) in &dev_data.parsed_vars {
                merged.insert(k.clone(), v.clone());
            }
        }
    }

    if !matched_any {
        return Err(CoreError::ItemNotFound(format!(
            "No DevSecret found for project '{project}' matching envs {envs:?}"
        )));
    }

    Ok(merged)
}

/// Compares `required_keys` against `merged` without exposing any secret values.
#[must_use]
pub fn check_env_against_example(
    merged: &BTreeMap<String, SecretString>,
    required_keys: &[String],
) -> EnvCheckReport {
    let req_set: BTreeSet<&str> = required_keys.iter().map(String::as_str).collect();
    let mut present = Vec::new();
    let mut missing = Vec::new();
    let mut extra = Vec::new();

    for req in required_keys {
        if merged.contains_key(req) {
            present.push(req.clone());
        } else {
            missing.push(req.clone());
        }
    }

    for key in merged.keys() {
        if !req_set.contains(key.as_str()) {
            extra.push(key.clone());
        }
    }

    EnvCheckReport {
        present,
        missing,
        extra,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{dev::DevSecretData, item::VaultItem};
    use std::collections::HashMap;

    #[test]
    fn test_layered_env_merge_and_check() {
        let mut doc = VaultDocument::new();

        let mut base_vars = HashMap::new();
        base_vars.insert(
            "DB_HOST".to_string(),
            SecretString::new("localhost".to_string()),
        );
        base_vars.insert(
            "LOG_LEVEL".to_string(),
            SecretString::new("debug".to_string()),
        );
        doc.add_item(VaultItem::new(
            "API Base",
            ItemData::DevSecret(DevSecretData {
                project: "api".to_string(),
                environment: "base".to_string(),
                parsed_vars: base_vars,
                ..Default::default()
            }),
        ));

        let mut prod_vars = HashMap::new();
        prod_vars.insert(
            "DB_HOST".to_string(),
            SecretString::new("prod.db.internal".to_string()),
        );
        prod_vars.insert(
            "API_KEY".to_string(),
            SecretString::new("super_secret".to_string()),
        );
        doc.add_item(VaultItem::new(
            "API Prod",
            ItemData::DevSecret(DevSecretData {
                project: "api".to_string(),
                environment: "prod".to_string(),
                parsed_vars: prod_vars,
                ..Default::default()
            }),
        ));

        let merged = merge_dev_secrets(&doc, "api", &["base", "prod"]).expect("merge");
        assert_eq!(
            merged.get("DB_HOST").map(|s| s.expose_secret()),
            Some("prod.db.internal")
        );
        assert_eq!(
            merged.get("LOG_LEVEL").map(|s| s.expose_secret()),
            Some("debug")
        );

        let example = "# Comment\nexport DB_HOST=localhost\nAPI_KEY=\nMISSING_SECRET=changeme\n";
        let req_keys = parse_env_example_keys(example);
        let report = check_env_against_example(&merged, &req_keys);
        assert_eq!(report.present, vec!["DB_HOST", "API_KEY"]);
        assert_eq!(report.missing, vec!["MISSING_SECRET"]);
        assert_eq!(report.extra, vec!["LOG_LEVEL"]);
    }
}
