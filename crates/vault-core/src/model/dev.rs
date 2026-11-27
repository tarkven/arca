//! Developer secret bundle model (.env, API tokens, SSH keys, GPG keys).

use crate::secret::SecretString;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// API token credential record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiToken {
    /// Service or platform name (e.g. "Stripe", "OpenAI", "AWS").
    pub service: String,
    /// Sensitive token value.
    pub token: SecretString,
    /// Expiration timestamp if applicable.
    pub expires_at: Option<i64>,
}

/// SSH keypair credential record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyCredential {
    /// Key type (e.g. "ed25519", "rsa").
    pub key_type: String,
    /// Private key in OpenSSH PEM format.
    pub private_key: SecretString,
    /// Public key string.
    pub public_key: String,
    /// Passphrase protecting the private key.
    pub passphrase: Option<SecretString>,
    /// Fingerprint (SHA256).
    pub fingerprint: String,
    /// Whether this SSH key is exposed to the in-memory SSH agent.
    #[serde(default)]
    pub ssh_agent_enabled: bool,
}

/// GPG key credential record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpgKeyCredential {
    /// Key ID or fingerprint.
    pub key_id: String,
    /// Private key block (ASCII armored).
    pub private_key: SecretString,
    /// Public key block (ASCII armored).
    pub public_key: String,
}

/// Complete data for a Developer Secrets vault item.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevSecretData {
    /// Project identifier (e.g. "payment-service").
    pub project: String,
    /// Target environment (e.g. "production", "staging", "local").
    pub environment: String,
    /// Raw `.env` file content.
    pub env_bundle: SecretString,
    /// Parsed key-value map for direct injection into child processes.
    pub parsed_vars: HashMap<String, SecretString>,
    /// API tokens.
    pub api_tokens: Vec<ApiToken>,
    /// SSH key credentials.
    pub ssh_keys: Vec<SshKeyCredential>,
    /// GPG key credentials.
    pub gpg_keys: Vec<GpgKeyCredential>,
}

impl DevSecretData {
    /// Parses a raw `.env` string into the `parsed_vars` map, ignoring comments and blanks.
    pub fn parse_and_sync_env(&mut self) {
        let mut map = HashMap::new();
        for line in self.env_bundle.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim().to_string();
                let mut val = v.trim().to_string();
                // Strip optional quotes
                if (val.starts_with('"') && val.ends_with('"'))
                    || (val.starts_with('\'') && val.ends_with('\''))
                {
                    val = val[1..val.len() - 1].to_string();
                }
                map.insert(key, SecretString::new(val));
            }
        }
        self.parsed_vars = map;
    }
}
