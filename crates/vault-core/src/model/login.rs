//! Login credential model.

use crate::secret::{SecretBytes, SecretString};
use serde::{Deserialize, Serialize};

/// URI matching rule for autofill and browser integration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum MatchType {
    /// Matches base domain eTLD+1 (e.g. `example.com` matches `login.example.com`).
    #[default]
    BaseDomain,
    /// Exact host match (e.g. `auth.example.com`).
    ExactHost,
    /// Exact full URL match.
    ExactUrl,
    /// Regular expression match.
    Regex,
}

/// A target URI for a login credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginUri {
    /// Target web address or URI.
    pub uri: String,
    /// Matching rule.
    pub match_type: MatchType,
}

/// Custom key-value field attached to a login or note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomField {
    /// Field label/name.
    pub name: String,
    /// Sensitive field value.
    pub value: SecretString,
    /// Visual presentation hint.
    pub field_type: CustomFieldType,
}

/// Field presentation type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CustomFieldType {
    /// Standard plain text.
    Text,
    /// Hidden masked password.
    Hidden,
    /// Boolean toggle.
    Boolean,
}

/// Passkey / FIDO2 credential record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCredential {
    /// Credential ID byte array.
    pub credential_id: Vec<u8>,
    /// Relying Party ID (e.g. "github.com").
    pub rp_id: String,
    /// User handle.
    pub user_handle: Vec<u8>,
    /// Private key in DER or raw format.
    pub private_key: SecretBytes,
    /// Signature counter.
    pub sign_count: u32,
}

/// Configuration for RFC 6238 TOTP two-factor authentication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpConfig {
    /// Base32 encoded secret key.
    pub secret: SecretString,
    /// Algorithm: SHA1 (default), SHA256, or SHA512.
    pub algorithm: String,
    /// Digits: 6 (default) or 8.
    pub digits: u32,
    /// Time period in seconds (default 30s).
    pub period: u32,
}

impl Default for TotpConfig {
    fn default() -> Self {
        Self {
            secret: SecretString::default(),
            algorithm: "SHA1".to_string(),
            digits: 6,
            period: 30,
        }
    }
}

/// Complete data for a Login vault item.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginData {
    /// Target URIs.
    pub uris: Vec<LoginUri>,
    /// Username or email address.
    pub username: String,
    /// Master password.
    pub password: SecretString,
    /// Optional TOTP configuration.
    pub totp: Option<TotpConfig>,
    /// Account recovery codes.
    pub recovery_codes: Vec<SecretString>,
    /// FIDO2 passkeys.
    pub passkeys: Vec<PasskeyCredential>,
    /// Arbitrary custom key-value pairs.
    pub custom_fields: Vec<CustomField>,
}
