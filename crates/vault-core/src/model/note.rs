//! Secure encrypted Markdown note model.

use crate::{model::login::CustomField, secret::SecretString};
use serde::{Deserialize, Serialize};

/// Complete data for a Secure Note vault item.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureNoteData {
    /// Encrypted Markdown text content.
    pub markdown_content: SecretString,
    /// Arbitrary custom key-value pairs.
    pub custom_fields: Vec<CustomField>,
}
