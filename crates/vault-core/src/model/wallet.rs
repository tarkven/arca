//! Cryptocurrency wallet and seed phrase model.

use crate::secret::SecretString;
use serde::{Deserialize, Serialize};

/// Address record for a blockchain network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoAddress {
    /// Human label (e.g. "Primary Staking", "Savings").
    pub label: String,
    /// Public blockchain address.
    pub address: String,
}

/// Complete data for a Cryptocurrency Wallet vault item.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoWalletData {
    /// Blockchain network (e.g. "Bitcoin", "Ethereum", "Solana", "Cosmos").
    pub network: String,
    /// 12, 18, or 24 word BIP-39 mnemonic seed phrase.
    pub seed_phrase: SecretString,
    /// Optional BIP-39 passphrase / 25th word.
    pub passphrase: Option<SecretString>,
    /// Hierarchical Deterministic derivation path (e.g. "m/44'/60'/0'/0/0").
    pub derivation_path: String,
    /// Public addresses.
    pub addresses: Vec<CryptoAddress>,
    /// Raw private keys (hex/WIF).
    pub private_keys: Vec<SecretString>,
    /// Specific network or contract notes.
    pub notes: SecretString,
}
