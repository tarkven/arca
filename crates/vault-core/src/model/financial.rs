//! Financial records model (credit/debit cards, bank accounts).

use crate::secret::SecretString;
use serde::{Deserialize, Serialize};

/// Bank account details record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BankAccount {
    /// Bank or financial institution name.
    pub bank_name: String,
    /// Routing number (ABA).
    pub routing_number: String,
    /// Account number.
    pub account_number: SecretString,
    /// International Bank Account Number (IBAN).
    pub iban: Option<SecretString>,
    /// SWIFT / BIC code.
    pub swift_bic: Option<String>,
    /// Indian Financial System Code (IFSC) if applicable.
    pub ifsc: Option<String>,
}

/// Complete data for a Financial Card / Bank Account vault item.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinancialData {
    /// Name on card.
    pub cardholder_name: String,
    /// Primary account / card number.
    pub card_number: SecretString,
    /// Expiration month (1..12).
    pub expiry_month: u8,
    /// Expiration year (e.g. 2028).
    pub expiry_year: u16,
    /// Security CVV / CVC code.
    pub cvv: SecretString,
    /// ATM PIN.
    pub pin: Option<SecretString>,
    /// Linked bank accounts.
    pub bank_accounts: Vec<BankAccount>,
    /// Billing address or notes.
    pub billing_notes: SecretString,
}
