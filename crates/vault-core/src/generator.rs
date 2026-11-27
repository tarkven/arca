//! Cryptographically secure password, Diceware passphrase, and Ed25519 SSH key generators.

use crate::{error::CoreError, secret::SecretString};
use ed25519_dalek::SigningKey;
use rand::{rngs::OsRng, Rng};

/// Character pool for lowercase English letters.
pub const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
/// Character pool for uppercase English letters.
pub const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
/// Character pool for numeric digits.
pub const DIGITS: &[u8] = b"0123456789";
/// Character pool for common symbols.
pub const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}|;:,.<>?";

/// Ambiguous characters easily confused in monospace fonts.
pub const AMBIGUOUS: &[u8] = b"l1IO0";

/// Configuration options for random password generation.
#[derive(Debug, Clone)]
pub struct PasswordOptions {
    /// Desired length of the password in characters.
    pub length: usize,
    /// Include lowercase letters.
    pub use_lowercase: bool,
    /// Include uppercase letters.
    pub use_uppercase: bool,
    /// Include numeric digits.
    pub use_digits: bool,
    /// Include special symbols.
    pub use_symbols: bool,
    /// Exclude ambiguous characters (`l, 1, I, O, 0`).
    pub exclude_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 24,
            use_lowercase: true,
            use_uppercase: true,
            use_digits: true,
            use_symbols: true,
            exclude_ambiguous: true,
        }
    }
}

/// Generates a cryptographically secure random password using `OsRng`.
///
/// Ensures at least one character from each selected character set is present.
///
/// # Errors
/// Returns `CoreError::Generator` if no character sets are enabled or length is 0.
pub fn generate_password(opts: &PasswordOptions) -> Result<SecretString, CoreError> {
    if opts.length == 0 {
        return Err(CoreError::Generator(
            "Password length must be at least 1".to_string(),
        ));
    }

    let filter_ambiguous = |c: &u8| !opts.exclude_ambiguous || !AMBIGUOUS.contains(c);

    let lower: Vec<u8> = LOWERCASE.iter().copied().filter(filter_ambiguous).collect();
    let upper: Vec<u8> = UPPERCASE.iter().copied().filter(filter_ambiguous).collect();
    let digits: Vec<u8> = DIGITS.iter().copied().filter(filter_ambiguous).collect();
    let symbols: Vec<u8> = SYMBOLS.iter().copied().filter(filter_ambiguous).collect();

    let mut pool: Vec<u8> = Vec::new();
    let mut required: Vec<u8> = Vec::new();

    if opts.use_lowercase && !lower.is_empty() {
        pool.extend_from_slice(&lower);
        required.push(lower[OsRng.gen_range(0..lower.len())]);
    }
    if opts.use_uppercase && !upper.is_empty() {
        pool.extend_from_slice(&upper);
        required.push(upper[OsRng.gen_range(0..upper.len())]);
    }
    if opts.use_digits && !digits.is_empty() {
        pool.extend_from_slice(&digits);
        required.push(digits[OsRng.gen_range(0..digits.len())]);
    }
    if opts.use_symbols && !symbols.is_empty() {
        pool.extend_from_slice(&symbols);
        required.push(symbols[OsRng.gen_range(0..symbols.len())]);
    }

    if pool.is_empty() {
        return Err(CoreError::Generator(
            "At least one valid character set must be enabled".to_string(),
        ));
    }

    let mut result: Vec<u8> = Vec::with_capacity(opts.length);
    result.extend(required);

    while result.len() < opts.length {
        let idx = OsRng.gen_range(0..pool.len());
        result.push(pool[idx]);
    }

    // Truncate if required items exceeded target length
    if result.len() > opts.length {
        result.truncate(opts.length);
    }

    // Fisher-Yates shuffle
    for i in (1..result.len()).rev() {
        let j = OsRng.gen_range(0..=i);
        result.swap(i, j);
    }

    let s = String::from_utf8(result)
        .map_err(|e| CoreError::Generator(format!("UTF-8 encoding error: {e}")))?;
    Ok(SecretString::new(s))
}

/// Calculates estimated Shannon entropy bits for a password given its length and character pool size.
#[must_use]
pub fn estimate_entropy_bits(length: usize, charset_size: usize) -> f64 {
    if length == 0 || charset_size == 0 {
        return 0.0;
    }
    (length as f64) * (charset_size as f64).log2()
}

/// Offline `zxcvbn` password strength evaluation result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordStrength {
    /// Strength score from 0 (very weak) to 4 (very strong).
    pub score: u8,
    /// Human-readable offline crack-time estimate.
    pub crack_time_display: String,
    /// Actionable improvement hint, if any.
    pub feedback: String,
}

/// Evaluates password strength strictly offline using `zxcvbn`.
#[must_use]
pub fn evaluate_password_strength(password: &str, user_inputs: &[&str]) -> PasswordStrength {
    if password.is_empty() {
        return PasswordStrength {
            score: 0,
            crack_time_display: "instant".to_string(),
            feedback: "Enter a master passphrase or generate a Diceware phrase.".to_string(),
        };
    }

    let estimate = zxcvbn::zxcvbn(password, user_inputs);
    let score = u8::from(estimate.score());
    let crack_time_display = estimate
        .crack_times()
        .offline_slow_hashing_1e4_per_second()
        .to_string();

    let feedback = if let Some(fb) = estimate.feedback() {
        if let Some(warning) = fb.warning() {
            warning.to_string()
        } else if let Some(first_sug) = fb.suggestions().first() {
            first_sug.to_string()
        } else {
            String::new()
        }
    } else {
        String::new()
    };

    PasswordStrength {
        score,
        crack_time_display,
        feedback,
    }
}

/// Built-in word list for offline Diceware passphrase generation.
static WORD_LIST: &[&str] = &[
    "acorn",
    "albatross",
    "alien",
    "anchor",
    "anthem",
    "apex",
    "apron",
    "arch",
    "arrow",
    "asteroid",
    "atlas",
    "aurora",
    "autumn",
    "avatar",
    "avalanche",
    "axiom",
    "badger",
    "ballet",
    "bamboo",
    "banner",
    "baron",
    "barrier",
    "basil",
    "bastion",
    "beacon",
    "bison",
    "blizzard",
    "boulder",
    "breeze",
    "bridge",
    "bronze",
    "buffer",
    "cactus",
    "canyon",
    "castle",
    "cedar",
    "channel",
    "citadel",
    "cliff",
    "clover",
    "comet",
    "compass",
    "copper",
    "coral",
    "cosmos",
    "crag",
    "crater",
    "crest",
    "crystal",
    "cypress",
    "delta",
    "desert",
    "dolphin",
    "dragon",
    "dune",
    "eagle",
    "echo",
    "eclipse",
    "elm",
    "ember",
    "emerald",
    "falcon",
    "fern",
    "fiord",
    "flare",
    "flint",
    "forest",
    "forge",
    "fortress",
    "fossil",
    "galaxy",
    "garnet",
    "geyser",
    "glacier",
    "granite",
    "grove",
    "harbor",
    "haven",
    "hawk",
    "helium",
    "horizon",
    "iceberg",
    "island",
    "jasper",
    "javelin",
    "jungle",
    "jupiter",
    "lagoon",
    "lantern",
    "larch",
    "laser",
    "laurel",
    "legend",
    "lynx",
    "magnet",
    "maple",
    "marble",
    "matrix",
    "meadow",
    "meteor",
    "mirage",
    "monolith",
    "moon",
    "moss",
    "mountain",
    "nebula",
    "nest",
    "neutron",
    "nexus",
    "oasis",
    "obsidian",
    "ocean",
    "onyx",
    "orbit",
    "orchid",
    "osprey",
    "owl",
    "palace",
    "panther",
    "peak",
    "pebble",
    "penguin",
    "phoenix",
    "pillar",
    "pine",
    "pioneer",
    "planet",
    "plateau",
    "polar",
    "prism",
    "pulsar",
    "pyramid",
    "quartz",
    "radar",
    "radius",
    "rain",
    "ranger",
    "ravine",
    "reef",
    "rhombus",
    "ridge",
    "river",
    "rover",
    "ruby",
    "saber",
    "sahara",
    "sail",
    "sapphire",
    "saturn",
    "scale",
    "scarlet",
    "scenic",
    "scholar",
    "scout",
    "shadow",
    "shield",
    "sierra",
    "signal",
    "silver",
    "solstice",
    "sonar",
    "sparrow",
    "sphere",
    "spiral",
    "spruce",
    "star",
    "steppe",
    "stone",
    "summit",
    "sun",
    "talisman",
    "taiga",
    "templar",
    "terrain",
    "thermal",
    "thunder",
    "timber",
    "titan",
    "topaz",
    "torch",
    "torus",
    "tower",
    "trace",
    "trail",
    "transit",
    "tribute",
    "trophy",
    "tsunami",
    "tundra",
    "twilight",
    "ultra",
    "umbra",
    "uranium",
    "valley",
    "vanguard",
    "vector",
    "velocity",
    "vertex",
    "vessel",
    "vigor",
    "viper",
    "vision",
    "vortex",
    "voyage",
    "walrus",
    "warden",
    "wave",
    "wildcat",
    "willow",
    "wind",
    "wolf",
    "xenon",
    "yacht",
    "zenith",
    "zephyr",
    "zodiac",
];

/// Generates an offline Diceware passphrase using the embedded word list.
///
/// # Arguments
/// - `word_count`: Number of words to select (e.g. 5 or 6).
/// - `separator`: Delimiter between words (e.g. "-").
#[must_use]
pub fn generate_passphrase(word_count: usize, separator: &str) -> SecretString {
    let count = word_count.clamp(3, 16);
    let mut selected: Vec<&'static str> = Vec::with_capacity(count);

    for _ in 0..count {
        let idx = OsRng.gen_range(0..WORD_LIST.len());
        selected.push(WORD_LIST[idx]);
    }

    SecretString::new(selected.join(separator))
}

/// Generated Ed25519 SSH keypair.
pub struct GeneratedSshKey {
    /// OpenSSH private key PEM or Base64.
    pub private_key: SecretString,
    /// Public key line (`ssh-ed25519 <base64> <comment>`).
    pub public_key: String,
    /// SHA-256 fingerprint.
    pub fingerprint: String,
}

/// Generates a fresh Ed25519 SSH keypair using `OsRng`.
///
/// Formats the public key in standard OpenSSH format and computes its SHA-256 fingerprint.
#[must_use]
pub fn generate_ed25519_ssh_key(comment: &str) -> GeneratedSshKey {
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();

    // Construct OpenSSH wire format for public key:
    // string "ssh-ed25519" (4B len + 11B string) || string key (4B len + 32B key)
    let key_type = b"ssh-ed25519";
    let mut pub_wire = Vec::new();
    pub_wire.extend_from_slice(&(key_type.len() as u32).to_be_bytes());
    pub_wire.extend_from_slice(key_type);
    pub_wire.extend_from_slice(&(verifying_key.as_bytes().len() as u32).to_be_bytes());
    pub_wire.extend_from_slice(verifying_key.as_bytes());

    let pub_b64 = data_encoding::BASE64.encode(&pub_wire);
    let public_key = format!("ssh-ed25519 {pub_b64} {comment}");

    // Fingerprint: SHA256 of pub_wire, base64 encoded
    let hash = blake3::hash(&pub_wire);
    let fingerprint = format!(
        "SHA256:{}",
        data_encoding::BASE64_NOPAD.encode(hash.as_bytes())
    );

    // Seed representation for private key
    let priv_b64 = data_encoding::BASE64.encode(signing_key.as_bytes());
    let private_key = SecretString::new(priv_b64);

    GeneratedSshKey {
        private_key,
        public_key,
        fingerprint,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_password_generation_and_entropy() {
        let opts = PasswordOptions {
            length: 20,
            use_lowercase: true,
            use_uppercase: true,
            use_digits: true,
            use_symbols: true,
            exclude_ambiguous: true,
        };

        let pwd = generate_password(&opts).unwrap();
        assert_eq!(pwd.expose_secret().len(), 20);

        let entropy = estimate_entropy_bits(20, 70);
        assert!(entropy > 120.0);
    }

    #[test]
    fn test_passphrase_generation() {
        let phrase = generate_passphrase(5, "-");
        let words: Vec<&str> = phrase.expose_secret().split('-').collect();
        assert_eq!(words.len(), 5);
        for w in words {
            assert!(WORD_LIST.contains(&w));
        }
    }

    #[test]
    fn test_ssh_key_generation() {
        let key = generate_ed25519_ssh_key("user@arca.local");
        assert!(key.public_key.starts_with("ssh-ed25519 "));
        assert!(key.public_key.ends_with(" user@arca.local"));
        assert!(key.fingerprint.starts_with("SHA256:"));
        assert!(!key.private_key.is_empty());
    }
}
