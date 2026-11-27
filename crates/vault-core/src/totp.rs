//! RFC 6238 Time-Based One-Time Password (TOTP) engine.
//!
//! Supports SHA1, SHA256, and SHA512 HMAC algorithms, custom digit lengths (6 or 8),
//! custom time steps, and `otpauth://` URI parsing/export.

use crate::error::CoreError;
use crate::model::login::TotpConfig;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

/// Normalizes and decodes a base32 encoded TOTP secret.
///
/// Strips whitespace, hyphens, and standard padding.
///
/// # Errors
/// Returns `CoreError::Totp` if base32 decoding fails.
pub fn decode_base32_secret(secret_str: &str) -> Result<Vec<u8>, CoreError> {
    let clean: String = secret_str
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_uppercase();

    // Try without padding first, then with padding
    if let Ok(bytes) = data_encoding::BASE32_NOPAD.decode(clean.trim_end_matches('=').as_bytes()) {
        return Ok(bytes);
    }

    if let Ok(bytes) = data_encoding::BASE32.decode(clean.as_bytes()) {
        return Ok(bytes);
    }

    Err(CoreError::Totp(
        "Invalid Base32 characters in TOTP secret".to_string(),
    ))
}

/// Computes the time-step counter $T = \lfloor \frac{\text{time} - T_0}{\text{period}} \rfloor$.
#[must_use]
pub const fn time_step(time_seconds: u64, period: u32) -> u64 {
    if period == 0 {
        return 0;
    }
    time_seconds / (period as u64)
}

/// Returns the number of seconds remaining until the current TOTP code rotates.
#[must_use]
pub const fn remaining_seconds(period: u32, time_seconds: u64) -> u32 {
    if period == 0 {
        return 0;
    }
    period - ((time_seconds % (period as u64)) as u32)
}

/// Generates an RFC 6238 TOTP code for the given configuration and timestamp.
///
/// # Arguments
/// - `config`: TOTP parameters (secret, algorithm, digits, period).
/// - `time_seconds`: Unix timestamp in seconds.
///
/// # Returns
/// Zero-padded numeric TOTP string (e.g. "123456").
///
/// # Errors
/// Returns `CoreError::Totp` if secret cannot be decoded or HMAC fails.
pub fn generate_totp(config: &TotpConfig, time_seconds: u64) -> Result<String, CoreError> {
    let key = decode_base32_secret(config.secret.expose_secret())?;
    let step = time_step(time_seconds, config.period);
    let step_bytes = step.to_be_bytes();

    let hash = match config.algorithm.to_uppercase().as_str() {
        "SHA1" => {
            let mut mac = HmacSha1::new_from_slice(&key)
                .map_err(|e| CoreError::Totp(format!("HMAC-SHA1 init error: {e}")))?;
            mac.update(&step_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        "SHA256" => {
            let mut mac = HmacSha256::new_from_slice(&key)
                .map_err(|e| CoreError::Totp(format!("HMAC-SHA256 init error: {e}")))?;
            mac.update(&step_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        "SHA512" => {
            let mut mac = HmacSha512::new_from_slice(&key)
                .map_err(|e| CoreError::Totp(format!("HMAC-SHA512 init error: {e}")))?;
            mac.update(&step_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        other => {
            return Err(CoreError::Totp(format!(
                "Unsupported TOTP algorithm: {other}"
            )))
        }
    };

    // Dynamic truncation (RFC 4226 Section 5.4)
    let offset = (hash[hash.len() - 1] & 0x0F) as usize;
    let binary_code = (((hash[offset] & 0x7F) as u32) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);

    let digits = config.digits.clamp(6, 8);
    let modulo = 10u32.pow(digits);
    let code = binary_code % modulo;

    Ok(format!("{:0width$}", code, width = digits as usize))
}

/// Parses an `otpauth://totp/...` URI into a `TotpConfig`.
///
/// # Arguments
/// - `uri`: A standard authenticator QR code URI string.
///
/// # Errors
/// Returns `CoreError::Totp` if the URI is malformed, has invalid parameters,
/// or is missing a valid Base32 secret.
pub fn parse_otpauth_uri(uri: &str) -> Result<TotpConfig, CoreError> {
    let trimmed = uri.trim();
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| CoreError::Totp("URI must be a valid otpauth://totp/ URL".to_string()))?;

    if !parsed.scheme().eq_ignore_ascii_case("otpauth")
        || !parsed
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case("totp"))
    {
        return Err(CoreError::Totp(
            "URI must begin with otpauth://totp/".to_string(),
        ));
    }

    let mut secret = None;
    let mut algorithm = "SHA1".to_string();
    let mut digits = 6u32;
    let mut period = 30u32;

    for (k, v) in parsed.query_pairs() {
        match k.to_ascii_lowercase().as_str() {
            "secret" => {
                if !v.trim().is_empty() {
                    secret = Some(v.into_owned());
                }
            }
            "algorithm" => {
                let alg = v.to_ascii_uppercase();
                match alg.as_str() {
                    "SHA1" | "SHA256" | "SHA512" => algorithm = alg,
                    _ => {
                        return Err(CoreError::Totp(format!(
                            "Unsupported TOTP algorithm: {alg}"
                        )));
                    }
                }
            }
            "digits" => {
                let d = v
                    .parse::<u32>()
                    .map_err(|_| CoreError::Totp("Invalid digits parameter in URI".to_string()))?;
                if !(6..=8).contains(&d) {
                    return Err(CoreError::Totp(
                        "TOTP digits must be between 6 and 8".to_string(),
                    ));
                }
                digits = d;
            }
            "period" => {
                let p = v
                    .parse::<u32>()
                    .map_err(|_| CoreError::Totp("Invalid period parameter in URI".to_string()))?;
                if p == 0 || p > 300 {
                    return Err(CoreError::Totp(
                        "TOTP period must be between 1 and 300 seconds".to_string(),
                    ));
                }
                period = p;
            }
            _ => {}
        }
    }

    let secret_str =
        secret.ok_or_else(|| CoreError::Totp("Missing secret parameter in URI".to_string()))?;
    decode_base32_secret(&secret_str)?;

    Ok(TotpConfig {
        secret: secret_str.into(),
        algorithm,
        digits,
        period,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 official test vectors:
    // Seed = "12345678901234567890" (in base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ)
    const RFC_SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn test_rfc_6238_sha1_vectors() {
        let config8 = TotpConfig {
            secret: RFC_SEED.into(),
            algorithm: "SHA1".to_string(),
            digits: 8,
            period: 30,
        };

        let config6 = TotpConfig {
            secret: RFC_SEED.into(),
            algorithm: "SHA1".to_string(),
            digits: 6,
            period: 30,
        };

        // Timestamp 59
        assert_eq!(generate_totp(&config8, 59).unwrap(), "94287082");
        assert_eq!(generate_totp(&config6, 59).unwrap(), "287082");

        // Timestamp 1111111109
        assert_eq!(generate_totp(&config8, 1_111_111_109).unwrap(), "07081804");
        assert_eq!(generate_totp(&config6, 1_111_111_109).unwrap(), "081804");

        // Timestamp 1111111111
        assert_eq!(generate_totp(&config8, 1_111_111_111).unwrap(), "14050471");
        assert_eq!(generate_totp(&config6, 1_111_111_111).unwrap(), "050471");

        // Timestamp 1234567890
        assert_eq!(generate_totp(&config8, 1_234_567_890).unwrap(), "89005924");
        assert_eq!(generate_totp(&config6, 1_234_567_890).unwrap(), "005924");

        // Timestamp 2000000000
        assert_eq!(generate_totp(&config8, 2_000_000_000).unwrap(), "69279037");
        assert_eq!(generate_totp(&config6, 2_000_000_000).unwrap(), "279037");
    }

    #[test]
    fn test_parse_otpauth_uri() {
        let uri = "otpauth://totp/GitHub:octocat?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=GitHub&algorithm=SHA1&digits=6&period=30";
        let config = parse_otpauth_uri(uri).unwrap();
        assert_eq!(
            config.secret.expose_secret(),
            "HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ"
        );
        assert_eq!(config.digits, 6);
        assert_eq!(config.period, 30);
        assert_eq!(config.algorithm, "SHA1");
    }

    #[test]
    fn test_remaining_seconds() {
        assert_eq!(remaining_seconds(30, 0), 30);
        assert_eq!(remaining_seconds(30, 29), 1);
        assert_eq!(remaining_seconds(30, 30), 30);
        assert_eq!(remaining_seconds(30, 31), 29);
    }
}
