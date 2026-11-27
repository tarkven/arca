//! Shamir's Secret Sharing (M-of-N) over GF(256) with BLAKE3 checksum verification.
//!
//! Splits a 32-byte Vault Encryption Key (VEK) into human-readable, checksummed recovery shards:
//! `arca-shard-{index}-of-{n}-{hex_payload}`.

use crate::error::CoreError;
use rand::{rngs::OsRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

const FIELD_SIZE: usize = 256;
const CHECKSUM_LEN: usize = 4;
const SECRET_LEN: usize = 32;
const PAYLOAD_LEN: usize = SECRET_LEN + CHECKSUM_LEN; // 36 bytes

/// Tables for logarithmic multiplication in GF(2^8) with reduction polynomial 0x11b (AES).
struct Gf256 {
    exp: [u8; 512],
    log: [u8; FIELD_SIZE],
}

impl Gf256 {
    const fn init() -> Self {
        let mut exp = [0u8; 512];
        let mut log = [0u8; FIELD_SIZE];
        let mut x = 1u16;

        let mut i = 0;
        while i < 255 {
            exp[i] = x as u8;
            exp[i + 255] = x as u8;
            log[x as usize] = i as u8;

            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11d; // x^8 + x^4 + x^3 + x^2 + 1 (generator 2 has full order 255)
            }
            i += 1;
        }

        Self { exp, log }
    }

    #[inline]
    fn add(a: u8, b: u8) -> u8 {
        a ^ b
    }

    #[inline]
    fn mul(&self, a: u8, b: u8) -> u8 {
        if a == 0 || b == 0 {
            0
        } else {
            let idx = self.log[a as usize] as usize + self.log[b as usize] as usize;
            self.exp[idx]
        }
    }

    #[inline]
    fn div(&self, a: u8, b: u8) -> Result<u8, CoreError> {
        if b == 0 {
            return Err(CoreError::Shamir("Division by zero in GF(256)".to_string()));
        }
        if a == 0 {
            Ok(0)
        } else {
            let idx = (self.log[a as usize] as usize + 255 - self.log[b as usize] as usize) % 255;
            Ok(self.exp[idx])
        }
    }
}

static GF: Gf256 = Gf256::init();

/// A parsed Shamir recovery shard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryShard {
    /// 1-based share index ($x \in 1 \dots N$).
    pub index: u8,
    /// Total number of shares issued ($N$).
    pub total: u8,
    /// Evaluated polynomial values for each of the 36 payload bytes.
    pub bytes: [u8; PAYLOAD_LEN],
}

impl RecoveryShard {
    /// Formats the shard as a standardized human-readable string:
    /// `arca-shard-{index}-of-{total}-{hex}`
    #[must_use]
    pub fn to_shard_string(&self) -> String {
        let hex = data_encoding::HEXLOWER.encode(&self.bytes);
        format!("arca-shard-{}-of-{}-{}", self.index, self.total, hex)
    }

    /// Parses a recovery shard from its formatted string.
    ///
    /// # Errors
    /// Returns `CoreError::Shamir` if formatting or length is invalid.
    pub fn parse(s: &str) -> Result<Self, CoreError> {
        let trimmed = s.trim();
        let parts: Vec<&str> = trimmed.split('-').collect();
        // Expect: "arca", "shard", "<index>", "of", "<total>", "<hex>"
        if parts.len() != 6 || parts[0] != "arca" || parts[1] != "shard" || parts[3] != "of" {
            return Err(CoreError::Shamir(format!(
                "Invalid shard format: expected 'arca-shard-X-of-N-<hex>', found '{trimmed}'"
            )));
        }

        let index: u8 = parts[2]
            .parse()
            .map_err(|_| CoreError::Shamir("Invalid shard index number".to_string()))?;
        let total: u8 = parts[4]
            .parse()
            .map_err(|_| CoreError::Shamir("Invalid shard total count".to_string()))?;

        if index == 0 || index > total {
            return Err(CoreError::Shamir(format!(
                "Shard index {index} is out of valid range (1..={total})"
            )));
        }

        let raw_bytes = data_encoding::HEXLOWER
            .decode(parts[5].as_bytes())
            .map_err(|e| CoreError::Shamir(format!("Invalid hex in shard payload: {e}")))?;

        if raw_bytes.len() != PAYLOAD_LEN {
            return Err(CoreError::Shamir(format!(
                "Shard payload length mismatch: expected {PAYLOAD_LEN} bytes, found {}",
                raw_bytes.len()
            )));
        }

        let mut bytes = [0u8; PAYLOAD_LEN];
        bytes.copy_from_slice(&raw_bytes);

        Ok(Self {
            index,
            total,
            bytes,
        })
    }
}

/// Splits a 32-byte secret (VEK) into $N$ recovery shards with a threshold of $M$.
///
/// Concatenates a 4-byte BLAKE3 checksum to the secret before polynomial evaluation
/// so tampering and insufficient share reconstruction are detected with 99.9999999% certainty.
///
/// # Arguments
/// - `vek`: 32-byte Vault Encryption Key.
/// - `threshold`: Minimum number of shares required to reconstruct ($2 \le M \le N$).
/// - `total_shares`: Total number of shares to generate ($M \le N \le 255$).
///
/// # Returns
/// Vector of formatted shard strings.
///
/// # Errors
/// Returns `CoreError::Shamir` if parameters fall outside valid bounds.
pub fn split_secret(
    vek: &[u8; SECRET_LEN],
    threshold: u8,
    total_shares: u8,
) -> Result<Vec<String>, CoreError> {
    if threshold < 2 {
        return Err(CoreError::Shamir(
            "Threshold M must be at least 2".to_string(),
        ));
    }
    if threshold > total_shares {
        return Err(CoreError::Shamir(
            "Threshold M cannot exceed total shares N".to_string(),
        ));
    }

    // 1. Compute 4-byte BLAKE3 checksum
    let hash = blake3::hash(vek);
    let mut payload = Zeroizing::new([0u8; PAYLOAD_LEN]);
    payload[0..SECRET_LEN].copy_from_slice(vek);
    payload[SECRET_LEN..PAYLOAD_LEN].copy_from_slice(&hash.as_bytes()[0..CHECKSUM_LEN]);

    // 2. Polynomial generation for each byte
    let m = threshold as usize;
    let mut shares_bytes = Zeroizing::new(vec![0u8; (total_shares as usize) * PAYLOAD_LEN]);

    for byte_idx in 0..PAYLOAD_LEN {
        let secret_byte = payload[byte_idx];
        let mut poly = Zeroizing::new(vec![0u8; m]);
        poly[0] = secret_byte;
        for c in poly.iter_mut().skip(1) {
            *c = OsRng.next_u32() as u8;
        }

        // Evaluate at x = 1..=total_shares
        for i in 0..(total_shares as usize) {
            let x = (i + 1) as u8;
            let mut val = 0u8;
            // Horner's method: (((a_{m-1} * x + a_{m-2}) * x + ...) * x + a_0
            for coeff in poly.iter().rev() {
                val = Gf256::add(GF.mul(val, x), *coeff);
            }
            shares_bytes[i * PAYLOAD_LEN + byte_idx] = val;
        }
    }

    // 3. Format into standardized recovery shard strings
    let mut shards = Vec::with_capacity(total_shares as usize);
    for i in 0..(total_shares as usize) {
        let mut arr = [0u8; PAYLOAD_LEN];
        let start = i * PAYLOAD_LEN;
        arr.copy_from_slice(&shares_bytes[start..start + PAYLOAD_LEN]);
        let shard = RecoveryShard {
            index: (i + 1) as u8,
            total: total_shares,
            bytes: arr,
        };
        shards.push(shard.to_shard_string());
        arr.zeroize();
    }

    Ok(shards)
}

/// Reconstructs a 32-byte secret (VEK) from a collection of recovery shards.
///
/// Uses Lagrange polynomial interpolation at $x = 0$ over $GF(2^8)$ and verifies
/// the embedded 4-byte BLAKE3 checksum.
///
/// # Arguments
/// - `shard_strings`: Collection of shard strings (must contain at least $M$ valid unique shards).
///
/// # Returns
/// Reconstructed 32-byte VEK wrapped in `Zeroizing<[u8; 32]>`.
///
/// # Errors
/// Returns `CoreError::Shamir` if fewer than 2 shards are provided, duplicate indices exist,
/// or the 4-byte BLAKE3 checksum verification fails.
pub fn reconstruct_secret(
    shard_strings: &[String],
) -> Result<Zeroizing<[u8; SECRET_LEN]>, CoreError> {
    if shard_strings.len() < 2 {
        return Err(CoreError::Shamir(
            "At least 2 recovery shards are required for reconstruction".to_string(),
        ));
    }

    let mut shards: Vec<RecoveryShard> = Vec::with_capacity(shard_strings.len());
    for s in shard_strings {
        shards.push(RecoveryShard::parse(s)?);
    }

    // Deduplicate by index
    shards.sort_by_key(|s| s.index);
    shards.dedup_by_key(|s| s.index);

    if shards.len() < 2 {
        return Err(CoreError::Shamir(
            "Distinct recovery shards required; duplicates were provided".to_string(),
        ));
    }

    let expected_total = shards[0].total;
    if !shards.iter().all(|s| s.total == expected_total) {
        return Err(CoreError::Shamir(
            "Recovery shards belong to mismatched shard sets (total count differs)".to_string(),
        ));
    }

    let k = shards.len();
    let xs: Vec<u8> = shards.iter().map(|s| s.index).collect();
    let mut reconstructed_payload = Zeroizing::new([0u8; PAYLOAD_LEN]);

    // Lagrange interpolation for each byte at x = 0
    for byte_idx in 0..PAYLOAD_LEN {
        let ys: Vec<u8> = shards.iter().map(|s| s.bytes[byte_idx]).collect();
        let mut secret_byte = 0u8;

        for j in 0..k {
            // Compute Lagrange basis polynomial l_j(0) = \prod_{m != j} (0 - x_m) / (x_j - x_m)
            // In GF(2^8), subtraction is XOR: x_m / (x_j ^ x_m)
            let mut num = 1u8;
            let mut den = 1u8;

            for (m_idx, &xm) in xs.iter().enumerate() {
                if m_idx == j {
                    continue;
                }
                num = GF.mul(num, xm);
                den = GF.mul(den, Gf256::add(xs[j], xm));
            }

            let basis = GF.div(num, den)?;
            let term = GF.mul(ys[j], basis);
            secret_byte = Gf256::add(secret_byte, term);
        }

        reconstructed_payload[byte_idx] = secret_byte;
    }

    // 4. Verify 4-byte BLAKE3 checksum
    let mut recovered_vek = [0u8; SECRET_LEN];
    recovered_vek.copy_from_slice(&reconstructed_payload[0..SECRET_LEN]);

    let expected_hash = blake3::hash(&recovered_vek);
    let expected_checksum = &expected_hash.as_bytes()[0..CHECKSUM_LEN];
    let actual_checksum = &reconstructed_payload[SECRET_LEN..PAYLOAD_LEN];

    if actual_checksum != expected_checksum {
        recovered_vek.zeroize();
        return Err(CoreError::Shamir(
            "Shamir secret reconstruction checksum failed (insufficient shares or corrupted data)"
                .to_string(),
        ));
    }

    Ok(Zeroizing::new(recovered_vek))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shamir_split_and_reconstruct_exact_threshold() {
        let vek = [0x55u8; SECRET_LEN];
        let threshold = 3;
        let total = 5;

        let shards = split_secret(&vek, threshold, total).unwrap();
        assert_eq!(shards.len(), 5);

        // Pick any 3 shares: e.g. shares 0, 2, 4 (indices 1, 3, 5)
        let subset = vec![shards[0].clone(), shards[2].clone(), shards[4].clone()];
        let recovered = reconstruct_secret(&subset).unwrap();
        assert_eq!(*recovered, vek);
    }

    #[test]
    fn test_shamir_insufficient_shares_fails_checksum() {
        let vek = [0x77u8; SECRET_LEN];
        let threshold = 3;
        let total = 5;

        let shards = split_secret(&vek, threshold, total).unwrap();

        // Providing only 2 shares when 3 are required
        let subset = vec![shards[0].clone(), shards[1].clone()];
        let err = reconstruct_secret(&subset).unwrap_err();
        assert!(matches!(err, CoreError::Shamir(_)));
    }

    #[test]
    fn test_shamir_corrupted_shard_fails_checksum() {
        let vek = [0x99u8; SECRET_LEN];
        let threshold = 3;
        let total = 5;

        let shards = split_secret(&vek, threshold, total).unwrap();

        // Corrupt one character in the hex payload of the third shard
        let mut corrupted_shard = shards[2].clone();
        let last_char = if corrupted_shard.ends_with('a') {
            'b'
        } else {
            'a'
        };
        corrupted_shard.pop();
        corrupted_shard.push(last_char);

        let subset = vec![shards[0].clone(), shards[1].clone(), corrupted_shard];
        let err = reconstruct_secret(&subset).unwrap_err();
        assert!(matches!(err, CoreError::Shamir(_)));
    }
}
