//! Argon2id Key Derivation Function (KDF) implementation.
//!
//! Conforms to RFC 9106 memory-hard KDF standards for Key Encryption Key (KEK) derivation.

use crate::error::CryptoError;
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

/// Default Argon2id iterations (t_cost = 3).
pub const DEFAULT_ITERATIONS: u32 = 3;
/// Default Argon2id memory cost (m_cost = 64 MiB = 65,536 KiB).
pub const DEFAULT_MEMORY_KIB: u32 = 65_536;
/// Default Argon2id parallelism (p_cost = 4 lanes).
pub const DEFAULT_PARALLELISM: u32 = 4;

/// Minimum allowable memory cost (8 MiB = 8,192 KiB).
pub const MIN_MEMORY_KIB: u32 = 8_192;
/// Minimum allowable iterations.
pub const MIN_ITERATIONS: u32 = 1;
/// Minimum allowable parallelism.
pub const MIN_PARALLELISM: u32 = 1;

/// Parameters governing Argon2id memory-hard key derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Number of passes over memory (t_cost).
    pub iterations: u32,
    /// Memory size in KiB (m_cost).
    pub memory_kib: u32,
    /// Number of parallel threads/lanes (p_cost).
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            iterations: DEFAULT_ITERATIONS,
            memory_kib: DEFAULT_MEMORY_KIB,
            parallelism: DEFAULT_PARALLELISM,
        }
    }
}

impl KdfParams {
    /// Creates a fast parameter set for unit testing to keep test runs instantaneous.
    #[must_use]
    pub const fn test_params() -> Self {
        Self {
            iterations: 1,
            memory_kib: 1024, // 1 MiB for rapid test execution
            parallelism: 1,
        }
    }

    /// Validates parameters against security thresholds.
    ///
    /// # Errors
    /// Returns `CryptoError::InvalidKdfParams` if parameters fall below safe floors.
    pub fn validate(&self, allow_test_params: bool) -> Result<(), CryptoError> {
        let min_mem = if allow_test_params {
            1024
        } else {
            MIN_MEMORY_KIB
        };
        if self.memory_kib < min_mem {
            return Err(CryptoError::InvalidKdfParams(format!(
                "Memory cost {0} KiB is below minimum safe threshold {min_mem} KiB",
                self.memory_kib
            )));
        }
        if self.memory_kib > 1024 * 1024 {
            return Err(CryptoError::InvalidKdfParams(format!(
                "Memory cost {0} KiB exceeds maximum safe threshold 1048576 KiB (1 GiB)",
                self.memory_kib
            )));
        }
        if self.iterations < MIN_ITERATIONS {
            return Err(CryptoError::InvalidKdfParams(
                "Iterations must be at least 1".to_string(),
            ));
        }
        if self.iterations > 100 {
            return Err(CryptoError::InvalidKdfParams(
                "Iterations exceeds maximum safe threshold 100".to_string(),
            ));
        }
        if self.parallelism < MIN_PARALLELISM {
            return Err(CryptoError::InvalidKdfParams(
                "Parallelism must be at least 1".to_string(),
            ));
        }
        if self.parallelism > 64 {
            return Err(CryptoError::InvalidKdfParams(
                "Parallelism exceeds maximum safe threshold 64".to_string(),
            ));
        }
        Ok(())
    }
}

/// Derives a 32-byte Key Encryption Key (KEK) using Argon2id.
///
/// # Arguments
/// - `composite_key`: 32-byte pre-hashed composite credential.
/// - `salt`: 32-byte per-slot random salt.
/// - `params`: Argon2id KDF parameters.
///
/// # Errors
/// Returns `CryptoError` if parameters are invalid or Argon2 fails.
pub fn derive_kek(
    composite_key: &[u8; 32],
    salt: &[u8; 32],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    params.validate(true)?;

    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|e| CryptoError::InvalidKdfParams(e.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut kek = Zeroizing::new([0u8; 32]);

    argon2
        .hash_password_into(composite_key, salt, &mut *kek)
        .map_err(|e| CryptoError::KdfInternalError(e.to_string()))?;

    Ok(kek)
}

/// Result of benchmarking a single Argon2id KDF hardware profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfBenchmarkResult {
    /// Memory cost in KiB.
    pub memory_kib: u32,
    /// Iteration count (t_cost).
    pub iterations: u32,
    /// Parallelism lanes (p_cost).
    pub parallelism: u32,
    /// Measured wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Whether this profile is recommended for the current CPU (300-600 ms target).
    pub recommended: bool,
}

/// Benchmarks standard Argon2id profiles (64, 128, 256, 512 MiB) on the current CPU
/// and marks the strongest profile within the 300-600 ms interactive target as recommended.
///
/// # Errors
/// Returns `CryptoError` if any Argon2id invocation fails.
pub fn benchmark_kdf_profiles() -> Result<Vec<KdfBenchmarkResult>, CryptoError> {
    let profiles: &[(u32, u32, u32)] = &[
        (65_536, 3, 4),  // 64 MiB
        (131_072, 3, 4), // 128 MiB
        (262_144, 3, 4), // 256 MiB
        (524_288, 3, 4), // 512 MiB
    ];

    let dummy_key = [0xA5u8; 32];
    let dummy_salt = [0x5Au8; 32];
    let mut results = Vec::with_capacity(profiles.len());

    for &(memory_kib, iterations, parallelism) in profiles {
        let params = KdfParams {
            iterations,
            memory_kib,
            parallelism,
        };
        let start = std::time::Instant::now();
        let _ = derive_kek(&dummy_key, &dummy_salt, &params)?;
        let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

        results.push(KdfBenchmarkResult {
            memory_kib,
            iterations,
            parallelism,
            duration_ms,
            recommended: false,
        });
    }

    // Pick the highest memory profile that stays <= 600 ms (preferring 300..=600 ms).
    if let Some(best_idx) = results
        .iter()
        .enumerate()
        .rev()
        .find(|(_, r)| (300..=600).contains(&r.duration_ms))
        .or_else(|| {
            results
                .iter()
                .enumerate()
                .rev()
                .find(|(_, r)| r.duration_ms <= 600)
        })
        .map(|(i, _)| i)
    {
        results[best_idx].recommended = true;
    } else if let Some(first) = results.first_mut() {
        first.recommended = true;
    }

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kek_derivation_determinism() {
        let composite = [0x42u8; 32];
        let salt = [0x19u8; 32];
        let params = KdfParams::test_params();

        let kek1 = derive_kek(&composite, &salt, &params).unwrap();
        let kek2 = derive_kek(&composite, &salt, &params).unwrap();

        assert_eq!(*kek1, *kek2);
    }

    #[test]
    fn test_kek_different_salts_produce_different_keys() {
        let composite = [0x42u8; 32];
        let salt1 = [0x01u8; 32];
        let salt2 = [0x02u8; 32];
        let params = KdfParams::test_params();

        let kek1 = derive_kek(&composite, &salt1, &params).unwrap();
        let kek2 = derive_kek(&composite, &salt2, &params).unwrap();

        assert_ne!(*kek1, *kek2);
    }
}
