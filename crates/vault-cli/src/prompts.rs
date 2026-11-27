//! Secure terminal prompt and credential resolution utilities.

use anyhow::{anyhow, Context, Result};
use std::{
    env, fs,
    io::{self, BufRead, Write},
    path::PathBuf,
};
use zeroize::Zeroizing;

/// Resolves the target `.vlt` file path strictly in order:
/// 1. Explicit `--vault <path>` argument.
/// 2. `ARCA_VAULT` environment variable.
/// 3. Current working directory `./vault.vlt`.
#[must_use]
pub fn resolve_vault_path(explicit: Option<&PathBuf>) -> PathBuf {
    if let Some(p) = explicit {
        return p.clone();
    }
    if let Ok(env_path) = env::var("ARCA_VAULT") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    PathBuf::from("vault.vlt")
}

/// Securely prompts for a password from terminal or reads a single line from stdin.
///
/// # Errors
/// Returns an error if reading from terminal or stdin fails.
pub fn read_passphrase(password_stdin: bool, prompt: &str) -> Result<Zeroizing<String>> {
    if password_stdin {
        let mut line = String::new();
        let stdin = io::stdin();
        stdin.lock().read_line(&mut line)?;
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        Ok(Zeroizing::new(trimmed.to_string()))
    } else {
        eprint!("{prompt}: ");
        io::stderr().flush()?;
        let pass = rpassword::read_password().context("Failed to read password from terminal")?;
        Ok(Zeroizing::new(pass))
    }
}

/// Reads an optional keyfile from disk into memory.
///
/// # Errors
/// Returns an error if the specified keyfile cannot be read.
pub fn read_optional_keyfile(path: Option<&PathBuf>) -> Result<Option<Vec<u8>>> {
    match path {
        Some(p) => {
            let bytes = fs::read(p)
                .with_context(|| format!("Failed to read keyfile from {}", p.display()))?;
            Ok(Some(bytes))
        }
        None => Ok(None),
    }
}

/// Reads composite credentials (master passphrase + optional keyfile).
pub fn read_credentials(
    password_stdin: bool,
    keyfile_path: Option<&PathBuf>,
    prompt: &str,
) -> Result<(Zeroizing<String>, Option<Vec<u8>>)> {
    let pass = read_passphrase(password_stdin, prompt)?;
    let kf = read_optional_keyfile(keyfile_path)?;
    Ok((pass, kf))
}

/// Prompts for confirmation when setting a new master passphrase.
pub fn prompt_new_password_with_confirmation(password_stdin: bool) -> Result<Zeroizing<String>> {
    let pass1 = read_passphrase(password_stdin, "Enter master passphrase")?;
    if password_stdin {
        return Ok(pass1);
    }
    let pass2 = read_passphrase(false, "Confirm master passphrase")?;
    if *pass1 != *pass2 {
        return Err(anyhow!("Passphrases do not match"));
    }
    Ok(pass1)
}

/// Reads a sensitive field value from a CLI argument if provided, or prompts interactively.
pub fn read_secret_field(provided: Option<String>, prompt: &str) -> Result<Zeroizing<String>> {
    if let Some(s) = provided {
        return Ok(Zeroizing::new(s));
    }
    eprint!("{prompt}: ");
    io::stderr().flush()?;
    let pass = rpassword::read_password()?;
    Ok(Zeroizing::new(pass))
}
