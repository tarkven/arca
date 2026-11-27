//! Command line arguments and definitions for ARCA CLI.

use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;

/// Portable command-line interface for ARCA Universal Secrets Manager.
#[derive(Parser, Debug)]
#[command(name = "arca")]
#[command(author = "ARCA Contributors")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(
    about = "100% Free, Zero-Cloud, Portable Password & Universal Secrets Manager",
    long_about = "ARCA is an ultra-secure, zero-cloud portable password and secrets container format.\nAll data is stored in a single encrypted .vlt file with no telemetry and no cloud backend."
)]
pub struct Cli {
    /// Path to the .vlt vault file (defaults to ARCA_VAULT env var or ./vault.vlt).
    #[arg(short, long, global = true)]
    pub vault: Option<PathBuf>,

    /// Path to a 64-byte keyfile used alongside the master passphrase.
    #[arg(short, long, global = true)]
    pub keyfile: Option<PathBuf>,

    /// Read master passphrase from standard input instead of terminal prompt.
    #[arg(long, global = true)]
    pub password_stdin: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Initialize a new encrypted vault container file.
    Init {
        /// Create a plausibly deniable hidden duress vault.
        #[arg(long)]
        dual: bool,
        /// Generate a fresh 64-byte random keyfile at the given path.
        #[arg(long)]
        generate_keyfile: Option<PathBuf>,
    },

    /// Change/rotate master password or keyfile for the active vault slot.
    Passwd {
        /// New keyfile path if switching to or rotating keyfile.
        #[arg(long)]
        new_keyfile: Option<PathBuf>,
    },

    /// Add a new secret item to the vault.
    #[command(subcommand)]
    Add(AddCommands),

    /// Retrieve an item by ID or title.
    Get {
        /// Item ID (UUID) or title.
        identifier: String,
        /// Reveal masked secrets (passwords, tokens, seed phrases).
        #[arg(long)]
        reveal: bool,
        /// Output record in JSON format.
        #[arg(long)]
        json: bool,
        /// Copy the item's password or primary secret to clipboard with auto-clear.
        #[arg(short, long)]
        copy: bool,
    },

    /// List active vault items.
    List {
        /// Filter items by tag.
        #[arg(long)]
        tag: Option<String>,
        /// Filter items by folder name.
        #[arg(long)]
        folder: Option<String>,
        /// Filter by item type (login, dev, wallet, file, financial, note).
        #[arg(long, name = "type")]
        item_type: Option<String>,
        /// Output list in JSON format.
        #[arg(long)]
        json: bool,
    },

    /// Fast in-RAM search across item titles, tags, usernames, projects, and notes.
    Search {
        /// Search query.
        query: String,
        /// Output results in JSON format.
        #[arg(long)]
        json: bool,
    },

    /// Edit an existing vault item.
    Edit {
        /// Item ID (UUID) or title to edit.
        identifier: String,
        /// New title.
        #[arg(long)]
        title: Option<String>,
        /// New password (if login).
        #[arg(long)]
        password: Option<String>,
        /// New username (if login).
        #[arg(long)]
        username: Option<String>,
        /// New tags (comma-separated).
        #[arg(long)]
        tags: Option<String>,
    },

    /// Move an item to the trash (soft-delete).
    Rm {
        /// Item ID (UUID) or title.
        identifier: String,
    },

    /// Manage soft-deleted items in the trash.
    #[command(subcommand)]
    Trash(TrashCommands),

    /// Display current live TOTP 2FA code and remaining seconds.
    Totp {
        /// Item ID (UUID) or title.
        identifier: String,
        /// Copy the 6-digit TOTP code to the clipboard with auto-clear.
        #[arg(short, long)]
        copy: bool,
    },

    /// Cryptographically secure generators (password, passphrase, SSH key).
    #[command(subcommand)]
    Gen(GenCommands),

    /// Attach or extract encrypted binary files.
    #[command(subcommand)]
    File(FileCommands),

    /// Shamir's Secret Sharing (M-of-N) master key backup and recovery.
    #[command(subcommand)]
    Recovery(RecoveryCommands),

    /// Inject decrypted .env secrets into a child process without writing to disk.
    Run {
        /// Project name matching a DevSecret item.
        #[arg(long)]
        project: String,
        /// Optional comma-separated environment tags merged left-to-right (e.g. "base,prod").
        #[arg(long)]
        env: Option<String>,
        /// Command and arguments to execute with injected environment variables.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    /// Developer environment variable utilities (.env.example drift check).
    #[command(subcommand)]
    Env(EnvCommands),

    /// Run an offline security health audit on active vault items.
    Audit {
        /// Output audit report as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Export a verified backup copy of the current vault file.
    ExportBackup {
        /// Destination file path for the backup.
        destination: PathBuf,
    },

    /// Verify the AEAD authenticity and structural integrity of the vault container.
    Verify,

    /// Benchmark Argon2id KDF profiles (64/128/256/512 MiB) on the current CPU.
    Benchmark,

    /// Run a local health & environment diagnostic report (vault, NMH, SSH agent, portability).
    Doctor {
        /// Also prompt for credentials to verify full AEAD payload & CBOR integrity.
        #[arg(long)]
        verify: bool,
    },

    /// Generate shell autocompletion scripts (powershell, bash, zsh, fish).
    Completions {
        /// Target shell.
        #[arg(value_enum)]
        shell: CompletionShell,
    },

    /// Native messaging host registration for browser extension integration.
    #[command(subcommand)]
    NativeHost(NativeHostCommands),

    /// Synchronize vault via deterministic offline merge or direct ephemeral P2P.
    #[command(subcommand)]
    Sync(SyncCommands),

    /// Run the RAM-only OpenSSH agent for unlocked Ed25519 developer SSH keys.
    SshAgent {
        /// Optional custom pipe or socket path.
        #[arg(long)]
        pipe: Option<String>,
    },

    /// Import secrets and logins from Chrome, Bitwarden, Edge, or CSV.
    Import {
        /// Format of the input export file.
        #[arg(long)]
        format: ImportFormat,
        /// Path to the export file.
        #[arg(short, long)]
        file: PathBuf,
    },

    /// Hidden background daemon helper to clear clipboard after a timeout if content unchanged.
    #[command(hide = true)]
    ClearClipboard {
        #[arg(long)]
        hash: String,
        #[arg(long, default_value_t = 15)]
        delay: u64,
    },
}

#[derive(Subcommand, Debug)]
pub enum AddCommands {
    /// Add a website login credential.
    Login {
        #[arg(long)]
        title: String,
        #[arg(long)]
        username: String,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        totp: Option<String>,
    },
    /// Add a developer secret bundle (.env, API keys).
    Dev {
        #[arg(long)]
        title: String,
        #[arg(long)]
        project: String,
        #[arg(long, default_value = "local")]
        env: String,
        #[arg(long)]
        env_file: Option<PathBuf>,
    },
    /// Add a cryptocurrency wallet seed phrase.
    Wallet {
        #[arg(long)]
        title: String,
        #[arg(long)]
        network: String,
        #[arg(long)]
        seed: Option<String>,
        #[arg(long)]
        derivation: Option<String>,
    },
    /// Add an encrypted Markdown note.
    Note {
        #[arg(long)]
        title: String,
        #[arg(long)]
        content: Option<String>,
    },
    /// Add a financial card or bank account.
    Financial {
        #[arg(long)]
        title: String,
        #[arg(long)]
        cardholder: String,
        #[arg(long)]
        number: Option<String>,
        #[arg(long)]
        exp_month: u8,
        #[arg(long)]
        exp_year: u16,
        #[arg(long)]
        cvv: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum TrashCommands {
    /// List soft-deleted items currently in the trash.
    List,
    /// Restore an item from the trash.
    Restore {
        /// Item UUID.
        id: String,
    },
    /// Permanently purge all items in the trash.
    Purge,
}

#[derive(Subcommand, Debug)]
pub enum GenCommands {
    /// Generate a cryptographically secure random password.
    Password(GenPasswordArgs),
    /// Generate an offline Diceware passphrase from the embedded dictionary.
    Passphrase {
        #[arg(short, long, default_value_t = 5)]
        words: usize,
        #[arg(short, long, default_value = "-")]
        separator: String,
    },
    /// Generate an Ed25519 SSH keypair.
    SshKey {
        #[arg(short, long, default_value = "user@arca.local")]
        comment: String,
    },
}

#[derive(Args, Debug)]
pub struct GenPasswordArgs {
    #[arg(short, long, default_value_t = 24)]
    pub length: usize,
    #[arg(long, default_value_t = true)]
    pub symbols: bool,
    #[arg(long, default_value_t = true)]
    pub digits: bool,
    #[arg(long, default_value_t = true)]
    pub uppercase: bool,
    #[arg(long, default_value_t = true)]
    pub lowercase: bool,
    #[arg(long, default_value_t = true)]
    pub exclude_ambiguous: bool,
}

#[derive(Subcommand, Debug)]
pub enum FileCommands {
    /// Encrypt and attach a binary file into the vault.
    Attach {
        /// Source file on disk.
        file_path: PathBuf,
        /// Item title.
        #[arg(long)]
        title: Option<String>,
    },
    /// Decrypt and extract an attached file from the vault.
    Extract {
        /// Item ID or title.
        identifier: String,
        /// Output file path on disk.
        #[arg(short, long)]
        output: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
pub enum RecoveryCommands {
    /// Split the active Vault Encryption Key (VEK) into M-of-N Shamir recovery shards.
    Split {
        /// Minimum number of shares required to reconstruct (M).
        #[arg(short, long, default_value_t = 3)]
        threshold: u8,
        /// Total number of shares to generate (N).
        #[arg(short, long, default_value_t = 5)]
        shares: u8,
    },
    /// Reconstruct VEK from M shares and re-wrap vault slot with new credentials.
    Reconstruct {
        /// Slot index to recover (defaults to 0 for primary vault).
        #[arg(short, long, default_value_t = 0)]
        slot: u16,
    },
    /// Generate a self-contained monochrome printable HTML/SVG recovery kit.
    Sheet {
        /// Minimum number of shares required to reconstruct (M).
        #[arg(short, long, default_value_t = 3)]
        threshold: u8,
        /// Total number of shares to generate (N).
        #[arg(short, long, default_value_t = 5)]
        shares: u8,
        /// Output HTML file path.
        #[arg(short, long)]
        out: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
pub enum EnvCommands {
    /// Compare .env.example required keys against stored DevSecret items (exits 1 if missing).
    Check {
        /// Project name matching DevSecret items.
        #[arg(long)]
        project: String,
        /// Optional comma-separated environment tags merged left-to-right (e.g. "base,prod").
        #[arg(long)]
        env: Option<String>,
        /// Path to .env.example file.
        #[arg(long)]
        example: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
pub enum NativeHostCommands {
    /// Register the ARCA native messaging host manifest for browser extension integration.
    Install {
        /// Target browser: chrome, edge, brave, firefox.
        #[arg(short, long, default_value = "chrome")]
        browser: String,
        /// Custom extension ID (optional; defaults to development wildcard or ID).
        #[arg(long)]
        extension_id: Option<String>,
        /// Explicit path to arca-nmh binary (optional; auto-detected if omitted).
        #[arg(long)]
        nmh_path: Option<PathBuf>,
    },
    /// Unregister the ARCA native messaging host manifest.
    Uninstall {
        /// Target browser: chrome, edge, brave, firefox.
        #[arg(short, long, default_value = "chrome")]
        browser: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum SyncCommands {
    /// Deterministically merge another .vlt file into this vault.
    Merge {
        /// Path to the other vault file.
        other_vault: PathBuf,
        /// Optional keyfile for the other vault.
        #[arg(long)]
        other_keyfile: Option<PathBuf>,
    },
    /// Host an ephemeral P2P direct sync server and generate a sync ticket.
    Serve {
        /// Local IP:port to bind (e.g. 127.0.0.1:0).
        #[arg(long, default_value = "127.0.0.1:0")]
        bind: String,
    },
    /// Pull and merge vault changes from a peer using a sync ticket.
    Pull {
        /// Peer sync pairing ticket (arca-sync://...).
        ticket: String,
    },
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionShell {
    #[value(name = "powershell")]
    PowerShell,
    Bash,
    Zsh,
    Fish,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportFormat {
    /// Google Chrome / Microsoft Edge / Brave password CSV export.
    ChromeCsv,
    /// Bitwarden unencrypted JSON export.
    BitwardenJson,
    /// Generic CSV export.
    GenericCsv,
}
