# ARCA: Universal Secrets & Password Manager

[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue.svg)](#license)
[![Security Hardened](https://img.shields.io/badge/security-hardened-green.svg)](#security)
[![Zero-Cloud](https://img.shields.io/badge/cloud-zero-brightgreen.svg)](#zero-cloud)

ARCA is a next-generation, open-source, zero-cloud, ultra-secure, portable password and universal secrets manager written in Rust.

---

## Key Features

- **100% Free & Zero-Cloud:** No hosted backend, no accounts, no telemetry, and no telemetry. All data is owned locally.
- **Fully Portable:** The entire encrypted vault lives in a single self-contained file (`.vlt`). Both CLI and desktop run portably from a single directory or USB drive.
- **Universal Secret Storage:** Stores website logins, TOTP 2FA codes, passkey metadata, developer `.env` bundles, API tokens, SSH/GPG keys, crypto seed phrases, encrypted binary attachments, financial records, and Markdown notes.
- **Audited Modern Cryptography:** Uses Argon2id (RFC 9106), XChaCha20-Poly1305, and BLAKE3 domain-separated key hierarchies with zero custom crypto algorithms.
- **Plausible Deniability:** 4 indistinguishable key slots filled with CSPRNG noise. Open primary or duress/hidden vaults without proving a second vault exists.
- **RAM Hygiene:** All secrets in memory are guarded by `Zeroize` and `ZeroizeOnDrop` wrappers.
- **Offline Conflict-Free Merge:** Deterministic vault merging with tombstone reconciliation and zero data loss (losing versions archived in revision history).
- **RAM-Only OpenSSH Agent:** In-memory OpenSSH agent protocol handler for Ed25519 signing that wipes keys on lock.
- **Browser Extension Bridge:** Zero-HTTP native messaging bridge using X25519 pairing, Short Authentication Strings (SAS), and Public Suffix List (PSL) domain verification.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                       ARCA Ecosystem                        │
├─────────────────┬───────────────────────┬───────────────────┤
│  arca-desktop   │   apps/browser-ext    │    vault-cli      │
│  (Tauri 2 + UI) │  (MV3 Swiss Popup)    │  (Single Binary)  │
└────────┬────────┴───────────┬───────────┴─────────┬─────────┘
         │                    │                     │
         │          Local IPC (Named Pipe / UDS)    │
         └────────────────────┼─────────────────────┘
                              │
                    ┌─────────▼─────────┐
                    │     vault-nmh     │
                    │ (Native Host Msg) │
                    └─────────┬─────────┘
                              │
    ┌─────────────────────────┼─────────────────────────┐
    │                         │                         │
┌───▼────────────┐  ┌─────────▼─────────┐  ┌────────────▼───┐
│   vault-sync   │  │    vault-core     │  │  vault-format  │
│ (Offline Merge │  │ (Schemas, TOTP,   │  │ (Multi-Slot,   │
│   & P2P Sync)  │  │  Search, SSH Agent│  │  64KiB Padding,│
└───┬────────────┘  │   & Importers)    │  │  Atomic I/O)   │
    │               └─────────┬─────────┘  └────────────┬───┘
    │                         │                         │
    └─────────────────────────┼─────────────────────────┘
                              │
                    ┌─────────▼─────────┐
                    │   vault-crypto    │
                    │(Pure Rust, No I/O,│
                    │Argon2id, ChaCha20)│
                    └───────────────────┘
```

---

## Quickstart

### 1. Command-Line Interface (`arca`)

```bash
# Initialize a new encrypted vault
arca init

# Add a login credential
arca add login --title "GitHub" --username "alice" --url "https://github.com"

# In-memory fast search
arca search "git"

# Copy password to clipboard with auto-clear after 15s
arca get "GitHub" --copy

# Inject decrypted .env secrets into a child process without writing to disk
arca run --project "payment-service" --env "local" -- cargo test

# Launch RAM-only OpenSSH agent
arca ssh-agent
```

### 2. Ephemeral P2P & Offline Sync

```bash
# Deterministic offline merge with zero data loss (e.g. from Syncthing or USB)
arca sync merge /path/to/replica.vlt

# Direct ephemeral P2P sync between two local devices
# On Device 1 (Host):
arca sync serve

# On Device 2 (Client):
arca sync pull arca-sync://...
```

### 3. Password Manager Migration Importers

```bash
# Import from Google Chrome / Microsoft Edge / Brave CSV
arca import --format chrome-csv --file chrome_passwords.csv

# Import from Bitwarden unencrypted JSON
arca import --format bitwarden-json --file bitwarden_export.json

# Import from generic CSV
arca import --format generic-csv --file passwords.csv
```

---

## License

Dual-licensed under MIT OR Apache-2.0.
