# ARCA: Universal Secrets & Password Manager (v1.1.0)

[![License](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue.svg)](#license)
[![Security Hardened](https://img.shields.io/badge/security-hardened-green.svg)](#security--cryptography)
[![Zero-Cloud](https://img.shields.io/badge/cloud-zero-brightgreen.svg)](#core-capabilities)

ARCA is an open-source, zero-cloud, portable password and universal secrets manager written in Rust. Everything—passwords, TOTP 2FA seeds, passkey records, layered `.env` bundles, Ed25519 SSH keys, crypto seed phrases, encrypted file attachments, financial cards, and Markdown notes—lives inside a single authenticated `.vlt` container.

---

## Core Capabilities

- **Zero-Cloud & Zero-Telemetry:** No accounts, no hosted backend, no network relays, and strict `connect-src 'none'` CSP across Desktop and Browser Extension.
- **Portable Single-File Container (`.vlt`):** Runs portably from any directory or USB drive with crash-safe atomic writes (`MoveFileExW` / `fsync` + rolling `.bak`) and 64 KiB block padding.
- **Audited Modern Cryptography:** Argon2id (RFC 9106), XChaCha20-Poly1305, and BLAKE3 domain-separated key hierarchies. `#![forbid(unsafe_code)]` is enforced on both `vault-crypto` and `vault-core`.
- **Plausible Deniability:** 4 indistinguishable 256-byte key slots filled with CSPRNG noise (`OsRng`) supporting independent primary and hidden/duress vaults.
- **Desktop Security Hardening:** Anti-screen-capture protection (`WDA_EXCLUDEFROMCAPTURE` / `NSWindowSharingNone`), instant OS session-lock / suspend auto-lock (`Win+L` / `WM_WTSSESSION_CHANGE`), native WinRT Windows Hello + DPAPI, and BLAKE3-verified 15s clipboard auto-clear.
- **60-Second Onboarding, System Tray & Quick-Search:** Guided 3-step setup wizard with offline `zxcvbn` + Diceware, system tray controls, and `Ctrl+Shift+Space` Spotlight-style Quick-Search launcher.
- **100% Offline Security Health Audit:** Detects reused passwords (ephemeral keyed BLAKE3), weak passwords (`zxcvbn < 3`), missing TOTP on high-value domains, >365-day aged passwords, and expired/expiring cards without ever exposing plaintext secrets.
- **Printable Offline Shamir QR Recovery Kit:** Splits the 256-bit VEK into M-of-N GF(256) shards with BLAKE3 checksums and pure-Rust inline SVG QR codes for zero-disk-write printing or self-contained HTML export.
- **Developer Secrets & `.env` Management:** Store project-scoped environment variables and API tokens with 1-click **Copy as `.env`** in the Desktop inspector.
- **1-Click Browser Extension Bridge (MV3):** Zero-HTTP Native Messaging (`arca-nmh`) with a deterministic Extension ID, X25519 + SAS pairing, bidirectional live sync, on-submit credential save/update, and Mozilla Public Suffix List (PSL) anti-phishing verification.
- **Offline Merge & Ephemeral P2P Sync:** Deterministic conflict-free vault merging (`vault-sync`) with revision history preservation and tombstone tracking.

---

## Architecture

```
┌───────────────────────────────────────────────┐
│                ARCA Ecosystem                 │
├──────────────────────┬────────────────────────┤
│     arca-desktop     │    apps/browser-ext    │
│    (Tauri 2 + UI)    │   (MV3 Swiss Popup)    │
└──────────┬───────────┴───────────┬────────────┘
           │                       │
           │  Local IPC (Named Pipe / UDS)
           └───────────┬───────────┘
                       │
             ┌─────────▼─────────┐
             │     vault-nmh     │
             │ (Native Host Msg) │
             └─────────┬─────────┘
                       │
    ┌──────────────────┼──────────────────┐
    │                  │                  │
┌───▼──────────┐ ┌─────▼──────┐ ┌─────────▼──────┐
│  vault-sync  │ │ vault-core │ │  vault-format  │
│(Offline Merge│ │(Schemas,   │ │ (Multi-Slot,   │
│  & P2P Sync) │ │ Audit, QR, │ │  64KiB Padding,│
└───┬──────────┘ │ TOTP, PSL) │ │  Atomic I/O)   │
    │            └─────┬──────┘ └─────────┬──────┘
    │                  │                  │
    └──────────────────┼──────────────────┘
                       │
             ┌─────────▼─────────┐
             │   vault-crypto    │
             │(Pure Rust, No I/O,│
             │Argon2id, ChaCha20)│
             └───────────────────┘
```

---

## Quick Start

### 1. Desktop App & Browser Extension
1. Launch **`arca-desktop`** (`arca-desktop.exe` on Windows). On first run, the 60-second Onboarding Wizard creates your portable `.vlt` vault and optionally generates a printable 3-of-5 Shamir QR Recovery Kit and a Windows Start Menu shortcut.
2. In **Settings → Browsers**, load `browser-extension/` unpacked in Chrome/Edge/Brave and click **Connect** (zero Extension ID copy-paste required).

### 2. Building & Portable Packaging

```powershell
# Windows portable distribution (dist\arca-portable\ + SHA256SUMS.txt)
.\scripts\package-portable.ps1
```

```bash
# Linux / macOS portable distribution (dist/arca-portable/ + SHA256SUMS.txt)
./scripts/package-portable.sh
```

---

## Security & Cryptography

See [SPEC.md](file:///D:/tarkven/oss/arca/SPEC.md) for the byte-level `.vlt` container specification, [THREAT_MODEL.md](file:///D:/tarkven/oss/arca/THREAT_MODEL.md) for threat analysis and explicit non-goals, and [SECURITY.md](file:///D:/tarkven/oss/arca/SECURITY.md) for vulnerability disclosure.

---

## License

Dual-licensed under **MIT** ([LICENSE-MIT](file:///D:/tarkven/oss/arca/LICENSE-MIT)) OR **Apache-2.0** ([LICENSE-APACHE](file:///D:/tarkven/oss/arca/LICENSE-APACHE)).
