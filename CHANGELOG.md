# Changelog

All notable changes to **ARCA** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-11-30

### Changed
- Streamlined ARCA to a focused **Desktop App (`arca-desktop`) + Browser Extension (`apps/browser-ext`)** architecture, removing `vault-cli` and the OpenSSH Agent daemon/UI.
- Added `"key"` to `apps/browser-ext/manifest.json` for a deterministic Chromium Extension ID (`dpkkjkcmhbpkndeknebilmalkboeicjh`) matching `DEFAULT_CHROMIUM_EXT_ID` in `vault-nmh`, enabling 1-click Chrome/Edge/Brave Native Host registration without manual ID copy-paste.
- Configured NSIS `currentUser` installer bundling in `tauri.conf.json` and added 1-click Windows Start Menu & Desktop shortcut management in Onboarding and Settings.

### Added
- **Desktop Recovery & Diagnostics:** Inline **Recover with Shards** flow on the Lock Screen, 1-click **Empty Trash** (with `.vlt` compaction), and **Vault Diagnostics & Integrity** verification in Settings → Security.
- **Bidirectional Browser Sync & UX:** Browser-initiated credential saves/updates persist atomically to `.vlt` and emit `arca://vault-updated` to refresh Desktop live; added `search_logins`, `save_login`, `focus_desktop` ("Open / Unlock ARCA Desktop"), Copy Username, and an on-submit Save/Update Credential prompt.

### Fixed
- **Shamir Sheet Direct Print:** Renders `render_recovery_sheet_html` into a hidden `<iframe sandbox="allow-same-origin allow-modals">` (`srcdoc`, `onload`, `afterprint` cleanup) so zero-disk-write printing matches `.html` export.
- **Lock Screen Default Mode:** Waits for settings load, defaults to Unlock Existing whenever `last_vault_path` is set, and auto-focuses the passphrase input.
- **Windows Hello Biometric:** Uses `IUserConsentVerifierInterop::RequestVerificationForWindowAsync` bound to the Tauri window `HWND` inside `spawn_blocking` with `CoInitializeEx` + `CheckAvailabilityAsync` diagnostics and persisted enrollment state.
- **Auto-Lock Sync:** Added a 5-second background idle-watchdog broadcasting `arca://vault-locked` to `main` and `quick-search`, plus `focus`/`visibilitychange` re-verification and modal state clearing in `App.tsx`.

## [1.0.1] - 2026-11-29

### Fixed
- Enabled `custom-protocol` (`tauri/custom-protocol`) in `apps/desktop/src-tauri/Cargo.toml` and `scripts/package-portable.{ps1,sh}` so portable `arca-desktop` release binaries embed `apps/desktop/dist` instead of attempting to connect to `devUrl` (`localhost:1420`).
- Added a compile-time guard in `arca-desktop` rejecting release builds that omit `custom-protocol`.

## [1.0.0] - 2026-11-27

### Security Hardening
- Enforced `#![forbid(unsafe_code)]` in both `vault-crypto` and `vault-core`, isolating all platform FFI behind audited `// SAFETY:` comments.
- Enabled `clippy::all = "deny"`, `unwrap_used = "deny"`, and `panic = "deny"` on `arca-desktop`.
- Added 11 `proptest` fuzzing targets across `vault-format` (`FileHeader::from_bytes`, `try_decrypt_slot`, `unpack_payload_extent`, `VaultContainer::unlock`) and `vault-core` (`VaultDocument::from_cbor`, `parse_otpauth_uri`, CSV/Bitwarden importers, `match_login_domain`, `InMemorySshAgent::handle_message`, `RecoveryShard::parse`).
- Hardened checked arithmetic in payload extent packing/unpacking and OpenSSH agent frame parsing; replaced `MatchType::Regex` substring fallback with `regex-lite`; hardened `parse_otpauth_uri` and Shamir `Zeroizing` intermediates.
- Enabled OS anti-screen-capture protection (`window.set_content_protected(true)` / `WDA_EXCLUDEFROMCAPTURE` / `NSWindowSharingNone`) by default across main and Quick-Search windows.
- Added Windows OS session lock (`WTSRegisterSessionNotification` / `WM_WTSSESSION_CHANGE`) and power-suspend (`PBT_APMSUSPEND`) auto-lock hooks.
- Replaced `powershell.exe` biometric consent invocation with native WinRT `UserConsentVerifier` bindings.
- Upgraded `ipc_server` Named Pipe / Unix Socket listener to spawn concurrent worker threads per client and added `ZeroizeOnDrop` to `PendingPairing`.

### Added
- **Desktop Onboarding:** 60-second 3-step First-Run Wizard with portable `./vault.vlt` default, 64-byte keyfile generator, optional dual/hidden vault, live offline `zxcvbn` strength readout, Diceware generator, and optional Shamir QR recovery setup.
- **System Tray & Global Quick-Launcher:** System tray (`Open ARCA`, `Quick Search`, `Lock Now`, `Quit ARCA`), configurable `minimize_to_tray`, and `Ctrl+Shift+Space` Spotlight-style Quick-Search window (`Enter` copies primary secret with 15s BLAKE3 auto-clear; `Tab`/`Ctrl+T` copies TOTP/username).
- **Offline Security Health Audit (`vault-core::audit`):** Detects reused passwords (ephemeral keyed BLAKE3), weak passwords (`zxcvbn < 3`), missing TOTP on high-value domains, >365-day aged passwords, and expired/expiring cards via `arca audit` and Desktop Security Audit view.
- **Printable Offline Shamir QR Recovery Kit (`vault-core::recovery_sheet`):** Pure-Rust inline SVG QR generation (`qrcode`), zero-disk-write `window.print()`, self-contained `.html` export, and `arca recovery sheet`.
- **Developer Power Suite:** `arca env check` (`.env.example` drift check with exit code `1` on missing keys and zero secret output), layered `arca run --env base,prod`, `auto_start_ssh_agent` on unlock, and stored `PasskeyCredential` inspector UI.
- **CLI & Browser DX:** `arca benchmark` & Desktop KDF upgrade with dual-vault guard, `arca doctor [--verify]`, `arca completions <powershell|bash|zsh|fish>`, Guided 2-step Browser Integration card, and `humanizeError` mapping across all Desktop error banners.
