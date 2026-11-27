# Contributing to ARCA

Thank you for your interest in contributing to ARCA!

## Guiding Engineering Principles

- **Zero-Cloud & Zero-Telemetry:** Never introduce external cloud services, hosted backends, telemetry, analytics, or third-party network calls.
- **Never Roll Custom Cryptography:** Always rely on audited standard Rust crates (`argon2`, `chacha20poly1305`, `blake3`, `ed25519-dalek`, `x25519-dalek`).
- **Purity & Safety Boundaries:** `#![forbid(unsafe_code)]` is mandatory in `vault-crypto` and `vault-core`. Any platform FFI in `vault-format`, `vault-cli`, or `arca-desktop` must be isolated with explicit `// SAFETY:` comments. `unwrap_used = "deny"` and `panic = "deny"` are enforced.
- **RAM Hygiene:** All secrets in memory must be wrapped in zeroizing types (`Zeroize`, `ZeroizeOnDrop`, `SecretString`, `SecretBytes`).
- **Portable & Cross-Platform:** Ensure clean compatibility across Windows, Linux, and macOS.

## Development Workflow

### Prerequisites
- Rust stable (1.80+)
- Node.js (v20+) & npm
- Git

### Running Verification Checks
Before submitting any pull request, ensure all workspace checks pass:

```bash
# 1. Formatting & Clippy lints
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 2. All Rust unit, integration, live SSH pipe, and proptest fuzz tests
cargo test --workspace

# 3. Browser extension pairing parity & MV3 build
npm --prefix apps/browser-ext test
npm --prefix apps/browser-ext run build

# 4. Desktop frontend TypeScript & Vite build
npm --prefix apps/desktop run build
```

## Pull Request Checklist
- [ ] Code passes `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings`.
- [ ] Unit, integration, or `proptest` tests cover all new cryptographic or parser logic.
- [ ] Zero plaintext secrets leaked in error messages, audit reports, logs, or UI summaries.
- [ ] Documentation (`README.md`, `SPEC.md`, `THREAT_MODEL.md`) updated to reflect changes.
