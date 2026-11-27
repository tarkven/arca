# Contributing to ARCA

Thank you for your interest in contributing to ARCA!

## Guiding Engineering Principles

- **Zero-Cloud & Zero-Telemetry:** We never introduce external cloud services, hosted backends, telemetry, analytics, or third-party tracking.
- **Never Roll Custom Cryptography:** Always rely on audited standard Rust crates (`argon2`, `chacha20poly1305`, `blake3`, `ed25519-dalek`, `x25519-dalek`).
- **RAM Hygiene:** All secrets in memory must be wrapped in zeroizing types (`Zeroize`, `ZeroizeOnDrop`, `SecretString`).
- **Portable & Cross-Platform:** Ensure clean compatibility across Windows, Linux, and macOS.

## Development Workflow

### Prerequisites
- Rust stable (1.80+)
- Node.js (v20+) & npm
- Git

### Running Tests
Before submitting any pull request, ensure all workspace tests pass:

```bash
# Run all Rust workspace unit and integration tests
cargo test --workspace

# Run Clippy lints
cargo clippy --workspace --all-targets -- -D warnings

# Run formatting checks
cargo fmt --all -- --check

# Test frontend apps
cd apps/desktop && npm run build
cd ../browser-ext && npm test && npm run build
```

## Pull Request Checklist
- [ ] Code follows existing conventions and passes all linters (`cargo clippy`).
- [ ] Unit or integration tests cover all new cryptographic or business logic.
- [ ] No plaintext secrets or passwords leaked in error messages, logs, or exceptions.
- [ ] Documentation updated to reflect changes.
