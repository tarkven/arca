# Security Policy

## Reporting Security Issues

Security is paramount for the ARCA project. If you discover a vulnerability or potential security flaw, please report it responsibly:

- **Security Contact:** `security@arca-vault.local` (or file a confidential GitHub Security Advisory)
- Please **do not** open public issues for zero-day vulnerabilities or undisclosed security bugs.
- Include detailed reproduction steps, proof-of-concept, and affected component/version.
- We aim to acknowledge receipt within 48 hours and provide a remediation timeline within 7 days.

---

## Cryptographic Threat Model Guarantees

ARCA adheres strictly to the non-negotiable security principles documented in `THREAT_MODEL.md`:

1. **Zero Plaintext at Rest:** All vault contents are encrypted with XChaCha20-Poly1305. Key material is derived using Argon2id ($m=64\text{ MiB}, t=3, p=4$).
2. **Metadata Confidentiality:** Vault size is padded to 64 KiB boundaries to prevent heuristic inference.
3. **Plausible Deniability:** Multi-slot header architecture allows primary and duress vaults to appear identical to uniform random noise.
4. **RAM Hygiene:** All sensitive cryptographic keys, passwords, and tokens are protected via `Zeroize` / `ZeroizeOnDrop` wrappers.
5. **No Network Relays:** Ephemeral synchronization uses local P2P channels with X25519 Diffie-Hellman and Short Authentication Strings (SAS).
