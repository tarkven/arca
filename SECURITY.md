# Security Policy

## Reporting Security Issues

Security is paramount for the ARCA project. If you discover a vulnerability or potential security flaw, please report it responsibly:

- **Security Contact:** Please open a confidential **GitHub Security Advisory** on the repository (preferred) or contact the maintainers privately.
- Please **do not** open public issues for zero-day vulnerabilities or undisclosed security bugs.
- Include detailed reproduction steps, proof-of-concept, and affected component/version.
- We aim to acknowledge receipt within 48 hours and provide a remediation timeline within 7 days.

---

## Cryptographic & Architectural Guarantees

ARCA adheres strictly to the security invariants documented in [THREAT_MODEL.md](file:///D:/tarkven/oss/arca/THREAT_MODEL.md) and [SPEC.md](file:///D:/tarkven/oss/arca/SPEC.md):

1. **Zero Plaintext at Rest:** All vault contents are encrypted with XChaCha20-Poly1305. Key material is derived using Argon2id (default $m=64\text{ MiB}, t=3, p=4$, tunable via `arca benchmark`).
2. **Metadata Confidentiality:** Vault extents are padded to 64 KiB boundaries with CSPRNG noise to prevent size-based inference.
3. **Plausible Deniability:** 4-slot header architecture makes unused and hidden/duress slots indistinguishable from uniform random noise.
4. **RAM Hygiene & Purity Boundaries:** `vault-crypto` and `vault-core` enforce `#![forbid(unsafe_code)]`; all sensitive keys and secrets implement `Zeroize` / `ZeroizeOnDrop` and are locked in physical RAM where OS privileges allow.
5. **OS & UI Protections:** Anti-screen-capture protection (`set_content_protected(true)`), immediate OS session-lock / suspend auto-lock, and strict `connect-src 'none'` CSP.
6. **No Network Relays:** Ephemeral synchronization uses local P2P channels with X25519 Diffie-Hellman and Short Authentication Strings (SAS).
