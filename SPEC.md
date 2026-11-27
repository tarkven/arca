# ARCA Specification (v1.0.0)
## Next-Generation Portable, Zero-Cloud Universal Secrets Container (`.vlt`)

---

## 1. Executive Summary & Design Principles

**ARCA** (`.vlt`) is a self-contained, authenticated, zero-cloud encrypted container format designed for universal secret storage (passwords, TOTP, passkeys, developer `.env` bundles, SSH/GPG keys, cryptocurrency seeds, encrypted binary documents, and financial records).

### Core Cryptographic Invariants
1. **Zero Plaintext Metadata:** No titles, timestamps, record counts, usernames, tags, or folder structures are exposed outside the AEAD ciphertext. File inspection reveals only the format magic (`ARCAVLT\0`), version (`0x0001`), public KDF parameters, master salt, and high-entropy random blocks.
2. **Standard Audited Cryptography:** Uses only audited, modern primitives:
   - **Argon2id** (RFC 9106) for memory-hard key derivation.
   - **BLAKE3** for domain-separated composite key derivation, key hierarchy subkey derivation (`derive_key`), and authenticated hashing.
   - **XChaCha20-Poly1305** (RFC 8439 / draft-arciszewski-xchacha-03) with 192-bit extended nonces for container and slot encryption.
3. **Immutable Key Slots on Save:** The derived Key Encryption Key (KEK) is zeroized in memory immediately after unlocking the Vault Encryption Key (VEK). Saving updates to the vault never modifies key slots, never requires re-entering the master passphrase, and never exposes the KEK.
4. **Plausible Deniability via Multi-Slot Indistinguishability:** Unused key slots are populated with cryptographically secure pseudorandom bytes (`OsRng`). An attacker without credentials cannot distinguish an unused slot from an active primary or duress/hidden vault slot.
5. **Traffic & Storage Analysis Resistance:** Container payload extents are padded to **64 KiB block boundaries** with pseudorandom noise, preventing file-size leakage regarding secret count.
6. **Zero-Window Crash-Safe Durability:** Updates use atomic write-sync-verify-copy_backup-rename sequences across Windows NTFS and Unix POSIX filesystems without an intermediate deletion window.

---

## 2. Key Derivation & Cryptographic Hierarchy

```
+-------------------------------------------------------------------------------+
|                             USER CREDENTIALS                                  |
|   Master Passphrase (UTF-8)   +   Optional Keyfile (e.g., 64 bytes raw)       |
|   + Future Hardware Token Challenge-Response (YubiKey HMAC-SHA256)            |
+-------------------------------------------------------------------------------+
                                      |
                                      v
                        [ Domain-Separated BLAKE3 ]
              Context: "arca vault v1 composite key derivation"
                                      |
                                      v
                       Composite Key (32 bytes, in-RAM)
                                      |
                                      v
                [ Argon2id (RFC 9106) with Per-Slot Salt ]
         Params: m_cost >= 64 MiB, t_cost >= 3, p_cost = 4, salt = 32B
                                      |
                                      v
                      Key Encryption Key (KEK, 32 bytes)
                                      |
                                      v
              [ Decrypt Key Slot (XChaCha20-Poly1305 AEAD) ]
            Using AAD = FileHeader[0..128] || slot_index (u16 LE)
                                      |
                                      v
                     Vault Encryption Key (VEK, 32 bytes)
          *(KEK is immediately scrubbed and zeroized from RAM)*
                                      |
           +--------------------------+--------------------------+
           |                          |                          |
           v                          v                          v
  [ BLAKE3 derive_key ]      [ BLAKE3 derive_key ]      [ BLAKE3 derive_key ]
"arca v1 payload key"    "arca v1 attachment key"   "arca v1 metadata index"
           |                          |                          |
           v                          v                          v
  Payload Key (32B)          Attachment Key (32B)       Metadata/Index Key (32B)
(XChaCha20-Poly1305)       (Chunked AEAD Stream)       (Blind Search Index)
```

### 2.1 Role of Dual Salts (`Master Salt` vs `Slot Salt`)
ARCA container architecture employs two distinct salts for clear domain separation:
1. **Master Salt (`FileHeader[0x001A..0x0039]`, 32 bytes):**
   - Generated randomly via `OsRng` when the container is created.
   - Acts as the unique container identifier and is cryptographically bound into all Associated Data (AAD) calculations across every slot and payload.
   - Binds high-level context derivations, ensuring identical passphrases on different vaults produce non-correlatable cryptographic structures.
2. **Per-Slot Salt (`SlotRecord[0x00..0x1F]`, 32 bytes):**
   - Generated randomly via `OsRng` independently for each active key slot.
   - Fed directly into Argon2id as the KDF salt parameter along with the `CompositeKey`.
   - Ensures that multiple slots within the same vault (or across vaults) utilizing the same passphrase derive entirely distinct, uncorrelated KEKs.

### 2.2 Composite Key Derivation (Pre-KDF)
To prevent length-extension, canonicalization, and delimiter ambiguity attacks when combining passphrases, keyfiles, and hardware tokens, credentials are pre-hashed using BLAKE3:

$$\text{CompositeKey} = \text{BLAKE3-Hasher}_{\text{keyed}}(\text{Context})$$
Where $\text{Context} = \text{"arca vault v1 composite key derivation"}$ and inputs are framed as:
$$\text{Data} = [0\text{x}01] \parallel \text{len}_{u32}(\text{Passphrase}) \parallel \text{Passphrase} \parallel [0\text{x}02] \parallel \text{len}_{u64}(\text{Keyfile}) \parallel \text{Keyfile} \parallel [0\text{x}03] \parallel \text{len}_{u32}(\text{HwToken}) \parallel \text{HwToken}$$

### 2.3 Key Encryption Key (KEK) Derivation
The 32-byte `CompositeKey` is fed into **Argon2id**:
$$\text{KEK} = \text{Argon2id}(P = \text{CompositeKey}, S = \text{SlotSalt}_{32}, t = \text{iterations}, m = \text{memory\_kib}, p = \text{parallelism}, L = 32)$$
- Default portable baseline: $m = 65536 \text{ KiB}$ (64 MiB), $t = 3$, $p = 4$.
- Adaptive hardware benchmark (`arca benchmark` / Desktop Settings): measures 64 / 128 / 256 / 512 MiB ($t = 3, p = 4$) against a 300–600 ms interactive target.
- **KDF Upgrade Behavior (`upgrade_kdf_params`):** Updates `FileHeader` KDF parameters, re-encrypts the active key slot and payload extent with the new header AAD. Because `FileHeader[0..128]` is bound into every slot's AAD, upgrading KDF parameters on a dual/hidden vault requires exporting or re-provisioning the hidden slot.

#### 2.3.1 KDF Parameter Validation & Anti-DoS Invariants
To prevent memory-exhaustion or compute-exhaustion denial-of-service (DoS) attacks from maliciously corrupted container headers, all parsers strictly enforce the following parameter boundaries before invoking Argon2id:
- $1024 \text{ KiB} \le m \le 1048576 \text{ KiB}$ (1 MiB floor, 1 GiB ceiling)
- $1 \le t \le 50$ iterations
- $1 \le p \le 32$ parallel lanes
Any container file with header KDF values outside these invariants is rejected immediately in 0 milliseconds with `FormatError::CorruptedContainer` without allocating memory.

### 2.4 Subkey Hierarchy
The decrypted **Vault Encryption Key (VEK)** is a 256-bit high-entropy random secret generated via `OsRng`. Three subkeys are derived from the VEK using `blake3::derive_key`:

1. **Payload Encryption Key ($K_{\text{payload}}$):**
   $$K_{\text{payload}} = \text{blake3::derive\_key}(\text{"arca v1 payload encryption key"}, \text{VEK})$$
2. **Attachment Encryption Key ($K_{\text{attach}}$):**
   $$K_{\text{attach}} = \text{blake3::derive\_key}(\text{"arca v1 attachment encryption key"}, \text{VEK})$$
3. **Index / Integrity Key ($K_{\text{index}}$):**
   $$K_{\text{index}} = \text{blake3::derive\_key}(\text{"arca v1 metadata integrity key"}, \text{VEK})$$

---

## 3. Byte-Level Binary File Layout (`.vlt`)

All integer fields are encoded in **Little-Endian**.

```
+-------------------------------------------------------------------------------+
| Offset (Bytes) | Field Name            | Type      | Description             |
+----------------+-----------------------+-----------+-------------------------+
| 0x0000..0x0007 | Magic Bytes           | [u8; 8]   | ASCII b"ARCAVLT\0"      |
| 0x0008..0x0009 | Format Version        | u16       | 0x0001 (Sole Version)   |
| 0x000A..0x000B | Header Flags          | u16       | Bitfield                |
| 0x000C..0x000D | KDF Algorithm ID      | u16       | 0x0001 = Argon2id       |
| 0x000E..0x0011 | KDF Iterations (t)    | u32       | Argon2id t_cost         |
| 0x0012..0x0015 | KDF Memory (KiB, m)   | u32       | Argon2id m_cost in KiB  |
| 0x0016..0x0019 | KDF Parallelism (p)   | u32       | Argon2id p_cost (lanes) |
| 0x001A..0x0039 | Master Salt           | [u8; 32]  | Vault container salt    |
| 0x003A..0x003B | Number of Slots       | u16       | Fixed 0x0004            |
| 0x003C..0x003D | Slot Size Bytes       | u16       | Fixed 0x0100 (256 B)    |
| 0x003E..0x007F | Reserved / Padding    | [u8; 66]  | CSPRNG Random Noise     |
+----------------+-----------------------+-----------+-------------------------+
| Total File Header Size: 128 Bytes (0x0080)                                    |
+-------------------------------------------------------------------------------+
| 0x0080..0x017F | Key Slot 0            | [u8; 256] | Slot 0 Record           |
| 0x0180..0x027F | Key Slot 1            | [u8; 256] | Slot 1 Record           |
| 0x0280..0x037F | Key Slot 2            | [u8; 256] | Slot 2 Record           |
| 0x0380..0x047F | Key Slot 3            | [u8; 256] | Slot 3 Record           |
+-------------------------------------------------------------------------------+
| Total Key Slots Table: 1024 Bytes (0x0400)                                    |
+-------------------------------------------------------------------------------+
| 0x0480..0x0FFF | Header Align Padding  | [u8; 2944]| CSPRNG Random Noise     |
+-------------------------------------------------------------------------------+
| Total Header Region: 4096 Bytes (0x1000) [Aligned to 4 KiB Sector Boundary]   |
+-------------------------------------------------------------------------------+
| 0x1000..EOF    | Encrypted Payload(s)  | Variable  | Padded to 64 KiB blocks |
+-------------------------------------------------------------------------------+
```

### 3.1 Header Flags (u16 bitfield)
- `Bit 0 (0x0001)`: `HAS_KEYFILE` — Advisory hint that a keyfile was configured at creation.
- `Bit 1 (0x0002)`: `DUAL_VAULT` — Reserved internally; never set on disk to maintain plausible deniability.
- `Bits 2..15`: Reserved (must be ignored on read, written as 0).

### 3.2 Key Slot Layout (Exact 256 Bytes)
Each slot record is structurally identical:
```
+----------------+-----------------------+-----------+-------------------------+
| Offset (Rel)   | Field Name            | Type      | Description             |
+----------------+-----------------------+-----------+-------------------------+
| 0x00..0x1F     | Slot Salt             | [u8; 32]  | Argon2id Salt for slot  |
| 0x20..0x37     | Slot Nonce            | [u8; 24]  | XChaCha20 Nonce         |
| 0x38..0x77     | Encrypted Slot Data   | [u8; 64]  | Ciphertext (see below)  |
| 0x78..0x87     | Poly1305 MAC Tag      | [u8; 16]  | AEAD Tag over slot data |
| 0x88..0xFF     | Random Slot Padding   | [u8; 120] | CSPRNG Random Noise     |
+----------------+-----------------------+-----------+-------------------------+
| Total Slot Size: 256 Bytes                                                    |
+-------------------------------------------------------------------------------+
```

#### Associated Data (AAD) for Key Slot Decryption:
$$\text{AAD}_{\text{slot}} = \text{FileHeader}[0..128] \parallel \text{slot\_index}_{u16\_le}$$
- Binds the slot cryptographically to the master salt, format version, KDF parameters, and its exact slot index ($0, 1, 2, 3$).
- **Anti-Swapping Invariant:** Swapping two key slots within the same file causes authentication to fail immediately.

#### Decrypted Slot Data Payload (Exact 64 Bytes):
```
+----------------+-----------------------+-----------+-------------------------+
| Offset (Rel)   | Field Name            | Type      | Description             |
+----------------+-----------------------+-----------+-------------------------+
| 0x00..0x1F     | VEK                   | [u8; 32]  | 256-bit Vault Master Key|
| 0x20..0x27     | Extent Offset         | u64       | File byte offset (>=4096)
| 0x28..0x2F     | Extent Capacity       | u64       | 0=auto-grow, >0=fixed cap
| 0x30..0x33     | Slot Flags            | u32       | 0x01=Primary,0x02=Hidden|
| 0x34..0x3F     | Reserved              | [u8; 12]  | Zero-filled             |
+----------------+-----------------------+-----------+-------------------------+
```

### 3.3 Indistinguishability & Unused Slots
- Any slot that is not active is filled with **256 uniform random bytes** from `OsRng`.
- Because Poly1305 tags and XChaCha20 ciphertexts are indistinguishable from uniform random noise under chosen-ciphertext attack (IND-CCA2), an observer cannot determine whether a slot is empty or contains an encrypted key.
- Unlocking attempts to decrypt slots $0, 1, 2, 3$ in order. The first slot whose Poly1305 tag verifies yields the valid `DecryptedSlotData`.
- Once `VEK` is obtained, the derived `KEK` is immediately zeroized in RAM. Subsequent vault saves encrypt the payload using subkeys derived from `VEK` without touching key slots.

---

## 4. Encrypted Payload Extent Format

The data region starts at byte offset `0x1000` (4096 bytes) and is partitioned into one or more extents as designated by active key slots.

### 4.1 On-Disk Wire Format
Each payload extent is laid out on disk as:
```
+----------------+-----------------------+-----------+-------------------------+
| Offset (Rel)   | Field Name            | Type      | Description             |
+----------------+-----------------------+-----------+-------------------------+
| 0x00..0x17     | Payload Nonce         | [u8; 24]  | Fresh OsRng Nonce       |
| 0x18..End-16   | AEAD Ciphertext       | [u8; M]   | Encrypted Inner Payload |
| End-15..End    | Poly1305 MAC Tag      | [u8; 16]  | 128-bit AEAD Tag        |
+----------------+-----------------------+-----------+-------------------------+
```

#### Inner Plaintext Structure (Before AEAD Encryption):
$$\text{InnerPlaintext} = \text{payload\_version}_{u16\_le} \parallel \text{plain\_len}_{u64\_le} \parallel \text{plaintext\_bytes} \parallel \text{CSPRNG\_padding}$$

1. `payload_version`: `u16` (0x0001).
2. `plain_len`: `u64` (exact byte length of unpadded serialized CBOR plaintext).
3. `plaintext_bytes`: Serialized canonical CBOR items payload.
4. `CSPRNG_padding`: Random bytes generated via `OsRng` to satisfy padding rules.

#### Extent Size and Padding Rules:
- The total extent length on disk ($24 + M + 16$) is padded to:
  - If `extent_capacity == 0` (standard single vault): Padded to the next integer multiple of **65,536 bytes (64 KiB)**.
  - If `extent_capacity > 0` (capped extent for hidden vault isolation): Padded to **exactly `extent_capacity` bytes**. If unpadded ciphertext exceeds `extent_capacity - 40`, the save operation is rejected before touching disk with `ExtentCapacityExceeded`.

#### Associated Data (AAD) for Payload Decryption:
$$\text{AAD}_{\text{payload}} = \text{FileHeader}[0..128] \parallel \text{slot\_index}_{u16\_le} \parallel \text{extent\_offset}_{u64\_le} \parallel \text{extent\_capacity}_{u64\_le} \parallel \text{slot\_flags}_{u32\_le}$$
Total AAD length: $128 + 2 + 8 + 8 + 4 = 150 \text{ bytes}$.
- **Security Guarantee:** Raw `VEK` bytes are never leaked into AAD. Payloads cannot be relocated, truncated, swapped, or detached from their controlling slot.

---

## 5. Universal Data Model (CBOR Schema)

The decrypted payload is a canonical CBOR document adhering to schema version 1:

```json
{
  "schema_version": 1,
  "created_at": 1774434231,
  "updated_at": 1774434231,
  "items": [ /* Polymorphic Item List (LoginData with PasskeyCredential, DevSecretData with ssh_agent_enabled, etc.) */ ],
  "folders": [
    {
      "id": "uuid-v4",
      "name": "Work",
      "parent_id": null
    }
  ],
  "tags": ["prod", "finance", "infra"],
  "purged_items": { /* Map<Uuid, i64> tombstones for deterministic sync */ }
}
```

---

## 6. Zero-Window Crash-Safe Atomic Persistence Engine

To guarantee crash resilience and prevent data loss during power failure or unexpected process termination:

```
[ In-RAM Modified Vault State ]
               |
               v
1. Derive subkey K_payload from in-RAM VEK (no KEK required)
               |
               v
2. Pack Inner Plaintext: [version || plain_len || CBOR_bytes || CSPRNG_padding]
               |
               v
3. Encrypt with XChaCha20-Poly1305 using fresh OsRng Nonce and Payload AAD
               |
               v
4. Write to temp file: `<vault>.vlt.tmp.<pid>.<random>` in same directory
               |
               v
5. Flush temp file buffers to storage: `File::sync_all()`
               |
               v
6. Read back temp file and authenticate AEAD header and payload tags
               |
               v
7. If live `<vault>.vlt` exists:
   Copy `<vault>.vlt` to `<vault>.vlt.bak` and flush (`sync_all()`)
   *(Live vault remains fully intact throughout this step)*
               |
               v
8. Atomically replace `<vault>.vlt` with temp file:
   - Windows: MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
              with exponential backoff retry loop (handles transient antivirus locks)
   - Unix: POSIX rename() + sync parent directory
               |
               v
9. Remove temporary file if rename was not a move-replacement
```

---

## 7. Security Hardening & Isolation Architecture

1. **Pure Cryptographic & Core Boundaries (`vault-crypto`, `vault-core`):**
   - Pure Rust `#![forbid(unsafe_code)]` enforced on both `vault-crypto` and `vault-core`.
   - `vault-crypto` has zero I/O, zero network, and zero OS-specific dependencies.
   - `vault-core` houses item models, TOTP, PSL domain matching, offline security audit (`audit`), Shamir GF(256) with 4-byte BLAKE3 checksums and SVG QR recovery sheets (`recovery_sheet`), and `.env` utilities (`env_utils`).
2. **Platform Memory Locking (`vault-format::memlock`):**
   - Key material memory pages locked against OS swap/hibernation:
     - Windows: `VirtualLock` via Windows API (with working set size adjustments).
     - Unix: `mlock` via `libc`.
   - Graceful fallback with diagnostic warnings if OS privileges disallow locking.
3. **Memory Scrubbing:**
   - Every key, password, and sensitive buffer implements `zeroize::Zeroize` and `zeroize::ZeroizeOnDrop`.
   - Custom `fmt::Debug` implementations print `[REDACTED]`.
