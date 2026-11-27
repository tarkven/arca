# ARCA Threat Model & Security Posture
## Attack Vectors, Mitigations, and Explicit Non-Goals

---

## 1. Scope & Security Objectives

ARCA (`.vlt`) is engineered to provide military-grade confidentiality, integrity, authenticity, and plausible deniability for personal and enterprise developer secrets in an untrusted local and sync environment.

### Primary Assets Protected:
- Cryptographic keys, passwords, TOTP seeds, passkeys, SSH/GPG private keys.
- Developer `.env` bundles, infrastructure credentials, and API tokens.
- Cryptocurrency recovery mnemonics (BIP-39) and private keys.
- Confidential attachments, identity documents, and financial records.
- Vault metadata: record counts, titles, tags, modification times, and structural hierarchies.

---

## 2. Threat Actors & Adversary Models

| Adversary Profile | Capabilities | Typical Scenarios |
|---|---|---|
| **Passive Offline Observer** | Holds raw `.vlt` file; unlimited time; no master credentials. | Stolen USB drive, breached cloud sync (Dropbox, Syncthing), public GitHub leak. |
| **Active Offline Tamperer** | Holds raw `.vlt` file; can alter, truncate, or splice bytes. | Malicious storage provider, man-in-the-middle during file transfer. |
| **GPU / ASIC Brute-Forcer** | Massive parallel hash computation; specialized hardware. | Targeted recovery attempts on captured containers. |
| **Coercive Adversary (Duress)** | Physical access to user; legal subpoena; physical threats. | Border crossings, hostile legal discovery, physical robbery. |
| **Unprivileged Local Process** | Runs on same OS; cannot escalate to root/admin. | Background spyware, malicious browser scripts, clipboard snoopers. |
| **Privileged Host (Ring 0 / Root)** | Full kernel / debugger access; hypervisor control. | Compromised OS, hardware implants, physical RAM bus snooping. |

---

## 3. Threat Analysis & Defensive Mitigations

### 3.1 Offline Dictionary & Brute-Force Attacks
- **Threat:** Adversary iterates through password dictionaries using GPU/FPGA clusters.
- **Mitigations:**
  1. **Argon2id (RFC 9106):** Configured with minimum 64 MiB RAM, 3 iterations, and 4 parallel lanes. Argon2id is immune to GPU/ASIC parallelization due to strict memory bandwidth saturation and resistance to cache-timing side channels.
  2. **Composite Key Derivation:** Users can require a 64-byte random keyfile (stored on a separate USB or device). Brute-forcing a 64-byte random keyfile requires searching $2^{512}$ space, rendering dictionary attacks mathematically impossible.
  3. **Future Hardware Token Integration:** Challenge-response (HMAC-SHA256) ensures the physical presence of a YubiKey or FIDO device is required to unlock.

### 3.2 Splicing, Replay, and Bit-Flipping Attacks
- **Threat:** Adversary modifies ciphertext bits to alter values or pastes a known key slot from an older or compromised vault.
- **Mitigations:**
  1. **Poly1305 AEAD Integrity:** Any modification to a single bit of ciphertext or tag results in an authentication error before any decrypted data is returned.
  2. **Cryptographic Binding via AAD:**
     - Key slot decryption binds the entire 128-byte File Header (magic, version, KDF params, master salt) as Associated Data (AAD). Splicing a slot into another file fails authentication.
     - Payload decryption binds both the File Header and the 64-byte decrypted Slot Data as AAD. Payloads cannot be swapped or uncoupled from their controlling slot.

### 3.3 Traffic, Metadata, and File-Size Leakage
- **Threat:** Adversary observes file size changes over time (e.g. across Git commits or cloud sync) to infer the number of secrets or secret types stored.
- **Mitigations:**
  1. **Zero Plaintext Metadata:** No titles, usernames, URLs, or folder names appear in plaintext.
  2. **64 KiB Block Size Padding:** All payloads are padded to integer multiples of 64 KiB with cryptographically secure random bytes (`OsRng`). Adding, modifying, or removing standard password entries does not alter the container file size.
  3. **Indistinguishable Free Space:** Unallocated bytes inside the container are filled with CSPRNG noise indistinguishable from ciphertext.

### 3.4 Plausible Deniability & Coercion (Rubber-Hose Defense)
- **Threat:** The user is forced under legal compulsion or physical threat to disclose the vault password.
- **Mitigations:**
  1. **Multi-Slot Indistinguishability:** The file header contains 4 fixed-size key slots (256 bytes each). Unused slots are filled with CSPRNG random bytes.
  2. **Absence of Proof:** Because XChaCha20-Poly1305 ciphertexts and Poly1305 MACs are indistinguishable from uniform random noise, an attacker cannot mathematically prove whether slots 1, 2, or 3 are unallocated random bytes or contain a hidden duress vault.
  3. **Duress Decoy Vault:** Under duress, the user supplies the Primary/Decoy password. The application unlocks a convincing, populated decoy vault (e.g., standard social accounts, low-value balances). The true hidden vault remains completely undiscoverable.

### 3.5 Memory Dumping, Swap Leakage, and Cold-Boot Attacks
- **Threat:** Sensitive keys are paged to OS swap files (`pagefile.sys` / `swapfile`), captured in core dumps, or recovered from RAM remnants.
- **Mitigations:**
  1. **Automatic Zeroization on Drop:** All sensitive buffers (`CompositeKey`, `KEK`, `VEK`, subkeys, decrypted passwords) are wrapped in `Zeroizing<T>` or `SecretBox<T>`. When dropped, their underlying memory is securely overwritten with zeroes before deallocation.
  2. **OS Memory Locking:** Critical key buffers are locked into physical RAM using `VirtualLock` on Windows and `mlock` on Unix, preventing the OS kernel from writing them to swap/hibernation storage.
  3. **Redacted Debug Implementations:** Secret structures explicitly forbid deriving `fmt::Debug` and `fmt::Display`. Custom formatters print `[REDACTED]`, preventing secrets from appearing in panic logs, stack traces, or console output.
  4. **Configurable Auto-Lock & OS Session-Lock Hooks:** Memory keys are purged on user idle (default 5 minutes), Windows OS session lock (`WTSRegisterSessionNotification` / `WM_WTSSESSION_CHANGE` for `Win+L`), and power suspend (`PBT_APMSUSPEND`).
  5. **Anti-Screen-Capture Protection:** Main and Quick-Search desktop windows enforce `window.set_content_protected(true)` (`WDA_EXCLUDEFROMCAPTURE` on Windows / `NSWindowSharingNone` on macOS) by default.
  6. **Purity & Fuzzing Boundaries:** Both `vault-crypto` and `vault-core` enforce `#![forbid(unsafe_code)]`, all platform FFI is isolated behind `// SAFETY:` comments, and 11 `proptest` fuzz targets continuously exercise header, slot, payload, CBOR, TOTP, importer, PSL, Shamir, and SSH agent parsers.
  7. **Zero-HTTP Browser Bridge:** Browser communication uses local Native Messaging (`arca-nmh`) over user-scoped Named Pipes / Unix Domain Sockets with X25519 + SAS pairing and XChaCha20-Poly1305 framing.

### 3.6 Clipboard Hijacking & Snooping
- **Threat:** Background processes poll the OS clipboard to capture copied passwords or TOTP codes.
- **Mitigations:**
  1. **Transient Clipboard Injection:** When copying secrets, ARCA records the clipboard sequence number / hash and sets a background timer.
  2. **Auto-Purge Timeout:** The clipboard is automatically cleared after 15 seconds. If the user copies something else in the interim, ARCA detects the sequence change and leaves the new clipboard data intact.

### 3.7 Storage Crash Consistency & Ransomware-Style Corruption
- **Threat:** Sudden system crash, power failure, or disk write interruption leaves the vault file half-written or corrupted.
- **Mitigations:**
  1. **Atomic Out-of-Place Writes:** ARCA never overwrites `.vlt` in place. It writes to a unique temporary file (`<vault>.vlt.tmp.<pid>.<rand>`).
  2. **Hardware Disk Flush:** Calls `file.sync_all()` to ensure data is physically committed to disk platters/NAND cells.
  3. **Header Self-Verification:** Reads back the temporary file header and verifies AEAD integrity before replacing the live vault.
  4. **Rolling Backup Rotation:** Moves the existing vault to `<vault>.vlt.bak` before atomic rename.
  5. **Platform-Specific Atomic Rename:**
     - Windows: `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`.
     - Unix: POSIX `rename` with parent directory `fsync`.

---

## 4. Explicit Non-Goals (Out of Scope)

The following attack vectors cannot be defended against by any software-based secret manager and are explicitly documented as out of scope:

1. **Compromised Host Kernel / Ring 0 Rootkits:**
   If an adversary possesses administrative/kernel privileges, has installed a kernel keylogger, or attaches a hardware debugger to the CPU, they can read decrypted secrets directly from process memory while the vault is unlocked.
2. **Hardware Keyloggers & Screen Scrapers:**
   Physical hardware interposers between the keyboard and motherboard, or physical cameras pointing at the user's screen.
3. **Weak User Passphrases (Under 10 Bits Entropy):**
   If a user selects `password123` with no keyfile, no amount of memory-hard KDF can prevent instantaneous dictionary recovery. ARCA enforces entropy checks and warns users against low-entropy passwords.
4. **Data Recovery Without Credentials / Shamir Shares:**
   There are zero backdoors, master recovery keys, or escrow mechanisms. If the user loses both their passphrase and their recovery shares, the data is mathematically lost forever.
5. **Same-User Session Malware vs. Device Biometrics (DPAPI / Windows Hello):**
   Windows DPAPI and native WinRT Windows Hello user-consent prompts (`Windows.Security.Credentials.UI.UserConsentVerifier`) protect against offline disk theft (e.g., extracted drive, stolen cold laptop) and casual physical access. Biometric tokens (`.arca_bio_<hash>`) are strictly isolated within `%LOCALAPPDATA%\arca\` (or `~/.cache/arca/` on Linux) and are **never** written to portable USB vault directories. They do **not** defend against active malware executing in the exact same Windows user session while the user is logged in. The master passphrase remains the root cryptographic authority.
6. **Container Header Memory-Exhaustion DoS Defenses:**
   Attacker-crafted or corrupted vault headers specifying astronomical memory costs (e.g. 16+ GiB) or excessive iteration counts are rejected immediately via strict parser invariant checks ($m \le 1048576 \text{ KiB}$, $t \le 50$, $p \le 32$) in 0 milliseconds before allocating RAM or calling the Argon2id engine.
7. **v1.0.0 Passkey Scope:**
   In v1.0.0, `PasskeyCredential` is supported as encrypted vault storage and inspector UI only. Live `navigator.credentials.create` / `.get` browser interception is intentionally deferred to v1.1 to avoid interfering with hardware FIDO2 keys or platform authenticators.

---

## 5. Security Invariant Verification Matrix

| Invariant | Test Verification Method |
|---|---|
| Zero Plaintext Metadata | Hexdump scan of `.vlt` file reveals zero ASCII strings outside magic. |
| Bit-Flip Integrity | Single-bit modification in any header, slot, or payload byte fails AEAD decryption. |
| Splicing Immunity | Transferring a key slot between different vaults fails AAD validation. |
| Memory Scrubbing | Memory dump after drop confirms zero residual key bytes in buffer addresses. |
| Crash Durability | Process kill (`SIGKILL` / `TerminateProcess`) during save leaves original `.vlt` untouched. |
