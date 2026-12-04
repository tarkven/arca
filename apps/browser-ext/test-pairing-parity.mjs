import assert from 'node:assert';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { x25519 } from '@noble/curves/ed25519';
import { blake3 } from '@noble/hashes/blake3';
import { xchacha20poly1305 } from '@noble/ciphers/chacha';

// Read fixture
const fixture = JSON.parse(
  fs.readFileSync('./src/crypto/pairing_test_vector.json', 'utf8')
);

console.log('Testing Rust <-> TypeScript cryptographic pairing parity...');

// 1. Verify Public Key Derivation
const clientSecret = new Uint8Array(fixture.client_secret);
const clientPublic = x25519.getPublicKey(clientSecret);
assert.deepStrictEqual(
  Array.from(clientPublic),
  fixture.client_public,
  'Client public key must match Rust fixture'
);

const desktopSecret = new Uint8Array(fixture.desktop_secret);
const desktopPublic = x25519.getPublicKey(desktopSecret);
assert.deepStrictEqual(
  Array.from(desktopPublic),
  fixture.desktop_public,
  'Desktop public key must match Rust fixture'
);

// 2. Verify Diffie-Hellman Shared Secret Computation
const sharedFromClient = x25519.getSharedSecret(clientSecret, new Uint8Array(fixture.desktop_public));
assert.deepStrictEqual(
  Array.from(sharedFromClient),
  fixture.shared_secret,
  'Shared secret computed from client must match Rust Diffie-Hellman'
);

const sharedFromDesktop = x25519.getSharedSecret(desktopSecret, new Uint8Array(fixture.client_public));
assert.deepStrictEqual(
  Array.from(sharedFromDesktop),
  fixture.shared_secret,
  'Shared secret computed from desktop must match Rust Diffie-Hellman'
);

// 3. Verify Short Authentication String (SAS) Code
const sasKeyContext = new TextEncoder().encode('arca-pairing-sas-blake3-ctx-v1!!');
const sasHash = blake3(sharedFromClient, { key: sasKeyContext });
const sasView = new DataView(sasHash.buffer, sasHash.byteOffset, 4);
const sasNum = sasView.getUint32(0, true);
const calculatedSas = (sasNum % 1_000_000).toString().padStart(6, '0');

assert.strictEqual(
  calculatedSas,
  fixture.sas_code,
  `Calculated SAS code (${calculatedSas}) must match Rust SAS (${fixture.sas_code})`
);

// 4. Verify BLAKE3 KDF Session Key Derivation
const sessionKey = blake3(sharedFromClient, { context: 'arca browser pairing channel v1', dkLen: 32 });
assert.deepStrictEqual(
  Array.from(sessionKey),
  fixture.session_key,
  'Derived session key must match Rust BLAKE3 derive_key byte-for-byte'
);

// 5. Verify AAD & Decryption of Rust AEAD Frame
const clientIdBytes = new TextEncoder().encode(fixture.client_id);
const aad = new Uint8Array(8 + clientIdBytes.length);
const aadView = new DataView(aad.buffer);
aadView.setBigUint64(0, BigInt(fixture.sequence), true);
aad.set(clientIdBytes, 8);

const cipher = xchacha20poly1305(sessionKey, new Uint8Array(fixture.nonce), aad);
const decryptedBytes = cipher.decrypt(new Uint8Array(fixture.ciphertext));
const decryptedText = new TextDecoder().decode(decryptedBytes);

assert.strictEqual(
  decryptedText,
  fixture.plaintext,
  'Decrypted plaintext from Rust frame must match original plaintext'
);

// 6. Verify TS Encryption Decrypts with Same Cipher
const reencrypted = cipher.encrypt(decryptedBytes);
assert.deepStrictEqual(
  Array.from(reencrypted),
  fixture.ciphertext,
  'TypeScript re-encryption with fixed nonce & AAD must produce bit-for-bit identical ciphertext'
);

// 7. Verify Deterministic Chromium Extension ID Parity (manifest.json "key" <-> vault-nmh DEFAULT_CHROMIUM_EXT_ID)
const manifest = JSON.parse(fs.readFileSync('./manifest.json', 'utf8'));
assert.ok(manifest.key && typeof manifest.key === 'string', 'manifest.json must embed an MV3 public key');
const keyDer = Buffer.from(manifest.key, 'base64');
const extHash = crypto.createHash('sha256').update(keyDer).digest();
let computedExtId = '';
for (let i = 0; i < 16; i++) {
  const b = extHash[i];
  computedExtId += String.fromCharCode(97 + (b >> 4), 97 + (b & 0xf));
}
const nmhManifestRs = fs.readFileSync('../../crates/vault-nmh/src/manifest.rs', 'utf8');
const match = nmhManifestRs.match(/pub const DEFAULT_CHROMIUM_EXT_ID: &str = "([a-p]{32})";/);
assert.ok(match, 'DEFAULT_CHROMIUM_EXT_ID must be defined as a 32-char Chromium ID in vault-nmh');
assert.strictEqual(
  computedExtId,
  match[1],
  `Computed Extension ID (${computedExtId}) must match DEFAULT_CHROMIUM_EXT_ID (${match[1]})`
);

console.log('✓ ALL Rust <-> TypeScript cryptographic parity & deterministic Extension ID tests PASSED byte-for-byte!');
