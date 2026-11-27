import { x25519 } from '@noble/curves/ed25519';
import { blake3 } from '@noble/hashes/blake3';
import { xchacha20poly1305 } from '@noble/ciphers/chacha';
import type { EncryptedFrame } from '../types';

export const BLAKE3_PAIRING_SESSION_CONTEXT = 'arca browser pairing channel v1';
export const BLAKE3_SAS_KEY_CONTEXT = new TextEncoder().encode('arca-pairing-sas-blake3-ctx-v1!!');

export function generateKeypair() {
  const privateKey = x25519.utils.randomPrivateKey();
  const publicKey = x25519.getPublicKey(privateKey);
  return {
    privateKey,
    publicKey,
  };
}

export function computeSharedSecret(privateKey: Uint8Array, peerPublicKey: Uint8Array): Uint8Array {
  return x25519.getSharedSecret(privateKey, peerPublicKey);
}

export function computeSasCode(sharedSecret: Uint8Array): string {
  const hash = blake3(sharedSecret, { key: BLAKE3_SAS_KEY_CONTEXT });
  const view = new DataView(hash.buffer, hash.byteOffset, 4);
  const num = view.getUint32(0, true);
  const code = (num % 1_000_000).toString().padStart(6, '0');
  return code;
}

export function deriveSessionKey(sharedSecret: Uint8Array): Uint8Array {
  return blake3(sharedSecret, { context: BLAKE3_PAIRING_SESSION_CONTEXT, dkLen: 32 });
}

export function computeFrameAad(clientId: string, sequence: number): Uint8Array {
  const enc = new TextEncoder();
  const idBytes = enc.encode(clientId);
  const aad = new Uint8Array(8 + idBytes.length);
  const view = new DataView(aad.buffer);
  view.setBigUint64(0, BigInt(sequence), true);
  aad.set(idBytes, 8);
  return aad;
}

export function encryptFrame(
  sessionKey: Uint8Array,
  clientId: string,
  sequence: number,
  payload: object
): EncryptedFrame {
  const enc = new TextEncoder();
  const plaintext = enc.encode(JSON.stringify(payload));

  const nonce = new Uint8Array(24);
  crypto.getRandomValues(nonce);

  const aad = computeFrameAad(clientId, sequence);
  const cipher = xchacha20poly1305(sessionKey, nonce, aad);
  const ciphertext = cipher.encrypt(plaintext);

  return {
    client_id: clientId,
    sequence,
    nonce: Array.from(nonce),
    ciphertext: Array.from(ciphertext),
  };
}

export function decryptFrame(
  sessionKey: Uint8Array,
  frame: EncryptedFrame,
  expectedClientId: string,
  lastSequence: number
): object {
  if (frame.client_id !== expectedClientId) {
    throw new Error(`Client ID mismatch: expected ${expectedClientId}, got ${frame.client_id}`);
  }

  if (frame.sequence <= lastSequence) {
    throw new Error(`Replay attack detected: sequence ${frame.sequence} <= ${lastSequence}`);
  }

  const nonce = new Uint8Array(frame.nonce);
  const ciphertext = new Uint8Array(frame.ciphertext);
  const aad = computeFrameAad(frame.client_id, frame.sequence);

  const cipher = xchacha20poly1305(sessionKey, nonce, aad);
  const plaintext = cipher.decrypt(ciphertext);

  const dec = new TextDecoder();
  return JSON.parse(dec.decode(plaintext));
}
