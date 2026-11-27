/**
 * Maps raw Rust / Tauri backend errors into calm, actionable human-readable messages.
 */
export function humanizeError(err: unknown): string {
  const raw = typeof err === 'string' ? err : err instanceof Error ? err.message : String(err);
  const lower = raw.toLowerCase();

  if (lower.includes('invalidcredentials') || lower.includes('invalid credentials')) {
    return 'Incorrect master passphrase or keyfile.';
  }
  if (lower.includes('invalidmagic') || lower.includes('invalid magic')) {
    return 'This file is not a valid ARCA (.vlt) vault container.';
  }
  if (lower.includes('unsupportedversion') || lower.includes('unsupported version')) {
    return 'This vault was created with a newer or unsupported ARCA format version.';
  }
  if (lower.includes('corruptedcontainer') || lower.includes('corrupted') || lower.includes('aead')) {
    return 'Vault file appears modified or corrupted and failed integrity verification.';
  }
  if (lower.includes('concurrentmodification') || lower.includes('concurrent modification')) {
    return 'Another process modified the vault on disk — please lock and reload.';
  }
  if (lower.includes('vault is locked')) {
    return 'Your vault is locked. Unlock it to continue.';
  }
  if (lower.includes('not found') && lower.includes('vault')) {
    return 'Vault file could not be found at the specified path.';
  }
  if (lower.includes('already exists')) {
    return 'A vault file already exists at that path. Choose a new filename or unlock the existing vault.';
  }
  if (lower.includes('keyfile')) {
    return 'Could not read the selected keyfile. Verify the file exists and is readable.';
  }
  if (lower.includes('windows hello') || lower.includes('biometric')) {
    return 'Biometric verification was canceled or unavailable. Unlock with your master passphrase.';
  }
  if (lower.includes('extentcapacityexceeded')) {
    return 'Hidden vault capacity limit reached. Remove unused items or create a larger container.';
  }
  if (lower.includes('dual-vault kdf upgrade')) {
    return 'Please confirm the dual-vault KDF upgrade notice before proceeding.';
  }
  if (lower.includes('global shortcut')) {
    return 'Could not register that shortcut — it may already be in use by another application.';
  }
  if (lower.includes('totp')) {
    return 'Invalid or missing TOTP configuration for this item.';
  }

  // Strip common Rust debug/prefix wrappers if an unexpected error slips through
  return raw
    .replace(/^Failed to unlock vault:\s*/i, '')
    .replace(/^Failed to save vault:\s*/i, '')
    .replace(/^Save vault error:\s*/i, '')
    .trim() || 'An unexpected error occurred.';
}
