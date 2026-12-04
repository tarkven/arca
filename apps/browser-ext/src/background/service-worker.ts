import {
  computeSasCode,
  computeSharedSecret,
  decryptFrame,
  deriveSessionKey,
  encryptFrame,
  generateKeypair,
} from '../crypto/pairing';
import type { EncryptedFrame, ExtensionStatus, LoginCredential, PairedKeys, TotpResult } from '../types';

const NATIVE_HOST_NAME = 'com.arca.vault';
const STORAGE_KEY_PAIRED = 'arca_paired_keys';

// In-memory active session sequence counter to prevent replay
let inMemorySequence = 1;

async function getStoredKeys(): Promise<PairedKeys | null> {
  const result = await chrome.storage.local.get(STORAGE_KEY_PAIRED);
  return result[STORAGE_KEY_PAIRED] || null;
}

async function saveStoredKeys(keys: PairedKeys): Promise<void> {
  await chrome.storage.local.set({ [STORAGE_KEY_PAIRED]: keys });
}

function sendNative(message: object): Promise<any> {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendNativeMessage(NATIVE_HOST_NAME, message, (response) => {
        if (chrome.runtime.lastError) {
          resolve({ status: 'locked', error: chrome.runtime.lastError.message });
        } else {
          resolve(response || { status: 'locked' });
        }
      });
    } catch (err: unknown) {
      resolve({ status: 'locked', error: String(err) });
    }
  });
}

// Check desktop & vault status
async function checkStatus(): Promise<ExtensionStatus> {
  const paired = await getStoredKeys();
  if (!paired) {
    return 'unpaired';
  }

  const res = await sendNative({ action: 'status' });
  if (res.error === 'desktop_not_running') {
    return 'desktop_offline';
  }
  if (res.status === 'unlocked') {
    return 'unlocked';
  }
  return 'locked';
}

// Initiate pairing handshake
async function initiatePairing(): Promise<{ sasCode: string; success: boolean; error?: string }> {
  const keypair = generateKeypair();
  const clientId = `arca-ext-${crypto.randomUUID().slice(0, 8)}`;

  const pairReq = {
    action: 'pair',
    client_id: clientId,
    client_name: 'Browser Extension (MV3)',
    public_key: Array.from(keypair.publicKey),
  };

  const res = await sendNative(pairReq);
  if (res.status === 'paired' && res.desktop_public_key) {
    const desktopPub = new Uint8Array(res.desktop_public_key);
    const sharedSecret = computeSharedSecret(keypair.privateKey, desktopPub);
    const calculatedSas = computeSasCode(sharedSecret);

    if (calculatedSas !== res.sas_code) {
      return { sasCode: '', success: false, error: 'SAS code verification mismatch' };
    }

    const pairedKeys: PairedKeys = {
      clientId,
      clientPrivateKey: Array.from(keypair.privateKey),
      clientPublicKey: Array.from(keypair.publicKey),
      desktopPublicKey: Array.from(desktopPub),
      sharedSecret: Array.from(sharedSecret),
      sasCode: calculatedSas,
      lastSequence: 0,
    };

    await saveStoredKeys(pairedKeys);
    inMemorySequence = 1;
    return { sasCode: calculatedSas, success: true };
  }

  return { sasCode: '', success: false, error: res.error || 'Desktop rejected pairing' };
}

// Send an end-to-end encrypted query to the desktop app
async function sendEncryptedQuery(innerPayload: object): Promise<any> {
  const paired = await getStoredKeys();
  if (!paired) {
    return { error: 'unpaired' };
  }

  const sessionKey = deriveSessionKey(new Uint8Array(paired.sharedSecret));
  const sequence = ++inMemorySequence;

  const frame: EncryptedFrame = encryptFrame(
    sessionKey,
    paired.clientId,
    sequence,
    innerPayload
  );

  const nativeReq = {
    action: 'encrypted_msg',
    client_id: paired.clientId,
    frame,
  };

  const res = await sendNative(nativeReq);
  if (res.action === 'encrypted_msg' && res.frame) {
    const decrypted = decryptFrame(
      sessionKey,
      res.frame,
      paired.clientId,
      paired.lastSequence
    );
    paired.lastSequence = res.frame.sequence;
    await saveStoredKeys(paired);
    return decrypted;
  }

  if (res.status === 'locked' || res.error) {
    return { type: 'locked', error: res.error };
  }

  return { error: 'Unknown response' };
}

// Query matching logins for a URL
async function queryLogins(url: string): Promise<LoginCredential[]> {
  const result = await sendEncryptedQuery({
    type: 'query_logins',
    url,
  });

  if (result.type === 'logins_result' && Array.isArray(result.logins)) {
    return result.logins;
  }
  return [];
}

// Search all logins in the unlocked vault
async function searchLogins(query: string): Promise<LoginCredential[]> {
  const result = await sendEncryptedQuery({
    type: 'search_logins',
    query,
  });

  if (result.type === 'logins_result' && Array.isArray(result.logins)) {
    return result.logins;
  }
  return [];
}

// Save or update a login in the unlocked vault
async function saveLogin(payload: {
  url: string;
  username: string;
  password: string;
  title?: string;
}): Promise<{ success: boolean; locked?: boolean; updated?: boolean; error?: string }> {
  const result = await sendEncryptedQuery({
    type: 'save_login',
    url: payload.url,
    username: payload.username,
    password: payload.password,
    title: payload.title || '',
  });

  if (result.type === 'login_saved') {
    return { success: true, updated: Boolean(result.updated) };
  }
  if (result.type === 'locked' || result.error === 'unpaired') {
    return { success: false, locked: true, error: 'Vault is locked' };
  }
  return { success: false, error: result.error || 'Failed to save credential' };
}

// Bring ARCA Desktop window to front (safe even when locked)
async function focusDesktop(): Promise<boolean> {
  const res = await sendNative({ action: 'focus_desktop' });
  return res.status === 'focused';
}

// Retrieve live TOTP code for an item
async function getTotp(itemId: string): Promise<TotpResult | null> {
  const result = await sendEncryptedQuery({
    type: 'get_totp',
    item_id: itemId,
  });

  if (result.type === 'totp_result') {
    return {
      code: result.code,
      remaining_seconds: result.remaining_seconds,
    };
  }
  return null;
}

// Dispatch credential autofill to active tab
async function autofillActiveTab(credential: { username: string; password?: string }) {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.id) {
    await chrome.tabs.sendMessage(tab.id, {
      action: 'autofill',
      username: credential.username,
      password: credential.password,
    });
  }
}

// Message listener for popup & content scripts
chrome.runtime.onMessage.addListener((request, _sender, sendResponse) => {
  if (request.action === 'check_status') {
    checkStatus().then((status) => sendResponse({ status }));
    return true;
  }

  if (request.action === 'pair') {
    initiatePairing().then((res) => sendResponse(res));
    return true;
  }

  if (request.action === 'query_logins') {
    queryLogins(request.url).then((logins) => sendResponse({ logins }));
    return true;
  }

  if (request.action === 'search_logins') {
    searchLogins(request.query || '').then((logins) => sendResponse({ logins }));
    return true;
  }

  if (request.action === 'save_login') {
    saveLogin(request).then((res) => sendResponse(res));
    return true;
  }

  if (request.action === 'focus_desktop') {
    focusDesktop().then((focused) => sendResponse({ focused }));
    return true;
  }

  if (request.action === 'autofill_active_tab') {
    chrome.tabs.query({ active: true, currentWindow: true }, async ([tab]) => {
      if (tab?.url) {
        const logins = await queryLogins(tab.url);
        if (logins.length > 0) {
          await autofillActiveTab(logins[0]);
        }
      }
      sendResponse({ success: true });
    });
    return true;
  }

  if (request.action === 'get_totp') {
    getTotp(request.itemId).then((totp) => sendResponse({ totp }));
    return true;
  }

  if (request.action === 'autofill') {
    autofillActiveTab(request.credential).then(() => sendResponse({ success: true }));
    return true;
  }
});

// Global keyboard shortcut listener (Ctrl+Shift+L)
chrome.commands.onCommand.addListener(async (command) => {
  if (command === 'autofill') {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.url) {
      const logins = await queryLogins(tab.url);
      if (logins.length > 0) {
        // Fill the primary matching credential
        await autofillActiveTab(logins[0]);
      }
    }
  }
});
