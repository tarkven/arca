export interface LoginCredential {
  id: string;
  title: string;
  username: string;
  password: string;
  has_totp: boolean;
  insecure_http_warning?: boolean;
}

export interface TotpResult {
  code: string;
  remaining_seconds: number;
}

export interface EncryptedFrame {
  client_id: string;
  sequence: number;
  nonce: number[];
  ciphertext: number[];
}

export interface PairedKeys {
  clientId: string;
  clientPrivateKey: number[]; // 32 bytes
  clientPublicKey: number[];  // 32 bytes
  desktopPublicKey: number[]; // 32 bytes
  sharedSecret: number[];     // 32 bytes
  sasCode: string;
  lastSequence: number;
}

export type ExtensionStatus =
  | 'unpaired'
  | 'pairing'
  | 'locked'
  | 'unlocked'
  | 'desktop_offline';
