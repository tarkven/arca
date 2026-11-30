export type ItemType =
  | 'login'
  | 'dev_secret'
  | 'crypto_wallet'
  | 'secure_file'
  | 'financial'
  | 'secure_note';

export interface ItemSummary {
  id: string;
  item_type: ItemType;
  title: string;
  subtitle: string;
  tags: string[];
  folder_id: string | null;
  is_favorite: boolean;
  updated_at: number;
  trashed_at: number | null;
}

export interface EnvVarPair {
  key: string;
  value: string;
}

export interface PasskeyDetail {
  credential_id_hex: string;
  rp_id: string;
  user_handle_hex: string;
  sign_count: number;
}

export interface LoginDetail {
  uris: string[];
  username: string;
  password: string;
  has_totp: boolean;
  totp_uri?: string;
  recovery_codes: string[];
  passkeys?: PasskeyDetail[];
}

export interface DevSecretDetail {
  project: string;
  environment: string;
  env_vars: EnvVarPair[];
  api_tokens: EnvVarPair[];
  ssh_public_key?: string;
  ssh_private_key?: string;
}

export interface CryptoWalletDetail {
  wallet_name: string;
  blockchain: string;
  seed_words: string[];
  public_addresses: string[];
  derivation_path?: string;
}

export interface SecureFileDetail {
  file_name: string;
  mime_type: string;
  file_size: number;
  blake3_hash: string;
}

export interface FinancialDetail {
  cardholder_name: string;
  card_number: string;
  expiry_month: number;
  expiry_year: number;
  cvv: string;
  pin?: string;
  bank_name?: string;
  iban?: string;
}

export interface SecureNoteDetail {
  content: string;
}

export interface ItemDetail {
  id: string;
  item_type: ItemType;
  title: string;
  tags: string[];
  folder_id: string | null;
  is_favorite: boolean;
  notes: string;
  created_at: number;
  updated_at: number;
  trashed_at: number | null;
  revisions_count: number;
  login?: LoginDetail;
  dev_secret?: DevSecretDetail;
  crypto_wallet?: CryptoWalletDetail;
  secure_file?: SecureFileDetail;
  financial?: FinancialDetail;
  secure_note?: SecureNoteDetail;
}

export interface TotpSnapshot {
  code: string;
  remaining_seconds: number;
  total_seconds: number;
}

export interface CopyResult {
  success: boolean;
  message: string;
}

export interface VaultInfo {
  vault_name: string;
  vault_path: string;
  item_count: number;
}

export interface PairedClient {
  client_id: string;
  client_name: string;
  public_key: number[];
  paired_at: number;
  last_sequence: number;
}

export interface AppSettings {
  theme: 'system' | 'light' | 'dark';
  auto_lock_minutes: number;
  clipboard_clear_seconds: number;
  last_vault_path?: string;
  paired_clients?: PairedClient[];
  screen_capture_protection?: boolean;
  minimize_to_tray?: boolean;
  quick_search_shortcut?: string;
}

export type AuditCategory =
  | 'reused_password'
  | 'weak_password'
  | 'missing_totp'
  | 'aged_password'
  | 'expiring_card';

export interface AuditFinding {
  item_id: string;
  item_title: string;
  severity: 'high' | 'medium' | 'low';
  category: AuditCategory;
  reason: string;
}

export interface AuditSummary {
  total_items_audited: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  reused_count: number;
  weak_count: number;
  missing_totp_count: number;
  aged_count: number;
  expiring_card_count: number;
}

export interface AuditReport {
  summary: AuditSummary;
  findings: AuditFinding[];
}

export interface RecoveryShardRender {
  index: number;
  total: number;
  shard_string: string;
  svg_qr: string;
}

export interface RecoverySheetData {
  vault_name: string;
  threshold: number;
  total: number;
  created_date: string;
  shards: RecoveryShardRender[];
}

export interface KdfBenchmarkItem {
  memory_kib: number;
  iterations: number;
  parallelism: number;
  duration_ms: number;
  recommended: boolean;
}

export interface PasswordStrengthResult {
  score: number;
  crack_time_display: string;
  feedback: string;
}

export interface BrowserIntegrationInfo {
  extension_dir: string;
  manifest_status: Record<string, boolean>;
}

export interface UpsertItemRequest {
  id?: string;
  item_type: ItemType;
  title: string;
  tags: string[];
  is_favorite: boolean;
  notes?: string;
  // Login
  login_username?: string;
  login_password?: string;
  login_uri?: string;
  login_totp_secret?: string;
  // DevSecret
  dev_project?: string;
  dev_env?: string;
  dev_env_vars?: EnvVarPair[];
  // CryptoWallet
  wallet_name?: string;
  wallet_blockchain?: string;
  wallet_seed?: string;
  wallet_address?: string;
  // Financial
  cardholder_name?: string;
  card_number?: string;
  expiry_month?: number;
  expiry_year?: number;
  cvv?: string;
  // SecureNote
  note_content?: string;
}

export interface PasswordGenResult {
  password: string;
  entropy_bits: number;
}

export interface PassphraseGenResult {
  passphrase: string;
  entropy_bits: number;
}

export interface SshKeyGenResult {
  public_key: string;
  private_key: string;
  fingerprint: string;
}

export interface MergeReport {
  items_added: number;
  items_updated: number;
  conflicts_resolved: number;
  items_deleted: number;
  items_identical: number;
  folders_added: number;
  tags_added: number;
}

export interface ImportReport {
  imported: number;
  skipped: number;
  warnings: string[];
}

export interface P2pPullResult {
  sas_code: string;
  report: MergeReport;
}

export interface VaultDiagnosticsReport {
  file_size_bytes: number;
  extent_aligned: boolean;
  checksum_matches_disk: boolean;
  cbor_roundtrip_ok: boolean;
  total_items: number;
  trashed_items: number;
  attachment_count: number;
  kdf_memory_kib: number;
  kdf_iterations: number;
  kdf_parallelism: number;
}
