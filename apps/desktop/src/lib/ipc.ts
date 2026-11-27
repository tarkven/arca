import { invoke } from '@tauri-apps/api/core';
import type {
  AppSettings,
  CopyResult,
  ImportReport,
  ItemDetail,
  ItemSummary,
  MergeReport,
  P2pPullResult,
  PairedClient,
  PassphraseGenResult,
  PasswordGenResult,
  SshAgentStatus,
  SshKeyGenResult,
  TotpSnapshot,
  UpsertItemRequest,
  VaultInfo,
} from '../types';

export const ipc = {
  checkVaultStatus: (): Promise<boolean> => invoke('check_vault_status'),
  unlockVault: (vaultPath: string, password?: string, keyfilePath?: string): Promise<VaultInfo> =>
    invoke('unlock_vault', { vaultPath, password, keyfilePath }),
  createVault: (vaultPath: string, password?: string, keyfilePath?: string): Promise<VaultInfo> =>
    invoke('create_vault', { vaultPath, password, keyfilePath }),
  lockVault: (): Promise<void> => invoke('lock_vault'),

  listItems: (filter?: string, query?: string): Promise<ItemSummary[]> =>
    invoke('list_items', { filter, query }),
  getItemDetail: (id: string): Promise<ItemDetail> => invoke('get_item_detail', { id }),
  copySecretField: (id: string, fieldKey: string): Promise<CopyResult> =>
    invoke('copy_secret_field', { id, fieldKey }),
  getTotpCode: (id: string): Promise<TotpSnapshot> => invoke('get_totp_code', { id }),

  upsertItem: (req: UpsertItemRequest): Promise<ItemSummary> => invoke('upsert_item', { req }),
  deleteItem: (id: string): Promise<void> => invoke('delete_item', { id }),
  restoreItem: (id: string): Promise<void> => invoke('restore_item', { id }),
  purgeItem: (id: string): Promise<void> => invoke('purge_item', { id }),
  toggleFavorite: (id: string): Promise<boolean> => invoke('toggle_favorite', { id }),

  generatePassword: (req: {
    length: number;
    uppercase: boolean;
    lowercase: boolean;
    digits: boolean;
    symbols: boolean;
    exclude_ambiguous: boolean;
  }): Promise<PasswordGenResult> => invoke('generate_password', { req }),

  generatePassphrase: (req: {
    word_count: number;
    separator: string;
    capitalize: boolean;
    include_number: boolean;
  }): Promise<PassphraseGenResult> => invoke('generate_passphrase', { req }),

  generateSshKey: (comment?: string): Promise<SshKeyGenResult> =>
    invoke('generate_ssh_key', { comment }),

  rotateMasterCredentials: (newPassword?: string, newKeyfilePath?: string): Promise<void> =>
    invoke('rotate_master_credentials', { newPassword, newKeyfilePath }),

  generateShamirShards: (threshold: number, total: number): Promise<string[]> =>
    invoke('generate_shamir_shards', { threshold, total }),

  getSettings: (): Promise<AppSettings> => invoke('get_settings'),
  saveSettings: (settings: AppSettings): Promise<void> => invoke('save_settings', { settings }),

  biometricIsAvailable: (): Promise<boolean> => invoke('biometric_is_available'),
  biometricEnroll: (password: string): Promise<void> => invoke('biometric_enroll', { password }),
  biometricUnlock: (vaultPath: string): Promise<VaultInfo> => invoke('biometric_unlock', { vaultPath }),

  attachFile: (filePath: string, title?: string): Promise<ItemSummary> =>
    invoke('attach_file', { filePath, title }),
  extractFile: (id: string, destinationPath: string): Promise<void> =>
    invoke('extract_file', { id, destinationPath }),

  getPairedClients: (): Promise<PairedClient[]> => invoke('get_paired_clients'),
  revokePairedClient: (clientId: string): Promise<void> => invoke('revoke_paired_client', { clientId }),
  approvePairing: (clientId: string): Promise<void> => invoke('approve_pairing', { clientId }),
  rejectPairing: (clientId: string): Promise<void> => invoke('reject_pairing', { clientId }),
  installNativeManifest: (browser: string, customExtensionId?: string): Promise<string> =>
    invoke('install_native_manifest', { browser, customExtensionId }),
  uninstallNativeManifest: (browser: string): Promise<void> =>
    invoke('uninstall_native_manifest', { browser }),

  getSshAgentStatus: (): Promise<SshAgentStatus> => invoke('get_ssh_agent_status'),
  startSshAgent: (): Promise<SshAgentStatus> => invoke('start_ssh_agent'),
  stopSshAgent: (): Promise<SshAgentStatus> => invoke('stop_ssh_agent'),
  mergeVault: (
    otherVaultPath: string,
    otherPassword?: string,
    otherKeyfilePath?: string,
  ): Promise<MergeReport> =>
    invoke('merge_vault', { otherVaultPath, otherPassword, otherKeyfilePath }),
  importData: (format: string, content: string): Promise<ImportReport> =>
    invoke('import_data', { format, content }),
  importDataFile: (format: string, filePath: string): Promise<ImportReport> =>
    invoke('import_data_file', { format, filePath }),
  pullP2pSync: (ticketStr: string): Promise<P2pPullResult> =>
    invoke('pull_p2p_sync', { ticketStr }),
};
