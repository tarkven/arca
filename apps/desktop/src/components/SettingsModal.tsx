import React, { useEffect, useRef, useState } from 'react';
import { open } from '@tauri-apps/plugin-dialog';
import { Check, Copy, Fingerprint, Globe, Shield, Trash2, X } from './Icon';
import type { AppSettings, ImportReport, MergeReport, P2pPullResult, PairedClient, SshAgentStatus } from '../types';
import { ipc } from '../lib/ipc';

interface SettingsModalProps {
  isOpen: boolean;
  onClose: () => void;
  settings: AppSettings;
  onSaveSettings: (settings: AppSettings) => Promise<void>;
  onRotatePassword: (newPass?: string, newKeyfile?: string) => Promise<void>;
  onGenerateShamir: (threshold: number, total: number) => Promise<string[]>;
  biometricAvailable: boolean;
  onEnrollBiometric: (pass: string) => Promise<void>;
}

export const SettingsModal: React.FC<SettingsModalProps> = ({
  isOpen,
  onClose,
  settings,
  onSaveSettings,
  onRotatePassword,
  onGenerateShamir,
  biometricAvailable,
  onEnrollBiometric,
}) => {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [activeTab, setActiveTab] = useState<
    'general' | 'security' | 'sync' | 'import' | 'ssh' | 'browsers' | 'shamir'
  >('general');
  const [pairedClients, setPairedClients] = useState<PairedClient[]>([]);
  const [manifestMsg, setManifestMsg] = useState<string | null>(null);

  // Sync state
  const [otherVaultPath, setOtherVaultPath] = useState('');
  const [otherVaultPass, setOtherVaultPass] = useState('');
  const [otherKeyfilePath, setOtherKeyfilePath] = useState('');
  const [mergeReport, setMergeReport] = useState<MergeReport | null>(null);
  const [mergeLoading, setMergeLoading] = useState(false);
  const [mergeError, setMergeError] = useState<string | null>(null);

  // Live P2P Sync state
  const [p2pTicket, setP2pTicket] = useState('');
  const [p2pLoading, setP2pLoading] = useState(false);
  const [p2pError, setP2pError] = useState<string | null>(null);
  const [p2pResult, setP2pResult] = useState<P2pPullResult | null>(null);

  // Shamir error state
  const [shamirError, setShamirError] = useState<string | null>(null);

  // Import state
  const [importFormat, setImportFormat] = useState<'chrome' | 'bitwarden' | 'generic'>('chrome');
  const [importContent, setImportContent] = useState('');
  const [importReport, setImportReport] = useState<ImportReport | null>(null);
  const [importLoading, setImportLoading] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);

  // SSH Agent state
  const [sshStatus, setSshStatus] = useState<SshAgentStatus | null>(null);
  const [sshCopied, setSshCopied] = useState(false);
  const [sshLoading, setSshLoading] = useState(false);
  const [sshError, setSshError] = useState<string | null>(null);

  // General settings state
  const [theme, setTheme] = useState(settings.theme);
  const [autoLockMinutes, setAutoLockMinutes] = useState(settings.auto_lock_minutes);
  const [clipboardSeconds, setClipboardSeconds] = useState(settings.clipboard_clear_seconds);
  const [savedStatus, setSavedStatus] = useState(false);

  // Rotate Password state
  const [newPass, setNewPass] = useState('');
  const [confirmPass, setConfirmPass] = useState('');
  const [rotateError, setRotateError] = useState<string | null>(null);
  const [rotateSuccess, setRotateSuccess] = useState(false);

  // Shamir state
  const [threshold, setThreshold] = useState(3);
  const [totalShards, setTotalShards] = useState(5);
  const [shards, setShards] = useState<string[]>([]);
  const [shamirCopied, setShamirCopied] = useState(false);

  // Biometric enrollment state
  const [bioPass, setBioPass] = useState('');
  const [bioSuccess, setBioSuccess] = useState(false);
  const [bioError, setBioError] = useState<string | null>(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (isOpen) {
      if (!dialog.open) dialog.showModal();
    } else {
      if (dialog.open) dialog.close();
    }
  }, [isOpen]);

  const handleSaveGeneral = async () => {
    await onSaveSettings({
      ...settings,
      theme,
      auto_lock_minutes: autoLockMinutes,
      clipboard_clear_seconds: clipboardSeconds,
    });
    setSavedStatus(true);
    setTimeout(() => setSavedStatus(false), 2000);
  };

  const handleRotate = async (e: React.FormEvent) => {
    e.preventDefault();
    setRotateError(null);
    if (newPass !== confirmPass) {
      setRotateError('Passphrases do not match');
      return;
    }
    try {
      await onRotatePassword(newPass.length > 0 ? newPass : undefined);
      setRotateSuccess(true);
      setNewPass('');
      setConfirmPass('');
      setTimeout(() => setRotateSuccess(false), 3000);
    } catch (err: unknown) {
      setRotateError(String(err));
    }
  };

  const handleGenerateShamir = async () => {
    setShamirError(null);
    try {
      const generated = await onGenerateShamir(threshold, totalShards);
      setShards(generated);
    } catch (err: unknown) {
      setShamirError(String(err));
    }
  };

  const handleBrowseOtherVault = async () => {
    try {
      const selected = await open({
        multiple: false,
        directory: false,
        filters: [{ name: 'ARCA Vault', extensions: ['vlt'] }],
      });
      if (selected && typeof selected === 'string') {
        setOtherVaultPath(selected);
      }
    } catch (err) {
      console.error('File picker error:', err);
    }
  };

  const handleBrowseOtherKeyfile = async () => {
    try {
      const selected = await open({
        multiple: false,
        directory: false,
        filters: [
          { name: 'Keyfile', extensions: ['key', 'bin', 'raw', 'dat'] },
          { name: 'All Files', extensions: ['*'] },
        ],
      });
      if (selected && typeof selected === 'string') {
        setOtherKeyfilePath(selected);
      }
    } catch (err) {
      console.error('File picker error:', err);
    }
  };

  const handleBrowseImportFile = async () => {
    try {
      const selected = await open({
        multiple: false,
        directory: false,
        filters: [
          { name: 'Export Files', extensions: ['csv', 'json', 'txt'] },
          { name: 'All Files', extensions: ['*'] },
        ],
      });
      if (selected && typeof selected === 'string') {
        setImportLoading(true);
        setImportError(null);
        setImportReport(null);
        try {
          const rep = await ipc.importDataFile(importFormat, selected);
          setImportReport(rep);
        } catch (err: unknown) {
          setImportError(String(err));
        } finally {
          setImportLoading(false);
        }
      }
    } catch (err) {
      console.error('File picker error:', err);
    }
  };

  const handleEnrollBio = async (e: React.FormEvent) => {
    e.preventDefault();
    setBioError(null);
    try {
      await onEnrollBiometric(bioPass);
      setBioSuccess(true);
      setBioPass('');
      setTimeout(() => setBioSuccess(false), 3000);
    } catch (err: unknown) {
      setBioError(String(err));
    }
  };

  return (
    <dialog
      ref={dialogRef}
      onClose={onClose}
      aria-labelledby="settings-modal-title"
      style={{
        width: '520px',
        padding: '0',
      }}
    >
      <div style={{ display: 'flex', flexDirection: 'column' }}>
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '16px 20px',
            borderBottom: '1px solid var(--border-subtle)',
          }}
        >
          <h2 id="settings-modal-title" style={{ fontSize: '14px', fontWeight: 600 }}>
            Vault Settings & Cryptographic Keys
          </h2>
          <button type="button" onClick={onClose} style={{ color: 'var(--text-muted)' }}>
            <X size={16} />
          </button>
        </div>

        {/* Tab Switcher */}
        <div style={{ display: 'flex', borderBottom: '1px solid var(--border-subtle)', background: 'var(--bg-list)', overflowX: 'auto' }}>
          {(['general', 'security', 'sync', 'import', 'ssh', 'browsers', 'shamir'] as const).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => {
                setActiveTab(t);
                if (t === 'browsers') {
                  ipc.getPairedClients().then(setPairedClients).catch(() => {});
                } else if (t === 'ssh') {
                  ipc.getSshAgentStatus().then(setSshStatus).catch(() => {});
                }
              }}
              style={{
                flex: 1,
                padding: '8px 10px',
                fontSize: '11px',
                fontWeight: activeTab === t ? 600 : 400,
                color: activeTab === t ? 'var(--text-primary)' : 'var(--text-secondary)',
                borderBottom: activeTab === t ? '2px solid var(--accent)' : '2px solid transparent',
                textTransform: 'capitalize',
                whiteSpace: 'nowrap',
              }}
            >
              {t === 'shamir' ? 'M-of-N' : t === 'ssh' ? 'SSH Agent' : t === 'sync' ? 'Merge / Sync' : t}
            </button>
          ))}
        </div>

        {/* Body */}
        <div style={{ padding: '20px', display: 'flex', flexDirection: 'column', gap: '16px' }}>
          {activeTab === 'general' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                <label style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>Appearance</label>
                <select
                  value={theme}
                  onChange={(e) => setTheme(e.target.value as 'system' | 'light' | 'dark')}
                  style={{
                    padding: '8px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                  }}
                >
                  <option value="system">System Default</option>
                  <option value="light">Crisp Light</option>
                  <option value="dark">True Obsidian Dark</option>
                </select>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                <label style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>In-Memory Auto-Lock Timeout</label>
                <select
                  value={autoLockMinutes}
                  onChange={(e) => setAutoLockMinutes(Number(e.target.value))}
                  style={{
                    padding: '8px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                  }}
                >
                  <option value={1}>1 minute</option>
                  <option value={5}>5 minutes (Recommended)</option>
                  <option value={15}>15 minutes</option>
                  <option value={30}>30 minutes</option>
                  <option value={60}>1 hour</option>
                </select>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                <label style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>Clipboard Auto-Clear Delay</label>
                <select
                  value={clipboardSeconds}
                  onChange={(e) => setClipboardSeconds(Number(e.target.value))}
                  style={{
                    padding: '8px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                  }}
                >
                  <option value={10}>10 seconds</option>
                  <option value={15}>15 seconds (Default)</option>
                  <option value={30}>30 seconds</option>
                  <option value={60}>60 seconds</option>
                </select>
              </div>

              <button
                type="button"
                onClick={handleSaveGeneral}
                style={{
                  marginTop: '8px',
                  padding: '8px 14px',
                  background: 'var(--accent)',
                  color: 'var(--accent-fg)',
                  borderRadius: 'var(--radius-sm)',
                  fontSize: '12px',
                  fontWeight: 500,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  gap: '6px',
                }}
              >
                {savedStatus ? <Check size={14} /> : null}
                <span>{savedStatus ? 'Preferences Saved' : 'Save Preferences'}</span>
              </button>
            </div>
          )}

          {activeTab === 'security' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
              {/* Rotate Password */}
              <form onSubmit={handleRotate} style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                <div style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-primary)' }}>
                  Rotate Master Passphrase (Re-encrypts Key Slot Only)
                </div>
                <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                  Changing your passphrase writes a fresh Argon2id slot salt and slot nonce. Your VEK and payload remain intact.
                </div>

                {rotateError && (
                  <div style={{ padding: '8px', background: 'rgba(220,38,38,0.1)', color: 'var(--status-danger)', fontSize: '12px', borderRadius: 'var(--radius-sm)' }}>
                    {rotateError}
                  </div>
                )}
                {rotateSuccess && (
                  <div style={{ padding: '8px', background: 'rgba(21,128,61,0.1)', color: 'var(--status-success)', fontSize: '12px', borderRadius: 'var(--radius-sm)' }}>
                    Master credentials successfully rotated!
                  </div>
                )}

                <input
                  type="password"
                  placeholder="New Master Passphrase"
                  value={newPass}
                  onChange={(e) => setNewPass(e.target.value)}
                  style={{
                    padding: '8px 10px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                    fontSize: '12px',
                  }}
                />
                <input
                  type="password"
                  placeholder="Confirm New Passphrase"
                  value={confirmPass}
                  onChange={(e) => setConfirmPass(e.target.value)}
                  style={{
                    padding: '8px 10px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                    fontSize: '12px',
                  }}
                />

                <button
                  type="submit"
                  style={{
                    padding: '8px 12px',
                    background: 'var(--accent)',
                    color: 'var(--accent-fg)',
                    borderRadius: 'var(--radius-sm)',
                    fontSize: '12px',
                    fontWeight: 500,
                  }}
                >
                  Rotate Slot Credentials
                </button>
              </form>

              {/* Biometric Enrollment */}
              {biometricAvailable && (
                <form
                  onSubmit={handleEnrollBio}
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '10px',
                    borderTop: '1px solid var(--border-subtle)',
                    paddingTop: '16px',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <Fingerprint size={16} />
                    <span style={{ fontSize: '12px', fontWeight: 600 }}>Windows Hello / Biometric Unlock</span>
                  </div>
                  <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                    Wraps the unlock credential with user-scoped DPAPI bound to this PC.
                  </div>

                  {bioSuccess && (
                    <div style={{ padding: '8px', background: 'rgba(21,128,61,0.1)', color: 'var(--status-success)', fontSize: '12px', borderRadius: 'var(--radius-sm)' }}>
                      Biometric unlock enrolled for this device!
                    </div>
                  )}
                  {bioError && (
                    <div style={{ padding: '8px', background: 'rgba(220,38,38,0.1)', color: 'var(--status-danger)', fontSize: '12px', borderRadius: 'var(--radius-sm)' }}>
                      {bioError}
                    </div>
                  )}

                  <input
                    type="password"
                    placeholder="Enter current Master Passphrase to enroll"
                    value={bioPass}
                    onChange={(e) => setBioPass(e.target.value)}
                    style={{
                      padding: '8px 10px',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-subtle)',
                      background: 'var(--bg-list)',
                      fontSize: '12px',
                    }}
                  />
                  <button
                    type="submit"
                    style={{
                      padding: '8px 12px',
                      border: '1px solid var(--border-subtle)',
                      borderRadius: 'var(--radius-sm)',
                      fontSize: '12px',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      gap: '6px',
                    }}
                  >
                    <Fingerprint size={14} />
                    <span>Enroll Device Biometric</span>
                  </button>
                </form>
              )}
            </div>
          )}

          {activeTab === 'shamir' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
              <div style={{ fontSize: '12px', fontWeight: 600 }}>
                Shamir's Secret Sharing (M-of-N Emergency Recovery)
              </div>
              <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                Splits your active Vault Encryption Key (VEK) into N shards over GF(256) with BLAKE3 checksums. Any M shards reconstruct the full container.
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px' }}>
                <div>
                  <label style={{ fontSize: '11px', color: 'var(--text-muted)' }}>Threshold (M): {threshold}</label>
                  <input
                    type="range"
                    min="2"
                    max="5"
                    value={threshold}
                    onChange={(e) => setThreshold(Number(e.target.value))}
                    style={{ width: '100%' }}
                  />
                </div>
                <div>
                  <label style={{ fontSize: '11px', color: 'var(--text-muted)' }}>Total Shards (N): {totalShards}</label>
                  <input
                    type="range"
                    min={threshold}
                    max="7"
                    value={totalShards}
                    onChange={(e) => setTotalShards(Number(e.target.value))}
                    style={{ width: '100%' }}
                  />
                </div>
              </div>

              {shamirError && (
                <div style={{ padding: '8px', background: 'rgba(220,38,38,0.1)', color: 'var(--status-danger)', fontSize: '12px', borderRadius: 'var(--radius-sm)' }}>
                  {shamirError}
                </div>
              )}

              <button
                type="button"
                onClick={handleGenerateShamir}
                style={{
                  padding: '8px 12px',
                  background: 'var(--accent)',
                  color: 'var(--accent-fg)',
                  borderRadius: 'var(--radius-sm)',
                  fontSize: '12px',
                  fontWeight: 500,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  gap: '6px',
                }}
              >
                <Shield size={14} />
                <span>Generate {threshold}-of-{totalShards} Emergency Recovery Shards</span>
              </button>

              {shards.length > 0 && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '6px', marginTop: '6px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>RECOVERY SHARDS</span>
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard.writeText(shards.join('\n'));
                        setShamirCopied(true);
                        setTimeout(() => setShamirCopied(false), 2500);
                      }}
                      style={{ fontSize: '11px', color: 'var(--text-primary)', display: 'flex', alignItems: 'center', gap: '4px' }}
                    >
                      {shamirCopied ? <Check size={12} /> : <Copy size={12} />}
                      <span>{shamirCopied ? 'Copied' : 'Copy All Shards'}</span>
                    </button>
                  </div>
                  <div
                    className="font-mono selectable"
                    style={{
                      padding: '10px',
                      background: 'var(--bg-list)',
                      borderRadius: 'var(--radius-sm)',
                      fontSize: '11px',
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '4px',
                      maxHeight: '180px',
                      overflowY: 'auto',
                    }}
                  >
                    {shards.map((s, idx) => (
                      <div key={idx} style={{ wordBreak: 'break-all' }}>
                        {s}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Connected Browsers Tab */}
          {activeTab === 'sync' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
              <div>
                <h4 style={{ fontSize: '13px', fontWeight: 600, margin: '0 0 4px 0' }}>Offline Vault Merge</h4>
                <p style={{ fontSize: '11px', color: 'var(--text-secondary)', margin: 0 }}>
                  Deterministically reconcile changes from a secondary or synced vault copy (e.g. Syncthing, USB drive, Git).
                  Conflicting revisions are automatically archived with zero data loss.
                </p>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                <label style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>Secondary Vault Path (.vlt)</label>
                <div style={{ display: 'flex', gap: '8px' }}>
                  <input
                    type="text"
                    placeholder="D:\Backups\vault_remote.vlt"
                    value={otherVaultPath}
                    onChange={(e) => setOtherVaultPath(e.target.value)}
                    style={{
                      flex: 1,
                      padding: '8px',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-subtle)',
                      background: 'var(--bg-list)',
                      fontSize: '12px',
                      fontFamily: 'var(--font-mono)',
                    }}
                  />
                  <button
                    type="button"
                    onClick={handleBrowseOtherVault}
                    style={{
                      padding: '8px 12px',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-subtle)',
                      background: 'var(--bg-list)',
                      fontSize: '12px',
                      cursor: 'pointer',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    Browse...
                  </button>
                </div>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                <label style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>Master Passphrase (if different)</label>
                <input
                  type="password"
                  placeholder="Remote vault passphrase"
                  value={otherVaultPass}
                  onChange={(e) => setOtherVaultPass(e.target.value)}
                  style={{
                    padding: '8px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                    fontSize: '12px',
                  }}
                />
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                <label style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>Secondary Keyfile (optional)</label>
                <div style={{ display: 'flex', gap: '8px' }}>
                  <input
                    type="text"
                    placeholder="D:\Backups\vault_remote.key"
                    value={otherKeyfilePath}
                    onChange={(e) => setOtherKeyfilePath(e.target.value)}
                    style={{
                      flex: 1,
                      padding: '8px',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-subtle)',
                      background: 'var(--bg-list)',
                      fontSize: '12px',
                      fontFamily: 'var(--font-mono)',
                    }}
                  />
                  <button
                    type="button"
                    onClick={handleBrowseOtherKeyfile}
                    style={{
                      padding: '8px 12px',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-subtle)',
                      background: 'var(--bg-list)',
                      fontSize: '12px',
                      cursor: 'pointer',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    Browse...
                  </button>
                </div>
              </div>

              <button
                type="button"
                disabled={mergeLoading || !otherVaultPath}
                onClick={async () => {
                  setMergeLoading(true);
                  setMergeError(null);
                  setMergeReport(null);
                  try {
                    const rep = await ipc.mergeVault(otherVaultPath, otherVaultPass || undefined, otherKeyfilePath || undefined);
                    setMergeReport(rep);
                  } catch (err: unknown) {
                    setMergeError(String(err));
                  } finally {
                    setMergeLoading(false);
                  }
                }}
                style={{
                  padding: '9px 14px',
                  borderRadius: 'var(--radius-sm)',
                  border: 'none',
                  background: 'var(--accent)',
                  color: 'white',
                  fontSize: '12px',
                  fontWeight: 600,
                  cursor: mergeLoading ? 'wait' : 'pointer',
                }}
              >
                {mergeLoading ? 'Merging...' : 'Execute Merge (Zero Data Loss)'}
              </button>

              {mergeError && (
                <div style={{ padding: '8px', borderRadius: 'var(--radius-sm)', background: 'rgba(239, 68, 68, 0.15)', color: '#ef4444', fontSize: '11px' }}>
                  {mergeError}
                </div>
              )}

              {mergeReport && (
                <div style={{ padding: '12px', borderRadius: 'var(--radius-sm)', background: 'var(--bg-hover)', fontSize: '11px', display: 'flex', flexDirection: 'column', gap: '4px' }}>
                  <div style={{ fontWeight: 600, color: 'var(--text-primary)' }}>Merge Completed Successfully!</div>
                  <div>Items Added: <strong>{mergeReport.items_added}</strong></div>
                  <div>Items Updated: <strong>{mergeReport.items_updated}</strong></div>
                  <div>Conflicts Preserved in History: <strong>{mergeReport.conflicts_resolved}</strong></div>
                  <div>Items Purged (Tombstones): <strong>{mergeReport.items_deleted}</strong></div>
                  <div>Items Identical: <strong>{mergeReport.items_identical}</strong></div>
                </div>
              )}

              {/* Live P2P Direct Local Network Sync */}
              <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: '16px', display: 'flex', flexDirection: 'column', gap: '10px' }}>
                <div>
                  <h4 style={{ fontSize: '13px', fontWeight: 600, margin: '0 0 4px 0' }}>Live P2P Sync (Direct Local Socket)</h4>
                  <p style={{ fontSize: '11px', color: 'var(--text-secondary)', margin: 0 }}>
                    Direct peer-to-peer sync with another running ARCA instance on your local network using ephemeral X25519 DH, BLAKE3 SAS verification, and XChaCha20-Poly1305.
                  </p>
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  <label style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>Pairing Ticket (arca-sync://...)</label>
                  <input
                    type="text"
                    placeholder="arca-sync://..."
                    value={p2pTicket}
                    onChange={(e) => setP2pTicket(e.target.value)}
                    style={{
                      padding: '8px',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-subtle)',
                      background: 'var(--bg-list)',
                      fontSize: '11px',
                      fontFamily: 'var(--font-mono)',
                    }}
                  />
                </div>

                <button
                  type="button"
                  disabled={p2pLoading || !p2pTicket.trim()}
                  onClick={async () => {
                    setP2pLoading(true);
                    setP2pError(null);
                    setP2pResult(null);
                    try {
                      const res = await ipc.pullP2pSync(p2pTicket.trim());
                      setP2pResult(res);
                      setP2pTicket('');
                    } catch (err: unknown) {
                      setP2pError(String(err));
                    } finally {
                      setP2pLoading(false);
                    }
                  }}
                  style={{
                    padding: '9px 14px',
                    borderRadius: 'var(--radius-sm)',
                    border: 'none',
                    background: 'var(--accent)',
                    color: 'white',
                    fontSize: '12px',
                    fontWeight: 600,
                    cursor: p2pLoading ? 'wait' : 'pointer',
                  }}
                >
                  {p2pLoading ? 'Connecting & Merging...' : 'Pull & Merge Changes'}
                </button>

                {p2pError && (
                  <div style={{ padding: '8px', borderRadius: 'var(--radius-sm)', background: 'rgba(239, 68, 68, 0.15)', color: '#ef4444', fontSize: '11px' }}>
                    {p2pError}
                  </div>
                )}

                {p2pResult && (
                  <div style={{ padding: '12px', borderRadius: 'var(--radius-sm)', background: 'var(--bg-hover)', fontSize: '11px', display: 'flex', flexDirection: 'column', gap: '6px' }}>
                    <div style={{ fontWeight: 600, color: 'var(--text-primary)' }}>P2P Sync Succeeded!</div>
                    <div style={{ padding: '6px 8px', background: 'var(--bg-canvas)', borderRadius: 'var(--radius-sm)', fontFamily: 'var(--font-mono)', fontSize: '12px' }}>
                      Security Verification SAS Code: <strong>{p2pResult.sas_code}</strong>
                    </div>
                    <div>Items Added: <strong>{p2pResult.report.items_added}</strong></div>
                    <div>Items Updated: <strong>{p2pResult.report.items_updated}</strong></div>
                    <div>Conflicts Resolved: <strong>{p2pResult.report.conflicts_resolved}</strong></div>
                    <div>Items Deleted: <strong>{p2pResult.report.items_deleted}</strong></div>
                  </div>
                )}
              </div>
            </div>
          )}

          {activeTab === 'import' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
              <div>
                <h4 style={{ fontSize: '13px', fontWeight: 600, margin: '0 0 4px 0' }}>Migration Importers</h4>
                <p style={{ fontSize: '11px', color: 'var(--text-secondary)', margin: 0 }}>
                  Import credentials seamlessly from existing password managers with automatic duplicate filtering.
                  Raw plaintext buffers are immediately zeroized in memory.
                </p>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                <label style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>Source Format</label>
                <select
                  value={importFormat}
                  onChange={(e) => setImportFormat(e.target.value as 'chrome' | 'bitwarden' | 'generic')}
                  style={{
                    padding: '8px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                    fontSize: '12px',
                  }}
                >
                  <option value="chrome">Google Chrome / Microsoft Edge / Brave CSV</option>
                  <option value="bitwarden">Bitwarden Unencrypted JSON</option>
                  <option value="generic">Generic CSV (Auto Column Detection)</option>
                </select>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <label style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>Export Data Content</label>
                  <button
                    type="button"
                    onClick={handleBrowseImportFile}
                    style={{
                      padding: '4px 8px',
                      fontSize: '11px',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-subtle)',
                      background: 'var(--bg-list)',
                      cursor: 'pointer',
                    }}
                  >
                    Choose Export File (.csv, .json)...
                  </button>
                </div>
                <textarea
                  placeholder="Paste export CSV or JSON content here..."
                  rows={6}
                  value={importContent}
                  onChange={(e) => setImportContent(e.target.value)}
                  style={{
                    padding: '8px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                    fontSize: '11px',
                    fontFamily: 'var(--font-mono)',
                    resize: 'vertical',
                  }}
                />
              </div>

              <button
                type="button"
                disabled={importLoading || !importContent.trim()}
                onClick={async () => {
                  setImportLoading(true);
                  setImportError(null);
                  setImportReport(null);
                  try {
                    const rep = await ipc.importData(importFormat, importContent);
                    setImportReport(rep);
                    setImportContent('');
                  } catch (err: unknown) {
                    setImportError(String(err));
                  } finally {
                    setImportLoading(false);
                  }
                }}
                style={{
                  padding: '9px 14px',
                  borderRadius: 'var(--radius-sm)',
                  border: 'none',
                  background: 'var(--accent)',
                  color: 'white',
                  fontSize: '12px',
                  fontWeight: 600,
                  cursor: importLoading ? 'wait' : 'pointer',
                }}
              >
                {importLoading ? 'Importing...' : 'Parse & Import Credentials'}
              </button>

              {importError && (
                <div style={{ padding: '8px', borderRadius: 'var(--radius-sm)', background: 'rgba(239, 68, 68, 0.15)', color: '#ef4444', fontSize: '11px' }}>
                  {importError}
                </div>
              )}

              {importReport && (
                <div style={{ padding: '12px', borderRadius: 'var(--radius-sm)', background: 'var(--bg-hover)', fontSize: '11px', display: 'flex', flexDirection: 'column', gap: '4px' }}>
                  <div style={{ fontWeight: 600, color: 'var(--text-primary)' }}>Import Completed!</div>
                  <div>Items Imported: <strong>{importReport.imported}</strong></div>
                  <div>Duplicates Skipped: <strong>{importReport.skipped}</strong></div>
                  {importReport.warnings.length > 0 && (
                    <div style={{ color: 'var(--text-secondary)' }}>
                      Warnings: {importReport.warnings.join(', ')}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {activeTab === 'ssh' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
              <div>
                <h4 style={{ fontSize: '13px', fontWeight: 600, margin: '0 0 4px 0' }}>RAM-Only OpenSSH Agent</h4>
                <p style={{ fontSize: '11px', color: 'var(--text-secondary)', margin: 0 }}>
                  Exposes unlocked Ed25519 developer SSH keys to Git and SSH clients over local IPC.
                  Zero private keys are ever stored on disk.
                </p>
              </div>

              {sshStatus && (
                <div style={{ padding: '12px', borderRadius: 'var(--radius-sm)', background: 'var(--bg-list)', border: '1px solid var(--border-subtle)', display: 'flex', flexDirection: 'column', gap: '10px' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ fontSize: '12px', fontWeight: 600 }}>Agent Status:</span>
                    <span style={{ fontSize: '11px', fontWeight: 600, color: sshStatus.is_running ? '#10b981' : (sshStatus.is_unlocked ? 'var(--text-secondary)' : '#ef4444') }}>
                      {sshStatus.is_running
                        ? `Running (${sshStatus.key_count} key(s) in RAM)`
                        : (sshStatus.is_unlocked ? `Stopped (${sshStatus.key_count} key(s) available)` : 'Locked (Zeroized)')}
                    </span>
                  </div>

                  <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                    <button
                      type="button"
                      disabled={sshLoading || !sshStatus.is_unlocked}
                      onClick={async () => {
                        setSshLoading(true);
                        setSshError(null);
                        try {
                          if (sshStatus.is_running) {
                            const status = await ipc.stopSshAgent();
                            setSshStatus(status);
                          } else {
                            const status = await ipc.startSshAgent();
                            setSshStatus(status);
                          }
                        } catch (err: unknown) {
                          setSshError(String(err));
                        } finally {
                          setSshLoading(false);
                        }
                      }}
                      style={{
                        padding: '7px 12px',
                        borderRadius: 'var(--radius-sm)',
                        border: 'none',
                        background: sshStatus.is_running ? '#ef4444' : 'var(--accent)',
                        color: 'white',
                        fontSize: '11px',
                        fontWeight: 600,
                        cursor: sshLoading || !sshStatus.is_unlocked ? 'not-allowed' : 'pointer',
                        opacity: sshLoading || !sshStatus.is_unlocked ? 0.6 : 1,
                      }}
                    >
                      {sshLoading
                        ? 'Updating...'
                        : sshStatus.is_running
                        ? 'Stop SSH Agent'
                        : 'Start SSH Agent'}
                    </button>
                    {sshStatus.is_running && (
                      <span style={{ fontSize: '11px', color: '#10b981', fontWeight: 500 }}>
                        ● Daemon active on local IPC
                      </span>
                    )}
                  </div>

                  {sshError && (
                    <div style={{ padding: '8px', borderRadius: 'var(--radius-sm)', background: 'rgba(239, 68, 68, 0.15)', color: '#ef4444', fontSize: '11px' }}>
                      {sshError}
                    </div>
                  )}

                  <div style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>
                    Socket / Named Pipe:
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginTop: '4px' }}>
                      <code style={{ flex: 1, padding: '4px 6px', background: 'var(--bg-hover)', borderRadius: '4px', fontSize: '10px' }}>
                        {sshStatus.pipe_or_socket}
                      </code>
                      <button
                        type="button"
                        onClick={() => {
                          navigator.clipboard.writeText(sshStatus.pipe_or_socket);
                          setSshCopied(true);
                          setTimeout(() => setSshCopied(false), 2000);
                        }}
                        style={{ padding: '4px 8px', fontSize: '10px', background: 'var(--bg-hover)', border: '1px solid var(--border-subtle)', borderRadius: '4px', cursor: 'pointer' }}
                      >
                        {sshCopied ? 'Copied' : 'Copy'}
                      </button>
                    </div>
                  </div>

                  <div style={{ marginTop: '4px', fontSize: '11px', color: 'var(--text-muted)' }}>
                    To configure in your shell:
                    <pre style={{ margin: '4px 0 0 0', padding: '6px', background: 'var(--bg-hover)', borderRadius: '4px', fontSize: '10px', overflowX: 'auto' }}>
                      {window.navigator.userAgent.includes('Windows')
                        ? `$env:SSH_AUTH_SOCK = "${sshStatus.pipe_or_socket}"`
                        : `export SSH_AUTH_SOCK="${sshStatus.pipe_or_socket}"`}
                    </pre>
                  </div>
                </div>
              )}
            </div>
          )}

          {activeTab === 'browsers' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '20px' }}>
              <div>
                <h3 style={{ fontSize: '13px', fontWeight: 600, margin: '0 0 6px 0' }}>Paired Extensions</h3>
                <p style={{ fontSize: '12px', color: 'var(--text-secondary)', margin: '0 0 12px 0', lineHeight: 1.4 }}>
                  Browser extensions with approved end-to-end encrypted sessions (X25519 + XChaCha20-Poly1305).
                </p>

                {pairedClients.length === 0 ? (
                  <div
                    style={{
                      padding: '16px',
                      background: 'var(--bg-list)',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-subtle)',
                      textAlign: 'center',
                      fontSize: '12px',
                      color: 'var(--text-muted)',
                    }}
                  >
                    No browser extensions currently paired.
                  </div>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                    {pairedClients.map((client) => (
                      <div
                        key={client.client_id}
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          padding: '10px 14px',
                          background: 'var(--bg-list)',
                          borderRadius: 'var(--radius-sm)',
                          border: '1px solid var(--border-subtle)',
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                          <Globe size={16} style={{ color: 'var(--text-secondary)' }} />
                          <div>
                            <div style={{ fontSize: '13px', fontWeight: 500 }}>{client.client_name}</div>
                            <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                              Paired {new Date(client.paired_at * 1000).toLocaleDateString()}
                            </div>
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={async () => {
                            await ipc.revokePairedClient(client.client_id);
                            setPairedClients((prev) => prev.filter((c) => c.client_id !== client.client_id));
                          }}
                          style={{
                            padding: '6px 10px',
                            background: 'transparent',
                            border: '1px solid var(--border-subtle)',
                            borderRadius: 'var(--radius-sm)',
                            color: 'var(--text-muted)',
                            cursor: 'pointer',
                            display: 'flex',
                            alignItems: 'center',
                            gap: '4px',
                            fontSize: '11px',
                          }}
                          title="Revoke browser access"
                        >
                          <Trash2 size={12} />
                          <span>Revoke</span>
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: '16px' }}>
                <h3 style={{ fontSize: '13px', fontWeight: 600, margin: '0 0 6px 0' }}>Native Host Registration</h3>
                <p style={{ fontSize: '12px', color: 'var(--text-secondary)', margin: '0 0 12px 0', lineHeight: 1.4 }}>
                  Install the user-level native messaging manifest into your browser registry so the extension can discover ARCA without running an HTTP server.
                </p>

                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: '8px' }}>
                  {(['chrome', 'edge', 'brave', 'firefox'] as const).map((b) => (
                    <button
                      key={b}
                      type="button"
                      onClick={async () => {
                        try {
                          await ipc.installNativeManifest(b);
                          setManifestMsg(`Registered manifest for ${b.toUpperCase()}`);
                          setTimeout(() => setManifestMsg(null), 3500);
                        } catch (err: unknown) {
                          setManifestMsg(`Error: ${String(err)}`);
                        }
                      }}
                      style={{
                        padding: '8px 12px',
                        background: 'var(--bg-list)',
                        border: '1px solid var(--border-subtle)',
                        borderRadius: 'var(--radius-sm)',
                        fontSize: '12px',
                        fontWeight: 500,
                        cursor: 'pointer',
                        textAlign: 'center',
                        textTransform: 'capitalize',
                      }}
                    >
                      Register {b}
                    </button>
                  ))}
                </div>

                {manifestMsg && (
                  <div
                    style={{
                      marginTop: '10px',
                      padding: '8px 12px',
                      borderRadius: 'var(--radius-sm)',
                      background: 'var(--bg-hover)',
                      fontSize: '11px',
                      color: 'var(--text-primary)',
                      fontFamily: 'var(--font-mono)',
                    }}
                  >
                    {manifestMsg}
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </dialog>
  );
};
