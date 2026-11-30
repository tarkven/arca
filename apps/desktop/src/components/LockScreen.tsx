import React, { useEffect, useState } from 'react';
import { open } from '@tauri-apps/plugin-dialog';
import { Eye, EyeOff, Fingerprint, Folder, Lock, Shield } from './Icon';
import { OnboardingWizard } from './OnboardingWizard';
import { humanizeError } from '../lib/errors';
import { ipc } from '../lib/ipc';
import type { VaultInfo } from '../types';

interface LockScreenProps {
  onUnlockSuccess: (info: VaultInfo) => void;
  lastVaultPath?: string;
  biometricAvailable: boolean;
  onBiometricUnlock: (path: string) => Promise<VaultInfo>;
  onUnlock: (path: string, pass?: string, keyfile?: string) => Promise<VaultInfo>;
  onCreate: (path: string, pass?: string, keyfile?: string) => Promise<VaultInfo>;
}

export const LockScreen: React.FC<LockScreenProps> = ({
  onUnlockSuccess,
  lastVaultPath,
  biometricAvailable,
  onBiometricUnlock,
  onUnlock,
}) => {
  const [showWizard, setShowWizard] = useState(!lastVaultPath);
  const [showRecover, setShowRecover] = useState(false);
  const [recoverShards, setRecoverShards] = useState('');
  const [recoverNewPass, setRecoverNewPass] = useState('');
  const [recoverConfirmPass, setRecoverConfirmPass] = useState('');
  const [vaultPath, setVaultPath] = useState(lastVaultPath || './vault.vlt');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [showKeyfile, setShowKeyfile] = useState(false);
  const [keyfilePath, setKeyfilePath] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const passwordInputRef = React.useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (lastVaultPath) {
      setVaultPath(lastVaultPath);
      setShowWizard(false);
      setTimeout(() => passwordInputRef.current?.focus(), 0);
    }
  }, [lastVaultPath]);

  useEffect(() => {
    if (!showWizard && !showRecover) {
      setTimeout(() => passwordInputRef.current?.focus(), 0);
    }
  }, [showWizard, showRecover]);

  if (showWizard) {
    return (
      <OnboardingWizard
        onComplete={onUnlockSuccess}
        onCancelToUnlock={() => setShowWizard(false)}
      />
    );
  }

  const handleRecoverSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!vaultPath.trim()) {
      setError('Please select the .vlt vault container to recover.');
      return;
    }
    const shardList = recoverShards
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    if (shardList.length < 2) {
      setError('Enter at least M Shamir recovery shards (one per line).');
      return;
    }
    if (!recoverNewPass) {
      setError('Enter a new Master Passphrase.');
      return;
    }
    if (recoverNewPass !== recoverConfirmPass) {
      setError('New passphrases do not match.');
      return;
    }

    setLoading(true);
    try {
      const info = await ipc.recoverVaultWithShards(vaultPath.trim(), shardList, recoverNewPass);
      setRecoverShards('');
      setRecoverNewPass('');
      setRecoverConfirmPass('');
      onUnlockSuccess(info);
    } catch (err: unknown) {
      setError(humanizeError(err));
    } finally {
      setLoading(false);
    }
  };

  const handleBrowseVault = async () => {
    try {
      const selected = await open({
        multiple: false,
        directory: false,
        filters: [{ name: 'ARCA Vault', extensions: ['vlt'] }],
      });
      if (selected && typeof selected === 'string') {
        setVaultPath(selected);
      }
    } catch (err) {
      console.error('File picker error:', err);
    }
  };

  if (showRecover) {
    return (
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          height: '100vh',
          width: '100vw',
          background: 'var(--bg-canvas)',
        }}
      >
        <div
          style={{
            width: '420px',
            padding: '28px 28px',
            border: '1px solid var(--border-subtle)',
            borderRadius: 'var(--radius-md)',
            background: 'var(--bg-canvas)',
            display: 'flex',
            flexDirection: 'column',
            gap: '16px',
          }}
        >
          <div>
            <h2 style={{ fontSize: '15px', fontWeight: 600, margin: '0 0 4px 0' }}>
              Recover Vault with Shamir Shards
            </h2>
            <p style={{ fontSize: '12px', color: 'var(--text-secondary)', margin: 0 }}>
              Reconstruct your Vault Encryption Key from M recovery shards and set a new Master Passphrase.
            </p>
          </div>

          {error && (
            <div
              style={{
                padding: '10px 12px',
                borderRadius: 'var(--radius-sm)',
                background: 'rgba(220, 38, 38, 0.08)',
                border: '1px solid var(--status-danger)',
                color: 'var(--status-danger)',
                fontSize: '12px',
                lineHeight: 1.4,
                wordBreak: 'break-word',
              }}
            >
              {error}
            </div>
          )}

          <form onSubmit={handleRecoverSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
              <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Vault Container (.vlt)
              </label>
              <div style={{ display: 'flex', gap: '6px' }}>
                <input
                  type="text"
                  value={vaultPath}
                  onChange={(e) => setVaultPath(e.target.value)}
                  style={{
                    flex: 1,
                    padding: '7px 10px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                    fontSize: '12px',
                    fontFamily: 'var(--font-mono)',
                  }}
                />
                <button
                  type="button"
                  onClick={handleBrowseVault}
                  style={{
                    padding: '6px 10px',
                    border: '1px solid var(--border-subtle)',
                    borderRadius: 'var(--radius-sm)',
                    fontSize: '11px',
                  }}
                >
                  Browse...
                </button>
              </div>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
              <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Recovery Shards (one per line)
              </label>
              <textarea
                rows={4}
                placeholder={'arca-rec1:...\narca-rec1:...\narca-rec1:...'}
                value={recoverShards}
                onChange={(e) => setRecoverShards(e.target.value)}
                style={{
                  padding: '8px 10px',
                  borderRadius: 'var(--radius-sm)',
                  border: '1px solid var(--border-subtle)',
                  background: 'var(--bg-list)',
                  fontSize: '11px',
                  fontFamily: 'var(--font-mono)',
                  resize: 'vertical',
                }}
              />
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
              <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                New Master Passphrase
              </label>
              <input
                type="password"
                value={recoverNewPass}
                onChange={(e) => setRecoverNewPass(e.target.value)}
                placeholder="New Master Passphrase"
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
                value={recoverConfirmPass}
                onChange={(e) => setRecoverConfirmPass(e.target.value)}
                placeholder="Confirm New Master Passphrase"
                style={{
                  padding: '8px 10px',
                  borderRadius: 'var(--radius-sm)',
                  border: '1px solid var(--border-subtle)',
                  background: 'var(--bg-list)',
                  fontSize: '12px',
                }}
              />
            </div>

            <button
              type="submit"
              disabled={loading}
              style={{
                padding: '9px 14px',
                background: 'var(--accent)',
                color: 'var(--accent-fg)',
                borderRadius: 'var(--radius-sm)',
                fontSize: '12px',
                fontWeight: 500,
              }}
            >
              {loading ? 'Recovering & Re-wrapping...' : 'Recover & Unlock Vault'}
            </button>

            <button
              type="button"
              onClick={() => {
                setError(null);
                setShowRecover(false);
              }}
              style={{ fontSize: '12px', color: 'var(--text-muted)' }}
            >
              Back to Unlock
            </button>
          </form>
        </div>
      </div>
    );
  }

  const handleBrowseKeyfile = async () => {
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
        setKeyfilePath(selected);
      }
    } catch (err) {
      console.error('File picker error:', err);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!vaultPath.trim()) {
      setError('Please provide a vault container path');
      return;
    }

    setLoading(true);
    try {
      const kf = showKeyfile && keyfilePath.trim() ? keyfilePath.trim() : undefined;
      const pass = password.length > 0 ? password : undefined;
      const info = await onUnlock(vaultPath.trim(), pass, kf);
      onUnlockSuccess(info);
    } catch (err: unknown) {
      setError(humanizeError(err));
    } finally {
      setLoading(false);
    }
  };

  const handleBiometric = async () => {
    if (!vaultPath.trim()) {
      setError('Specify vault path first');
      return;
    }
    setError(null);
    setLoading(true);
    try {
      const info = await onBiometricUnlock(vaultPath.trim());
      onUnlockSuccess(info);
    } catch (err: unknown) {
      setError(humanizeError(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        height: '100vh',
        width: '100vw',
        background: 'var(--bg-canvas)',
      }}
    >
      <div
        style={{
          width: '380px',
          padding: '36px 32px',
          border: '1px solid var(--border-subtle)',
          borderRadius: 'var(--radius-md)',
          background: 'var(--bg-canvas)',
          display: 'flex',
          flexDirection: 'column',
          gap: '20px',
        }}
      >
        {/* Minimalist Geometric Wordmark */}
        <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '8px' }}>
          <div
            style={{
              width: '40px',
              height: '40px',
              borderRadius: 'var(--radius-sm)',
              border: '1px solid var(--border-strong)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              background: 'var(--bg-sidebar)',
            }}
          >
            <Shield size={20} strokeWidth={1.5} color="var(--text-primary)" />
          </div>
          <div style={{ textAlign: 'center' }}>
            <h1
              style={{
                fontSize: '16px',
                fontWeight: 600,
                letterSpacing: '0.08em',
                textTransform: 'uppercase',
                color: 'var(--text-primary)',
              }}
            >
              ARCA
            </h1>
            <p style={{ fontSize: '12px', color: 'var(--text-secondary)' }}>
              Universal Portable Secrets Vault
            </p>
          </div>
        </div>

        {error && (
          <div
            style={{
              padding: '10px 12px',
              borderRadius: 'var(--radius-sm)',
              background: 'rgba(220, 38, 38, 0.08)',
              border: '1px solid var(--status-danger)',
              color: 'var(--status-danger)',
              fontSize: '12px',
              lineHeight: 1.4,
              wordBreak: 'break-word',
            }}
          >
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          {/* Vault Path */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
            <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
              Vault Container (.vlt)
            </label>
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                border: '1px solid var(--border-subtle)',
                borderRadius: 'var(--radius-sm)',
                padding: '0 10px',
                background: 'var(--bg-list)',
              }}
            >
              <Folder size={14} color="var(--text-muted)" style={{ marginRight: '8px' }} />
              <input
                type="text"
                value={vaultPath}
                onChange={(e) => setVaultPath(e.target.value)}
                placeholder="./vault.vlt"
                style={{
                  width: '100%',
                  padding: '8px 0',
                  background: 'transparent',
                  border: 'none',
                  fontSize: '12px',
                  outline: 'none',
                  fontFamily: 'var(--font-mono)',
                }}
              />
              <button
                type="button"
                onClick={handleBrowseVault}
                style={{
                  padding: '4px 8px',
                  fontSize: '11px',
                  color: 'var(--text-secondary)',
                  borderLeft: '1px solid var(--border-subtle)',
                  cursor: 'pointer',
                  background: 'transparent',
                  whiteSpace: 'nowrap',
                }}
              >
                Browse...
              </button>
            </div>
          </div>

          {/* Master Passphrase */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
            <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.04em' }}>
              Master Passphrase
            </label>
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                border: '1px solid var(--border-subtle)',
                borderRadius: 'var(--radius-sm)',
                padding: '0 10px',
                background: 'var(--bg-list)',
              }}
            >
              <Lock size={14} color="var(--text-muted)" style={{ marginRight: '8px' }} />
              <input
                ref={passwordInputRef}
                type={showPassword ? 'text' : 'password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Passphrase"
                autoFocus
                style={{
                  width: '100%',
                  padding: '8px 0',
                  background: 'transparent',
                  border: 'none',
                  fontSize: '13px',
                  outline: 'none',
                  letterSpacing: showPassword ? 'normal' : '0.12em',
                }}
              />
              <button
                type="button"
                onClick={() => setShowPassword(!showPassword)}
                tabIndex={-1}
                style={{ color: 'var(--text-muted)', display: 'flex' }}
              >
                {showPassword ? <EyeOff size={14} /> : <Eye size={14} />}
              </button>
            </div>
          </div>

          {/* Keyfile toggle */}
          <div>
            <button
              type="button"
              onClick={() => setShowKeyfile(!showKeyfile)}
              style={{
                fontSize: '11px',
                color: 'var(--text-secondary)',
                textDecoration: 'underline',
                textUnderlineOffset: '2px',
              }}
            >
              {showKeyfile ? '− Remove keyfile' : '+ Use optional 64-byte keyfile'}
            </button>
            {showKeyfile && (
              <div
                style={{
                  marginTop: '6px',
                  display: 'flex',
                  alignItems: 'center',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: 'var(--radius-sm)',
                  padding: '0 10px',
                  background: 'var(--bg-list)',
                }}
              >
                <input
                  type="text"
                  value={keyfilePath}
                  onChange={(e) => setKeyfilePath(e.target.value)}
                  placeholder="C:/path/to/keyfile.bin"
                  style={{
                    width: '100%',
                    padding: '6px 0',
                    background: 'transparent',
                    border: 'none',
                    fontSize: '12px',
                    outline: 'none',
                    fontFamily: 'var(--font-mono)',
                  }}
                />
                <button
                  type="button"
                  onClick={handleBrowseKeyfile}
                  style={{
                    padding: '3px 8px',
                    fontSize: '11px',
                    color: 'var(--text-secondary)',
                    borderLeft: '1px solid var(--border-subtle)',
                    cursor: 'pointer',
                    background: 'transparent',
                    whiteSpace: 'nowrap',
                  }}
                >
                  Browse...
                </button>
              </div>
            )}
          </div>

          {/* Submit Button */}
          <button
            type="submit"
            disabled={loading}
            style={{
              marginTop: '4px',
              padding: '10px 16px',
              background: 'var(--accent)',
              color: 'var(--accent-fg)',
              borderRadius: 'var(--radius-sm)',
              fontWeight: 500,
              fontSize: '13px',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              gap: '6px',
              transition: 'opacity var(--transition-fast)',
              opacity: loading ? 0.7 : 1,
            }}
          >
            <Lock size={14} />
            {loading ? 'Deriving Argon2id...' : 'Unlock Vault'}
          </button>

          {/* Biometric unlock option if available */}
          {biometricAvailable && (
            <button
              type="button"
              onClick={handleBiometric}
              disabled={loading}
              style={{
                padding: '8px 14px',
                border: '1px solid var(--border-subtle)',
                background: 'transparent',
                borderRadius: 'var(--radius-sm)',
                color: 'var(--text-primary)',
                fontSize: '12px',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: '6px',
              }}
            >
              <Fingerprint size={14} color="var(--text-secondary)" />
              Unlock with Windows Hello / Biometric
            </button>
          )}

          {/* Secondary Actions: Create New Vault & Recover with Shards */}
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '4px', gap: '8px' }}>
            <button
              type="button"
              onClick={() => {
                setError(null);
                setShowWizard(true);
              }}
              style={{
                fontSize: '12px',
                color: 'var(--text-muted)',
              }}
            >
              Create New Vault
            </button>
            <button
              type="button"
              onClick={() => {
                setError(null);
                setShowRecover(true);
              }}
              style={{
                fontSize: '12px',
                color: 'var(--text-muted)',
              }}
            >
              Recover with Shards
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
