import React, { useEffect, useState } from 'react';
import { save } from '@tauri-apps/plugin-dialog';
import { Check, Copy, Eye, EyeOff, Folder, Key, RefreshCw, Shield } from './Icon';
import { ipc } from '../lib/ipc';
import { humanizeError } from '../lib/errors';
import type { PasswordStrengthResult, VaultInfo } from '../types';

interface OnboardingWizardProps {
  onComplete: (info: VaultInfo) => void;
  onCancelToUnlock: () => void;
}

export const OnboardingWizard: React.FC<OnboardingWizardProps> = ({
  onComplete,
  onCancelToUnlock,
}) => {
  const [step, setStep] = useState<1 | 2 | 3>(1);

  // Step 1: Vault Location & Keyfile
  const [vaultPath, setVaultPath] = useState('./vault.vlt');
  const [isDual, setIsDual] = useState(false);
  const [useKeyfile, setUseKeyfile] = useState(false);
  const [keyfilePath, setKeyfilePath] = useState('./vault.key');

  // Step 2: Master Passphrase
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [hiddenPassword, setHiddenPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [strength, setStrength] = useState<PasswordStrengthResult | null>(null);

  // Step 3: Optional Shamir Recovery
  const [createdVaultInfo, setCreatedVaultInfo] = useState<VaultInfo | null>(null);
  const [shards, setShards] = useState<string[]>([]);
  const [shardsCopied, setShardsCopied] = useState(false);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Live offline zxcvbn check
  useEffect(() => {
    if (!password) {
      setStrength(null);
      return;
    }
    let cancelled = false;
    ipc
      .checkPasswordStrength(password)
      .then((res) => {
        if (!cancelled) setStrength(res);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [password]);

  const handleBrowseVault = async () => {
    try {
      const selected = await save({
        filters: [{ name: 'ARCA Vault', extensions: ['vlt'] }],
        defaultPath: 'vault.vlt',
      });
      if (selected && typeof selected === 'string') {
        setVaultPath(selected);
        if (!keyfilePath || keyfilePath === './vault.key') {
          setKeyfilePath(selected.replace(/\.vlt$/i, '.key'));
        }
      }
    } catch {
      // User canceled
    }
  };

  const handleGenerateDiceware = async () => {
    try {
      const res = await ipc.generatePassphrase({
        word_count: 5,
        separator: '-',
        capitalize: false,
        include_number: false,
      });
      setPassword(res.passphrase);
      setConfirmPassword(res.passphrase);
      setShowPassword(true);
    } catch (err: unknown) {
      setError(humanizeError(err));
    }
  };

  const handleCreateVault = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!vaultPath.trim()) {
      setError('Please choose a vault file path.');
      return;
    }
    if (password.length < 8) {
      setError('Master passphrase should be at least 8 characters.');
      return;
    }
    if (password !== confirmPassword) {
      setError('Passphrases do not match.');
      return;
    }
    if (isDual && hiddenPassword.length < 8) {
      setError('Hidden vault passphrase must be at least 8 characters and differ from primary.');
      return;
    }

    setLoading(true);
    try {
      const info = await ipc.createVault(
        vaultPath.trim(),
        password,
        undefined,
        isDual,
        isDual ? hiddenPassword : undefined,
        useKeyfile && keyfilePath.trim() ? keyfilePath.trim() : undefined,
      );
      setCreatedVaultInfo(info);
      setStep(3);
    } catch (err: unknown) {
      setError(humanizeError(err));
    } finally {
      setLoading(false);
    }
  };

  const handleGenerateShards = async () => {
    setError(null);
    setLoading(true);
    try {
      const generated = await ipc.generateShamirShards(3, 5);
      setShards(generated);
    } catch (err: unknown) {
      setError(humanizeError(err));
    } finally {
      setLoading(false);
    }
  };

  const strengthLabels = ['Very Weak', 'Weak', 'Fair', 'Strong', 'Very Strong'];
  const strengthColors = [
    'var(--status-danger)',
    'var(--status-danger)',
    '#d97706',
    'var(--status-success)',
    'var(--status-success)',
  ];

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
          width: '440px',
          padding: '32px',
          border: '1px solid var(--border-subtle)',
          borderRadius: 'var(--radius-md)',
          background: 'var(--bg-canvas)',
          display: 'flex',
          flexDirection: 'column',
          gap: '18px',
        }}
      >
        {/* Header + Step Indicator */}
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <div
              style={{
                width: '32px',
                height: '32px',
                borderRadius: 'var(--radius-sm)',
                border: '1px solid var(--border-strong)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                background: 'var(--bg-sidebar)',
              }}
            >
              <Shield size={16} strokeWidth={1.5} color="var(--text-primary)" />
            </div>
            <div>
              <h1 style={{ fontSize: '14px', fontWeight: 600, margin: 0 }}>New ARCA Vault</h1>
              <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                Step {step} of 3 — {step === 1 ? 'Location & Keyfile' : step === 2 ? 'Master Passphrase' : 'Recovery Backup'}
              </div>
            </div>
          </div>

          {step < 3 && (
            <button
              type="button"
              onClick={onCancelToUnlock}
              style={{ fontSize: '11px', color: 'var(--text-secondary)', cursor: 'pointer' }}
            >
              Unlock existing
            </button>
          )}
        </div>

        {/* Progress Bar */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '4px' }}>
          {[1, 2, 3].map((n) => (
            <div
              key={n}
              style={{
                height: '2px',
                background: n <= step ? 'var(--text-primary)' : 'var(--border-subtle)',
              }}
            />
          ))}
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
            }}
          >
            {error}
          </div>
        )}

        {/* Step 1: Location & Keyfile */}
        {step === 1 && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
              <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Portable Vault Container (.vlt)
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
                  }}
                >
                  Browse...
                </button>
              </div>
              <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                Defaults to portable mode next to the ARCA executable (64 MiB Argon2id baseline).
              </span>
            </div>

            <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={useKeyfile}
                onChange={(e) => setUseKeyfile(e.target.checked)}
                style={{ marginTop: '2px' }}
              />
              <div>
                <div style={{ fontSize: '12px', fontWeight: 500 }}>Generate 64-byte hardware-grade Keyfile</div>
                <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                  Requires both your passphrase and this file to unlock. Store the keyfile on a separate USB drive.
                </div>
              </div>
            </label>

            {useKeyfile && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                <label style={{ fontSize: '11px', color: 'var(--text-muted)' }}>Keyfile Output Path</label>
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
                  <Key size={13} color="var(--text-muted)" style={{ marginRight: '8px' }} />
                  <input
                    type="text"
                    value={keyfilePath}
                    onChange={(e) => setKeyfilePath(e.target.value)}
                    style={{
                      width: '100%',
                      padding: '7px 0',
                      background: 'transparent',
                      border: 'none',
                      fontSize: '12px',
                      outline: 'none',
                      fontFamily: 'var(--font-mono)',
                    }}
                  />
                </div>
              </div>
            )}

            <label style={{ display: 'flex', alignItems: 'flex-start', gap: '8px', cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={isDual}
                onChange={(e) => setIsDual(e.target.checked)}
                style={{ marginTop: '2px' }}
              />
              <div>
                <div style={{ fontSize: '12px', fontWeight: 500 }}>Enable Plausibly Deniable Hidden Vault</div>
                <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                  Creates a secondary hidden slot indistinguishable from random noise.
                </div>
              </div>
            </label>

            <button
              type="button"
              onClick={() => {
                setError(null);
                setStep(2);
              }}
              style={{
                marginTop: '4px',
                padding: '9px',
                background: 'var(--accent)',
                color: 'var(--accent-fg)',
                borderRadius: 'var(--radius-sm)',
                fontSize: '12px',
                fontWeight: 500,
                cursor: 'pointer',
              }}
            >
              Continue to Master Passphrase
            </button>
          </div>
        )}

        {/* Step 2: Master Passphrase */}
        {step === 2 && (
          <form onSubmit={handleCreateVault} style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Master Passphrase
              </label>
              <button
                type="button"
                onClick={handleGenerateDiceware}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '4px',
                  fontSize: '11px',
                  color: 'var(--text-primary)',
                  cursor: 'pointer',
                  padding: '3px 8px',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: 'var(--radius-sm)',
                  background: 'var(--bg-list)',
                }}
              >
                <RefreshCw size={11} />
                <span>Generate Diceware</span>
              </button>
            </div>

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
              <input
                type={showPassword ? 'text' : 'password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter a strong passphrase..."
                autoFocus
                style={{
                  width: '100%',
                  padding: '8px 0',
                  background: 'transparent',
                  border: 'none',
                  fontSize: '13px',
                  outline: 'none',
                  fontFamily: showPassword ? 'var(--font-mono)' : 'inherit',
                }}
              />
              <button
                type="button"
                onClick={() => setShowPassword(!showPassword)}
                style={{ color: 'var(--text-muted)', padding: '4px' }}
                title={showPassword ? 'Hide' : 'Reveal'}
              >
                {showPassword ? <EyeOff size={14} /> : <Eye size={14} />}
              </button>
            </div>

            {/* Offline zxcvbn strength readout */}
            {strength && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '4px' }}>
                  {[0, 1, 2, 3].map((idx) => (
                    <div
                      key={idx}
                      style={{
                        height: '3px',
                        background:
                          idx < Math.max(1, strength.score)
                            ? strengthColors[strength.score]
                            : 'var(--border-subtle)',
                      }}
                    />
                  ))}
                </div>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '11px' }}>
                  <span style={{ color: strengthColors[strength.score], fontWeight: 500 }}>
                    {strengthLabels[strength.score]}
                  </span>
                  <span style={{ color: 'var(--text-muted)' }}>
                    Offline crack est.: {strength.crack_time_display}
                  </span>
                </div>
                {strength.feedback && (
                  <div style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>
                    {strength.feedback}
                  </div>
                )}
              </div>
            )}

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
              <input
                type={showPassword ? 'text' : 'password'}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Confirm master passphrase..."
                style={{
                  width: '100%',
                  padding: '8px 0',
                  background: 'transparent',
                  border: 'none',
                  fontSize: '13px',
                  outline: 'none',
                }}
              />
            </div>

            {isDual && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                  Hidden Vault Passphrase (Duress Isolation)
                </label>
                <input
                  type="password"
                  value={hiddenPassword}
                  onChange={(e) => setHiddenPassword(e.target.value)}
                  placeholder="Distinct passphrase for hidden vault..."
                  style={{
                    padding: '8px 10px',
                    border: '1px solid var(--border-subtle)',
                    borderRadius: 'var(--radius-sm)',
                    background: 'var(--bg-list)',
                    fontSize: '12px',
                  }}
                />
              </div>
            )}

            <div style={{ display: 'flex', gap: '8px', marginTop: '4px' }}>
              <button
                type="button"
                onClick={() => setStep(1)}
                style={{
                  padding: '9px 14px',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: 'var(--radius-sm)',
                  fontSize: '12px',
                  cursor: 'pointer',
                }}
              >
                Back
              </button>
              <button
                type="submit"
                disabled={loading}
                style={{
                  flex: 1,
                  padding: '9px',
                  background: 'var(--accent)',
                  color: 'var(--accent-fg)',
                  borderRadius: 'var(--radius-sm)',
                  fontSize: '12px',
                  fontWeight: 500,
                  cursor: loading ? 'wait' : 'pointer',
                }}
              >
                {loading ? 'Creating Encrypted Vault...' : 'Create Vault'}
              </button>
            </div>
          </form>
        )}

        {/* Step 3: Optional Shamir Recovery Setup */}
        {step === 3 && createdVaultInfo && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
            <div style={{ fontSize: '12px', color: 'var(--text-secondary)', lineHeight: 1.45 }}>
              Your vault is encrypted and ready. Optionally generate <strong>3-of-5 Shamir recovery shards</strong> now so you can recover your vault if you ever forget your master passphrase.
            </div>

            {shards.length === 0 ? (
              <button
                type="button"
                disabled={loading}
                onClick={handleGenerateShards}
                style={{
                  padding: '9px 12px',
                  border: '1px solid var(--border-strong)',
                  borderRadius: 'var(--radius-sm)',
                  background: 'var(--bg-list)',
                  fontSize: '12px',
                  fontWeight: 500,
                  cursor: 'pointer',
                }}
              >
                {loading ? 'Generating Shards...' : 'Generate 3-of-5 Recovery Shards'}
              </button>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>3-OF-5 RECOVERY SHARDS</span>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard.writeText(shards.join('\n'));
                      setShardsCopied(true);
                      setTimeout(() => setShardsCopied(false), 2000);
                    }}
                    style={{ display: 'flex', alignItems: 'center', gap: '4px', fontSize: '11px', cursor: 'pointer' }}
                  >
                    {shardsCopied ? <Check size={12} /> : <Copy size={12} />}
                    <span>{shardsCopied ? 'Copied' : 'Copy Shards'}</span>
                  </button>
                </div>
                <div
                  className="font-mono selectable"
                  style={{
                    padding: '10px',
                    background: 'var(--bg-list)',
                    border: '1px solid var(--border-subtle)',
                    borderRadius: 'var(--radius-sm)',
                    fontSize: '10px',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '4px',
                    maxHeight: '140px',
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

            <button
              type="button"
              onClick={() => onComplete(createdVaultInfo)}
              style={{
                padding: '9px',
                background: 'var(--accent)',
                color: 'var(--accent-fg)',
                borderRadius: 'var(--radius-sm)',
                fontSize: '12px',
                fontWeight: 500,
                cursor: 'pointer',
              }}
            >
              {shards.length > 0 ? 'Finish & Open Vault' : 'Skip for now (available anytime in Settings)'}
            </button>
          </div>
        )}
      </div>
    </div>
  );
};
