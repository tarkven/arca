import React, { useEffect, useRef, useState } from 'react';
import { Check, Copy, RefreshCw, X } from './Icon';
import type { PassphraseGenResult, PasswordGenResult, SshKeyGenResult } from '../types';

interface GeneratorModalProps {
  isOpen: boolean;
  onClose: () => void;
  onGeneratePassword: (opts: {
    length: number;
    uppercase: boolean;
    lowercase: boolean;
    digits: boolean;
    symbols: boolean;
    exclude_ambiguous: boolean;
  }) => Promise<PasswordGenResult>;
  onGeneratePassphrase: (opts: {
    word_count: number;
    separator: string;
    capitalize: boolean;
    include_number: boolean;
  }) => Promise<PassphraseGenResult>;
  onGenerateSshKey: (comment?: string) => Promise<SshKeyGenResult>;
  onCopyText: (text: string) => Promise<{ message: string }>;
}

export const GeneratorModal: React.FC<GeneratorModalProps> = ({
  isOpen,
  onClose,
  onGeneratePassword,
  onGeneratePassphrase,
  onGenerateSshKey,
  onCopyText,
}) => {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [tab, setTab] = useState<'password' | 'passphrase' | 'ssh'>('password');

  // Password Options
  const [passLength, setPassLength] = useState(20);
  const [useUpper, setUseUpper] = useState(true);
  const [useLower, setUseLower] = useState(true);
  const [useDigits, setUseDigits] = useState(true);
  const [useSymbols, setUseSymbols] = useState(true);
  const [excludeAmbiguous, setExcludeAmbiguous] = useState(true);
  const [passwordResult, setPasswordResult] = useState<PasswordGenResult | null>(null);

  // Passphrase Options
  const [wordCount, setWordCount] = useState(6);
  const separator = '-';
  const [capitalize, setCapitalize] = useState(true);
  const [includeNumber, setIncludeNumber] = useState(true);
  const [passphraseResult, setPassphraseResult] = useState<PassphraseGenResult | null>(null);

  // SSH Key
  const sshComment = 'arca-key';
  const [sshResult, setSshResult] = useState<SshKeyGenResult | null>(null);

  const [copied, setCopied] = useState(false);

  // Native <dialog> open/close control
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (isOpen) {
      if (!dialog.open) dialog.showModal();
    } else {
      if (dialog.open) dialog.close();
    }
  }, [isOpen]);

  // Click outside to dismiss
  const handleDialogClick = (e: React.MouseEvent<HTMLDialogElement>) => {
    if (e.target === dialogRef.current) {
      onClose();
    }
  };

  // Generate functions
  const runPassGen = async () => {
    try {
      const res = await onGeneratePassword({
        length: passLength,
        uppercase: useUpper,
        lowercase: useLower,
        digits: useDigits,
        symbols: useSymbols,
        exclude_ambiguous: excludeAmbiguous,
      });
      setPasswordResult(res);
      setCopied(false);
    } catch {
      // ignore
    }
  };

  const runPhraseGen = async () => {
    try {
      const res = await onGeneratePassphrase({
        word_count: wordCount,
        separator,
        capitalize,
        include_number: includeNumber,
      });
      setPassphraseResult(res);
      setCopied(false);
    } catch {
      // ignore
    }
  };

  const runSshGen = async () => {
    try {
      const res = await onGenerateSshKey(sshComment);
      setSshResult(res);
      setCopied(false);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    if (isOpen) {
      if (tab === 'password') runPassGen();
      else if (tab === 'passphrase') runPhraseGen();
      else if (tab === 'ssh') runSshGen();
    }
  }, [isOpen, tab]);

  const handleCopy = async (text: string) => {
    try {
      await onCopyText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2500);
    } catch {
      // ignore
    }
  };

  return (
    <dialog
      ref={dialogRef}
      onClick={handleDialogClick}
      onClose={onClose}
      aria-labelledby="gen-modal-title"
      style={{
        width: '460px',
        padding: '0',
      }}
    >
      <div style={{ display: 'flex', flexDirection: 'column' }}>
        {/* Modal Header */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '16px 20px',
            borderBottom: '1px solid var(--border-subtle)',
          }}
        >
          <h2 id="gen-modal-title" style={{ fontSize: '14px', fontWeight: 600 }}>
            Secret Generator
          </h2>
          <button type="button" onClick={onClose} style={{ color: 'var(--text-muted)' }}>
            <X size={16} />
          </button>
        </div>

        {/* Tab switcher */}
        <div
          style={{
            display: 'flex',
            borderBottom: '1px solid var(--border-subtle)',
            background: 'var(--bg-list)',
          }}
        >
          {(['password', 'passphrase', 'ssh'] as const).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => setTab(t)}
              style={{
                flex: 1,
                padding: '8px 12px',
                fontSize: '12px',
                fontWeight: tab === t ? 600 : 400,
                color: tab === t ? 'var(--text-primary)' : 'var(--text-secondary)',
                borderBottom: tab === t ? '2px solid var(--accent)' : '2px solid transparent',
                textTransform: 'capitalize',
              }}
            >
              {t === 'ssh' ? 'SSH Keypair' : t}
            </button>
          ))}
        </div>

        {/* Body content */}
        <div style={{ padding: '20px', display: 'flex', flexDirection: 'column', gap: '16px' }}>
          {tab === 'password' && (
            <>
              {/* Output Display */}
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '6px',
                  padding: '12px',
                  background: 'var(--bg-list)',
                  borderRadius: 'var(--radius-sm)',
                  border: '1px solid var(--border-subtle)',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                  <span
                    className="font-mono selectable"
                    style={{
                      fontSize: '15px',
                      fontWeight: 600,
                      wordBreak: 'break-all',
                      color: 'var(--text-primary)',
                    }}
                  >
                    {passwordResult?.password || 'Generating...'}
                  </span>
                  <div style={{ display: 'flex', gap: '6px' }}>
                    <button
                      type="button"
                      onClick={runPassGen}
                      title="Regenerate"
                      style={{ padding: '4px', color: 'var(--text-muted)' }}
                    >
                      <RefreshCw size={14} />
                    </button>
                    <button
                      type="button"
                      onClick={() => passwordResult && handleCopy(passwordResult.password)}
                      title="Copy"
                      style={{
                        padding: '4px 6px',
                        color: copied ? 'var(--status-success)' : 'var(--text-muted)',
                      }}
                    >
                      {copied ? <Check size={14} /> : <Copy size={14} />}
                    </button>
                  </div>
                </div>

                <div style={{ fontSize: '11px', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                  {passwordResult?.entropy_bits.toFixed(1)} bits of Shannon entropy
                </div>
              </div>

              {/* Length Slider */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px' }}>
                  <span>Length: {passLength}</span>
                </div>
                <input
                  type="range"
                  min="8"
                  max="64"
                  value={passLength}
                  onChange={(e) => {
                    setPassLength(Number(e.target.value));
                    runPassGen();
                  }}
                  style={{ width: '100%' }}
                />
              </div>

              {/* Toggles */}
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '8px', fontSize: '12px' }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <input
                    type="checkbox"
                    checked={useUpper}
                    onChange={(e) => {
                      setUseUpper(e.target.checked);
                      runPassGen();
                    }}
                  />
                  <span>Uppercase (A-Z)</span>
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <input
                    type="checkbox"
                    checked={useLower}
                    onChange={(e) => {
                      setUseLower(e.target.checked);
                      runPassGen();
                    }}
                  />
                  <span>Lowercase (a-z)</span>
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <input
                    type="checkbox"
                    checked={useDigits}
                    onChange={(e) => {
                      setUseDigits(e.target.checked);
                      runPassGen();
                    }}
                  />
                  <span>Digits (0-9)</span>
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <input
                    type="checkbox"
                    checked={useSymbols}
                    onChange={(e) => {
                      setUseSymbols(e.target.checked);
                      runPassGen();
                    }}
                  />
                  <span>Symbols (!@#$)</span>
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: '6px', gridColumn: 'span 2' }}>
                  <input
                    type="checkbox"
                    checked={excludeAmbiguous}
                    onChange={(e) => {
                      setExcludeAmbiguous(e.target.checked);
                      runPassGen();
                    }}
                  />
                  <span>Exclude Ambiguous (1lI0O)</span>
                </label>
              </div>
            </>
          )}

          {tab === 'passphrase' && (
            <>
              {/* Output Display */}
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '6px',
                  padding: '12px',
                  background: 'var(--bg-list)',
                  borderRadius: 'var(--radius-sm)',
                  border: '1px solid var(--border-subtle)',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                  <span
                    className="font-mono selectable"
                    style={{
                      fontSize: '15px',
                      fontWeight: 600,
                      wordBreak: 'break-all',
                      color: 'var(--text-primary)',
                    }}
                  >
                    {passphraseResult?.passphrase || 'Generating...'}
                  </span>
                  <div style={{ display: 'flex', gap: '6px' }}>
                    <button type="button" onClick={runPhraseGen} style={{ padding: '4px', color: 'var(--text-muted)' }}>
                      <RefreshCw size={14} />
                    </button>
                    <button
                      type="button"
                      onClick={() => passphraseResult && handleCopy(passphraseResult.passphrase)}
                      style={{
                        padding: '4px 6px',
                        color: copied ? 'var(--status-success)' : 'var(--text-muted)',
                      }}
                    >
                      {copied ? <Check size={14} /> : <Copy size={14} />}
                    </button>
                  </div>
                </div>

                <div style={{ fontSize: '11px', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                  {passphraseResult?.entropy_bits.toFixed(1)} bits of Diceware entropy
                </div>
              </div>

              {/* Word count slider */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px' }}>
                  <span>Word Count: {wordCount} words</span>
                </div>
                <input
                  type="range"
                  min="4"
                  max="10"
                  value={wordCount}
                  onChange={(e) => {
                    setWordCount(Number(e.target.value));
                    runPhraseGen();
                  }}
                  style={{ width: '100%' }}
                />
              </div>

              <div style={{ display: 'flex', gap: '12px', fontSize: '12px' }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <input
                    type="checkbox"
                    checked={capitalize}
                    onChange={(e) => {
                      setCapitalize(e.target.checked);
                      runPhraseGen();
                    }}
                  />
                  <span>Capitalize</span>
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <input
                    type="checkbox"
                    checked={includeNumber}
                    onChange={(e) => {
                      setIncludeNumber(e.target.checked);
                      runPhraseGen();
                    }}
                  />
                  <span>Include Number</span>
                </label>
              </div>
            </>
          )}

          {tab === 'ssh' && (
            <>
              {sshResult && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                  <div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '11px', color: 'var(--text-muted)' }}>
                      <span>PUBLIC KEY (OpenSSH)</span>
                      <button
                        type="button"
                        onClick={() => handleCopy(sshResult.public_key)}
                        style={{ color: 'var(--text-primary)' }}
                      >
                        Copy
                      </button>
                    </div>
                    <div
                      className="font-mono selectable"
                      style={{
                        padding: '8px',
                        background: 'var(--bg-list)',
                        borderRadius: 'var(--radius-sm)',
                        fontSize: '11px',
                        wordBreak: 'break-all',
                        marginTop: '4px',
                      }}
                    >
                      {sshResult.public_key}
                    </div>
                  </div>

                  <div>
                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '11px', color: 'var(--text-muted)' }}>
                      <span>PRIVATE KEY (PKCS#8 PEM)</span>
                      <button
                        type="button"
                        onClick={() => handleCopy(sshResult.private_key)}
                        style={{ color: 'var(--text-primary)' }}
                      >
                        Copy
                      </button>
                    </div>
                    <div
                      className="font-mono selectable"
                      style={{
                        padding: '8px',
                        background: 'var(--bg-list)',
                        borderRadius: 'var(--radius-sm)',
                        fontSize: '10px',
                        wordBreak: 'break-all',
                        maxHeight: '120px',
                        overflowY: 'auto',
                        whiteSpace: 'pre-wrap',
                        marginTop: '4px',
                      }}
                    >
                      {sshResult.private_key}
                    </div>
                  </div>

                  <button
                    type="button"
                    onClick={runSshGen}
                    style={{
                      padding: '8px 12px',
                      background: 'var(--accent)',
                      color: 'var(--accent-fg)',
                      borderRadius: 'var(--radius-sm)',
                      fontSize: '12px',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      gap: '6px',
                      marginTop: '6px',
                    }}
                  >
                    <RefreshCw size={13} />
                    <span>Generate New Ed25519 Pair</span>
                  </button>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </dialog>
  );
};
