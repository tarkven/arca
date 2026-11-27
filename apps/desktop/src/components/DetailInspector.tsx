import React, { useEffect, useState } from 'react';
import { save } from '@tauri-apps/plugin-dialog';
import { ipc } from '../lib/ipc';
import { humanizeError } from '../lib/errors';
import {
  Check,
  Copy,
  Eye,
  EyeOff,
  FileDown,
  ItemTypeIcon,
  Star,
  Trash2,
  Edit,
  History,
  Shield,
} from './Icon';
import type { ItemDetail, TotpSnapshot } from '../types';

interface DetailInspectorProps {
  item: ItemDetail | null;
  onEdit: (item: ItemDetail) => void;
  onDelete: (id: string) => void;
  onRestore?: (id: string) => void;
  onPurge?: (id: string) => void;
  onToggleFavorite: (id: string) => void;
  onCopyField: (id: string, fieldKey: string) => Promise<{ message: string }>;
  onFetchTotp: (id: string) => Promise<TotpSnapshot>;
}

export const DetailInspector: React.FC<DetailInspectorProps> = ({
  item,
  onEdit,
  onDelete,
  onRestore,
  onPurge,
  onToggleFavorite,
  onCopyField,
  onFetchTotp,
}) => {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [copiedStatus, setCopiedStatus] = useState<string>('');
  const [revealedKeys, setRevealedKeys] = useState<Record<string, boolean>>({});
  const [totpSnapshot, setTotpSnapshot] = useState<TotpSnapshot | null>(null);
  const [extractionMsg, setExtractionMsg] = useState<string | null>(null);

  // Reset local state when active item changes
  useEffect(() => {
    setCopiedKey(null);
    setRevealedKeys({});
    setTotpSnapshot(null);
    setExtractionMsg(null);
  }, [item?.id]);

  // Periodic TOTP refresh
  useEffect(() => {
    if (!item?.login?.has_totp) return;

    let isMounted = true;
    const fetchCode = async () => {
      try {
        const snap = await onFetchTotp(item.id);
        if (isMounted) setTotpSnapshot(snap);
      } catch {
        // Silently ignore if locked or error
      }
    };

    fetchCode();
    const interval = setInterval(fetchCode, 1000);
    return () => {
      isMounted = false;
      clearInterval(interval);
    };
  }, [item?.id, item?.login?.has_totp, onFetchTotp]);

  if (!item) {
    return (
      <div
        style={{
          flex: 1,
          height: '100%',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          background: 'var(--bg-canvas)',
          color: 'var(--text-muted)',
          fontSize: '13px',
        }}
      >
        Select an item to inspect details
      </div>
    );
  }

  const handleCopy = async (fieldKey: string) => {
    try {
      const res = await onCopyField(item.id, fieldKey);
      setCopiedKey(fieldKey);
      setCopiedStatus(res.message);
      setTimeout(() => {
        setCopiedKey(null);
      }, 3000);
    } catch (err: unknown) {
      setCopiedKey(fieldKey);
      setCopiedStatus(humanizeError(err));
      setTimeout(() => {
        setCopiedKey(null);
      }, 3000);
    }
  };

  const toggleReveal = (key: string) => {
    setRevealedKeys((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const renderField = (
    label: string,
    value: string,
    fieldKey: string,
    isSecret = false,
    isMono = false
  ) => {
    const isRevealed = revealedKeys[fieldKey];
    const isCopied = copiedKey === fieldKey;
    const displayValue = isSecret && !isRevealed ? '••••••••••••••••' : value;

    return (
      <div
        key={fieldKey}
        style={{
          display: 'flex',
          flexDirection: 'column',
          gap: '4px',
          padding: '10px 12px',
          borderBottom: '1px solid var(--border-subtle)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <span
            style={{
              fontSize: '11px',
              color: 'var(--text-muted)',
              textTransform: 'uppercase',
              letterSpacing: '0.04em',
            }}
          >
            {label}
          </span>
          {isCopied && (
            <span
              style={{
                fontSize: '11px',
                color: 'var(--status-success)',
                fontWeight: 500,
                display: 'flex',
                alignItems: 'center',
                gap: '4px',
              }}
            >
              <Check size={12} strokeWidth={2} />
              {copiedStatus}
            </span>
          )}
        </div>

        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
          <span
            className={isMono ? 'font-mono selectable' : 'selectable'}
            style={{
              fontSize: '13px',
              color: 'var(--text-primary)',
              wordBreak: 'break-all',
              letterSpacing: isSecret && !isRevealed ? '0.12em' : 'normal',
            }}
          >
            {displayValue || '—'}
          </span>

          <div style={{ display: 'flex', alignItems: 'center', gap: '4px' }}>
            {isSecret && (
              <button
                type="button"
                onClick={() => toggleReveal(fieldKey)}
                style={{
                  padding: '4px',
                  color: 'var(--text-muted)',
                  borderRadius: 'var(--radius-sm)',
                }}
                title={isRevealed ? 'Hide secret' : 'Reveal secret'}
              >
                {isRevealed ? <EyeOff size={14} /> : <Eye size={14} />}
              </button>
            )}
            <button
              type="button"
              onClick={() => handleCopy(fieldKey)}
              style={{
                padding: '4px 6px',
                color: isCopied ? 'var(--status-success)' : 'var(--text-muted)',
                borderRadius: 'var(--radius-sm)',
                display: 'flex',
                alignItems: 'center',
                gap: '4px',
              }}
              title="Copy to clipboard (clears in 15s)"
            >
              {isCopied ? <Check size={14} /> : <Copy size={14} />}
            </button>
          </div>
        </div>
      </div>
    );
  };

  const isTrashed = item.trashed_at !== null;

  return (
    <div
      style={{
        flex: 1,
        height: '100%',
        overflowY: 'auto',
        background: 'var(--bg-canvas)',
        padding: '24px 32px',
      }}
    >
      <div style={{ maxWidth: '720px', display: 'flex', flexDirection: 'column', gap: '20px' }}>
        {/* Header Bar */}
        <div
          style={{
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'space-between',
            gap: '16px',
            borderBottom: '1px solid var(--border-subtle)',
            paddingBottom: '16px',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
            <div
              style={{
                width: '36px',
                height: '36px',
                borderRadius: 'var(--radius-sm)',
                border: '1px solid var(--border-strong)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                background: 'var(--bg-list)',
                color: 'var(--text-primary)',
              }}
            >
              <ItemTypeIcon type={item.item_type} size={18} />
            </div>

            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <h2 style={{ fontSize: '18px', fontWeight: 600, color: 'var(--text-primary)' }}>
                  {item.title}
                </h2>
                <button
                  type="button"
                  onClick={() => onToggleFavorite(item.id)}
                  style={{ color: item.is_favorite ? 'var(--text-primary)' : 'var(--text-muted)' }}
                  title="Toggle Favorite"
                >
                  <Star size={16} fill={item.is_favorite ? 'var(--text-primary)' : 'none'} />
                </button>
              </div>

              <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginTop: '2px' }}>
                <span
                  style={{
                    fontSize: '11px',
                    textTransform: 'uppercase',
                    letterSpacing: '0.04em',
                    color: 'var(--text-muted)',
                  }}
                >
                  {item.item_type.replace('_', ' ')}
                </span>
                {item.revisions_count > 0 && (
                  <span
                    style={{
                      fontSize: '11px',
                      color: 'var(--text-muted)',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '3px',
                    }}
                  >
                    <History size={11} /> {item.revisions_count} revs
                  </span>
                )}
              </div>
            </div>
          </div>

          {/* Action buttons */}
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
            {!isTrashed ? (
              <>
                <button
                  type="button"
                  onClick={() => onEdit(item)}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '4px',
                    padding: '6px 10px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    fontSize: '12px',
                    color: 'var(--text-secondary)',
                  }}
                >
                  <Edit size={13} />
                  <span>Edit</span>
                </button>
                <button
                  type="button"
                  onClick={() => onDelete(item.id)}
                  style={{
                    padding: '6px 8px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    color: 'var(--status-danger)',
                  }}
                  title="Move to Trash"
                >
                  <Trash2 size={13} />
                </button>
              </>
            ) : (
              <>
                {onRestore && (
                  <button
                    type="button"
                    onClick={() => onRestore(item.id)}
                    style={{
                      padding: '6px 10px',
                      borderRadius: 'var(--radius-sm)',
                      background: 'var(--accent)',
                      color: 'var(--accent-fg)',
                      fontSize: '12px',
                    }}
                  >
                    Restore Item
                  </button>
                )}
                {onPurge && (
                  <button
                    type="button"
                    onClick={() => onPurge(item.id)}
                    style={{
                      padding: '6px 10px',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--status-danger)',
                      color: 'var(--status-danger)',
                      fontSize: '12px',
                    }}
                  >
                    Purge Permanently
                  </button>
                )}
              </>
            )}
          </div>
        </div>

        {/* Hairline Fields Container */}
        <div
          style={{
            border: '1px solid var(--border-subtle)',
            borderRadius: 'var(--radius-md)',
            background: 'var(--bg-canvas)',
            overflow: 'hidden',
          }}
        >
          {/* LOGIN SPECIFIC */}
          {item.login && (
            <>
              {renderField('Username / Email', item.login.username, 'username')}
              {renderField('Password', item.login.password, 'password', true, true)}

              {/* TOTP Block */}
              {item.login.has_totp && (
                <div
                  style={{
                    padding: '12px',
                    borderBottom: '1px solid var(--border-subtle)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '6px',
                    background: 'var(--bg-list)',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span
                      style={{
                        fontSize: '11px',
                        color: 'var(--text-muted)',
                        textTransform: 'uppercase',
                        letterSpacing: '0.04em',
                      }}
                    >
                      Time-based One-Time Password (TOTP)
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopy('totp')}
                      style={{
                        padding: '2px 6px',
                        color: copiedKey === 'totp' ? 'var(--status-success)' : 'var(--text-secondary)',
                        fontSize: '11px',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '4px',
                      }}
                    >
                      {copiedKey === 'totp' ? <Check size={12} /> : <Copy size={12} />}
                      <span>Copy TOTP</span>
                    </button>
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                    <span
                      className="font-mono selectable"
                      style={{
                        fontSize: '24px',
                        fontWeight: 600,
                        letterSpacing: '0.08em',
                        color: 'var(--text-primary)',
                      }}
                    >
                      {totpSnapshot?.code || '------'}
                    </span>
                    <span
                      style={{
                        fontSize: '12px',
                        color:
                          totpSnapshot && totpSnapshot.remaining_seconds < 5
                            ? 'var(--status-warning)'
                            : 'var(--text-muted)',
                        fontFamily: 'var(--font-mono)',
                      }}
                    >
                      {totpSnapshot?.remaining_seconds ?? 0}s remaining
                    </span>
                  </div>

                  {/* 2px Smooth Progress Bar */}
                  <div
                    style={{
                      height: '2px',
                      width: '100%',
                      background: 'var(--border-subtle)',
                      borderRadius: '1px',
                      overflow: 'hidden',
                    }}
                  >
                    <div
                      style={{
                        height: '100%',
                        width: `${((totpSnapshot?.remaining_seconds ?? 0) / (totpSnapshot?.total_seconds ?? 30)) * 100}%`,
                        background:
                          totpSnapshot && totpSnapshot.remaining_seconds < 5
                            ? 'var(--status-warning)'
                            : 'var(--status-success)',
                        transition: 'width 1s linear',
                      }}
                    />
                  </div>
                </div>
              )}

              {item.login.uris.map((uri, idx) =>
                renderField(`Target URI #${idx + 1}`, uri, `uri_${idx}`)
              )}

              {item.login.passkeys && item.login.passkeys.length > 0 && (
                <div
                  style={{
                    marginTop: '12px',
                    padding: '12px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '8px',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ fontSize: '11px', fontWeight: 600, textTransform: 'uppercase', color: 'var(--text-muted)' }}>
                      Stored Passkeys ({item.login.passkeys.length})
                    </span>
                    <span style={{ fontSize: '10px', color: 'var(--text-muted)' }}>
                      v1.0 vault storage
                    </span>
                  </div>
                  {item.login.passkeys.map((pk, idx) => (
                    <div
                      key={pk.credential_id_hex + idx}
                      style={{
                        padding: '8px',
                        borderRadius: 'var(--radius-sm)',
                        border: '1px solid var(--border-subtle)',
                        background: 'var(--bg-canvas)',
                        fontSize: '11px',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '3px',
                      }}
                    >
                      <div><strong>RP ID:</strong> <span className="font-mono">{pk.rp_id}</span></div>
                      <div style={{ color: 'var(--text-secondary)' }}>
                        <strong>Credential ID:</strong>{' '}
                        <span className="font-mono">{pk.credential_id_hex.slice(0, 24)}…</span>
                      </div>
                      <div style={{ color: 'var(--text-muted)' }}>
                        Sign count: {pk.sign_count}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </>
          )}

          {/* DEV SECRET SPECIFIC */}
          {item.dev_secret && (
            <>
              {renderField('Project', item.dev_secret.project, 'project')}
              {renderField('Environment', item.dev_secret.environment, 'environment')}

              {/* .env Key-Value Table */}
              <div
                style={{
                  padding: '12px',
                  borderBottom: '1px solid var(--border-subtle)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '8px',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span
                    style={{
                      fontSize: '11px',
                      color: 'var(--text-muted)',
                      textTransform: 'uppercase',
                      letterSpacing: '0.04em',
                    }}
                  >
                    Environment Variables (.env)
                  </span>
                  <button
                    type="button"
                    onClick={() => handleCopy('all_env')}
                    style={{
                      fontSize: '11px',
                      color: copiedKey === 'all_env' ? 'var(--status-success)' : 'var(--text-primary)',
                      border: '1px solid var(--border-subtle)',
                      padding: '3px 8px',
                      borderRadius: 'var(--radius-sm)',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '4px',
                    }}
                  >
                    {copiedKey === 'all_env' ? <Check size={12} /> : <Copy size={12} />}
                    <span>Copy as .env</span>
                  </button>
                </div>

                <div
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '4px',
                    fontFamily: 'var(--font-mono)',
                    fontSize: '12px',
                  }}
                >
                  {item.dev_secret.env_vars.map((pair) => (
                    <div
                      key={pair.key}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        padding: '6px 8px',
                        background: 'var(--bg-list)',
                        borderRadius: 'var(--radius-sm)',
                      }}
                    >
                      <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{pair.key}</span>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                        <span style={{ color: 'var(--text-secondary)' }}>
                          {revealedKeys[`env:${pair.key}`] ? pair.value : '••••••••••••'}
                        </span>
                        <button
                          type="button"
                          onClick={() => toggleReveal(`env:${pair.key}`)}
                          style={{ color: 'var(--text-muted)' }}
                        >
                          {revealedKeys[`env:${pair.key}`] ? <EyeOff size={13} /> : <Eye size={13} />}
                        </button>
                        <button
                          type="button"
                          onClick={() => handleCopy(`env:${pair.key}`)}
                          style={{ color: 'var(--text-muted)' }}
                        >
                          <Copy size={13} />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {item.dev_secret.ssh_public_key &&
                renderField('SSH Public Key', item.dev_secret.ssh_public_key, 'ssh_public', false, true)}
              {item.dev_secret.ssh_private_key &&
                renderField('SSH Private Key', item.dev_secret.ssh_private_key, 'ssh_private', true, true)}
            </>
          )}

          {/* CRYPTO WALLET SPECIFIC */}
          {item.crypto_wallet && (
            <>
              {renderField('Wallet Name', item.crypto_wallet.wallet_name, 'wallet_name')}
              {renderField('Blockchain / Network', item.crypto_wallet.blockchain, 'blockchain')}

              {/* Numbered Seed Words Grid */}
              <div
                style={{
                  padding: '12px',
                  borderBottom: '1px solid var(--border-subtle)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '8px',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span
                    style={{
                      fontSize: '11px',
                      color: 'var(--text-muted)',
                      textTransform: 'uppercase',
                      letterSpacing: '0.04em',
                    }}
                  >
                    BIP-39 Mnemonic Seed Phrase
                  </span>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                    <button
                      type="button"
                      onClick={() => toggleReveal('seed_grid')}
                      style={{ fontSize: '11px', color: 'var(--text-secondary)' }}
                    >
                      {revealedKeys.seed_grid ? 'Hide Words' : 'Reveal Words'}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleCopy('seed')}
                      style={{
                        fontSize: '11px',
                        color: copiedKey === 'seed' ? 'var(--status-success)' : 'var(--text-primary)',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '4px',
                      }}
                    >
                      {copiedKey === 'seed' ? <Check size={12} /> : <Copy size={12} />}
                      <span>Copy Seed</span>
                    </button>
                  </div>
                </div>

                <div
                  style={{
                    display: 'grid',
                    gridTemplateColumns: 'repeat(4, 1fr)',
                    gap: '6px',
                  }}
                >
                  {item.crypto_wallet.seed_words.map((word, idx) => (
                    <div
                      key={idx}
                      style={{
                        padding: '6px 8px',
                        background: 'var(--bg-list)',
                        borderRadius: 'var(--radius-sm)',
                        fontSize: '12px',
                        display: 'flex',
                        alignItems: 'center',
                        gap: '6px',
                        fontFamily: 'var(--font-mono)',
                      }}
                    >
                      <span style={{ color: 'var(--text-muted)', fontSize: '10px' }}>{idx + 1}.</span>
                      <span style={{ color: 'var(--text-primary)', fontWeight: 500 }}>
                        {revealedKeys.seed_grid ? word : '••••'}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              {item.crypto_wallet.public_addresses.map((addr, idx) =>
                renderField(`Address #${idx + 1}`, addr, `addr_${idx}`, false, true)
              )}
            </>
          )}

          {/* SECURE FILE SPECIFIC */}
          {item.secure_file && (
            <>
              {renderField('Filename', item.secure_file.file_name, 'file_name')}
              {renderField('MIME Type', item.secure_file.mime_type, 'mime_type')}
              {renderField('BLAKE3 Checksum', item.secure_file.blake3_hash, 'hash', false, true)}
              <div
                style={{
                  padding: '12px',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  background: 'var(--bg-list)',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <Shield size={16} color="var(--status-success)" />
                  <span style={{ fontSize: '12px', color: 'var(--text-primary)' }}>
                    Payload encrypted with BLAKE3 attachment subkey
                  </span>
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
                  <button
                    type="button"
                    onClick={async () => {
                      setExtractionMsg(null);
                      try {
                        const dest = await save({
                          defaultPath: item.secure_file?.file_name || 'extracted_file',
                        });
                        if (!dest || typeof dest !== 'string') return;
                        await ipc.extractFile(item.id, dest);
                        setExtractionMsg(`File successfully extracted to ${dest}`);
                        setTimeout(() => setExtractionMsg(null), 5000);
                      } catch (err: unknown) {
                        setExtractionMsg(`Extraction failed: ${humanizeError(err)}`);
                      }
                    }}
                    style={{
                      padding: '6px 12px',
                      background: 'var(--accent)',
                      color: 'var(--accent-fg)',
                      borderRadius: 'var(--radius-sm)',
                      fontSize: '12px',
                      display: 'flex',
                      alignItems: 'center',
                      gap: '6px',
                      cursor: 'pointer',
                    }}
                  >
                    <FileDown size={14} />
                    <span>Extract to Disk</span>
                  </button>
                  {extractionMsg && (
                    <span
                      style={{
                        fontSize: '11px',
                        color: extractionMsg.startsWith('File successfully')
                          ? 'var(--status-success)'
                          : 'var(--status-danger)',
                      }}
                    >
                      {extractionMsg}
                    </span>
                  )}
                </div>
              </div>
            </>
          )}

          {/* FINANCIAL SPECIFIC */}
          {item.financial && (
            <>
              {renderField('Cardholder Name', item.financial.cardholder_name, 'cardholder')}
              {renderField('Card Number', item.financial.card_number, 'card_number', true, true)}
              {renderField(
                'Expiry Date',
                `${String(item.financial.expiry_month).padStart(2, '0')}/${item.financial.expiry_year}`,
                'expiry',
                false,
                true
              )}
              {renderField('CVV / Security Code', item.financial.cvv, 'cvv', true, true)}
              {item.financial.iban && renderField('IBAN / Account', item.financial.iban, 'iban', false, true)}
            </>
          )}

          {/* SECURE NOTE SPECIFIC */}
          {item.secure_note && (
            <div style={{ padding: '16px', display: 'flex', flexDirection: 'column', gap: '8px' }}>
              <span
                style={{
                  fontSize: '11px',
                  color: 'var(--text-muted)',
                  textTransform: 'uppercase',
                  letterSpacing: '0.04em',
                }}
              >
                Encrypted Note
              </span>
              <div
                className="selectable"
                style={{
                  whiteSpace: 'pre-wrap',
                  lineHeight: 1.6,
                  fontSize: '13px',
                  color: 'var(--text-primary)',
                }}
              >
                {item.secure_note.content || 'Empty note'}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
