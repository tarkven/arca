import React, { useEffect, useRef, useState } from 'react';
import { open } from '@tauri-apps/plugin-dialog';
import { ipc } from '../lib/ipc';
import { X } from './Icon';
import type { ItemDetail, ItemType, UpsertItemRequest } from '../types';
import { humanizeError } from '../lib/errors';

interface ItemEditorModalProps {
  isOpen: boolean;
  onClose: () => void;
  item: ItemDetail | null;
  onSave: (req: UpsertItemRequest) => Promise<void>;
}

export const ItemEditorModal: React.FC<ItemEditorModalProps> = ({
  isOpen,
  onClose,
  item,
  onSave,
}) => {
  const dialogRef = useRef<HTMLDialogElement>(null);

  const [itemType, setItemType] = useState<ItemType>('login');
  const [title, setTitle] = useState('');
  const [tags, setTags] = useState('');
  const [isFavorite, setIsFavorite] = useState(false);
  const [notes, setNotes] = useState('');

  // Login
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [uri, setUri] = useState('');
  const [totpSecret, setTotpSecret] = useState('');

  // DevSecret
  const [project, setProject] = useState('');
  const [environment, setEnvironment] = useState('prod');
  const [envLines, setEnvLines] = useState('');

  // CryptoWallet
  const [walletName, setWalletName] = useState('');
  const [blockchain, setBlockchain] = useState('Ethereum');
  const [seedPhrase, setSeedPhrase] = useState('');
  const [publicAddress, setPublicAddress] = useState('');

  // Financial
  const [cardholder, setCardholder] = useState('');
  const [cardNumber, setCardNumber] = useState('');
  const [expiryMonth, setExpiryMonth] = useState(1);
  const [expiryYear, setExpiryYear] = useState(2028);
  const [cvv, setCvv] = useState('');

  // SecureNote
  const [noteContent, setNoteContent] = useState('');

  // SecureFile
  const [filePath, setFilePath] = useState('');

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleBrowseFile = async () => {
    try {
      const selected = await open({
        multiple: false,
        directory: false,
      });
      if (selected && typeof selected === 'string') {
        setFilePath(selected);
        if (!title.trim()) {
          const name = selected.split(/[\\/]/).pop();
          if (name) setTitle(name);
        }
      }
    } catch (err) {
      console.error('File picker error:', err);
    }
  };

  // Sync state with selected item when opening
  useEffect(() => {
    if (item) {
      setItemType(item.item_type);
      setTitle(item.title);
      setTags(item.tags.join(', '));
      setIsFavorite(item.is_favorite);
      setNotes(item.notes);

      if (item.login) {
        setUsername(item.login.username);
        setPassword(item.login.password);
        setUri(item.login.uris[0] || '');
        setTotpSecret(item.login.totp_uri || '');
      }
      if (item.dev_secret) {
        setProject(item.dev_secret.project);
        setEnvironment(item.dev_secret.environment);
        setEnvLines(item.dev_secret.env_vars.map((p) => `${p.key}=${p.value}`).join('\n'));
      }
      if (item.crypto_wallet) {
        setWalletName(item.crypto_wallet.wallet_name);
        setBlockchain(item.crypto_wallet.blockchain);
        setSeedPhrase(item.crypto_wallet.seed_words.join(' '));
        setPublicAddress(item.crypto_wallet.public_addresses[0] || '');
      }
      if (item.financial) {
        setCardholder(item.financial.cardholder_name);
        setCardNumber(item.financial.card_number);
        setExpiryMonth(item.financial.expiry_month);
        setExpiryYear(item.financial.expiry_year);
        setCvv(item.financial.cvv);
      }
      if (item.secure_note) {
        setNoteContent(item.secure_note.content);
      }
    } else {
      // Default blank
      setItemType('login');
      setTitle('');
      setTags('');
      setIsFavorite(false);
      setNotes('');
      setUsername('');
      setPassword('');
      setUri('');
      setTotpSecret('');
      setProject('');
      setEnvironment('prod');
      setEnvLines('');
      setWalletName('');
      setBlockchain('Ethereum');
      setSeedPhrase('');
      setPublicAddress('');
      setCardholder('');
      setCardNumber('');
      setExpiryMonth(1);
      setExpiryYear(2028);
      setCvv('');
      setNoteContent('');
      setFilePath('');
    }
    setError(null);
  }, [item, isOpen]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (isOpen) {
      if (!dialog.open) dialog.showModal();
    } else {
      if (dialog.open) dialog.close();
    }
  }, [isOpen]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim()) return;

    setError(null);
    setLoading(true);
    try {
      if (itemType === 'secure_file') {
        if (!filePath.trim()) {
          setError('Please select or enter a valid file path to attach');
          setLoading(false);
          return;
        }
        await ipc.attachFile(filePath.trim(), title.trim());
        onClose();
        return;
      }

      const parsedTags = tags
        .split(',')
        .map((t) => t.trim())
        .filter((t) => t.length > 0);

      // Parse env lines
      const parsedEnvVars = envLines
        .split('\n')
        .map((l) => l.trim())
        .filter((l) => l.includes('='))
        .map((l) => {
          const idx = l.indexOf('=');
          return { key: l.slice(0, idx).trim(), value: l.slice(idx + 1).trim() };
        });

      await onSave({
        id: item?.id,
        item_type: itemType,
        title: title.trim(),
        tags: parsedTags,
        is_favorite: isFavorite,
        notes: notes.trim() || undefined,
        login_username: username || undefined,
        login_password: password || undefined,
        login_uri: uri.trim() || undefined,
        login_totp_secret: totpSecret.trim() || undefined,
        dev_project: project.trim() || undefined,
        dev_env: environment.trim() || undefined,
        dev_env_vars: parsedEnvVars.length > 0 ? parsedEnvVars : undefined,
        wallet_name: walletName.trim() || undefined,
        wallet_blockchain: blockchain.trim() || undefined,
        wallet_seed: seedPhrase.trim() || undefined,
        wallet_address: publicAddress.trim() || undefined,
        cardholder_name: cardholder.trim() || undefined,
        card_number: cardNumber.trim() || undefined,
        expiry_month: expiryMonth,
        expiry_year: expiryYear,
        cvv: cvv.trim() || undefined,
        note_content: noteContent || undefined,
      });
      onClose();
    } catch (err: unknown) {
      setError(humanizeError(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <dialog
      ref={dialogRef}
      onClose={onClose}
      aria-labelledby="item-modal-title"
      style={{
        width: '520px',
        padding: '0',
      }}
    >
      <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column' }}>
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '16px 20px',
            borderBottom: '1px solid var(--border-subtle)',
          }}
        >
          <h2 id="item-modal-title" style={{ fontSize: '14px', fontWeight: 600 }}>
            {item ? `Edit: ${item.title}` : 'New Vault Item'}
          </h2>
          <button type="button" onClick={onClose} style={{ color: 'var(--text-muted)' }}>
            <X size={16} />
          </button>
        </div>

        <div
          style={{
            padding: '20px',
            display: 'flex',
            flexDirection: 'column',
            gap: '12px',
            maxHeight: '65vh',
            overflowY: 'auto',
          }}
        >
          {error && (
            <div
              style={{
                padding: '8px 12px',
                background: 'rgba(239, 68, 68, 0.12)',
                color: 'var(--status-danger)',
                fontSize: '12px',
                borderRadius: 'var(--radius-sm)',
              }}
            >
              {error}
            </div>
          )}
          {/* Item Type (if creating) */}
          {!item && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
              <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Item Type
              </label>
              <select
                value={itemType}
                onChange={(e) => setItemType(e.target.value as ItemType)}
                style={{
                  padding: '7px',
                  borderRadius: 'var(--radius-sm)',
                  border: '1px solid var(--border-subtle)',
                  background: 'var(--bg-list)',
                }}
              >
                <option value="login">Login Credential</option>
                <option value="dev_secret">Developer Secret (.env / API / SSH)</option>
                <option value="crypto_wallet">Crypto Wallet (BIP-39 Seed)</option>
                <option value="financial">Financial (Card / Bank)</option>
                <option value="secure_note">Encrypted Note</option>
                <option value="secure_file">Encrypted File Attachment</option>
              </select>
            </div>
          )}

          {/* Title */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
            <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
              Title
            </label>
            <input
              type="text"
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g. GitHub, AWS Staging, Ledger Backup"
              style={{
                padding: '7px 10px',
                borderRadius: 'var(--radius-sm)',
                border: '1px solid var(--border-subtle)',
                background: 'var(--bg-list)',
              }}
            />
          </div>

          {/* TYPE-SPECIFIC FIELDS */}
          {itemType === 'login' && (
            <>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                  Username / Email
                </label>
                <input
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="user@example.com"
                  style={{
                    padding: '7px 10px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                  }}
                />
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                  Password
                </label>
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Password"
                  style={{
                    padding: '7px 10px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                  }}
                />
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                  Target Website URL
                </label>
                <input
                  type="text"
                  value={uri}
                  onChange={(e) => setUri(e.target.value)}
                  placeholder="https://github.com/login"
                  style={{
                    padding: '7px 10px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                  }}
                />
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                  TOTP Secret Key or otpauth:// URI
                </label>
                <input
                  type="text"
                  value={totpSecret}
                  onChange={(e) => setTotpSecret(e.target.value)}
                  placeholder="JBSWY3DPEHPK3PXP"
                  style={{
                    padding: '7px 10px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                    fontFamily: 'var(--font-mono)',
                    fontSize: '11px',
                  }}
                />
              </div>
            </>
          )}

          {itemType === 'dev_secret' && (
            <>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '8px' }}>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                  <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                    Project
                  </label>
                  <input
                    type="text"
                    value={project}
                    onChange={(e) => setProject(e.target.value)}
                    placeholder="my-backend"
                    style={{
                      padding: '7px 10px',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-subtle)',
                      background: 'var(--bg-list)',
                    }}
                  />
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                  <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                    Environment
                  </label>
                  <input
                    type="text"
                    value={environment}
                    onChange={(e) => setEnvironment(e.target.value)}
                    placeholder="prod"
                    style={{
                      padding: '7px 10px',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-subtle)',
                      background: 'var(--bg-list)',
                    }}
                  />
                </div>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                  .env Key=Value Pairs (One per line)
                </label>
                <textarea
                  rows={4}
                  value={envLines}
                  onChange={(e) => setEnvLines(e.target.value)}
                  placeholder="DB_HOST=127.0.0.1&#10;API_KEY=secret_token"
                  style={{
                    padding: '8px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                    fontFamily: 'var(--font-mono)',
                    fontSize: '11px',
                  }}
                />
              </div>
            </>
          )}

          {itemType === 'crypto_wallet' && (
            <>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '8px' }}>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                  <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                    Wallet Name
                  </label>
                  <input
                    type="text"
                    value={walletName}
                    onChange={(e) => setWalletName(e.target.value)}
                    placeholder="Trezor Cold"
                    style={{
                      padding: '7px 10px',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-subtle)',
                      background: 'var(--bg-list)',
                    }}
                  />
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                  <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                    Blockchain
                  </label>
                  <input
                    type="text"
                    value={blockchain}
                    onChange={(e) => setBlockchain(e.target.value)}
                    placeholder="Ethereum"
                    style={{
                      padding: '7px 10px',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-subtle)',
                      background: 'var(--bg-list)',
                    }}
                  />
                </div>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                  BIP-39 Seed Words (12 or 24 words)
                </label>
                <textarea
                  rows={3}
                  value={seedPhrase}
                  onChange={(e) => setSeedPhrase(e.target.value)}
                  placeholder="word1 word2 word3 ..."
                  style={{
                    padding: '8px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                    fontFamily: 'var(--font-mono)',
                    fontSize: '11px',
                  }}
                />
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                  Public Address
                </label>
                <input
                  type="text"
                  value={publicAddress}
                  onChange={(e) => setPublicAddress(e.target.value)}
                  placeholder="0x71C... or bc1q..."
                  style={{
                    padding: '7px 10px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                    fontFamily: 'var(--font-mono)',
                    fontSize: '11px',
                  }}
                />
              </div>
            </>
          )}

          {itemType === 'financial' && (
            <>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                  Cardholder Name
                </label>
                <input
                  type="text"
                  value={cardholder}
                  onChange={(e) => setCardholder(e.target.value)}
                  placeholder="Alice Smith"
                  style={{
                    padding: '7px 10px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                  }}
                />
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                  Card Number
                </label>
                <input
                  type="text"
                  value={cardNumber}
                  onChange={(e) => setCardNumber(e.target.value)}
                  placeholder="4111 2222 3333 4444"
                  style={{
                    padding: '7px 10px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                    fontFamily: 'var(--font-mono)',
                  }}
                />
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '8px' }}>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                  <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                    Month
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={12}
                    value={expiryMonth}
                    onChange={(e) => setExpiryMonth(Number(e.target.value))}
                    style={{
                      padding: '7px',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-subtle)',
                      background: 'var(--bg-list)',
                    }}
                  />
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                  <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                    Year
                  </label>
                  <input
                    type="number"
                    min={2024}
                    max={2050}
                    value={expiryYear}
                    onChange={(e) => setExpiryYear(Number(e.target.value))}
                    style={{
                      padding: '7px',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-subtle)',
                      background: 'var(--bg-list)',
                    }}
                  />
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                  <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                    CVV
                  </label>
                  <input
                    type="password"
                    maxLength={4}
                    value={cvv}
                    onChange={(e) => setCvv(e.target.value)}
                    placeholder="123"
                    style={{
                      padding: '7px',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-subtle)',
                      background: 'var(--bg-list)',
                    }}
                  />
                </div>
              </div>
            </>
          )}

          {itemType === 'secure_note' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
              <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                Markdown Note Content
              </label>
              <textarea
                rows={6}
                value={noteContent}
                onChange={(e) => setNoteContent(e.target.value)}
                placeholder="Write secret markdown notes..."
                style={{
                  padding: '8px',
                  borderRadius: 'var(--radius-sm)',
                  border: '1px solid var(--border-subtle)',
                  background: 'var(--bg-list)',
                  fontSize: '12px',
                }}
              />
            </div>
          )}

          {/* File Attachment Specific */}
          {itemType === 'secure_file' && !item && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
              <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                File Path to Attach & Encrypt
              </label>
              <div style={{ display: 'flex', gap: '8px' }}>
                <input
                  type="text"
                  required
                  placeholder="D:\Documents\confidential.pdf"
                  value={filePath}
                  onChange={(e) => setFilePath(e.target.value)}
                  style={{
                    flex: 1,
                    padding: '7px 10px',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border-subtle)',
                    background: 'var(--bg-list)',
                    fontFamily: 'var(--font-mono)',
                    fontSize: '12px',
                  }}
                />
                <button
                  type="button"
                  onClick={handleBrowseFile}
                  style={{
                    padding: '7px 12px',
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
          )}

          {/* Tags */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
            <label style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
              Tags (Comma-separated)
            </label>
            <input
              type="text"
              value={tags}
              onChange={(e) => setTags(e.target.value)}
              placeholder="work, personal, crypto"
              style={{
                padding: '7px 10px',
                borderRadius: 'var(--radius-sm)',
                border: '1px solid var(--border-subtle)',
                background: 'var(--bg-list)',
              }}
            />
          </div>
        </div>

        {/* Footer */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'flex-end',
            gap: '8px',
            padding: '12px 20px',
            borderTop: '1px solid var(--border-subtle)',
          }}
        >
          <button
            type="button"
            onClick={onClose}
            style={{
              padding: '6px 12px',
              borderRadius: 'var(--radius-sm)',
              fontSize: '12px',
              color: 'var(--text-secondary)',
            }}
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={loading}
            style={{
              padding: '6px 16px',
              background: 'var(--accent)',
              color: 'var(--accent-fg)',
              borderRadius: 'var(--radius-sm)',
              fontSize: '12px',
              fontWeight: 500,
            }}
          >
            {loading ? 'Saving...' : item ? 'Update Item' : 'Create Item'}
          </button>
        </div>
      </form>
    </dialog>
  );
};
