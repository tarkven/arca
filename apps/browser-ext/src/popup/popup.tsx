import React, { useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import {
  AlertTriangle,
  Check,
  Clock,
  Copy,
  Key,
  Lock,
  RefreshCw,
  Search,
  Shield,
  Sliders,
  User,
} from 'lucide-react';
import type { ExtensionStatus, LoginCredential, TotpResult } from '../types';

export const Popup: React.FC = () => {
  const [status, setStatus] = useState<ExtensionStatus>('locked');
  const [currentDomain, setCurrentDomain] = useState<string>('');
  const [logins, setLogins] = useState<LoginCredential[]>([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(true);

  // Pairing state
  const [pairingError, setPairingError] = useState<string | null>(null);
  const [isPairingWaiting, setIsPairingWaiting] = useState(false);

  // Active view: 'logins' | 'generator'
  const [activeTab, setActiveTab] = useState<'logins' | 'generator'>('logins');

  // TOTP cache per item: itemId -> TotpResult
  const [totpCache, setTotpCache] = useState<Record<string, TotpResult>>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Password Generator state
  const [genLength, setGenLength] = useState(24);
  const [genSymbols, setGenSymbols] = useState(true);
  const [genDigits, setGenDigits] = useState(true);
  const [generatedPassword, setGeneratedPassword] = useState('');
  const [copiedGen, setCopiedGen] = useState(false);

  // Generate password locally in generator tab
  const generateLocalPassword = (length: number, symbols: boolean, digits: boolean) => {
    let charset = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
    if (digits) charset += '0123456789';
    if (symbols) charset += '!@#$%^&*()_+-=[]{}|;:,.<>?';

    const array = new Uint32Array(length);
    crypto.getRandomValues(array);
    let result = '';
    for (let i = 0; i < length; i++) {
      result += charset[array[i] % charset.length];
    }
    setGeneratedPassword(result);
  };

  useEffect(() => {
    generateLocalPassword(genLength, genSymbols, genDigits);
  }, [genLength, genSymbols, genDigits]);

  // Load active tab info and vault status
  useEffect(() => {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const tab = tabs[0];
      if (tab?.url) {
        try {
          const u = new URL(tab.url);
          setCurrentDomain(u.hostname);
        } catch {
          setCurrentDomain('');
        }
      }
    });

    chrome.runtime.sendMessage({ action: 'check_status' }, (res) => {
      setLoading(false);
      if (res?.status) {
        setStatus(res.status);
        if (res.status === 'unlocked') {
          fetchLogins();
        }
      }
    });
  }, []);

  const fetchLogins = () => {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const tab = tabs[0];
      if (tab?.url) {
        chrome.runtime.sendMessage({ action: 'query_logins', url: tab.url }, (res) => {
          if (res?.logins) {
            setLogins(res.logins);
          }
        });
      }
    });
  };

  const handleSearchChange = (q: string) => {
    setSearchQuery(q);
    if (!q.trim()) {
      fetchLogins();
      return;
    }
    chrome.runtime.sendMessage({ action: 'search_logins', query: q.trim() }, (res) => {
      if (res?.logins) {
        setLogins(res.logins);
      }
    });
  };

  const handleFocusDesktop = () => {
    chrome.runtime.sendMessage({ action: 'focus_desktop' });
  };

  const handleStartPairing = () => {
    setIsPairingWaiting(true);
    setPairingError(null);
    chrome.runtime.sendMessage({ action: 'pair' }, (res) => {
      setIsPairingWaiting(false);
      if (res?.success) {
        setStatus('unlocked');
        fetchLogins();
      } else {
        setPairingError(res?.error || 'Pairing failed');
      }
    });
  };

  const handleAutofill = (cred: LoginCredential) => {
    chrome.runtime.sendMessage({ action: 'autofill', credential: cred }, () => {
      window.close();
    });
  };

  const handleCopyPassword = (cred: LoginCredential) => {
    navigator.clipboard.writeText(cred.password);
    setCopiedId(cred.id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const handleCopyUsername = (cred: LoginCredential) => {
    navigator.clipboard.writeText(cred.username);
    setCopiedId(`user-${cred.id}`);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const handleGetTotp = (itemId: string) => {
    chrome.runtime.sendMessage({ action: 'get_totp', itemId }, (res) => {
      if (res?.totp) {
        setTotpCache((prev) => ({ ...prev, [itemId]: res.totp }));
      }
    });
  };

  return (
    <div style={{ padding: '16px', display: 'flex', flexDirection: 'column', height: '100%' }}>
      {/* Header */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          paddingBottom: '12px',
          borderBottom: '1px solid var(--border-subtle)',
          marginBottom: '14px',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <div
            style={{
              width: '24px',
              height: '24px',
              borderRadius: 'var(--radius-sm)',
              background: 'var(--text-primary)',
              color: 'var(--bg-canvas)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontWeight: 700,
              fontSize: '11px',
              letterSpacing: '0.05em',
            }}
          >
            A
          </div>
          <span style={{ fontWeight: 600, fontSize: '14px', letterSpacing: '0.02em' }}>ARCA</span>
          {currentDomain && (
            <span
              style={{
                fontSize: '11px',
                padding: '2px 8px',
                borderRadius: '12px',
                background: 'var(--bg-hover)',
                color: 'var(--text-secondary)',
                fontFamily: 'var(--font-mono)',
                maxWidth: '140px',
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                whiteSpace: 'nowrap',
              }}
            >
              {currentDomain}
            </span>
          )}
        </div>

        {status === 'unlocked' && (
          <button
            type="button"
            onClick={() => setActiveTab(activeTab === 'logins' ? 'generator' : 'logins')}
            style={{
              padding: '4px 8px',
              borderRadius: 'var(--radius-sm)',
              border: '1px solid var(--border-subtle)',
              background: activeTab === 'generator' ? 'var(--bg-hover)' : 'transparent',
              display: 'flex',
              alignItems: 'center',
              gap: '4px',
              fontSize: '11px',
            }}
          >
            {activeTab === 'logins' ? <Sliders size={13} /> : <Key size={13} />}
            <span>{activeTab === 'logins' ? 'Generator' : 'Logins'}</span>
          </button>
        )}
      </div>

      {/* Main Content Area */}
      {loading ? (
        <div style={{ flex: 1, display: 'flex', alignItems: 'center', justifyContent: 'center', color: 'var(--text-muted)' }}>
          <RefreshCw size={20} className="spin" />
        </div>
      ) : status === 'desktop_offline' ? (
        <div style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', textAlign: 'center', gap: '12px', padding: '20px 0' }}>
          <div style={{ width: 44, height: 44, borderRadius: '50%', background: 'var(--bg-hover)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
            <Lock size={20} style={{ color: 'var(--text-secondary)' }} />
          </div>
          <div>
            <div style={{ fontSize: '14px', fontWeight: 600, marginBottom: '4px' }}>Desktop App Offline</div>
            <div style={{ fontSize: '12px', color: 'var(--text-secondary)', lineHeight: 1.4 }}>
              Open the ARCA desktop application to access your portable credentials.
            </div>
          </div>
        </div>
      ) : status === 'unpaired' ? (
        <div style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', textAlign: 'center', gap: '14px', padding: '20px 0' }}>
          <div style={{ width: 44, height: 44, borderRadius: '50%', background: 'var(--bg-hover)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
            <Shield size={20} style={{ color: 'var(--text-secondary)' }} />
          </div>
          <div>
            <div style={{ fontSize: '14px', fontWeight: 600, marginBottom: '4px' }}>Pair with ARCA Desktop</div>
            <div style={{ fontSize: '12px', color: 'var(--text-secondary)', lineHeight: 1.4 }}>
              Zero-HTTP cryptographic pairing with your local vault via authenticated IPC.
            </div>
          </div>

          {isPairingWaiting ? (
            <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '8px' }}>
              <div style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                Waiting for confirmation in ARCA desktop...
              </div>
              <RefreshCw size={16} className="spin" style={{ color: 'var(--text-secondary)' }} />
            </div>
          ) : (
            <button
              type="button"
              onClick={handleStartPairing}
              style={{
                padding: '8px 18px',
                borderRadius: 'var(--radius-sm)',
                background: 'var(--text-primary)',
                color: 'var(--bg-canvas)',
                fontSize: '12px',
                fontWeight: 600,
                cursor: 'pointer',
              }}
            >
              Request Pairing
            </button>
          )}

          {pairingError && (
            <div style={{ fontSize: '11px', color: '#dc2626', marginTop: '4px' }}>
              {pairingError}
            </div>
          )}
        </div>
      ) : status === 'locked' ? (
        <div style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', textAlign: 'center', gap: '12px', padding: '20px 0' }}>
          <div style={{ width: 44, height: 44, borderRadius: '50%', background: 'var(--bg-hover)', display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
            <Lock size={20} style={{ color: 'var(--text-secondary)' }} />
          </div>
          <div>
            <div style={{ fontSize: '14px', fontWeight: 600, marginBottom: '4px' }}>Vault is Locked</div>
            <div style={{ fontSize: '12px', color: 'var(--text-secondary)', lineHeight: 1.4 }}>
              Unlock your vault inside the ARCA desktop application to autofill on this page.
            </div>
          </div>
          <button
            type="button"
            onClick={handleFocusDesktop}
            style={{
              padding: '8px 16px',
              borderRadius: 'var(--radius-sm)',
              background: 'var(--text-primary)',
              color: 'var(--bg-canvas)',
              fontSize: '12px',
              fontWeight: 600,
              cursor: 'pointer',
            }}
          >
            Open / Unlock ARCA Desktop
          </button>
        </div>
      ) : activeTab === 'generator' ? (
        /* Generator View */
        <div style={{ display: 'flex', flexDirection: 'column', gap: '14px' }}>
          <div
            style={{
              padding: '12px',
              borderRadius: 'var(--radius-sm)',
              background: 'var(--bg-list)',
              border: '1px solid var(--border-subtle)',
              fontFamily: 'var(--font-mono)',
              fontSize: '14px',
              wordBreak: 'break-all',
              textAlign: 'center',
            }}
          >
            {generatedPassword}
          </div>

          <div style={{ display: 'flex', gap: '8px' }}>
            <button
              type="button"
              onClick={() => {
                navigator.clipboard.writeText(generatedPassword);
                setCopiedGen(true);
                setTimeout(() => setCopiedGen(false), 2000);
              }}
              style={{
                flex: 1,
                padding: '8px',
                borderRadius: 'var(--radius-sm)',
                background: 'var(--text-primary)',
                color: 'var(--bg-canvas)',
                fontSize: '12px',
                fontWeight: 600,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: '6px',
              }}
            >
              {copiedGen ? <Check size={14} /> : <Copy size={14} />}
              <span>{copiedGen ? 'Copied' : 'Copy Password'}</span>
            </button>
            <button
              type="button"
              onClick={() => generateLocalPassword(genLength, genSymbols, genDigits)}
              style={{
                padding: '8px 12px',
                borderRadius: 'var(--radius-sm)',
                border: '1px solid var(--border-subtle)',
                background: 'var(--bg-hover)',
              }}
            >
              <RefreshCw size={14} />
            </button>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', paddingTop: '8px', borderTop: '1px solid var(--border-subtle)' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px' }}>
              <span style={{ color: 'var(--text-secondary)' }}>Length</span>
              <span style={{ fontFamily: 'var(--font-mono)' }}>{genLength}</span>
            </div>
            <input
              type="range"
              min={12}
              max={64}
              value={genLength}
              onChange={(e) => setGenLength(parseInt(e.target.value, 10))}
              style={{ accentColor: 'var(--text-primary)' }}
            />

            <label style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '12px', cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={genSymbols}
                onChange={(e) => setGenSymbols(e.target.checked)}
              />
              <span>Include Symbols (!@#$)</span>
            </label>
            <label style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '12px', cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={genDigits}
                onChange={(e) => setGenDigits(e.target.checked)}
              />
              <span>Include Numbers (0-9)</span>
            </label>
          </div>
        </div>
      ) : (
        /* Matching & Searchable Logins List */
        <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '6px',
              padding: '6px 10px',
              borderRadius: 'var(--radius-sm)',
              border: '1px solid var(--border-subtle)',
              background: 'var(--bg-list)',
            }}
          >
            <Search size={13} style={{ color: 'var(--text-muted)' }} />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => handleSearchChange(e.target.value)}
              placeholder="Search all vault logins..."
              style={{
                flex: 1,
                border: 'none',
                background: 'transparent',
                fontSize: '12px',
                outline: 'none',
                color: 'var(--text-primary)',
              }}
            />
          </div>

          {logins.length === 0 ? (
            <div
              style={{
                padding: '24px 16px',
                textAlign: 'center',
                color: 'var(--text-muted)',
                fontSize: '12px',
                lineHeight: 1.5,
              }}
            >
              {searchQuery.trim()
                ? 'No logins match your search.'
                : 'No matching credentials stored in ARCA for this domain.'}
            </div>
          ) : (
            logins.map((cred) => (
              <div
                key={cred.id}
                style={{
                  padding: '12px',
                  borderRadius: 'var(--radius-sm)',
                  background: 'var(--bg-list)',
                  border: '1px solid var(--border-subtle)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: '8px',
                }}
              >
                {cred.insecure_http_warning && (
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: '6px',
                      padding: '4px 8px',
                      borderRadius: '4px',
                      background: '#fef3c7',
                      color: '#92400e',
                      fontSize: '11px',
                    }}
                  >
                    <AlertTriangle size={12} />
                    <span>Insecure HTTP (expected HTTPS)</span>
                  </div>
                )}

                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                  <div>
                    <div style={{ fontWeight: 600, fontSize: '13px' }}>{cred.title}</div>
                    <div
                      style={{
                        fontSize: '12px',
                        color: 'var(--text-secondary)',
                        fontFamily: 'var(--font-mono)',
                      }}
                    >
                      {cred.username}
                    </div>
                  </div>

                  <div style={{ display: 'flex', gap: '6px' }}>
                    <button
                      type="button"
                      onClick={() => handleCopyUsername(cred)}
                      title="Copy Username"
                      style={{
                        padding: '6px',
                        borderRadius: 'var(--radius-sm)',
                        border: '1px solid var(--border-subtle)',
                        background: 'transparent',
                        color: 'var(--text-secondary)',
                      }}
                    >
                      {copiedId === `user-${cred.id}` ? <Check size={13} /> : <User size={13} />}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleCopyPassword(cred)}
                      title="Copy Password"
                      style={{
                        padding: '6px',
                        borderRadius: 'var(--radius-sm)',
                        border: '1px solid var(--border-subtle)',
                        background: 'transparent',
                        color: 'var(--text-secondary)',
                      }}
                    >
                      {copiedId === cred.id ? <Check size={13} /> : <Copy size={13} />}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleAutofill(cred)}
                      style={{
                        padding: '6px 12px',
                        borderRadius: 'var(--radius-sm)',
                        background: 'var(--text-primary)',
                        color: 'var(--bg-canvas)',
                        fontSize: '12px',
                        fontWeight: 600,
                      }}
                    >
                      Fill
                    </button>
                  </div>
                </div>

                {/* TOTP Section */}
                {cred.has_totp && (
                  <div
                    style={{
                      borderTop: '1px solid var(--border-subtle)',
                      paddingTop: '8px',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                    }}
                  >
                    {totpCache[cred.id] ? (
                      <div style={{ display: 'flex', alignItems: 'center', gap: '8px', width: '100%', justifyContent: 'space-between' }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                          <span
                            style={{
                              fontFamily: 'var(--font-mono)',
                              fontWeight: 700,
                              fontSize: '14px',
                              letterSpacing: '0.1em',
                            }}
                          >
                            {totpCache[cred.id].code}
                          </span>
                          <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>
                            ({totpCache[cred.id].remaining_seconds}s)
                          </span>
                        </div>
                        <button
                          type="button"
                          onClick={() => {
                            navigator.clipboard.writeText(totpCache[cred.id].code);
                            setCopiedId(`totp-${cred.id}`);
                            setTimeout(() => setCopiedId(null), 2000);
                          }}
                          style={{
                            fontSize: '11px',
                            color: 'var(--text-secondary)',
                            display: 'flex',
                            alignItems: 'center',
                            gap: '4px',
                          }}
                        >
                          {copiedId === `totp-${cred.id}` ? <Check size={12} /> : <Copy size={12} />}
                          <span>{copiedId === `totp-${cred.id}` ? 'Copied' : 'Copy'}</span>
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={() => handleGetTotp(cred.id)}
                        style={{
                          fontSize: '11px',
                          color: 'var(--text-secondary)',
                          display: 'flex',
                          alignItems: 'center',
                          gap: '4px',
                        }}
                      >
                        <Clock size={12} />
                        <span>Get 2FA Code</span>
                      </button>
                    )}
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
};

const root = createRoot(document.getElementById('root')!);
root.render(<Popup />);
