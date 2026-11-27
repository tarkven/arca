import React, { useEffect, useRef, useState } from 'react';
import { listen } from '@tauri-apps/api/event';
import { Lock, Search } from './Icon';
import { ipc } from '../lib/ipc';
import type { ItemSummary } from '../types';

export const QuickSearch: React.FC = () => {
  const [isUnlocked, setIsUnlocked] = useState(false);
  const [query, setQuery] = useState('');
  const [items, setItems] = useState<ItemSummary[]>([]);
  const [selectedIdx, setSelectedIdx] = useState(0);
  const [feedback, setFeedback] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  const refreshState = async (q = '') => {
    try {
      const unlocked = await ipc.checkVaultStatus();
      setIsUnlocked(unlocked);
      if (unlocked) {
        const list = await ipc.listItems('all', q);
        setItems(list.slice(0, 8));
        setSelectedIdx(0);
      } else {
        setItems([]);
      }
    } catch {
      setIsUnlocked(false);
      setItems([]);
    }
  };

  useEffect(() => {
    ipc
      .getSettings()
      .then((s) => document.documentElement.setAttribute('data-theme', s.theme))
      .catch(() => {});

    refreshState('');

    const unlistenOpen = listen('arca://quick-search-opened', () => {
      setQuery('');
      setFeedback(null);
      ipc
        .getSettings()
        .then((s) => document.documentElement.setAttribute('data-theme', s.theme))
        .catch(() => {});
      refreshState('');
      setTimeout(() => inputRef.current?.focus(), 20);
    });

    const unlistenTheme = listen<string>('arca://theme-changed', (event) => {
      document.documentElement.setAttribute('data-theme', event.payload);
    });

    const unlistenLocked = listen('arca://vault-locked', () => {
      setIsUnlocked(false);
      setItems([]);
    });

    const handleBlur = () => {
      ipc.hideQuickSearch().catch(() => {});
    };
    window.addEventListener('blur', handleBlur);

    return () => {
      unlistenOpen.then((u) => u());
      unlistenTheme.then((u) => u());
      unlistenLocked.then((u) => u());
      window.removeEventListener('blur', handleBlur);
    };
  }, []);

  useEffect(() => {
    if (isUnlocked) {
      refreshState(query);
    }
  }, [query, isUnlocked]);

  const copyPrimarySecret = async (item: ItemSummary) => {
    const fieldKey =
      item.item_type === 'login'
        ? 'password'
        : item.item_type === 'financial'
        ? 'card_number'
        : item.item_type === 'crypto_wallet'
        ? 'seed'
        : 'notes';
    try {
      await ipc.copySecretField(item.id, fieldKey);
      setFeedback(`Copied ${item.title}`);
      setTimeout(() => {
        ipc.hideQuickSearch().catch(() => {});
      }, 150);
    } catch {
      await ipc.hideQuickSearch().catch(() => {});
    }
  };

  const copyTotpOrUsername = async (item: ItemSummary) => {
    if (item.item_type === 'login') {
      try {
        await ipc.copySecretField(item.id, 'totp');
        setFeedback('Copied TOTP');
        setTimeout(() => ipc.hideQuickSearch().catch(() => {}), 150);
        return;
      } catch {
        // No TOTP; fall back to username
      }
    }
    try {
      await ipc.copySecretField(item.id, 'username');
      setTimeout(() => ipc.hideQuickSearch().catch(() => {}), 150);
    } catch {
      await ipc.hideQuickSearch().catch(() => {});
    }
  };

  const handleKeyDown = async (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      await ipc.hideQuickSearch();
      return;
    }

    if (!isUnlocked) {
      if (e.key === 'Enter') {
        e.preventDefault();
        await ipc.hideQuickSearch();
        await ipc.focusMainWindow();
      }
      return;
    }

    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setSelectedIdx((i) => Math.min(items.length - 1, i + 1));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setSelectedIdx((i) => Math.max(0, i - 1));
    } else if (e.key === 'Enter' && items[selectedIdx]) {
      e.preventDefault();
      await copyPrimarySecret(items[selectedIdx]);
    } else if ((e.key === 'Tab' || (e.ctrlKey && e.key.toLowerCase() === 't')) && items[selectedIdx]) {
      e.preventDefault();
      await copyTotpOrUsername(items[selectedIdx]);
    }
  };

  return (
    <div
      onKeyDown={handleKeyDown}
      style={{
        width: '100vw',
        height: '100vh',
        background: 'var(--bg-canvas)',
        border: '1px solid var(--border-strong)',
        display: 'flex',
        flexDirection: 'column',
        overflow: 'hidden',
      }}
    >
      {!isUnlocked ? (
        <div
          tabIndex={0}
          ref={(el) => el?.focus()}
          onClick={async () => {
            await ipc.hideQuickSearch();
            await ipc.focusMainWindow();
          }}
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '16px 20px',
            cursor: 'pointer',
            outline: 'none',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <Lock size={16} color="var(--text-muted)" />
            <span style={{ fontSize: '13px', fontWeight: 500 }}>
              Vault is locked — Press Enter to unlock ARCA
            </span>
          </div>
          <span style={{ fontSize: '11px', color: 'var(--text-muted)' }}>Esc to close</span>
        </div>
      ) : (
        <>
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '10px',
              padding: '12px 16px',
              borderBottom: '1px solid var(--border-subtle)',
            }}
          >
            <Search size={16} color="var(--text-muted)" />
            <input
              ref={inputRef}
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Quick Search ARCA (Enter = copy secret, Tab = TOTP/user, Esc = close)"
              autoFocus
              style={{
                flex: 1,
                border: 'none',
                outline: 'none',
                background: 'transparent',
                fontSize: '13px',
                color: 'var(--text-primary)',
              }}
            />
            {feedback && (
              <span style={{ fontSize: '11px', color: 'var(--status-success)', fontWeight: 500 }}>
                {feedback}
              </span>
            )}
          </div>

          <div style={{ flex: 1, overflowY: 'auto' }}>
            {items.length === 0 ? (
              <div style={{ padding: '24px', textAlign: 'center', fontSize: '12px', color: 'var(--text-muted)' }}>
                No matching items
              </div>
            ) : (
              items.map((item, idx) => (
                <div
                  key={item.id}
                  onMouseEnter={() => setSelectedIdx(idx)}
                  onClick={() => copyPrimarySecret(item)}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    padding: '10px 16px',
                    cursor: 'pointer',
                    background: idx === selectedIdx ? 'var(--bg-hover)' : 'transparent',
                    borderBottom: '1px solid var(--border-subtle)',
                  }}
                >
                  <div>
                    <div style={{ fontSize: '13px', fontWeight: 500 }}>{item.title}</div>
                    <div style={{ fontSize: '11px', color: 'var(--text-muted)' }}>{item.subtitle}</div>
                  </div>
                  <div style={{ fontSize: '10px', color: 'var(--text-muted)', textTransform: 'uppercase' }}>
                    {item.item_type.replace('_', ' ')}
                  </div>
                </div>
              ))
            )}
          </div>
        </>
      )}
    </div>
  );
};
