import React from 'react';
import {
  CreditCard,
  FileText,
  Key,
  Lock,
  Moon,
  Shield,
  Sliders,
  Star,
  StickyNote,
  Sun,
  Terminal,
  Trash2,
  Wallet,
  Settings as SettingsIcon,
} from './Icon';

interface LeftRailProps {
  vaultName: string;
  activeFilter: string;
  onSelectFilter: (filter: string) => void;
  itemCounts: Record<string, number>;
  onOpenGenerator: () => void;
  onOpenSettings: () => void;
  onLockNow: () => void;
  theme: 'system' | 'light' | 'dark';
  onToggleTheme: () => void;
  auditIssueCount?: number;
}

export const LeftRail: React.FC<LeftRailProps> = ({
  vaultName,
  activeFilter,
  onSelectFilter,
  itemCounts,
  onOpenGenerator,
  onOpenSettings,
  onLockNow,
  theme,
  onToggleTheme,
  auditIssueCount = 0,
}) => {
  const categories = [
    { id: 'all', label: 'All Items', icon: Shield },
    { id: 'favorites', label: 'Favorites', icon: Star },
    { id: 'login', label: 'Logins', icon: Key },
    { id: 'dev_secret', label: 'Dev Secrets', icon: Terminal },
    { id: 'crypto_wallet', label: 'Crypto Wallets', icon: Wallet },
    { id: 'secure_file', label: 'Secure Files', icon: FileText },
    { id: 'financial', label: 'Financial', icon: CreditCard },
    { id: 'secure_note', label: 'Notes', icon: StickyNote },
    { id: 'trash', label: 'Trash', icon: Trash2 },
  ];

  return (
    <div
      style={{
        width: '220px',
        minWidth: '220px',
        height: '100%',
        background: 'var(--bg-sidebar)',
        borderRight: '1px solid var(--border-subtle)',
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'space-between',
        padding: '16px 12px',
        overflowY: 'auto',
      }}
    >
      {/* Top Section: Vault Header & Categories */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
        {/* Vault Status Header */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
            padding: '4px 6px',
          }}
        >
          <div
            style={{
              width: '8px',
              height: '8px',
              borderRadius: '50%',
              background: 'var(--status-success)',
            }}
          />
          <span
            style={{
              fontSize: '13px',
              fontWeight: 600,
              color: 'var(--text-primary)',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              whiteSpace: 'nowrap',
            }}
            title={vaultName}
          >
            {vaultName}
          </span>
        </div>

        {/* Categories List */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '2px' }}>
          <div
            style={{
              fontSize: '11px',
              color: 'var(--text-muted)',
              textTransform: 'uppercase',
              letterSpacing: '0.04em',
              padding: '4px 8px',
              marginBottom: '2px',
            }}
          >
            Vault
          </div>

          {categories.map((cat) => {
            const IconComponent = cat.icon;
            const isActive = activeFilter === cat.id;
            const count = itemCounts[cat.id] ?? 0;

            return (
              <button
                key={cat.id}
                type="button"
                onClick={() => onSelectFilter(cat.id)}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  padding: '7px 8px',
                  borderRadius: 'var(--radius-sm)',
                  background: isActive ? 'var(--bg-active)' : 'transparent',
                  color: isActive ? 'var(--text-primary)' : 'var(--text-secondary)',
                  fontWeight: isActive ? 500 : 400,
                  fontSize: '12px',
                  transition: 'background var(--transition-fast)',
                  textAlign: 'left',
                }}
                onMouseEnter={(e) => {
                  if (!isActive) e.currentTarget.style.background = 'var(--bg-hover)';
                }}
                onMouseLeave={(e) => {
                  if (!isActive) e.currentTarget.style.background = 'transparent';
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <IconComponent size={14} strokeWidth={1.5} />
                  <span>{cat.label}</span>
                </div>
                {count > 0 && (
                  <span
                    style={{
                      fontSize: '11px',
                      color: 'var(--text-muted)',
                      fontFamily: 'var(--font-mono)',
                    }}
                  >
                    {count}
                  </span>
                )}
              </button>
            );
          })}

          <div
            style={{
              fontSize: '11px',
              color: 'var(--text-muted)',
              textTransform: 'uppercase',
              letterSpacing: '0.04em',
              padding: '10px 8px 2px 8px',
            }}
          >
            Health
          </div>
          <button
            type="button"
            onClick={() => onSelectFilter('audit')}
            style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              padding: '7px 8px',
              borderRadius: 'var(--radius-sm)',
              background: activeFilter === 'audit' ? 'var(--bg-active)' : 'transparent',
              color: activeFilter === 'audit' ? 'var(--text-primary)' : 'var(--text-secondary)',
              fontWeight: activeFilter === 'audit' ? 500 : 400,
              fontSize: '12px',
              textAlign: 'left',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Shield size={14} strokeWidth={1.5} />
              <span>Security Audit</span>
            </div>
            {auditIssueCount > 0 && (
              <span
                className="font-mono"
                style={{
                  fontSize: '10px',
                  padding: '1px 6px',
                  borderRadius: 'var(--radius-sm)',
                  border: '1px solid var(--border-strong)',
                  color: 'var(--text-primary)',
                }}
              >
                {auditIssueCount}
              </span>
            )}
          </button>
        </div>
      </div>

      {/* Bottom Pinned Controls */}
      <div
        style={{
          display: 'flex',
          flexDirection: 'column',
          gap: '2px',
          borderTop: '1px solid var(--border-subtle)',
          paddingTop: '12px',
        }}
      >
        <button
          type="button"
          onClick={onOpenGenerator}
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
            padding: '7px 8px',
            borderRadius: 'var(--radius-sm)',
            color: 'var(--text-secondary)',
            fontSize: '12px',
          }}
          onMouseEnter={(e) => (e.currentTarget.style.background = 'var(--bg-hover)')}
          onMouseLeave={(e) => (e.currentTarget.style.background = 'transparent')}
        >
          <Sliders size={14} strokeWidth={1.5} />
          <span>Generator</span>
        </button>

        <button
          type="button"
          onClick={onOpenSettings}
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '8px',
            padding: '7px 8px',
            borderRadius: 'var(--radius-sm)',
            color: 'var(--text-secondary)',
            fontSize: '12px',
          }}
          onMouseEnter={(e) => (e.currentTarget.style.background = 'var(--bg-hover)')}
          onMouseLeave={(e) => (e.currentTarget.style.background = 'transparent')}
        >
          <SettingsIcon size={14} strokeWidth={1.5} />
          <span>Settings & Keys</span>
        </button>

        <button
          type="button"
          onClick={onToggleTheme}
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '7px 8px',
            borderRadius: 'var(--radius-sm)',
            color: 'var(--text-secondary)',
            fontSize: '12px',
          }}
          onMouseEnter={(e) => (e.currentTarget.style.background = 'var(--bg-hover)')}
          onMouseLeave={(e) => (e.currentTarget.style.background = 'transparent')}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            {theme === 'dark' ? <Moon size={14} strokeWidth={1.5} /> : <Sun size={14} strokeWidth={1.5} />}
            <span>Theme</span>
          </div>
          <span style={{ fontSize: '11px', color: 'var(--text-muted)', textTransform: 'capitalize' }}>
            {theme}
          </span>
        </button>

        <button
          type="button"
          onClick={onLockNow}
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '7px 8px',
            borderRadius: 'var(--radius-sm)',
            color: 'var(--status-danger)',
            fontSize: '12px',
            marginTop: '4px',
          }}
          onMouseEnter={(e) => (e.currentTarget.style.background = 'var(--bg-hover)')}
          onMouseLeave={(e) => (e.currentTarget.style.background = 'transparent')}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Lock size={14} strokeWidth={1.5} />
            <span>Lock Now</span>
          </div>
          <span style={{ fontSize: '10px', color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
            Ctrl+L
          </span>
        </button>
      </div>
    </div>
  );
};
