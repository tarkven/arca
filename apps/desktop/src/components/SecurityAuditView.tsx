import React, { useState } from 'react';
import { RefreshCw, Shield } from './Icon';
import type { AuditCategory, AuditReport } from '../types';

interface SecurityAuditViewProps {
  report: AuditReport | null;
  loading: boolean;
  onRefresh: () => void;
  onSelectItem: (itemId: string) => void;
}

export const SecurityAuditView: React.FC<SecurityAuditViewProps> = ({
  report,
  loading,
  onRefresh,
  onSelectItem,
}) => {
  const [categoryFilter, setCategoryFilter] = useState<'all' | AuditCategory>('all');

  const findings = report
    ? categoryFilter === 'all'
      ? report.findings
      : report.findings.filter((f) => f.category === categoryFilter)
    : [];

  const counters: { id: 'all' | AuditCategory; label: string; count: number }[] = report
    ? [
        { id: 'reused_password', label: 'Reused', count: report.summary.reused_count },
        { id: 'weak_password', label: 'Weak', count: report.summary.weak_count },
        { id: 'missing_totp', label: 'Missing 2FA', count: report.summary.missing_totp_count },
        { id: 'aged_password', label: 'Aged (>365d)', count: report.summary.aged_count },
        { id: 'expiring_card', label: 'Expiring Cards', count: report.summary.expiring_card_count },
      ]
    : [];

  return (
    <div
      style={{
        flex: 1,
        height: '100%',
        display: 'flex',
        flexDirection: 'column',
        background: 'var(--bg-canvas)',
        overflow: 'hidden',
      }}
    >
      {/* Header */}
      <div
        style={{
          padding: '20px 24px',
          borderBottom: '1px solid var(--border-subtle)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <Shield size={18} strokeWidth={1.5} />
          <div>
            <h2 style={{ fontSize: '15px', fontWeight: 600, margin: 0 }}>
              Offline Security Health Audit
            </h2>
            <p style={{ fontSize: '11px', color: 'var(--text-muted)', margin: '2px 0 0 0' }}>
              100% local RAM-only analysis across {report?.summary.total_items_audited ?? 0} active items. Zero network calls.
            </p>
          </div>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '6px',
            padding: '7px 12px',
            borderRadius: 'var(--radius-sm)',
            border: '1px solid var(--border-subtle)',
            background: 'var(--bg-list)',
            fontSize: '12px',
            cursor: loading ? 'wait' : 'pointer',
          }}
        >
          <RefreshCw size={13} />
          <span>{loading ? 'Auditing...' : 'Re-run Audit'}</span>
        </button>
      </div>

      {/* Monochrome Summary Counters */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(5, 1fr)',
          gap: '8px',
          padding: '16px 24px',
          borderBottom: '1px solid var(--border-subtle)',
          background: 'var(--bg-list)',
        }}
      >
        {counters.map((c) => {
          const active = categoryFilter === c.id;
          return (
            <button
              key={c.id}
              type="button"
              onClick={() => setCategoryFilter(active ? 'all' : c.id)}
              style={{
                padding: '10px 12px',
                borderRadius: 'var(--radius-sm)',
                border: active ? '1px solid var(--border-strong)' : '1px solid var(--border-subtle)',
                background: active ? 'var(--bg-active)' : 'var(--bg-canvas)',
                textAlign: 'left',
                cursor: 'pointer',
              }}
            >
              <div className="font-mono" style={{ fontSize: '18px', fontWeight: 600, color: 'var(--text-primary)' }}>
                {c.count}
              </div>
              <div style={{ fontSize: '11px', color: 'var(--text-secondary)', marginTop: '2px' }}>
                {c.label}
              </div>
            </button>
          );
        })}
      </div>

      {/* Actionable Findings List */}
      <div style={{ flex: 1, overflowY: 'auto', padding: '16px 24px' }}>
        {!report || findings.length === 0 ? (
          <div
            style={{
              padding: '32px',
              textAlign: 'center',
              border: '1px solid var(--border-subtle)',
              borderRadius: 'var(--radius-sm)',
              color: 'var(--text-muted)',
              fontSize: '12px',
            }}
          >
            {categoryFilter === 'all'
              ? 'No security issues detected across active vault items.'
              : 'No findings in this category.'}
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
            {findings.map((f, idx) => (
              <button
                key={`${f.item_id}-${f.category}-${idx}`}
                type="button"
                onClick={() => onSelectItem(f.item_id)}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  padding: '12px 14px',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: 'var(--radius-sm)',
                  background: 'var(--bg-canvas)',
                  textAlign: 'left',
                  cursor: 'pointer',
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: '12px', minWidth: 0 }}>
                  <span
                    className="font-mono"
                    style={{
                      fontSize: '10px',
                      fontWeight: 600,
                      padding: '2px 6px',
                      borderRadius: 'var(--radius-sm)',
                      border: '1px solid var(--border-strong)',
                      textTransform: 'uppercase',
                      color:
                        f.severity === 'high'
                          ? 'var(--status-danger)'
                          : f.severity === 'medium'
                          ? 'var(--status-warning)'
                          : 'var(--text-secondary)',
                    }}
                  >
                    {f.severity}
                  </span>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ fontSize: '13px', fontWeight: 500, color: 'var(--text-primary)' }}>
                      {f.item_title}
                    </div>
                    <div style={{ fontSize: '11px', color: 'var(--text-secondary)' }}>
                      {f.reason}
                    </div>
                  </div>
                </div>
                <span style={{ fontSize: '11px', color: 'var(--text-muted)', whiteSpace: 'nowrap', marginLeft: '12px' }}>
                  Inspect →
                </span>
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
