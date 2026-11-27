import React, { useEffect, useRef } from 'react';
import { Globe, X, Check } from './Icon';

interface PairingModalProps {
  isOpen: boolean;
  clientId: string;
  clientName: string;
  sasCode: string;
  onApprove: (clientId: string) => Promise<void>;
  onReject: (clientId: string) => Promise<void>;
}

export const PairingModal: React.FC<PairingModalProps> = ({
  isOpen,
  clientId,
  clientName,
  sasCode,
  onApprove,
  onReject,
}) => {
  const dialogRef = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (isOpen) {
      if (!dialog.open) dialog.showModal();
    } else {
      if (dialog.open) dialog.close();
    }
  }, [isOpen]);

  // Format SAS code with a space in the middle for easier visual scanning (e.g., "123 456")
  const formattedCode =
    sasCode.length === 6 ? `${sasCode.slice(0, 3)} ${sasCode.slice(3)}` : sasCode;

  return (
    <dialog
      ref={dialogRef}
      onCancel={(e) => {
        e.preventDefault();
        onReject(clientId);
      }}
      style={{
        padding: 0,
        borderRadius: 8,
        border: '1px solid var(--border-strong)',
        background: 'var(--bg-canvas)',
        color: 'var(--text-primary)',
        width: 440,
        maxWidth: '90vw',
        boxShadow: '0 8px 30px rgba(0, 0, 0, 0.12)',
      }}
    >
      <div style={{ padding: 24 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 16 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <div
              style={{
                width: 32,
                height: 32,
                borderRadius: 6,
                background: 'var(--bg-hover)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
              }}
            >
              <Globe size={18} strokeWidth={1.5} />
            </div>
            <div>
              <div style={{ fontSize: 15, fontWeight: 600 }}>Browser Pairing Request</div>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>Zero-HTTP Authenticated IPC</div>
            </div>
          </div>
          <button
            onClick={() => onReject(clientId)}
            style={{
              background: 'none',
              border: 'none',
              cursor: 'pointer',
              color: 'var(--text-secondary)',
              padding: 4,
            }}
          >
            <X size={16} />
          </button>
        </div>

        <p style={{ fontSize: 13, color: 'var(--text-secondary)', margin: '0 0 16px 0', lineHeight: 1.5 }}>
          A local browser extension is requesting permission to communicate with your ARCA vault:
        </p>

        <div
          style={{
            background: 'var(--bg-sidebar)',
            border: '1px solid var(--border-subtle)',
            borderRadius: 6,
            padding: '12px 16px',
            marginBottom: 20,
          }}
        >
          <div style={{ fontSize: 11, textTransform: 'uppercase', color: 'var(--text-muted)', letterSpacing: '0.05em', marginBottom: 4 }}>
            Connecting Client
          </div>
          <div style={{ fontSize: 14, fontWeight: 500, fontFamily: 'var(--font-mono)' }}>
            {clientName || 'Browser Extension'}
          </div>
        </div>

        <div style={{ textAlign: 'center', marginBottom: 20 }}>
          <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginBottom: 8 }}>
            Verification Code (Short Authentication String)
          </div>
          <div
            style={{
              fontSize: 32,
              fontWeight: 700,
              fontFamily: 'var(--font-mono)',
              letterSpacing: '0.15em',
              padding: '10px 16px',
              borderRadius: 6,
              background: 'var(--bg-hover)',
              display: 'inline-block',
              border: '1px solid var(--border-subtle)',
              color: 'var(--text-primary)',
            }}
          >
            {formattedCode}
          </div>
          <p style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 8, margin: 0 }}>
            Confirm this 6-digit code matches the code displayed in the extension popup.
          </p>
        </div>

        <div style={{ display: 'flex', gap: 10, justifyContent: 'flex-end', marginTop: 24 }}>
          <button
            onClick={() => onReject(clientId)}
            style={{
              padding: '8px 16px',
              borderRadius: 6,
              border: '1px solid var(--border-subtle)',
              background: 'transparent',
              color: 'var(--text-primary)',
              cursor: 'pointer',
              fontSize: 13,
              fontWeight: 500,
            }}
          >
            Reject
          </button>
          <button
            onClick={() => onApprove(clientId)}
            style={{
              padding: '8px 18px',
              borderRadius: 6,
              border: 'none',
              background: 'var(--text-primary)',
              color: 'var(--bg-canvas)',
              cursor: 'pointer',
              fontSize: 13,
              fontWeight: 500,
              display: 'flex',
              alignItems: 'center',
              gap: 6,
            }}
          >
            <Check size={14} />
            Approve & Pair
          </button>
        </div>
      </div>
    </dialog>
  );
};
