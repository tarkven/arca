import React, { useEffect, useState } from 'react';
import { save } from '@tauri-apps/plugin-dialog';
import { Check, Copy, FileDown, Shield } from './Icon';
import { ipc } from '../lib/ipc';
import { humanizeError } from '../lib/errors';
import type { RecoverySheetData } from '../types';

interface RecoverySheetPreviewProps {
  threshold?: number;
  total?: number;
}

export const RecoverySheetPreview: React.FC<RecoverySheetPreviewProps> = ({
  threshold = 3,
  total = 5,
}) => {
  const [sheet, setSheet] = useState<RecoverySheetData | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const printIframeRef = React.useRef<HTMLIFrameElement | null>(null);

  const cleanupPrintIframe = () => {
    if (printIframeRef.current) {
      printIframeRef.current.srcdoc = '';
      printIframeRef.current.remove();
      printIframeRef.current = null;
    }
  };

  // Scrub recovery shard state and any hidden print iframe from React memory on unmount
  useEffect(() => {
    return () => {
      cleanupPrintIframe();
      setSheet(null);
    };
  }, []);

  const handleGenerate = async () => {
    setError(null);
    setStatusMsg(null);
    setLoading(true);
    try {
      const data = await ipc.generateRecoverySheetData(threshold, total);
      setSheet(data);
    } catch (err: unknown) {
      setError(humanizeError(err));
    } finally {
      setLoading(false);
    }
  };

  const handleExportHtml = async () => {
    if (!sheet) return;
    setError(null);
    setStatusMsg(null);
    try {
      const dest = await save({
        filters: [{ name: 'HTML Recovery Kit', extensions: ['html'] }],
        defaultPath: 'arca-recovery-kit.html',
      });
      if (!dest || typeof dest !== 'string') return;
      await ipc.exportRecoverySheetHtml(
        dest,
        sheet.threshold,
        sheet.total,
        sheet.shards.map((s) => s.shard_string),
      );
      setStatusMsg(
        `Saved to ${dest}. Print on a trusted local printer and securely delete the HTML file afterward.`,
      );
    } catch (err: unknown) {
      setError(humanizeError(err));
    }
  };

  const handleDirectPrint = async () => {
    if (!sheet) return;
    setError(null);
    setStatusMsg(null);
    cleanupPrintIframe();
    try {
      const html = await ipc.renderRecoverySheetHtml(
        sheet.threshold,
        sheet.total,
        sheet.shards.map((s) => s.shard_string),
      );
      const iframe = document.createElement('iframe');
      iframe.setAttribute('sandbox', 'allow-same-origin allow-modals');
      iframe.style.position = 'fixed';
      iframe.style.right = '0';
      iframe.style.bottom = '0';
      iframe.style.width = '0';
      iframe.style.height = '0';
      iframe.style.border = '0';
      iframe.style.visibility = 'hidden';
      printIframeRef.current = iframe;

      iframe.onload = () => {
        const win = iframe.contentWindow;
        if (!win) {
          cleanupPrintIframe();
          setError('Unable to initialize print frame.');
          return;
        }
        const onAfterPrint = () => {
          win.removeEventListener('afterprint', onAfterPrint);
          cleanupPrintIframe();
        };
        win.addEventListener('afterprint', onAfterPrint);
        win.focus();
        win.print();
      };

      iframe.srcdoc = html;
      document.body.appendChild(iframe);
    } catch (err: unknown) {
      cleanupPrintIframe();
      setError(humanizeError(err));
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
      {error && (
        <div
          style={{
            padding: '8px',
            background: 'rgba(220,38,38,0.1)',
            color: 'var(--status-danger)',
            fontSize: '11px',
            borderRadius: 'var(--radius-sm)',
          }}
        >
          {error}
        </div>
      )}

      {!sheet ? (
        <button
          type="button"
          disabled={loading}
          onClick={handleGenerate}
          style={{
            padding: '8px 12px',
            background: 'var(--accent)',
            color: 'var(--accent-fg)',
            borderRadius: 'var(--radius-sm)',
            fontSize: '12px',
            fontWeight: 500,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            gap: '6px',
            cursor: loading ? 'wait' : 'pointer',
          }}
        >
          <Shield size={14} />
          <span>
            {loading
              ? 'Generating QR Shards...'
              : `Generate ${threshold}-of-${total} QR Recovery Kit`}
          </span>
        </button>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
          <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
            <button
              type="button"
              onClick={handleDirectPrint}
              style={{
                flex: 1,
                padding: '7px 12px',
                background: 'var(--accent)',
                color: 'var(--accent-fg)',
                borderRadius: 'var(--radius-sm)',
                fontSize: '12px',
                fontWeight: 500,
                cursor: 'pointer',
              }}
            >
              Print Sheet (Zero Disk Write)
            </button>
            <button
              type="button"
              onClick={handleExportHtml}
              style={{
                padding: '7px 12px',
                border: '1px solid var(--border-subtle)',
                background: 'var(--bg-list)',
                borderRadius: 'var(--radius-sm)',
                fontSize: '12px',
                display: 'flex',
                alignItems: 'center',
                gap: '5px',
                cursor: 'pointer',
              }}
            >
              <FileDown size={13} />
              <span>Export .html</span>
            </button>
            <button
              type="button"
              onClick={() => {
                navigator.clipboard.writeText(sheet.shards.map((s) => s.shard_string).join('\n'));
                setCopied(true);
                setTimeout(() => setCopied(false), 2000);
              }}
              style={{
                padding: '7px 10px',
                border: '1px solid var(--border-subtle)',
                background: 'var(--bg-list)',
                borderRadius: 'var(--radius-sm)',
                fontSize: '11px',
                display: 'flex',
                alignItems: 'center',
                gap: '4px',
                cursor: 'pointer',
              }}
            >
              {copied ? <Check size={12} /> : <Copy size={12} />}
              <span>{copied ? 'Copied' : 'Copy Text'}</span>
            </button>
          </div>

          {statusMsg && (
            <div
              style={{
                padding: '8px 10px',
                borderRadius: 'var(--radius-sm)',
                border: '1px solid var(--border-subtle)',
                background: 'var(--bg-list)',
                fontSize: '11px',
                color: 'var(--text-primary)',
              }}
            >
              {statusMsg}
            </div>
          )}

          {/* Monochrome Preview + Print Container */}
          <div
            className="arca-print-sheet"
            style={{
              maxHeight: '240px',
              overflowY: 'auto',
              border: '1px solid var(--border-subtle)',
              borderRadius: 'var(--radius-sm)',
              padding: '10px',
              background: '#ffffff',
              color: '#000000',
              display: 'flex',
              flexDirection: 'column',
              gap: '10px',
            }}
          >
            <div style={{ fontSize: '11px', borderBottom: '1px solid #000000', paddingBottom: '6px' }}>
              <strong>ARCA Recovery Kit</strong> — {sheet.vault_name} ({sheet.threshold}-of-{sheet.total}) · {sheet.created_date}
            </div>
            {sheet.shards.map((s) => (
              <div
                key={s.index}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '10px',
                  border: '1px dashed #000000',
                  padding: '8px',
                }}
              >
                <div
                  style={{ width: '76px', height: '76px', flexShrink: 0 }}
                  dangerouslySetInnerHTML={{ __html: s.svg_qr }}
                />
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ fontSize: '10px', fontWeight: 700 }}>
                    SHARD {s.index} OF {s.total}
                  </div>
                  <code
                    style={{
                      display: 'block',
                      fontSize: '9px',
                      wordBreak: 'break-all',
                      marginTop: '4px',
                      fontFamily: 'var(--font-mono)',
                    }}
                  >
                    {s.shard_string}
                  </code>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
