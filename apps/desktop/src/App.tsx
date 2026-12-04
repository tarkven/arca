import React, { useEffect, useState } from 'react';
import { confirm } from '@tauri-apps/plugin-dialog';
import { listen } from '@tauri-apps/api/event';
import { LockScreen } from './components/LockScreen';
import { LeftRail } from './components/LeftRail';
import { ItemList } from './components/ItemList';
import { DetailInspector } from './components/DetailInspector';
import { GeneratorModal } from './components/GeneratorModal';
import { SettingsModal } from './components/SettingsModal';
import { ItemEditorModal } from './components/ItemEditorModal';
import { PairingModal } from './components/PairingModal';
import { SecurityAuditView } from './components/SecurityAuditView';
import { ipc } from './lib/ipc';
import type { AppSettings, AuditReport, ItemDetail, ItemSummary, UpsertItemRequest, VaultInfo } from './types';

export const App: React.FC = () => {
  const [isUnlocked, setIsUnlocked] = useState(false);
  const [vaultInfo, setVaultInfo] = useState<VaultInfo | null>(null);
  const [items, setItems] = useState<ItemSummary[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [selectedDetail, setSelectedDetail] = useState<ItemDetail | null>(null);
  const [activeFilter, setActiveFilter] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [settings, setSettings] = useState<AppSettings>({
    theme: 'system',
    auto_lock_minutes: 5,
    clipboard_clear_seconds: 15,
  });
  const [biometricAvailable, setBiometricAvailable] = useState(false);
  const [settingsLoaded, setSettingsLoaded] = useState(false);
  const [auditReport, setAuditReport] = useState<AuditReport | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);

  // Modals
  const [isGeneratorOpen, setIsGeneratorOpen] = useState(false);
  const [isSettingsOpen, setIsSettingsOpen] = useState(false);
  const [isEditorOpen, setIsEditorOpen] = useState(false);
  const [editingItem, setEditingItem] = useState<ItemDetail | null>(null);
  const [pendingPairing, setPendingPairing] = useState<{
    clientId: string;
    clientName: string;
    sasCode: string;
  } | null>(null);

  const clearSensitiveState = () => {
    setIsUnlocked(false);
    setVaultInfo(null);
    setItems([]);
    setSelectedId(null);
    setSelectedDetail(null);
    setAuditReport(null);
    setIsGeneratorOpen(false);
    setIsSettingsOpen(false);
    setIsEditorOpen(false);
    setEditingItem(null);
    setPendingPairing(null);
  };

  // Load initial settings and biometric status
  useEffect(() => {
    ipc
      .getSettings()
      .then((s) => {
        setSettings(s);
        document.documentElement.setAttribute('data-theme', s.theme);
      })
      .catch(() => {})
      .finally(() => setSettingsLoaded(true));

    ipc
      .biometricIsAvailable()
      .then((avail) => setBiometricAvailable(avail))
      .catch(() => {});

    // Listen for backend vault-locked event
    const unlistenLockedPromise = listen('arca://vault-locked', () => {
      clearSensitiveState();
    });

    // Listen for live vault updates (e.g. credential saved/updated from browser extension)
    const unlistenUpdatedPromise = listen('arca://vault-updated', () => {
      refreshItems();
      refreshAudit();
    });

    // Listen for browser pairing requests
    const unlistenPairingPromise = listen<{
      client_id: string;
      client_name: string;
      sas_code: string;
    }>('arca://pairing-requested', (event) => {
      setPendingPairing({
        clientId: event.payload.client_id,
        clientName: event.payload.client_name,
        sasCode: event.payload.sas_code,
      });
    });

    const verifyLockState = () => {
      if (document.visibilityState === 'hidden') return;
      ipc
        .checkVaultStatus()
        .then((unlocked) => {
          if (!unlocked) {
            clearSensitiveState();
          }
        })
        .catch(() => {});
    };

    window.addEventListener('focus', verifyLockState);
    document.addEventListener('visibilitychange', verifyLockState);

    return () => {
      unlistenLockedPromise.then((unlisten) => unlisten());
      unlistenUpdatedPromise.then((unlisten) => unlisten());
      unlistenPairingPromise.then((unlisten) => unlisten());
      window.removeEventListener('focus', verifyLockState);
      document.removeEventListener('visibilitychange', verifyLockState);
    };
  }, []);

  // Global keyboard shortcut: Ctrl+L for instant lock
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.ctrlKey && e.key.toLowerCase() === 'l') {
        e.preventDefault();
        if (isUnlocked) {
          handleLock();
        }
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isUnlocked]);

  // Apply theme to DOM
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', settings.theme);
  }, [settings.theme]);

  // Refresh items list
  const refreshItems = async (filter = activeFilter, query = searchQuery) => {
    try {
      const list = await ipc.listItems(filter, query);
      setItems(list);
      // If selected item is not in list, select first or null
      if (selectedId && !list.some((i) => i.id === selectedId)) {
        if (list.length > 0) {
          loadDetail(list[0].id);
        } else {
          setSelectedId(null);
          setSelectedDetail(null);
        }
      } else if (!selectedId && list.length > 0) {
        loadDetail(list[0].id);
      }
    } catch {
      // Locked or error
    }
  };

  const refreshAudit = async () => {
    setAuditLoading(true);
    try {
      const rep = await ipc.auditVault();
      setAuditReport(rep);
    } catch {
      // Locked or error
    } finally {
      setAuditLoading(false);
    }
  };

  useEffect(() => {
    if (isUnlocked) {
      refreshItems(activeFilter === 'audit' ? 'all' : activeFilter, searchQuery);
      refreshAudit();
    } else {
      setAuditReport(null);
    }
  }, [isUnlocked, activeFilter, searchQuery]);

  const loadDetail = async (id: string) => {
    setSelectedId(id);
    try {
      const detail = await ipc.getItemDetail(id);
      setSelectedDetail(detail);
    } catch {
      setSelectedDetail(null);
    }
  };

  const handleUnlockSuccess = (info: VaultInfo) => {
    setVaultInfo(info);
    setIsUnlocked(true);
    refreshItems('all', '');
  };

  const handleLock = async () => {
    await ipc.lockVault();
    setIsUnlocked(false);
    setVaultInfo(null);
    setItems([]);
    setSelectedId(null);
    setSelectedDetail(null);
  };

  const handleToggleTheme = async () => {
    const nextTheme: AppSettings['theme'] =
      settings.theme === 'system' ? 'light' : settings.theme === 'light' ? 'dark' : 'system';
    const updated = { ...settings, theme: nextTheme };
    setSettings(updated);
    await ipc.saveSettings(updated);
  };

  const handleSaveItem = async (req: UpsertItemRequest) => {
    const summary = await ipc.upsertItem(req);
    await refreshItems();
    loadDetail(summary.id);
  };

  const handleDeleteItem = async (id: string) => {
    await ipc.deleteItem(id);
    await refreshItems();
  };

  const handleRestoreItem = async (id: string) => {
    await ipc.restoreItem(id);
    await refreshItems();
  };

  const handlePurgeItem = async (id: string) => {
    const confirmed = await confirm('Permanently purge this secret from the vault? This cannot be undone.', {
      title: 'ARCA - Purge Secret',
      kind: 'warning',
    });
    if (confirmed) {
      await ipc.purgeItem(id);
      await refreshItems();
    }
  };

  const handleEmptyTrash = async () => {
    const confirmed = await confirm(
      'Permanently purge all trashed items and compact the vault file? This cannot be undone.',
      {
        title: 'ARCA - Empty Trash',
        kind: 'warning',
      },
    );
    if (confirmed) {
      await ipc.emptyTrash();
      await refreshItems();
    }
  };

  const handleToggleFavorite = async (id: string) => {
    const newFav = await ipc.toggleFavorite(id);
    setItems((prev) => prev.map((i) => (i.id === id ? { ...i, is_favorite: newFav } : i)));
    if (selectedDetail && selectedDetail.id === id) {
      setSelectedDetail({ ...selectedDetail, is_favorite: newFav });
    }
  };

  // Compute category counts
  const itemCounts = items.reduce<Record<string, number>>((acc, item) => {
    acc.all = (acc.all || 0) + 1;
    if (item.is_favorite) acc.favorites = (acc.favorites || 0) + 1;
    acc[item.item_type] = (acc[item.item_type] || 0) + 1;
    if (item.trashed_at) acc.trash = (acc.trash || 0) + 1;
    return acc;
  }, {});

  if (!isUnlocked) {
    if (!settingsLoaded) {
      return null;
    }
    return (
      <LockScreen
        onUnlockSuccess={handleUnlockSuccess}
        lastVaultPath={settings.last_vault_path}
        biometricAvailable={biometricAvailable}
        onBiometricUnlock={ipc.biometricUnlock}
        onUnlock={ipc.unlockVault}
        onCreate={ipc.createVault}
      />
    );
  }

  return (
    <div
      style={{
        display: 'flex',
        width: '100vw',
        height: '100vh',
        overflow: 'hidden',
        background: 'var(--bg-canvas)',
      }}
    >
      {/* Pane 1: Left Rail (220px) */}
      <LeftRail
        vaultName={vaultInfo?.vault_name || 'vault.vlt'}
        activeFilter={activeFilter}
        onSelectFilter={setActiveFilter}
        itemCounts={itemCounts}
        onOpenGenerator={() => setIsGeneratorOpen(true)}
        onOpenSettings={() => setIsSettingsOpen(true)}
        onLockNow={handleLock}
        theme={settings.theme}
        onToggleTheme={handleToggleTheme}
        auditIssueCount={
          auditReport
            ? auditReport.summary.high_count + auditReport.summary.medium_count
            : 0
        }
      />

      {activeFilter === 'audit' ? (
        <SecurityAuditView
          report={auditReport}
          loading={auditLoading}
          onRefresh={refreshAudit}
          onSelectItem={(itemId) => {
            setActiveFilter('all');
            loadDetail(itemId);
          }}
        />
      ) : (
        <>
          {/* Pane 2: Item List (300px) */}
          <ItemList
            items={items}
            selectedId={selectedId}
            onSelectItem={loadDetail}
            searchQuery={searchQuery}
            onSearchChange={setSearchQuery}
            onNewItem={() => {
              setEditingItem(null);
              setIsEditorOpen(true);
            }}
            activeFilterTitle={activeFilter.replace('_', ' ').toUpperCase()}
            isTrashView={activeFilter === 'trash'}
            onEmptyTrash={handleEmptyTrash}
          />

          {/* Pane 3: Detail Inspector (flex) */}
          <DetailInspector
            item={selectedDetail}
            onEdit={(it) => {
              setEditingItem(it);
              setIsEditorOpen(true);
            }}
            onDelete={handleDeleteItem}
            onRestore={handleRestoreItem}
            onPurge={handlePurgeItem}
            onToggleFavorite={handleToggleFavorite}
            onCopyField={ipc.copySecretField}
            onFetchTotp={ipc.getTotpCode}
          />
        </>
      )}

      {/* Modals */}
      <GeneratorModal
        isOpen={isGeneratorOpen}
        onClose={() => setIsGeneratorOpen(false)}
        onGeneratePassword={ipc.generatePassword}
        onGeneratePassphrase={ipc.generatePassphrase}
        onGenerateSshKey={ipc.generateSshKey}
        onCopyText={async (text) => {
          navigator.clipboard.writeText(text);
          return { message: 'Copied' };
        }}
      />

      <SettingsModal
        isOpen={isSettingsOpen}
        onClose={() => setIsSettingsOpen(false)}
        settings={settings}
        onSaveSettings={async (s) => {
          setSettings(s);
          await ipc.saveSettings(s);
        }}
        onRotatePassword={ipc.rotateMasterCredentials}
        onGenerateShamir={ipc.generateShamirShards}
        biometricAvailable={biometricAvailable}
        onEnrollBiometric={ipc.biometricEnroll}
      />

      <ItemEditorModal
        isOpen={isEditorOpen}
        onClose={() => setIsEditorOpen(false)}
        item={editingItem}
        onSave={handleSaveItem}
      />

      {pendingPairing && (
        <PairingModal
          isOpen={true}
          clientId={pendingPairing.clientId}
          clientName={pendingPairing.clientName}
          sasCode={pendingPairing.sasCode}
          onApprove={async (id) => {
            await ipc.approvePairing(id);
            setPendingPairing(null);
          }}
          onReject={async (id) => {
            await ipc.rejectPairing(id);
            setPendingPairing(null);
          }}
        />
      )}
    </div>
  );
};
