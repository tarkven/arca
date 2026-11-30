import React, { useEffect, useRef } from 'react';
import { ItemTypeIcon, Plus, Search, Star } from './Icon';
import type { ItemSummary } from '../types';

interface ItemListProps {
  items: ItemSummary[];
  selectedId: string | null;
  onSelectItem: (id: string) => void;
  searchQuery: string;
  onSearchChange: (query: string) => void;
  onNewItem: () => void;
  activeFilterTitle: string;
  isTrashView?: boolean;
  onEmptyTrash?: () => void;
}

export const ItemList: React.FC<ItemListProps> = ({
  items,
  selectedId,
  onSelectItem,
  searchQuery,
  onSearchChange,
  onNewItem,
  activeFilterTitle,
  isTrashView,
  onEmptyTrash,
}) => {
  const searchInputRef = useRef<HTMLInputElement>(null);
  const listContainerRef = useRef<HTMLDivElement>(null);

  // Global search shortcut (Ctrl+K or /)
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey && e.key.toLowerCase() === 'k') || (e.key === '/' && document.activeElement?.tagName !== 'INPUT')) {
        e.preventDefault();
        searchInputRef.current?.focus();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, []);

  // Arrow key navigation between items
  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (!items.length) return;
    const currentIndex = items.findIndex((i) => i.id === selectedId);

    if (e.key === 'ArrowDown') {
      e.preventDefault();
      const nextIndex = currentIndex < items.length - 1 ? currentIndex + 1 : 0;
      onSelectItem(items[nextIndex].id);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      const prevIndex = currentIndex > 0 ? currentIndex - 1 : items.length - 1;
      onSelectItem(items[prevIndex].id);
    }
  };

  return (
    <div
      style={{
        width: '300px',
        minWidth: '300px',
        height: '100%',
        background: 'var(--bg-list)',
        borderRight: '1px solid var(--border-subtle)',
        display: 'flex',
        flexDirection: 'column',
      }}
      onKeyDown={handleKeyDown}
      tabIndex={0}
    >
      {/* Search & Actions Bar */}
      <div
        style={{
          padding: '12px',
          borderBottom: '1px solid var(--border-subtle)',
          display: 'flex',
          flexDirection: 'column',
          gap: '8px',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '6px' }}>
          <span style={{ fontSize: '12px', fontWeight: 600, color: 'var(--text-primary)' }}>
            {activeFilterTitle}
          </span>
          {isTrashView && items.length > 0 && onEmptyTrash ? (
            <button
              type="button"
              onClick={onEmptyTrash}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '4px',
                padding: '4px 8px',
                background: 'var(--status-danger)',
                color: '#ffffff',
                borderRadius: 'var(--radius-sm)',
                fontSize: '11px',
                fontWeight: 500,
              }}
            >
              <span>Empty Trash</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={onNewItem}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '4px',
                padding: '4px 8px',
                background: 'var(--accent)',
                color: 'var(--accent-fg)',
                borderRadius: 'var(--radius-sm)',
                fontSize: '11px',
                fontWeight: 500,
              }}
            >
              <Plus size={12} strokeWidth={2} />
              <span>New</span>
            </button>
          )}
        </div>

        {/* Search input */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            border: '1px solid var(--border-subtle)',
            borderRadius: 'var(--radius-sm)',
            padding: '0 8px',
            background: 'var(--bg-canvas)',
          }}
        >
          <Search size={13} color="var(--text-muted)" style={{ marginRight: '6px' }} />
          <input
            ref={searchInputRef}
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Search vault... (Ctrl+K)"
            style={{
              width: '100%',
              padding: '6px 0',
              background: 'transparent',
              border: 'none',
              fontSize: '12px',
              outline: 'none',
            }}
          />
        </div>
      </div>

      {/* Items scannable list */}
      <div
        ref={listContainerRef}
        style={{
          flex: 1,
          overflowY: 'auto',
          padding: '6px',
          display: 'flex',
          flexDirection: 'column',
          gap: '2px',
        }}
      >
        {items.length === 0 ? (
          <div
            style={{
              padding: '32px 16px',
              textAlign: 'center',
              color: 'var(--text-muted)',
              fontSize: '12px',
            }}
          >
            {searchQuery ? 'No matching items' : 'No items in this category'}
          </div>
        ) : (
          items.map((item) => {
            const isSelected = item.id === selectedId;

            return (
              <div
                key={item.id}
                role="button"
                tabIndex={0}
                onClick={() => onSelectItem(item.id)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') onSelectItem(item.id);
                }}
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '10px',
                  padding: '8px 10px',
                  borderRadius: 'var(--radius-sm)',
                  background: isSelected ? 'var(--bg-active)' : 'transparent',
                  border: isSelected ? '1px solid var(--border-strong)' : '1px solid transparent',
                  cursor: 'pointer',
                  transition: 'background var(--transition-fast)',
                }}
                onMouseEnter={(e) => {
                  if (!isSelected) e.currentTarget.style.background = 'var(--bg-hover)';
                }}
                onMouseLeave={(e) => {
                  if (!isSelected) e.currentTarget.style.background = 'transparent';
                }}
              >
                <div
                  style={{
                    color: isSelected ? 'var(--text-primary)' : 'var(--text-secondary)',
                    display: 'flex',
                    alignItems: 'center',
                  }}
                >
                  <ItemTypeIcon type={item.item_type} size={15} />
                </div>

                <div style={{ flex: 1, minWidth: 0 }}>
                  <div
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: '4px',
                    }}
                  >
                    <span
                      style={{
                        fontSize: '12px',
                        fontWeight: isSelected ? 600 : 500,
                        color: 'var(--text-primary)',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {item.title}
                    </span>
                    {item.is_favorite && (
                      <Star size={11} fill="var(--text-primary)" color="var(--text-primary)" />
                    )}
                  </div>

                  <div
                    style={{
                      fontSize: '11px',
                      color: 'var(--text-muted)',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                      fontFamily: item.item_type === 'financial' ? 'var(--font-mono)' : 'inherit',
                    }}
                  >
                    {item.subtitle || '—'}
                  </div>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};
