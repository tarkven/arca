import React from 'react';
import {
  Key,
  Terminal,
  Wallet,
  FileText,
  CreditCard,
  StickyNote,
  Copy,
  Check,
  Eye,
  EyeOff,
  Lock,
  Unlock,
  Settings,
  Plus,
  Search,
  Star,
  Trash2,
  RefreshCw,
  Sliders,
  Sun,
  Moon,
  Shield,
  Fingerprint,
  FileUp,
  FileDown,
  Folder,
  Tag,
  ExternalLink,
  ChevronRight,
  X,
  History,
  MoreVertical,
  Pencil as Edit,
  Globe,
} from 'lucide-react';
import type { ItemType } from '../types';

export {
  Key,
  Terminal,
  Wallet,
  FileText,
  CreditCard,
  StickyNote,
  Copy,
  Check,
  Eye,
  EyeOff,
  Lock,
  Unlock,
  Settings,
  Plus,
  Search,
  Star,
  Trash2,
  RefreshCw,
  Sliders,
  Sun,
  Moon,
  Shield,
  Fingerprint,
  FileUp,
  FileDown,
  Folder,
  Tag,
  ExternalLink,
  ChevronRight,
  X,
  History,
  MoreVertical,
  Edit,
  Globe,
};

interface ItemTypeIconProps {
  type: ItemType;
  size?: number;
  className?: string;
}

export const ItemTypeIcon: React.FC<ItemTypeIconProps> = ({ type, size = 16, className }) => {
  const props = { size, strokeWidth: 1.5, className };
  switch (type) {
    case 'login':
      return <Key {...props} />;
    case 'dev_secret':
      return <Terminal {...props} />;
    case 'crypto_wallet':
      return <Wallet {...props} />;
    case 'secure_file':
      return <FileText {...props} />;
    case 'financial':
      return <CreditCard {...props} />;
    case 'secure_note':
      return <StickyNote {...props} />;
    default:
      return <Key {...props} />;
  }
};
