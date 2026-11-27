import React from 'react';
import ReactDOM from 'react-dom/client';
import { getCurrentWebviewWindow } from '@tauri-apps/api/webviewWindow';
import { App } from './App';
import { QuickSearch } from './components/QuickSearch';
import './styles/index.css';

const label = getCurrentWebviewWindow().label;

ReactDOM.createRoot(document.getElementById('root') as HTMLElement).render(
  <React.StrictMode>
    {label === 'quick-search' ? <QuickSearch /> : <App />}
  </React.StrictMode>
);
