import '@cyphrnex/themes/tokens.css';
import '@cyphrnex/ui/styles.css';
import '@cyphrnex/vault-ui/styles.css';
import './app.css';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App.tsx';

// Only in production builds: a cached development page is confusing.
if (import.meta.env.PROD && 'serviceWorker' in navigator) {
  // Without it the vault works the same, but cannot be installed everywhere.
  navigator.serviceWorker.register('/sw.js').catch(() => undefined);
}

const root = document.getElementById('root');
if (!root) throw new Error('Missing #root element');
createRoot(root).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
