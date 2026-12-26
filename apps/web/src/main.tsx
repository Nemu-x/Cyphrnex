import '@cyphrnex/themes/tokens.css';
import '@cyphrnex/ui/styles.css';
import '@cyphrnex/vault-ui/styles.css';
import './app.css';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App.tsx';
import { registerWorker } from './worker.ts';

const root = document.getElementById('root');
if (!root) throw new Error('Missing #root element');
createRoot(root).render(
  <StrictMode>
    <App />
  </StrictMode>,
);

// Last, so that nothing about it can keep the vault from opening. Only in production
// builds: a cached development page is confusing.
if (import.meta.env.PROD) registerWorker();
