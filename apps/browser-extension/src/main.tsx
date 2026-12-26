import '@cyphrnex/themes/tokens.css';
import '@cyphrnex/ui/styles.css';
import '@cyphrnex/vault-ui/styles.css';
import './panel.css';
import { createRoot } from 'react-dom/client';
import { App } from './App.tsx';

const root = document.getElementById('root');
if (!root) throw new Error('Missing #root element');
createRoot(root).render(<App />);
