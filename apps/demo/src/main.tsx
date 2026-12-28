import '@cyphrnex/themes/tokens.css';
import '@cyphrnex/ui/styles.css';
import '@cyphrnex/vault-ui/styles.css';
import '@cyphrnex/web/app.css';
import { createRoot } from 'react-dom/client';
import { DemoApp } from './DemoApp.tsx';

createRoot(document.getElementById('root') ?? document.body).render(<DemoApp />);
