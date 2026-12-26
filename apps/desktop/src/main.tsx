import '@cyphrnex/themes/tokens.css';
import '@cyphrnex/ui/styles.css';
import '@cyphrnex/vault-ui/styles.css';
import '@cyphrnex/web/app.css';
import { setClipboard } from '@cyphrnex/vault-ui';
import { createRoot } from 'react-dom/client';
import { copy, loadState } from './bridge.ts';
import { DesktopApp } from './DesktopApp.tsx';

setClipboard(copy);
// The menu of the browser would offer to reload, print and save what is on the screen.
document.addEventListener('contextmenu', (event) => {
  if (!(event.target instanceof Element && event.target.matches('input, textarea'))) {
    event.preventDefault();
  }
});

const root = createRoot(document.getElementById('root') ?? document.body);
void loadState().then((initial) => {
  root.render(<DesktopApp initial={initial} />);
});
