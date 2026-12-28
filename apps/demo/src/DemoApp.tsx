import { errorCode, type ErrorCode, type OpenVault } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { App } from '@cyphrnex/web/App.tsx';
import { browser } from '@cyphrnex/web/platform.ts';
import { Frame } from '@cyphrnex/web/Welcome.tsx';
import { useState } from 'react';
import { openDemo } from './vault.ts';

const SOURCE = 'https://github.com/Nemu-x/Cyphrnex';
/** Links that the demo shows must not look as if they led to a server. */
const platform = { ...browser, server: 'https://vault.example.com' };

/** The web vault without a server. Nobody signs in, so that nobody types a real password. */
export function DemoApp() {
  return <App platform={platform} demo={demo} />;
}

const demo = { banner: 'demo.banner', Start } as const;

function Start({ onOpen }: { onOpen: (vault: OpenVault) => void }) {
  const { t } = useTranslation();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<ErrorCode | null>(null);

  async function open() {
    setBusy(true);
    setError(null);
    try {
      onOpen(await openDemo());
    } catch (cause) {
      setError(errorCode(cause));
      setBusy(false);
    }
  }

  return (
    <Frame>
      <div className="form">
        <h1>{t('demo.title')}</h1>
        <p>{t('demo.intro')}</p>
        <p>{t('demo.warning')}</p>
        <p className="hint">{t('demo.hint')}</p>
        <button type="button" className="primary wide" disabled={busy} onClick={() => void open()}>
          {t('demo.open')}
        </button>
        <p className="error" role="alert">
          {error && t(`error.${error}`)}
        </p>
        <p className="hint">
          <a href={SOURCE} target="_blank" rel="noreferrer">
            {t('demo.source')}
          </a>
        </p>
      </div>
    </Frame>
  );
}
