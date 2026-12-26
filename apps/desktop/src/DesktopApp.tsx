import { connect } from '@cyphrnex/api-client';
import { createI18n, I18nextProvider, useTranslation } from '@cyphrnex/i18n';
import { Icon } from '@cyphrnex/ui';
import { App } from '@cyphrnex/web/App.tsx';
import type { Platform } from '@cyphrnex/web/platform.ts';
import { loadLanguage, loadTheme } from '@cyphrnex/web/preferences.ts';
import { useEffect, useId, useMemo, useState } from 'react';
import {
  connectTo,
  describe,
  openWebVault,
  quit,
  saveFile,
  transport,
  watch,
  type ConnectProblem,
  type State,
} from './bridge.ts';
import { DesktopSettings } from './DesktopSettings.tsx';

/** The web vault around another platform, after a server was chosen. */
export function DesktopApp({ initial }: { initial: State }) {
  const [server, setServer] = useState(initial.server);
  const [changing, setChanging] = useState(false);
  const accounts = useMemo(
    () => (server ? connect({ server, client: 'desktop', transport }) : null),
    [server],
  );
  const platform = useMemo<Platform | null>(
    () =>
      server
        ? {
            server,
            save: saveFile,
            desktop: {
              settings: <DesktopSettings initial={initial} server={server} />,
              openWebVault,
              changeServer: () => {
                setChanging(true);
              },
              describe,
              watch,
              quit,
            },
          }
        : null,
    [initial, server],
  );

  if (accounts && platform && !changing) return <App accounts={accounts} platform={platform} />;
  return (
    <Connect
      initial={server ?? ''}
      onConnected={(next) => {
        setServer(next);
        setChanging(false);
      }}
    />
  );
}

interface ConnectProps {
  initial: string;
  onConnected: (server: string) => void;
}

function Connect(props: ConnectProps) {
  const [i18n] = useState(() => createI18n(loadLanguage()));
  useEffect(() => {
    document.documentElement.dataset.theme = loadTheme();
    document.documentElement.lang = i18n.language;
    // Nothing is open here, so there is nothing to end first.
    return watch((signal) => {
      if (signal === 'quit') quit();
    });
  }, [i18n]);
  return (
    <I18nextProvider i18n={i18n}>
      <ConnectForm {...props} />
    </I18nextProvider>
  );
}

function ConnectForm({ initial, onConnected }: ConnectProps) {
  const { t } = useTranslation();
  const id = useId();
  const [address, setAddress] = useState(initial);
  const [problem, setProblem] = useState<ConnectProblem | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit() {
    setBusy(true);
    setProblem(null);
    const result = await connectTo(address);
    setBusy(false);
    if ('server' in result) onConnected(result.server);
    else setProblem(result.problem);
  }

  return (
    <div className="shell">
      <header className="preview-banner">{t('preview.banner')}</header>
      <main className="welcome">
        <div className="brand">
          <Icon name="shield" />
          cyphrnex
        </div>
        <form
          className="form"
          onSubmit={(event) => {
            event.preventDefault();
            void submit();
          }}
        >
          <h1>{t('extension.connect')}</h1>
          <div className="form-field">
            <label htmlFor={id}>{t('extension.server')}</label>
            <input
              id={id}
              type="text"
              inputMode="url"
              autoComplete="off"
              spellCheck={false}
              required
              aria-describedby={`${id}-hint`}
              value={address}
              onChange={(event) => {
                setAddress(event.target.value);
              }}
            />
            <p id={`${id}-hint`} className="hint">
              {t('desktop.serverHint')}
            </p>
          </div>
          <p className="error" role="alert">
            {problem &&
              t(
                problem === 'certificate'
                  ? 'desktop.certificate'
                  : problem === 'notSaved'
                    ? 'desktop.failed'
                    : `extension.${problem}`,
              )}
          </p>
          <button type="submit" className="primary wide" disabled={busy}>
            {t(busy ? 'common.working' : 'extension.connectSubmit')}
          </button>
        </form>
      </main>
    </div>
  );
}
