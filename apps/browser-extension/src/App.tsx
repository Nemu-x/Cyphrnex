import { connect, type Accounts, type LockedVault, type OpenVault } from '@cyphrnex/api-client';
import { createI18n, I18nextProvider, systemLanguage, useTranslation } from '@cyphrnex/i18n';
import { defaultTheme } from '@cyphrnex/themes';
import { UnlockForm, useAutoLock } from '@cyphrnex/vault-ui';
import { useCallback, useEffect, useId, useMemo, useState } from 'react';
import { Brand } from './Brand.tsx';
import { LOCK_MINUTES, Panel } from './Panel.tsx';
import { permissionPattern, serverOrigin } from './origin.ts';
import { loadServer, saveServer } from './preferences.ts';
import { SignIn } from './SignIn.tsx';

type Connector = (server: string) => Accounts;
const connectTo: Connector = (server) => connect({ server, client: 'extension' });

export function App({ connector = connectTo }: { connector?: Connector }) {
  const [i18n] = useState(() => createI18n(systemLanguage()));
  const [server, setServer] = useState(loadServer);
  const [changing, setChanging] = useState(false);
  const [vault, setVault] = useState<OpenVault | null>(null);
  /** The session of a locked vault. Kept in memory only, so it ends with the panel. */
  const [locked, setLocked] = useState<LockedVault | null>(null);
  const [expired, setExpired] = useState(false);
  const accounts = useMemo(() => (server ? connector(server) : null), [connector, server]);

  useEffect(() => {
    document.documentElement.dataset.theme = defaultTheme;
    document.documentElement.lang = i18n.language;
  }, [i18n]);

  const lock = useCallback(() => {
    if (!vault) return;
    setLocked(vault.suspend());
    setVault(null);
  }, [vault]);

  /** Only a new session knows that a second factor exists by now. */
  const signOut = useCallback(() => {
    vault?.lock().catch(() => undefined);
    setVault(null);
  }, [vault]);

  return (
    <I18nextProvider i18n={i18n}>
      <Banner />
      {vault ? (
        vault.enrolmentRequired ? (
          <EnrolmentNeeded onSignOut={signOut} />
        ) : (
          <Panel vault={vault} onLock={lock} />
        )
      ) : locked ? (
        <main>
          <Brand />
          <UnlockForm
            locked={locked}
            onOpen={(opened) => {
              setLocked(null);
              setVault(opened);
            }}
            onSignedOut={(isExpired) => {
              setExpired(isExpired);
              setLocked(null);
            }}
          />
        </main>
      ) : server && accounts && !changing ? (
        <SignIn
          server={server}
          accounts={accounts}
          expired={expired}
          onOpen={(opened) => {
            setExpired(false);
            setVault(opened);
          }}
          onChangeServer={() => {
            setChanging(true);
          }}
        />
      ) : (
        <Connect
          initial={server ?? ''}
          onConnected={(next) => {
            if (server) forgetPermission(server, next);
            saveServer(next);
            setServer(next);
            setChanging(false);
          }}
        />
      )}
    </I18nextProvider>
  );
}

/** Without it, the extension could contact the former server for ever. */
function forgetPermission(former: string, next: string) {
  const pattern = permissionPattern(former);
  if (pattern === permissionPattern(next)) return;
  chrome.permissions.remove({ origins: [pattern] }).catch(() => undefined);
}

function Banner() {
  const { t } = useTranslation();
  return <header className="preview-banner">{t('preview.banner')}</header>;
}

/** Setting up a second factor needs the web vault, for example for passkeys. */
function EnrolmentNeeded({ onSignOut }: { onSignOut: () => void }) {
  const { t } = useTranslation();
  useAutoLock(onSignOut, LOCK_MINUTES);
  return (
    <main>
      <Brand />
      <h1>{t('secondFactor.requiredTitle')}</h1>
      <p>{t('extension.enrolmentNeeded')}</p>
      <button type="button" className="secondary" onClick={onSignOut}>
        {t('locked.signOut')}
      </button>
    </main>
  );
}

interface ConnectProps {
  initial: string;
  onConnected: (server: string) => void;
}

function Connect({ initial, onConnected }: ConnectProps) {
  const { t } = useTranslation();
  const id = useId();
  const [address, setAddress] = useState(initial);
  const [error, setError] = useState<'serverInvalid' | 'serverDenied' | 'serverUnknown' | null>(
    null,
  );

  async function submit() {
    const server = serverOrigin(address);
    if (!server) {
      setError('serverInvalid');
      return;
    }
    // Must be the first asynchronous call, or browsers no longer see the click.
    const origins = [permissionPattern(server)];
    const granted = await chrome.permissions
      .request({ origins })
      // Access may have been granted earlier in the settings of the browser.
      .catch(() => chrome.permissions.contains({ origins }));
    if (!granted) {
      setError('serverDenied');
      return;
    }
    const answers = await fetch(`${server}/api/health/live`, {
      cache: 'no-store',
      credentials: 'omit',
      redirect: 'error',
    }).then(
      (response) => response.ok,
      () => false,
    );
    if (answers) onConnected(server);
    else setError('serverUnknown');
  }

  return (
    <main>
      <Brand />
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
            {t('extension.serverHint')}
          </p>
        </div>
        <p className="error" role="alert">
          {error && t(`extension.${error}`)}
        </p>
        <button type="submit" className="primary wide">
          {t('extension.connectSubmit')}
        </button>
      </form>
    </main>
  );
}
