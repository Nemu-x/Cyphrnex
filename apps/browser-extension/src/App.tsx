import {
  connect,
  errorCode,
  type Accounts,
  type ErrorCode,
  type OpenVault,
  type SecondFactor,
} from '@cyphrnex/api-client';
import { createI18n, I18nextProvider, systemLanguage, useTranslation } from '@cyphrnex/i18n';
import { defaultTheme } from '@cyphrnex/themes';
import { Icon } from '@cyphrnex/ui';
import { SecondFactorForm, SecretInput } from '@cyphrnex/vault-ui';
import { useCallback, useEffect, useId, useState } from 'react';
import { Panel } from './Panel.tsx';
import { permissionPattern, serverOrigin } from './origin.ts';
import { loadServer, saveServer } from './preferences.ts';

type Connector = (server: string) => Accounts;
const connectTo: Connector = (server) => connect({ server, useToken: true });

export function App({ connector = connectTo }: { connector?: Connector }) {
  const [i18n] = useState(() => createI18n(systemLanguage()));
  const [server, setServer] = useState(loadServer);
  const [changing, setChanging] = useState(false);
  const [vault, setVault] = useState<OpenVault | null>(null);

  useEffect(() => {
    document.documentElement.dataset.theme = defaultTheme;
    document.documentElement.lang = i18n.language;
  }, [i18n]);

  const lock = useCallback(() => {
    if (!vault) return;
    setVault(null);
    // The keys are gone at once. An unreachable server ends the session by itself.
    vault.lock().catch(() => undefined);
  }, [vault]);

  return (
    <I18nextProvider i18n={i18n}>
      <Banner />
      {vault ? (
        vault.enrolmentRequired ? (
          <EnrolmentNeeded onLock={lock} />
        ) : (
          <Panel vault={vault} onLock={lock} />
        )
      ) : server && !changing ? (
        <Unlock
          server={server}
          accounts={connector(server)}
          onOpen={setVault}
          onChangeServer={() => {
            setChanging(true);
          }}
        />
      ) : (
        <Connect
          initial={server ?? ''}
          onConnected={(next) => {
            saveServer(next);
            setServer(next);
            setChanging(false);
          }}
        />
      )}
    </I18nextProvider>
  );
}

function Banner() {
  const { t } = useTranslation();
  return <header className="preview-banner">{t('preview.banner')}</header>;
}

/** Setting up a second factor needs the web vault, for example for passkeys. */
function EnrolmentNeeded({ onLock }: { onLock: () => void }) {
  const { t } = useTranslation();
  return (
    <main>
      <Brand />
      <h1>{t('secondFactor.requiredTitle')}</h1>
      <p>{t('extension.enrolmentNeeded')}</p>
      <button type="button" className="secondary" onClick={onLock}>
        {t('nav.lock')}
      </button>
    </main>
  );
}

function Brand() {
  return (
    <div className="brand">
      <Icon name="shield" />
      cyphrnex
    </div>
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

interface UnlockProps {
  server: string;
  accounts: Accounts;
  onOpen: (vault: OpenVault) => void;
  onChangeServer: () => void;
}

function Unlock({ server, accounts, onOpen, onChangeServer }: UnlockProps) {
  const { t } = useTranslation();
  const id = useId();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [secondFactor, setSecondFactor] = useState<SecondFactor | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      const result = await accounts.signIn(email, password);
      if ('vault' in result) onOpen(result.vault);
      else setSecondFactor(result.secondFactor);
    } catch (cause) {
      setError(errorCode(cause));
    }
    setBusy(false);
  }

  if (secondFactor) {
    return (
      <main>
        <Brand />
        <SecondFactorForm
          factor={secondFactor}
          onOpen={onOpen}
          onCancel={() => {
            secondFactor.cancel();
            setSecondFactor(null);
            setPassword('');
          }}
        />
      </main>
    );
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
        <h1>{t('welcome.signIn')}</h1>
        <p className="hint">{server}</p>
        <div className="form-field">
          <label htmlFor={id}>{t('field.email')}</label>
          <input
            id={id}
            type="email"
            autoComplete="username"
            required
            value={email}
            onChange={(event) => {
              setEmail(event.target.value);
            }}
          />
        </div>
        <SecretInput
          label={t('welcome.password')}
          value={password}
          onChange={setPassword}
          required
          autoComplete="current-password"
        />
        <p className="error" role="alert">
          {error && t(`error.${error}`)}
        </p>
        <button type="submit" className="primary wide" disabled={busy}>
          {t(busy ? 'common.working' : 'welcome.signInSubmit')}
        </button>
      </form>
      <p className="hint">{t('extension.noAccount')}</p>
      <button type="button" className="link" disabled={busy} onClick={onChangeServer}>
        {t('extension.changeServer')}
      </button>
    </main>
  );
}
