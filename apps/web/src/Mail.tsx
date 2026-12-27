import {
  errorCode,
  type AccountSecurity,
  type Administration,
  type ErrorCode,
  type MailSettings,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { SecretInput } from '@cyphrnex/vault-ui';
import { useCallback, useEffect, useId, useState } from 'react';
import { useConfirmed } from './useConfirmed.tsx';

interface Props {
  server: Administration;
  security: AccountSecurity;
}

/** Microsoft documents both under "Authenticate an IMAP, POP or SMTP connection using OAuth". */
const microsoft = {
  host: 'smtp.office365.com',
  port: 587,
  startsPlain: true,
  scope: 'https://outlook.office365.com/.default',
};
const tokenAddress = (tenant: string) =>
  `https://login.microsoftonline.com/${encodeURIComponent(tenant.trim())}/oauth2/v2.0/token`;
const tenantOf = (address: string) =>
  /^https:\/\/login\.microsoftonline\.com\/([^/]*)\/oauth2\/v2\.0\/token$/.exec(address)?.[1];

type State = Awaited<ReturnType<Administration['mail']>>;

/** How invitations and notices are sent. */
export function Mail({ server, security }: Props) {
  const { t, i18n } = useTranslation();
  const [state, setState] = useState<State | null>(null);
  const [done, setDone] = useState<'saved' | 'removed' | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);
  const [version, setVersion] = useState(0);
  const confirmed = useConfirmed(security);

  const load = useCallback(
    () =>
      server.mail().then(
        (loaded) => {
          setState(loaded);
          setVersion((old) => old + 1);
        },
        (cause: unknown) => {
          setError(errorCode(cause));
        },
      ),
    [server],
  );
  useEffect(() => {
    void load();
  }, [load]);

  function run(result: 'saved' | 'removed', action: () => Promise<void>) {
    setDone(null);
    void confirmed.run(async () => {
      await action();
      setDone(result);
      await load();
    });
  }

  return (
    <>
      <h2>{t('mail.title')}</h2>
      <p className="hint">{t('mail.hint')}</p>
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
        {state?.failed && t('mail.failed')}
      </p>
      {state && (
        <MailForm
          // The key resets the inputs, above all the password.
          key={version}
          settings={
            state.settings ?? {
              host: '',
              port: 587,
              startsPlain: true,
              username: '',
              sender: '',
              language: i18n.language.startsWith('ru') ? 'ru' : 'en',
            }
          }
          isNew={!state.settings}
          busy={confirmed.busy}
          onSave={(settings, password) => {
            run('saved', () => server.saveMail(settings, password));
          }}
          onRemove={() => {
            run('removed', () => server.removeMail());
          }}
        />
      )}
      {confirmed.status}
      <p className="message" role="status">
        {done && t(`mail.${done}`)}
      </p>
    </>
  );
}

function MailForm({
  settings,
  isNew,
  busy,
  onSave,
  onRemove,
}: {
  settings: MailSettings;
  isNew: boolean;
  busy: boolean;
  onSave: (settings: MailSettings, password: string | null) => void;
  onRemove: () => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  const [values, setValues] = useState(settings);
  // Null: the stored password stays. It is never shown.
  const [password, setPassword] = useState<string | null>(isNew || !settings.username ? '' : null);

  // The stored password is only for the server and user it was meant for.
  const application = values.application ?? null;
  const tenant = application && tenantOf(application.tokenAddress);
  const isOther =
    (['host', 'port', 'username'] as const).some((name) => values[name] !== settings[name]) ||
    (['tokenAddress', 'clientId', 'scope'] as const).some(
      (name) => application?.[name] !== settings.application?.[name],
    );

  const input = (name: 'host' | 'username' | 'sender') => (
    <div className="form-field">
      <label htmlFor={`${id}-${name}`}>
        {t(name === 'username' && application ? 'mail.mailbox' : `mail.${name}`)}
      </label>
      <input
        id={`${id}-${name}`}
        autoComplete="off"
        spellCheck={false}
        required={name !== 'username' || application !== null}
        value={values[name]}
        onChange={(event) => {
          setValues({ ...values, [name]: event.target.value });
        }}
      />
    </div>
  );

  return (
    <form
      className="form"
      aria-label={t('mail.title')}
      onSubmit={(event) => {
        event.preventDefault();
        onSave(values, password === '' ? null : password);
      }}
    >
      <div className="form-field">
        <label htmlFor={`${id}-sign-in`}>{t('mail.signIn')}</label>
        <select
          id={`${id}-sign-in`}
          value={!application ? 'password' : tenant === undefined ? 'other' : 'microsoft'}
          onChange={(event) => {
            if (event.target.value === 'password') setValues({ ...values, application: null });
            if (event.target.value === 'microsoft') {
              const { scope, ...server } = microsoft;
              const added = { tokenAddress: tokenAddress(''), clientId: '', scope };
              setValues({ ...values, ...server, application: added });
            }
          }}
        >
          <option value="password">{t('mail.signInPassword')}</option>
          <option value="microsoft">{t('mail.signInMicrosoft')}</option>
          {application && tenant === undefined && (
            <option value="other">{t('mail.signInOther')}</option>
          )}
        </select>
      </div>
      {application && tenant !== undefined && (
        <>
          <div className="form-field">
            <label htmlFor={`${id}-tenant`}>{t('mail.tenant')}</label>
            <input
              id={`${id}-tenant`}
              autoComplete="off"
              spellCheck={false}
              required
              value={decodeURIComponent(tenant ?? '')}
              onChange={(event) => {
                const address = tokenAddress(event.target.value);
                setValues({ ...values, application: { ...application, tokenAddress: address } });
              }}
            />
          </div>
          <div className="form-field">
            <label htmlFor={`${id}-client`}>{t('mail.clientId')}</label>
            <input
              id={`${id}-client`}
              autoComplete="off"
              spellCheck={false}
              required
              value={application.clientId}
              onChange={(event) => {
                const clientId = event.target.value.trim();
                setValues({ ...values, application: { ...application, clientId } });
              }}
            />
          </div>
        </>
      )}
      {input('host')}
      <div className="form-field">
        <label htmlFor={`${id}-encryption`}>{t('mail.encryption')}</label>
        <select
          id={`${id}-encryption`}
          value={values.startsPlain ? 'startTls' : 'immediate'}
          onChange={(event) => {
            const startsPlain = event.target.value === 'startTls';
            setValues({ ...values, startsPlain, port: startsPlain ? 587 : 465 });
          }}
        >
          <option value="startTls">{t('mail.startsPlain')}</option>
          <option value="immediate">{t('mail.immediate')}</option>
        </select>
      </div>
      <div className="form-field">
        <label htmlFor={`${id}-port`}>{t('mail.port')}</label>
        <input
          id={`${id}-port`}
          type="number"
          min={1}
          max={65535}
          required
          value={values.port}
          onChange={(event) => {
            setValues({ ...values, port: event.target.valueAsNumber });
          }}
        />
      </div>
      {input('username')}
      <SecretInput
        label={t(application ? 'mail.clientSecret' : 'mail.password')}
        value={password}
        onChange={setPassword}
        required={values.username !== '' && (password !== null || isOther)}
      />
      {input('sender')}
      <div className="form-field">
        <label htmlFor={`${id}-language`}>{t('mail.language')}</label>
        <select
          id={`${id}-language`}
          value={values.language}
          onChange={(event) => {
            setValues({ ...values, language: event.target.value === 'ru' ? 'ru' : 'en' });
          }}
        >
          <option value="en" lang="en">
            English
          </option>
          <option value="ru" lang="ru">
            Русский
          </option>
        </select>
      </div>
      <button type="submit" className="primary" disabled={busy}>
        {t('common.save')}
      </button>
      {!isNew && (
        <button type="button" className="secondary" disabled={busy} onClick={onRemove}>
          {t('mail.remove')}
        </button>
      )}
    </form>
  );
}
