import {
  errorCode,
  type Accounts,
  type ErrorCode,
  type OpenVault,
  type SecondFactor,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { ConnectionCodeField, SecondFactorForm, SecretInput } from '@cyphrnex/vault-ui';
import { useEffect, useId, useState } from 'react';
import { Brand } from './Brand.tsx';

interface Props {
  server: string;
  accounts: Accounts;
  /** Whether a locked vault could not be opened again, because its session is over. */
  expired: boolean;
  onOpen: (vault: OpenVault) => void;
  onChangeServer: () => void;
}

/** The complete sign-in, for a new session. */
export function SignIn({ server, accounts, expired, onOpen, onChangeServer }: Props) {
  const { t } = useTranslation();
  const id = useId();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  /** Null while nobody needs it. */
  const [code, setCode] = useState<string | null>(null);
  const [secondFactor, setSecondFactor] = useState<SecondFactor | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let removed = false;
    accounts.setup().then(
      ({ companySignInRequired }) => {
        if (!removed && companySignInRequired) setCode((known) => known ?? '');
      },
      // The sign-in itself reports what is wrong.
      () => undefined,
    );
    return () => {
      removed = true;
    };
  }, [accounts]);

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      const result = await accounts.signIn(email, password, code?.trim() || undefined);
      if ('vault' in result) onOpen(result.vault);
      else setSecondFactor(result.secondFactor);
    } catch (cause) {
      const reason = errorCode(cause);
      setError(reason);
      if (reason === 'companySignInRequired') setCode((known) => known ?? '');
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
        {expired && <p role="status">{t('locked.sessionEnded')}</p>}
        <div className="form-field">
          <label htmlFor={`${id}-email`}>{t('field.email')}</label>
          <input
            id={`${id}-email`}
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
        <ConnectionCodeField value={code} onChange={setCode} />
        <p className="error" role="alert">
          {error &&
            t(
              error === 'companySignInRequired'
                ? 'connection.companyNeeded'
                : error === 'wrongCode'
                  ? 'connection.wrong'
                  : `error.${error}`,
            )}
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
