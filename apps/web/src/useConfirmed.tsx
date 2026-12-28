import { errorCode, type AccountSecurity, type ErrorCode } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { SecretInput } from '@cyphrnex/vault-ui';
import { useState } from 'react';

/**
 * Runs changes to the sign-in settings. If the server wants a confirmation first, `prompt`
 * asks for the master password or a passkey, and then continues with the same change.
 */
export function useConfirmed(security: AccountSecurity) {
  const { t } = useTranslation();
  const [waiting, setWaiting] = useState<(() => Promise<void>) | null>(null);
  const [password, setPassword] = useState('');
  const [error, setError] = useState<ErrorCode | null>(null);
  const [busy, setBusy] = useState(false);
  const [passkey, setPasskey] = useState(false);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await action();
      setWaiting(null);
    } catch (cause) {
      const code = errorCode(cause);
      if (code === 'confirmationRequired') {
        setPasskey(await security.canConfirmWithPasskey().catch(() => false));
        setWaiting(() => action);
      } else setError(code);
    }
    setBusy(false);
  }

  const confirmed = (confirm: () => Promise<void>, action: () => Promise<void>) =>
    run(async () => {
      await confirm();
      setPassword('');
      setWaiting(null);
      await action();
    });

  const prompt = waiting && (
    <form
      className="form confirm"
      aria-label={t('security.confirm')}
      onSubmit={(event) => {
        event.preventDefault();
        void confirmed(() => security.confirm(password), waiting);
      }}
    >
      <p>{t('security.confirmHint')}</p>
      <SecretInput
        label={t('welcome.password')}
        value={password}
        onChange={setPassword}
        required
        autoComplete="current-password"
      />
      <button type="submit" className="primary" disabled={busy}>
        {t(busy ? 'common.working' : 'security.confirm')}
      </button>
      {passkey && (
        <button
          type="button"
          className="secondary"
          disabled={busy}
          onClick={() => void confirmed(() => security.confirmWithPasskey(), waiting)}
        >
          {t('security.confirmWithPasskey')}
        </button>
      )}
      <button
        type="button"
        className="secondary"
        disabled={busy}
        onClick={() => {
          setWaiting(null);
          setPassword('');
          setError(null);
        }}
      >
        {t('common.cancel')}
      </button>
    </form>
  );
  const status = (
    <>
      {prompt}
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
    </>
  );
  return { run, busy, status, isWaiting: waiting !== null };
}
