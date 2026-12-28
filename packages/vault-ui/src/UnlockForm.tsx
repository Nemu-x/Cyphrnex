import { errorCode, type ErrorCode, type LockedVault, type OpenVault } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useEffect, useState } from 'react';
import { SecretInput } from './SecretInput.tsx';

interface Props {
  locked: LockedVault;
  onOpen: (vault: OpenVault) => void;
  /** The session is over, or the person ended it. */
  onSignedOut: (expired: boolean) => void;
}

/** Opens a vault again whose session still exists. Needs the master password or a passkey. */
export function UnlockForm({ locked, onOpen, onSignedOut }: Props) {
  const { t } = useTranslation();
  const [password, setPassword] = useState('');
  const [error, setError] = useState<ErrorCode | null>(null);
  const [busy, setBusy] = useState(false);
  const [passkey, setPasskey] = useState(false);

  useEffect(() => {
    let current = true;
    locked.canUsePasskey().then(
      (usable) => {
        if (current) setPasskey(usable);
      },
      // Without a connection. Unlocking then shows the reason.
      () => undefined,
    );
    return () => {
      current = false;
    };
  }, [locked]);

  async function open(unlock: () => Promise<OpenVault>) {
    setBusy(true);
    setError(null);
    try {
      onOpen(await unlock());
      // Usually this form is gone now, unless the vault was locked again meanwhile.
      setPassword('');
      setBusy(false);
    } catch (cause) {
      const reason = errorCode(cause);
      if (reason === 'unauthenticated') {
        onSignedOut(true);
        return;
      }
      setError(reason);
      setBusy(false);
    }
  }

  return (
    <>
      <form
        className="form"
        onSubmit={(event) => {
          event.preventDefault();
          void open(() => locked.unlock(password));
        }}
      >
        <h1>{t('locked.title')}</h1>
        <p className="hint">{locked.email}</p>
        {passkey && (
          <button
            type="button"
            className="primary wide"
            disabled={busy}
            onClick={() => void open(() => locked.unlockWithPasskey())}
          >
            {t('locked.unlockWithPasskey')}
          </button>
        )}
        {passkey && <p className="hint">{t('welcome.passkeyElse')}</p>}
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
        <button
          type="submit"
          className={`${passkey ? 'secondary' : 'primary'} wide`}
          disabled={busy}
        >
          {t(busy ? 'common.working' : 'locked.unlock')}
        </button>
      </form>
      <button
        type="button"
        className="link"
        disabled={busy}
        onClick={() => {
          // An unreachable server ends the session by itself.
          locked.signOut().catch(() => undefined);
          onSignedOut(false);
        }}
      >
        {t('locked.signOut')}
      </button>
    </>
  );
}
