import { errorCode, type ErrorCode, type LockedVault, type OpenVault } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useState } from 'react';
import { SecretInput } from './SecretInput.tsx';

interface Props {
  locked: LockedVault;
  onOpen: (vault: OpenVault) => void;
  /** The session is over, or the person ended it. */
  onSignedOut: (expired: boolean) => void;
}

/** Opens a vault again whose session still exists. Needs the master password only. */
export function UnlockForm({ locked, onOpen, onSignedOut }: Props) {
  const { t } = useTranslation();
  const [password, setPassword] = useState('');
  const [error, setError] = useState<ErrorCode | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      onOpen(await locked.unlock(password));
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
          void submit();
        }}
      >
        <h1>{t('locked.title')}</h1>
        <p className="hint">{locked.email}</p>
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
