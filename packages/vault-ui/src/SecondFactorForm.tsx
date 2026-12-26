import { errorCode, type ErrorCode, type OpenVault, type SecondFactor } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useId, useState } from 'react';

interface Props {
  factor: SecondFactor;
  onOpen: (vault: OpenVault) => void;
  onCancel: () => void;
}

/** The second step of signing in. */
export function SecondFactorForm({ factor, onOpen, onCancel }: Props) {
  const { t } = useTranslation();
  const id = useId();
  const [code, setCode] = useState('');
  const [error, setError] = useState<ErrorCode | null>(null);
  const [busy, setBusy] = useState(false);

  async function run(open: () => Promise<OpenVault>) {
    setBusy(true);
    setError(null);
    try {
      onOpen(await open());
    } catch (cause) {
      setError(errorCode(cause));
      setBusy(false);
    }
  }

  return (
    <form
      className="form"
      onSubmit={(event) => {
        event.preventDefault();
        void run(() => factor.withCode(code));
      }}
    >
      <h1>{t('secondFactor.title')}</h1>
      {factor.canUsePasskey && (
        <button
          type="button"
          className="primary wide"
          disabled={busy}
          onClick={() => void run(() => factor.withPasskey())}
        >
          {t('secondFactor.usePasskey')}
        </button>
      )}
      {factor.hasPasskey && !factor.canUsePasskey && (
        <p className="hint">{t('secondFactor.passkeyUnavailable')}</p>
      )}
      <div className="form-field second-factor-code">
        <label htmlFor={id}>
          {t(factor.totp ? 'secondFactor.code' : 'secondFactor.backupCode')}
        </label>
        <input
          id={id}
          type="text"
          className="mono"
          autoComplete="one-time-code"
          autoCapitalize="characters"
          spellCheck={false}
          autoFocus
          required
          aria-describedby={`${id}-hint`}
          value={code}
          onChange={(event) => {
            setCode(event.target.value);
          }}
        />
        <p id={`${id}-hint`} className="hint">
          {t(factor.totp ? 'secondFactor.codeHint' : 'secondFactor.backupCodeHint')}
        </p>
      </div>
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      <div className="form-actions">
        <button
          type="submit"
          className={factor.canUsePasskey ? 'secondary' : 'primary'}
          disabled={busy}
        >
          {t(busy ? 'common.working' : 'secondFactor.submit')}
        </button>
        <button type="button" className="secondary" disabled={busy} onClick={onCancel}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}
