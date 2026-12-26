import { otpErrorCode, Totp, type OtpErrorCode } from '@cyphrnex/client-core';
import { useTranslation } from '@cyphrnex/i18n';
import { useState } from 'react';
import { createEntry, type OtpEntry } from './otps.ts';

interface Props {
  entries: OtpEntry[];
  onAdd: (entry: OtpEntry) => void;
}

export function AddOtpForm({ entries, onAdd }: Props) {
  const { t } = useTranslation();
  const [secret, setSecret] = useState('');
  const [issuer, setIssuer] = useState('');
  const [account, setAccount] = useState('');
  const [error, setError] = useState<OtpErrorCode | 'duplicate' | null>(null);
  const isUri = /^\s*otpauth:/i.test(secret);

  function submit() {
    let totp: Totp;
    try {
      totp = isUri ? Totp.fromUri(secret) : Totp.fromSecret(secret, issuer, account);
    } catch (cause) {
      setError(otpErrorCode(cause));
      return;
    }
    if (entries.some((entry) => entry.totp.isSameEnrolment(totp))) {
      totp.free();
      setError('duplicate');
      return;
    }
    onAdd(createEntry(totp));
    setSecret('');
    setIssuer('');
    setAccount('');
    setError(null);
  }

  return (
    <form
      className="add-otp"
      onSubmit={(event) => {
        event.preventDefault();
        submit();
      }}
    >
      <h2>{t('authenticator.add')}</h2>
      <p>{t('authenticator.addHint')}</p>
      <label>
        {t('authenticator.secret')}
        <input
          // Concealed like a password, but password managers must not offer to save it.
          type="password"
          autoComplete="off"
          value={secret}
          aria-invalid={error !== null}
          aria-describedby="add-otp-error"
          onChange={(event) => {
            setSecret(event.target.value);
            setError(null);
          }}
        />
      </label>
      {!isUri && (
        <div className="form-row">
          <label>
            {t('authenticator.issuer')}
            <input
              type="text"
              autoComplete="off"
              value={issuer}
              onChange={(event) => {
                setIssuer(event.target.value);
              }}
            />
          </label>
          <label>
            {t('authenticator.account')}
            <input
              type="text"
              autoComplete="off"
              value={account}
              onChange={(event) => {
                setAccount(event.target.value);
              }}
            />
          </label>
        </div>
      )}
      <p id="add-otp-error" className="error" role="alert">
        {error && t(`authenticator.error.${error}`)}
      </p>
      <button type="submit" className="primary">
        {t('authenticator.submit')}
      </button>
    </form>
  );
}
