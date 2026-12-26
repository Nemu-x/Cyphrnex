import {
  errorCode,
  type ErrorCode,
  type OpenVault,
  type QrDrawing,
  type RecordSummary,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { SecretInput } from '@cyphrnex/vault-ui';
import { useState } from 'react';
import { QrCode } from './QrCode.tsx';

/** Shows the QR codes of a record again, after the master password was entered. */
export function OtpTransfer({ vault, record }: { vault: OpenVault; record: RecordSummary }) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState('');
  const [drawings, setDrawings] = useState<QrDrawing[]>([]);
  const [error, setError] = useState<ErrorCode | null>(null);
  const [busy, setBusy] = useState(false);

  function close() {
    setOpen(false);
    setPassword('');
    setDrawings([]);
    setError(null);
  }

  async function show() {
    setBusy(true);
    setError(null);
    try {
      await vault.security.confirm(password);
      setDrawings(record.otps.map((_, index) => vault.otpQrCode(record.id, index)));
      setPassword('');
    } catch (cause) {
      setError(errorCode(cause));
    }
    setBusy(false);
  }

  if (!open) {
    return (
      <button
        type="button"
        className="link block"
        onClick={() => {
          setOpen(true);
        }}
      >
        {t('otpTransfer.open')}
      </button>
    );
  }
  if (drawings.length > 0) {
    return (
      <section aria-label={t('otpTransfer.open')}>
        <p className="hint">{t('otpTransfer.warning')}</p>
        {drawings.map((drawing, index) => {
          const otp = record.otps[index];
          const name = [otp?.issuer, otp?.account].filter(Boolean).join(' · ') || record.title;
          return (
            <figure key={index} className="otp-transfer">
              <QrCode drawing={drawing} label={t('otpTransfer.code', { name })} />
              <figcaption>{name}</figcaption>
            </figure>
          );
        })}
        <button type="button" className="secondary" onClick={close}>
          {t('otpTransfer.close')}
        </button>
      </section>
    );
  }
  return (
    <form
      className="form confirm"
      aria-label={t('otpTransfer.open')}
      onSubmit={(event) => {
        event.preventDefault();
        void show();
      }}
    >
      <p>{t('otpTransfer.hint')}</p>
      <SecretInput
        label={t('welcome.password')}
        value={password}
        onChange={setPassword}
        required
        autoComplete="current-password"
      />
      <button type="submit" className="primary" disabled={busy}>
        {t(busy ? 'common.working' : 'otpTransfer.show')}
      </button>
      <button type="button" className="secondary" onClick={close}>
        {t('common.cancel')}
      </button>
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
    </form>
  );
}
