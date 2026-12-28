import {
  passkeysSupported,
  type AccountSecurity,
  type SecurityOverview,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useCopy } from '@cyphrnex/vault-ui';
import { useId, useState } from 'react';
import { QrCode } from './QrCode.tsx';
import { useConfirmed } from './useConfirmed.tsx';
import { useFormat } from './useFormat.ts';
import { usePlatform } from './platform.ts';

interface Props {
  security: AccountSecurity;
  overview: SecurityOverview;
  /** Whether the last factor must not be removed. */
  required: boolean;
  onChanged: () => Promise<void>;
}

type Enrolment = Awaited<ReturnType<AccountSecurity['startTotp']>>;

export function SecondFactors({ security, overview, required, onChanged }: Props) {
  const { t } = useTranslation();
  const { desktop } = usePlatform();
  const { date } = useFormat();
  const id = useId();
  const { run, busy, status } = useConfirmed(security);
  const { message, copy } = useCopy();
  const [enrolment, setEnrolment] = useState<Enrolment | null>(null);
  const [code, setCode] = useState('');
  const [passkeyName, setPasskeyName] = useState('');
  const [backupCodes, setBackupCodes] = useState<string[]>([]);
  const { totp, passkeys } = overview;
  const enabled = totp || passkeys.length > 0;
  const opening = passkeys.filter(({ unlocks }) => unlocks).length;
  const isLast = required && Number(totp) + passkeys.length === 1;

  async function finish(codes: string[]) {
    if (codes.length > 0) setBackupCodes(codes);
    else await onChanged();
  }

  if (backupCodes.length > 0) {
    return (
      <div className="form">
        <h2>{t('secondFactor.backupCodes')}</h2>
        <p>{t('secondFactor.saveBackupCodes')}</p>
        <output className="recovery-code mono">
          {backupCodes.map((backupCode) => (
            <span key={backupCode}>{backupCode}</span>
          ))}
        </output>
        <div className="form-actions">
          <button
            type="button"
            className="secondary"
            onClick={() => void copy(t('secondFactor.backupCodes'), backupCodes.join('\n'))}
          >
            {t('field.copy', { field: t('secondFactor.backupCodes') })}
          </button>
          <button
            type="button"
            className="primary"
            onClick={() => {
              setBackupCodes([]);
              void onChanged();
            }}
          >
            {t('secondFactor.backupCodesSaved')}
          </button>
        </div>
        <p className="message" role="status">
          {message}
        </p>
      </div>
    );
  }

  return (
    <>
      <h2>{t('secondFactor.heading')}</h2>
      <p className="hint">{t('secondFactor.hint')}</p>
      {status}
      <ul>
        <li>
          <span className="entry-text">
            <b>{t('secondFactor.app')}</b>
            <span>{t(totp ? 'secondFactor.active' : 'secondFactor.inactive')}</span>
          </span>
          {totp ? (
            <button
              type="button"
              className="secondary"
              disabled={busy || isLast}
              aria-label={`${t('secondFactor.remove')}: ${t('secondFactor.app')}`}
              onClick={() =>
                void run(async () => {
                  await security.removeTotp();
                  await onChanged();
                })
              }
            >
              {t('secondFactor.remove')}
            </button>
          ) : (
            !enrolment && (
              <button
                type="button"
                className="secondary"
                disabled={busy}
                onClick={() =>
                  void run(async () => {
                    setEnrolment(await security.startTotp());
                  })
                }
              >
                {t('secondFactor.setUpApp')}
              </button>
            )
          )}
        </li>
        {passkeys.map((passkey) => (
          <li key={passkey.id}>
            <span className="entry-text">
              <b>{passkey.name}</b>
              <span>
                {t(passkey.unlocks ? 'secondFactor.passkeyUnlocks' : 'secondFactor.passkey')} ·{' '}
                {passkey.lastUsedAt === null
                  ? t('secondFactor.neverUsed')
                  : t('secondFactor.lastUsed', { time: date(passkey.lastUsedAt) })}
              </span>
            </span>
            <button
              type="button"
              className="secondary"
              disabled={busy || isLast}
              aria-label={`${t('secondFactor.remove')}: ${passkey.name}`}
              onClick={() =>
                void run(async () => {
                  await security.removePasskey(passkey.id);
                  await onChanged();
                })
              }
            >
              {t('secondFactor.remove')}
            </button>
          </li>
        ))}
        {enabled && (
          <li>
            <span className="entry-text">
              <b>{t('secondFactor.backupCodes')}</b>
              <span>{t('secondFactor.backupCodesLeft', { count: overview.backupCodes })}</span>
            </span>
            <button
              type="button"
              className="secondary"
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  setBackupCodes(await security.renewBackupCodes());
                })
              }
            >
              {t('secondFactor.renewBackupCodes')}
            </button>
          </li>
        )}
      </ul>
      {isLast && <p className="hint">{t('secondFactor.lastRequired')}</p>}
      {opening === 1 && <p className="hint">{t('secondFactor.onePasskey')}</p>}
      {passkeys.length > opening && <p className="hint">{t('secondFactor.passkeyOnlyFactor')}</p>}
      {enrolment && (
        <form
          className="form"
          onSubmit={(event) => {
            event.preventDefault();
            void run(async () => {
              const codes = await enrolment.confirm(code);
              setEnrolment(null);
              setCode('');
              await finish(codes);
            });
          }}
        >
          <p>{t('secondFactor.scan')}</p>
          <QrCode drawing={enrolment.qr} label={t('secondFactor.qrCode')} />
          <p className="hint">{t('secondFactor.enterSecret')}</p>
          <output className="recovery-code mono">{enrolment.secret}</output>
          <div className="form-field">
            <label htmlFor={`${id}-code`}>{t('secondFactor.confirmCode')}</label>
            <input
              id={`${id}-code`}
              type="text"
              className="mono"
              inputMode="numeric"
              autoComplete="one-time-code"
              required
              value={code}
              onChange={(event) => {
                setCode(event.target.value);
              }}
            />
          </div>
          <div className="form-actions">
            <button type="submit" className="primary" disabled={busy}>
              {t('secondFactor.confirm')}
            </button>
            <button
              type="button"
              className="secondary"
              onClick={() => {
                setEnrolment(null);
                setCode('');
              }}
            >
              {t('common.cancel')}
            </button>
          </div>
        </form>
      )}
      {desktop ? (
        <p className="hint">{t('desktop.passkeys')}</p>
      ) : passkeysSupported() ? (
        <form
          className="form form-row"
          onSubmit={(event) => {
            event.preventDefault();
            void run(async () => {
              const codes = await security.addPasskey(passkeyName);
              setPasskeyName('');
              await finish(codes);
            });
          }}
        >
          <div className="form-field">
            <label htmlFor={`${id}-passkey`}>{t('secondFactor.passkeyName')}</label>
            <input
              id={`${id}-passkey`}
              type="text"
              autoComplete="off"
              maxLength={64}
              required
              value={passkeyName}
              onChange={(event) => {
                setPasskeyName(event.target.value);
              }}
            />
          </div>
          <button type="submit" className="secondary" disabled={busy}>
            {t('secondFactor.addPasskey')}
          </button>
        </form>
      ) : (
        <p className="hint">{t('secondFactor.passkeysUnsupported')}</p>
      )}
    </>
  );
}
