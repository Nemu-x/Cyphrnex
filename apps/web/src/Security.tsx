import {
  errorCode,
  type ErrorCode,
  type OpenVault,
  type PendingRecoveryCode,
  type SecurityOverview,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { SecretInput, useCopy } from '@cyphrnex/vault-ui';
import { useCallback, useEffect, useState } from 'react';
import { Card, Columns } from './Card.tsx';
import { NewPassword, newPasswordProblem } from './NewPassword.tsx';
import { SaveCode } from './SaveCode.tsx';
import { SecondFactors } from './SecondFactors.tsx';
import { useConfirmed } from './useConfirmed.tsx';
import { useFormat } from './useFormat.ts';

/** Everything about signing in: factors, sessions, master password, recovery code. */
export function Security({ vault, onSignedOut }: { vault: OpenVault; onSignedOut: () => void }) {
  const { t } = useTranslation();
  const { security } = vault;
  const [overview, setOverview] = useState<SecurityOverview | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);

  const load = useCallback(
    () =>
      security.overview().then(
        (next) => {
          setOverview(next);
          setError(null);
        },
        (cause: unknown) => {
          setError(errorCode(cause));
        },
      ),
    [security],
  );
  useEffect(() => {
    void load();
  }, [load]);

  return (
    <>
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      <Columns>
        <>
          {overview && (
            <>
              <Card>
                <SecondFactors
                  security={security}
                  overview={overview}
                  required={vault.administration !== null || vault.policies.secondFactorRequired}
                  onChanged={load}
                />
              </Card>
              <Card>
                <Sessions vault={vault} sessions={overview.sessions} onChanged={load} />
              </Card>
            </>
          )}
        </>
        <>
          <Card>
            <Connection vault={vault} />
          </Card>
          <Card>
            <MasterPassword vault={vault} onChanged={load} onSignedOut={onSignedOut} />
          </Card>
          <Card>
            <RecoveryCode vault={vault} onChanged={load} />
          </Card>
        </>
      </Columns>
    </>
  );
}

interface SectionProps {
  vault: OpenVault;
  onChanged: () => Promise<void>;
}

function Sessions({
  vault,
  sessions,
  onChanged,
}: SectionProps & { sessions: SecurityOverview['sessions'] }) {
  const { t } = useTranslation();
  const { date } = useFormat();
  const { run, busy, status } = useConfirmed(vault.security);
  const end = (action: () => Promise<void>) =>
    run(async () => {
      await action();
      await onChanged();
    });

  return (
    <>
      <h2>{t('security.sessions')}</h2>
      {status}
      <ul>
        {sessions.map((session) => {
          const client = session.client || t('security.unknownClient');
          return (
            <li key={session.id}>
              <span className="entry-text">
                <b>
                  {client}
                  {session.current && ` · ${t('security.thisSession')}`}
                </b>
                <span>
                  {t('security.sessionTimes', {
                    created: date(session.createdAt),
                    used: date(session.lastUsedAt),
                  })}
                </span>
              </span>
              {!session.current && (
                <button
                  type="button"
                  className="secondary"
                  disabled={busy}
                  aria-label={`${t('security.endSession')}: ${client}`}
                  onClick={() => void end(() => vault.security.endSession(session.id))}
                >
                  {t('security.endSession')}
                </button>
              )}
            </li>
          );
        })}
      </ul>
      {sessions.length > 1 && (
        <button
          type="button"
          className="secondary"
          disabled={busy}
          onClick={() => void end(() => vault.security.endOtherSessions())}
        >
          {t('security.endOtherSessions')}
        </button>
      )}
    </>
  );
}

/** A code for the browser extension, which cannot use passkeys or a company account. */
function Connection({ vault }: { vault: OpenVault }) {
  const { t } = useTranslation();
  const { run, busy, status } = useConfirmed(vault.security);
  const { message, copy } = useCopy();
  const [code, setCode] = useState('');

  return (
    <>
      <h2>{t('connection.title')}</h2>
      <p className="hint">{t('connection.hint')}</p>
      {status}
      {code && (
        <>
          <output className="recovery-code mono">{code}</output>
          <p>{t('connection.warning')}</p>
        </>
      )}
      <div className="form-actions">
        {code && (
          <button
            type="button"
            className="primary"
            onClick={() => void copy(t('connection.code'), code)}
          >
            {t('field.copy', { field: t('connection.code') })}
          </button>
        )}
        <button
          type="button"
          className="secondary"
          disabled={busy}
          onClick={() =>
            void run(async () => {
              setCode(await vault.security.createConnectionCode());
            })
          }
        >
          {t(code ? 'connection.again' : 'connection.create')}
        </button>
      </div>
      <p className="message" role="status">
        {message}
      </p>
    </>
  );
}

const emptyPassword = { password: '', repeated: '' };

function MasterPassword({
  vault,
  onChanged,
  onSignedOut,
}: SectionProps & { onSignedOut: () => void }) {
  const { t } = useTranslation();
  const { run, busy, status } = useConfirmed(vault.security);
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState(emptyPassword);
  const [problem, setProblem] = useState<ReturnType<typeof newPasswordProblem>>(null);
  const [changed, setChanged] = useState(false);
  const [withKeys, setWithKeys] = useState(false);
  const [pending, setPending] = useState<PendingRecoveryCode | null>(null);
  const minLength = vault.policies.minPasswordLength;

  if (pending) {
    return (
      <>
        <h2>{t('security.changePassword')}</h2>
        <p>{t('security.replaceKeysLast')}</p>
        {status}
        <SaveCode
          pending={pending}
          busy={busy}
          error={null}
          onConfirm={() =>
            void run(async () => {
              await pending.confirm();
              onSignedOut();
            })
          }
          onCancel={() => {
            setPending(null);
          }}
        />
      </>
    );
  }
  return (
    <>
      <h2>{t('security.changePassword')}</h2>
      <p className="hint">{t('security.changePasswordHint')}</p>
      <form
        className="form"
        onSubmit={(event) => {
          event.preventDefault();
          const found = newPasswordProblem(next, minLength);
          setProblem(found);
          setChanged(false);
          if (found) return;
          void run(async () => {
            await vault.security.confirm(current);
            if (withKeys) {
              setPending(await vault.security.changePasswordAndKeys(next.password));
              setCurrent('');
              setNext(emptyPassword);
              return;
            }
            await vault.security.changePassword(next.password);
            setCurrent('');
            setNext(emptyPassword);
            setChanged(true);
            await onChanged();
          });
        }}
      >
        <SecretInput
          label={t('security.currentPassword')}
          value={current}
          onChange={setCurrent}
          required
          autoComplete="current-password"
        />
        <NewPassword
          label={t('welcome.newPassword')}
          value={next}
          minLength={minLength}
          onChange={setNext}
        />
        <label className="choice">
          <input
            type="checkbox"
            checked={withKeys}
            onChange={(event) => {
              setWithKeys(event.target.checked);
            }}
          />
          {t('security.replaceKeys')}
        </label>
        {withKeys && <p className="hint">{t('security.replaceKeysHint')}</p>}
        <p className="error" role="alert">
          {problem && t(`error.${problem}`)}
        </p>
        {status}
        <p className="message" role="status">
          {changed && t('security.passwordChanged')}
        </p>
        <button type="submit" className="primary" disabled={busy}>
          {t(busy ? 'common.working' : 'security.changePassword')}
        </button>
      </form>
    </>
  );
}

function RecoveryCode({ vault, onChanged }: SectionProps) {
  const { t } = useTranslation();
  const { run, busy, status } = useConfirmed(vault.security);
  const [pending, setPending] = useState<PendingRecoveryCode | null>(null);
  const [renewed, setRenewed] = useState(false);

  return (
    <>
      <h2>{t('welcome.recoveryCode')}</h2>
      <p className="hint">{t('security.renewRecoveryHint')}</p>
      {status}
      <p className="message" role="status">
        {renewed && t('security.recoveryRenewed')}
      </p>
      {pending ? (
        <SaveCode
          pending={pending}
          busy={busy}
          error={null}
          onConfirm={() =>
            void run(async () => {
              await pending.confirm();
              setPending(null);
              setRenewed(true);
              await onChanged();
            })
          }
          onCancel={() => {
            setPending(null);
          }}
        />
      ) : (
        <button
          type="button"
          className="secondary"
          onClick={() => {
            setRenewed(false);
            setPending(vault.security.renewRecoveryCode());
          }}
        >
          {t('security.renewRecovery')}
        </button>
      )}
    </>
  );
}
