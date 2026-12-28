import {
  errorCode,
  type AccountEntry,
  type AccountSecurity,
  type Administration as Server,
  type ErrorCode,
} from '@cyphrnex/api-client';
import { serverEventKinds, useTranslation } from '@cyphrnex/i18n';
import { useCopy } from '@cyphrnex/vault-ui';
import { useCallback, useEffect, useId, useState } from 'react';
import { Backups } from './Backups.tsx';
import { Card, Columns } from './Card.tsx';
import { EventLog } from './EventLog.tsx';
import { Mail } from './Mail.tsx';
import { Providers } from './Providers.tsx';
import { Rules } from './Rules.tsx';
import { Server as ServerState } from './Server.tsx';
import { Question } from './organization/Question.tsx';
import { useConfirmed } from './useConfirmed.tsx';
import { usePlatform } from './platform.ts';

interface Props {
  server: Server;
  security: AccountSecurity;
  /** Address of the person who is signed in. */
  email: string;
}

type People = Awaited<ReturnType<Server['people']>>;

export function Administration({ server, security, email }: Props) {
  const { t } = useTranslation();
  const [people, setPeople] = useState<People | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);
  const [deleting, setDeleting] = useState<string | null>(null);
  const confirmed = useConfirmed(security);

  const load = useCallback(
    () =>
      server.people().then(setPeople, (cause: unknown) => {
        setError(errorCode(cause));
      }),
    [server],
  );
  useEffect(() => {
    void load();
  }, [load]);

  async function run(action: () => Promise<void>) {
    await confirmed.run(async () => {
      try {
        await action();
      } finally {
        // Also after a failure: the list may be out of date.
        await load();
      }
    });
  }

  function changes({ id, administrator, disabled, secondFactor, linked }: AccountEntry) {
    const change = (state: { administrator: boolean; disabled: boolean }) => () =>
      server.change(id, state);
    return [
      {
        label: administrator ? ('admin.revoke' as const) : ('admin.grant' as const),
        action: change({ administrator: !administrator, disabled }),
      },
      {
        label: disabled ? ('admin.enable' as const) : ('admin.disable' as const),
        action: change({ administrator, disabled: !disabled }),
      },
      ...(secondFactor
        ? [
            {
              label: 'admin.resetSecondFactor' as const,
              action: () => server.resetSecondFactor(id),
            },
          ]
        : []),
      ...(linked
        ? [{ label: 'admin.unlink' as const, action: () => server.unlinkCompany(id) }]
        : []),
    ];
  }

  return (
    <main className="settings administration">
      <h1>{t('admin.title')}</h1>
      <p className="hint">{t('admin.hint')}</p>
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      {confirmed.status}
      <Columns>
        <>
          <Card>
            <h2>{t('admin.accounts')}</h2>
            <ul>
              {people?.accounts.map((account) => (
                <li key={account.id}>
                  <Person
                    email={account.email}
                    details={[
                      account.administrator && t('admin.administrator'),
                      account.disabled && t('admin.disabled'),
                      t(account.secondFactor ? 'admin.hasSecondFactor' : 'admin.noSecondFactor'),
                      account.linked && t('admin.linked'),
                      account.email === email && t('admin.you'),
                    ]}
                  />
                  {/* Nobody can lock themselves out by a wrong click. */}
                  {account.email !== email &&
                    changes(account).map(({ label, action }) => (
                      <button
                        key={label}
                        type="button"
                        className="secondary"
                        aria-label={`${t(label)}: ${account.email}`}
                        onClick={() => void run(action)}
                      >
                        {t(label)}
                      </button>
                    ))}
                  {account.email !== email && account.disabled && deleting !== account.id && (
                    <button
                      type="button"
                      className="danger"
                      aria-label={`${t('admin.delete')}: ${account.email}`}
                      onClick={() => {
                        setDeleting(account.id);
                      }}
                    >
                      {t('admin.delete')}
                    </button>
                  )}
                  {deleting === account.id && (
                    <Question
                      text={t('admin.deleteQuestion', { email: account.email })}
                      label={t('admin.delete')}
                      onCancel={() => {
                        setDeleting(null);
                      }}
                      onConfirm={() => {
                        setDeleting(null);
                        void run(() => server.deleteAccount(account.id));
                      }}
                    />
                  )}
                </li>
              ))}
            </ul>
            {people && people.invitations.length > 0 && (
              <>
                <h2>{t('admin.invitations')}</h2>
                <ul>
                  {people.invitations.map((invitation) => (
                    <li key={invitation.id}>
                      <Person
                        email={invitation.email}
                        details={[
                          invitation.administrator && t('admin.administrator'),
                          invitation.expired && t('admin.expired'),
                        ]}
                      />
                      <button
                        type="button"
                        className="secondary"
                        aria-label={`${t('admin.withdraw')}: ${invitation.email}`}
                        onClick={() => void run(() => server.withdraw(invitation.id))}
                      >
                        {t('admin.withdraw')}
                      </button>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </Card>
          <Card>
            <Invite server={server} security={security} onChanged={load} />
          </Card>
          <Card>
            <Rules server={server} security={security} />
          </Card>
        </>
        <>
          <Card>
            <ServerState server={server} security={security} />
          </Card>
          <Card>
            <Backups server={server} />
          </Card>
          <Card>
            <Mail server={server} security={security} />
          </Card>
          <Card>
            <Providers server={server} security={security} />
          </Card>
        </>
      </Columns>
      <EventLog load={server.events} kinds={serverEventKinds} />
    </main>
  );
}

function Person({ email, details }: { email: string; details: (string | false)[] }) {
  return (
    <span className="entry-text">
      <b>{email}</b>
      <span>{details.filter(Boolean).join(' · ')}</span>
    </span>
  );
}

function Invite({
  server,
  security,
  onChanged,
}: Pick<Props, 'server' | 'security'> & { onChanged: () => Promise<void> }) {
  const { t } = useTranslation();
  const id = useId();
  const platform = usePlatform();
  const { message, copy } = useCopy();
  const [email, setEmail] = useState('');
  const [administrator, setAdministrator] = useState(false);
  const [invited, setInvited] = useState<{ email: string; code: string; emailed: boolean } | null>(
    null,
  );
  const { run, busy, status } = useConfirmed(security);

  async function submit() {
    setInvited(null);
    await run(async () => {
      setInvited({ email, ...(await server.invite(email, administrator)) });
      setEmail('');
      setAdministrator(false);
      await onChanged();
    });
  }

  return (
    <>
      <h2>{t('admin.invite')}</h2>
      <form
        className="form"
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        <div className="form-field">
          <label htmlFor={id}>{t('field.email')}</label>
          <input
            id={id}
            type="email"
            autoComplete="off"
            required
            value={email}
            onChange={(event) => {
              setEmail(event.target.value);
            }}
          />
        </div>
        <label className="choice">
          <input
            type="checkbox"
            checked={administrator}
            onChange={(event) => {
              setAdministrator(event.target.checked);
            }}
          />
          {t('admin.asAdministrator')}
        </label>
        <button type="submit" className="primary" disabled={busy}>
          {t('admin.inviteSubmit')}
        </button>
      </form>
      {status}
      {invited && (
        <div role="status">
          <p>
            {t(invited.emailed ? 'admin.emailed' : 'admin.invited', {
              email: invited.email,
              address: platform.server,
            })}
          </p>
          <output className="recovery-code mono">{invited.code}</output>
          <button
            type="button"
            className="secondary"
            onClick={() => void copy(t('welcome.invitationCode'), invited.code)}
          >
            {t('field.copy', { field: t('welcome.invitationCode') })}
          </button>
        </div>
      )}
      <p className="message" role="status">
        {message}
      </p>
    </>
  );
}
