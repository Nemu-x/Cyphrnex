import {
  errorCode,
  type AccountEntry,
  type Administration as Server,
  type ErrorCode,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useCopy } from '@cyphrnex/vault-ui';
import { useCallback, useEffect, useId, useState } from 'react';
import { Backups } from './Backups.tsx';
import { Rules } from './Rules.tsx';

interface Props {
  server: Server;
  /** Address of the person who is signed in. */
  email: string;
}

type People = Awaited<ReturnType<Server['people']>>;

export function Administration({ server, email }: Props) {
  const { t } = useTranslation();
  const [people, setPeople] = useState<People | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);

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
    setError(null);
    try {
      await action();
    } catch (cause) {
      setError(errorCode(cause));
    }
    // Also after a failure: the list may be out of date.
    await load();
  }

  function changes({ id, administrator, disabled, secondFactor }: AccountEntry) {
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
    ];
  }

  return (
    <main className="settings administration">
      <h1>{t('admin.title')}</h1>
      <p className="hint">{t('admin.hint')}</p>
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      <Invite server={server} onChanged={load} />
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
      <Backups server={server} />
      <Rules server={server} />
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

function Invite({ server, onChanged }: { server: Server; onChanged: () => Promise<void> }) {
  const { t } = useTranslation();
  const id = useId();
  const { message, copy } = useCopy();
  const [email, setEmail] = useState('');
  const [administrator, setAdministrator] = useState(false);
  const [invited, setInvited] = useState<{ email: string; code: string } | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);

  async function submit() {
    setError(null);
    setInvited(null);
    try {
      setInvited({ email, code: await server.invite(email, administrator) });
      setEmail('');
      setAdministrator(false);
    } catch (cause) {
      setError(errorCode(cause));
    }
    await onChanged();
  }

  return (
    <form
      className="form"
      onSubmit={(event) => {
        event.preventDefault();
        void submit();
      }}
    >
      <h2>{t('admin.invite')}</h2>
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
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      <button type="submit" className="primary">
        {t('admin.inviteSubmit')}
      </button>
      {invited && (
        <div role="status">
          <p>{t('admin.invited', { email: invited.email, address: location.origin })}</p>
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
    </form>
  );
}
