import { roles, type MemberEntry, type Role } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useCopy } from '@cyphrnex/vault-ui';
import { useId, useState } from 'react';
import { useConfirmed } from '../useConfirmed.tsx';
import { Question } from './Question.tsx';
import type { SectionProps } from './Organizations.tsx';
import { useAccessChange } from './useAccessChange.tsx';
import { usePlatform } from '../platform.ts';

export function People({ vault, organization, server, details, names, onChanged }: SectionProps) {
  const { t } = useTranslation();
  const [removing, setRemoving] = useState<MemberEntry | null>(null);
  const confirmed = useConfirmed(vault.security);
  const change = useAccessChange(vault.security, names, onChanged);
  const busy = confirmed.busy || change.busy;
  // Administrators manage only those below them. The server decides in the end.
  const manageable = roles.filter(
    (role) => organization.role === 'owner' || roles.indexOf(role) < roles.indexOf('administrator'),
  );

  function run(action: () => Promise<void>) {
    return confirmed.run(async () => {
      try {
        await action();
      } finally {
        await onChanged();
      }
    });
  }

  return (
    <>
      <Invite server={server} roles={manageable} onChanged={onChanged} vault={vault} />
      {confirmed.status}
      {organization.lacking.map(({ account, email }) => (
        <div
          key={account}
          className="confirm"
          role="group"
          aria-label={`${t('organization.handOver')}: ${email}`}
        >
          <p>{t('organization.lacking', { email })}</p>
          <button
            type="button"
            className="primary"
            disabled={busy}
            onClick={() => void run(() => server.handOver(account))}
          >
            {t('organization.handOver')}
          </button>
        </div>
      ))}
      {details.invitations.length > 0 && (
        <>
          <h2>{t('organization.invitations')}</h2>
          <ul>
            {details.invitations.map(({ id, email, role, accepted, expired }) => (
              <li key={id}>
                <span className="entry-text">
                  <b>{email}</b>
                  <span>
                    {[
                      t(`role.${role}`),
                      accepted && t('organization.accepted'),
                      expired && t('admin.expired'),
                    ]
                      .filter(Boolean)
                      .join(' · ')}
                  </span>
                </span>
                {manageable.includes(role) && (
                  <button
                    type="button"
                    className="secondary"
                    aria-label={`${t('admin.withdraw')}: ${email}`}
                    onClick={() => void run(() => server.withdraw(id))}
                  >
                    {t('admin.withdraw')}
                  </button>
                )}
              </li>
            ))}
          </ul>
        </>
      )}
      <h2>{t('organization.members')}</h2>
      {removing && (
        <Question
          text={t('organization.removeQuestion', { email: removing.email })}
          label={`${t('organization.removeMember')}: ${removing.email}`}
          onCancel={() => {
            setRemoving(null);
          }}
          onConfirm={() => {
            setRemoving(null);
            void run(() => server.removeMember(removing.account));
          }}
        />
      )}
      {change.status}
      <ul>
        {details.members.map((member) => {
          const { account, email, role, suspended, disabled } = member;
          const canManage = account !== vault.account && manageable.includes(role);
          return (
            <li key={account}>
              <span className="entry-text">
                <b>{email}</b>
                <span>
                  {[
                    !canManage && t(`role.${role}`),
                    suspended && t('organization.suspended'),
                    disabled && t('admin.disabled'),
                    account === vault.account && t('admin.you'),
                  ]
                    .filter(Boolean)
                    .join(' · ')}
                </span>
              </span>
              {canManage && (
                <>
                  <select
                    aria-label={t('organization.roleOf', { email })}
                    value={role}
                    disabled={busy}
                    onChange={(event) => {
                      const next = roles.find((known) => known === event.target.value);
                      if (next) {
                        void change.run((seen) =>
                          server.changeMember(account, { role: next, suspended }, seen),
                        );
                      }
                    }}
                  >
                    {manageable.map((known) => (
                      <option key={known} value={known}>
                        {t(`role.${known}`)}
                      </option>
                    ))}
                  </select>
                  <button
                    type="button"
                    className="secondary"
                    disabled={busy}
                    aria-label={`${t(suspended ? 'organization.resume' : 'organization.suspend')}: ${email}`}
                    onClick={() =>
                      void change.run((seen) =>
                        server.changeMember(account, { role, suspended: !suspended }, seen),
                      )
                    }
                  >
                    {t(suspended ? 'organization.resume' : 'organization.suspend')}
                  </button>
                  <button
                    type="button"
                    className="secondary"
                    disabled={busy}
                    aria-label={`${t('organization.removeMember')}: ${email}`}
                    onClick={() => {
                      setRemoving(member);
                    }}
                  >
                    {t('organization.removeMember')}
                  </button>
                </>
              )}
            </li>
          );
        })}
      </ul>
    </>
  );
}

function Invite({
  vault,
  server,
  roles: choices,
  onChanged,
}: Pick<SectionProps, 'vault' | 'server' | 'onChanged'> & { roles: readonly Role[] }) {
  const { t } = useTranslation();
  const id = useId();
  const { message, copy } = useCopy();
  const { run, busy, status } = useConfirmed(vault.security);
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<Role>('member');
  const { server: origin } = usePlatform();
  const [invited, setInvited] = useState<{ email: string; link: string } | null>(null);

  return (
    <>
      <h2>{t('organization.invite')}</h2>
      <form
        className="form"
        onSubmit={(event) => {
          event.preventDefault();
          setInvited(null);
          void run(async () => {
            const link = await server.invite(email, role);
            setInvited({ email, link: `${origin}/#${link}` });
            setEmail('');
            await onChanged();
          });
        }}
      >
        <div className="form-field">
          <label htmlFor={`${id}-email`}>{t('field.email')}</label>
          <input
            id={`${id}-email`}
            type="email"
            autoComplete="off"
            required
            value={email}
            onChange={(event) => {
              setEmail(event.target.value);
            }}
          />
        </div>
        <div className="form-field">
          <label htmlFor={`${id}-role`}>{t('organization.role')}</label>
          <select
            id={`${id}-role`}
            value={role}
            onChange={(event) => {
              setRole(choices.find((known) => known === event.target.value) ?? 'member');
            }}
          >
            {choices.map((known) => (
              <option key={known} value={known}>
                {t(`role.${known}`)}
              </option>
            ))}
          </select>
        </div>
        <button type="submit" className="primary" disabled={busy}>
          {t('organization.inviteSubmit')}
        </button>
      </form>
      {status}
      {invited && (
        <div role="status">
          <p>{t('organization.invited', { email: invited.email })}</p>
          <output className="recovery-code mono">{invited.link}</output>
          <button
            type="button"
            className="secondary"
            onClick={() => void copy(t('organization.link'), invited.link)}
          >
            {t('field.copy', { field: t('organization.link') })}
          </button>
        </div>
      )}
      <p className="message" role="status">
        {message}
      </p>
    </>
  );
}
