import type { Group, GroupLink, GroupLinks } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useId, useState } from 'react';
import { useConfirmed } from '../useConfirmed.tsx';
import { manageableRoles } from './names.ts';
import type { SectionProps } from './Organizations.tsx';
import { Invite } from './People.tsx';
import { Question } from './Question.tsx';
import { useAccessChange } from './useAccessChange.tsx';

interface Props extends SectionProps {
  group: Group;
  link: GroupLink;
  providers: GroupLinks['providers'];
}

/** Which group of the company a group follows, and whom that concerns. */
export function LinkState(props: Props) {
  const { vault, organization, server, details, names, onChanged, group, link, providers } = props;
  const { t } = useTranslation();
  const [asking, setAsking] = useState(false);
  const [inviting, setInviting] = useState<string | null>(null);
  const confirmed = useConfirmed(vault.security);
  const change = useAccessChange(vault.security, names, onChanged);
  const suggested = link.people.filter(
    ({ account, belongs, joined }) => belongs && joined && !group.members.includes(account),
  );
  // Nobody can give themselves access. Together with others, that would refuse all of them.
  const addable = suggested.filter(({ account }) => account !== vault.account);
  // They should have left. Usually nobody else could manage a collection then.
  const staying = link.people.filter(
    ({ account, belongs }) => !belongs && group.members.includes(account),
  );
  const outside = link.people.filter(({ joined }) => !joined);
  const add = (accounts: string[]) =>
    void change.run((seen) =>
      server.saveGroup({ ...group, members: [...group.members, ...accounts] }, seen),
    );

  return (
    <div className="group-link">
      <p>
        {t('organization.linked', {
          external: link.external,
          provider: providers.find(({ id }) => id === link.provider)?.name ?? '–',
        })}
        {' · '}
        {t(link.automatic ? 'organization.linkAdds' : 'organization.linkSuggests')}{' '}
        <button
          type="button"
          className="link"
          aria-label={`${t('organization.unlinkGroup')}: ${group.name}`}
          onClick={() => {
            setAsking(true);
          }}
        >
          {t('organization.unlinkGroup')}
        </button>
      </p>
      {link.paused && <p className="error">{t('organization.linkPaused')}</p>}
      {staying.length > 0 && (
        <p className="error">
          {t('organization.linkStays', { names: staying.map(({ email }) => email).join(', ') })}
        </p>
      )}
      {asking && (
        <Question
          text={t('organization.unlinkQuestion', { name: group.name })}
          label={`${t('organization.unlinkGroup')}: ${group.name}`}
          onCancel={() => {
            setAsking(false);
          }}
          onConfirm={() => {
            setAsking(false);
            void confirmed.run(async () => {
              await server.unlinkGroup(group.id);
              await onChanged();
            });
          }}
        />
      )}
      {confirmed.status}
      {suggested.length > 0 && (
        <>
          <b>{t('organization.suggested')}</b>
          <ul aria-label={`${t('organization.suggested')}: ${group.name}`}>
            {suggested.map(({ account, email }) => (
              <li key={account}>
                <span className="entry-text">{email}</span>
                <button
                  type="button"
                  className="secondary"
                  aria-label={`${t('organization.addPerson')}: ${email}`}
                  disabled={change.busy}
                  onClick={() => {
                    add([account]);
                  }}
                >
                  {t('organization.addPerson')}
                </button>
              </li>
            ))}
          </ul>
          {addable.length > 1 && (
            <button
              type="button"
              className="secondary"
              disabled={change.busy}
              onClick={() => {
                add(addable.map(({ account }) => account));
              }}
            >
              {t('organization.addAll')}
            </button>
          )}
        </>
      )}
      {change.status}
      {outside.length > 0 && (
        <>
          <b>{t('organization.outside')}</b>
          <ul aria-label={`${t('organization.outside')}: ${group.name}`}>
            {outside.map(({ account, email }) => (
              <li key={account}>
                <span className="entry-text">{email}</span>
                {details.invitations.some((open) => open.email === email && !open.expired) ? (
                  <span className="hint">{t('organization.alreadyInvited')}</span>
                ) : (
                  <button
                    type="button"
                    className="secondary"
                    aria-label={`${t('organization.invitePerson')}: ${email}`}
                    onClick={() => {
                      setInviting(email);
                    }}
                  >
                    {t('organization.invitePerson')}
                  </button>
                )}
              </li>
            ))}
          </ul>
        </>
      )}
      {inviting !== null && (
        <Invite
          key={inviting}
          vault={vault}
          server={server}
          roles={manageableRoles(organization.role)}
          groups={details.groups}
          onChanged={onChanged}
          initial={{ email: inviting, groups: [group.id] }}
        />
      )}
    </div>
  );
}

/** Links a group, or changes how it follows. */
export function LinkEditor({
  vault,
  server,
  onChanged,
  group,
  link,
  providers,
  onClose,
}: Omit<Props, 'link'> & { link: GroupLink | undefined; onClose: () => void }) {
  const { t } = useTranslation();
  const id = useId();
  const { run, busy, status } = useConfirmed(vault.security);
  // The one of the link may be switched off, and then it cannot be chosen.
  const [provider, setProvider] = useState(
    (providers.find((known) => known.id === link?.provider) ?? providers[0])?.id ?? '',
  );
  const [external, setExternal] = useState(link && link.provider === provider ? link.external : '');
  const [automatic, setAutomatic] = useState(link?.automatic ?? false);
  const directory = providers.find((known) => known.id === provider)?.directory ?? false;

  return (
    <>
      <form
        className="form"
        aria-label={`${t('organization.linkGroup')}: ${group.name}`}
        onSubmit={(event) => {
          event.preventDefault();
          void run(async () => {
            await server.linkGroup(group.id, { provider, external, automatic });
            await onChanged();
            onClose();
          });
        }}
      >
        <div className="form-field">
          <label htmlFor={`${id}-provider`}>{t('organization.linkProvider')}</label>
          <select
            id={`${id}-provider`}
            value={provider}
            onChange={(event) => {
              setProvider(event.target.value);
            }}
          >
            {providers.map((known) => (
              <option key={known.id} value={known.id}>
                {known.name}
              </option>
            ))}
          </select>
        </div>
        <div className="form-field">
          <label htmlFor={`${id}-external`}>
            {t(directory ? 'organization.linkDirectoryGroup' : 'organization.linkClaimGroup')}
          </label>
          <input
            id={`${id}-external`}
            type="text"
            autoComplete="off"
            spellCheck={false}
            required
            maxLength={500}
            aria-describedby={`${id}-external-hint`}
            value={external}
            onChange={(event) => {
              setExternal(event.target.value);
            }}
          />
          <p id={`${id}-external-hint`} className="hint">
            {t(directory ? 'organization.linkDirectoryHint' : 'organization.linkClaimHint')}
          </p>
        </div>
        <label className="choice">
          <input
            type="checkbox"
            aria-describedby={`${id}-automatic`}
            checked={automatic}
            onChange={(event) => {
              setAutomatic(event.target.checked);
            }}
          />
          {t('organization.linkAutomatic')}
        </label>
        <p id={`${id}-automatic`} className="hint">
          {t('organization.linkAutomaticHint')}
        </p>
        <p className="hint">{t('organization.linkLeavingHint')}</p>
        <div className="form-actions">
          <button type="submit" className="primary" disabled={busy}>
            {t('common.save')}
          </button>
          <button type="button" className="secondary" onClick={onClose}>
            {t('common.cancel')}
          </button>
        </div>
      </form>
      {status}
    </>
  );
}
