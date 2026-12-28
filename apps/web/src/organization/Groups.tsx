import { errorCode, type Group, type GroupLink, type GroupLinks } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useEffect, useId, useState } from 'react';
import { WithForm } from '../Card.tsx';
import { useConfirmed } from '../useConfirmed.tsx';
import { LinkEditor, LinkState } from './GroupLinks.tsx';
import type { SectionProps } from './Organizations.tsx';
import { Question } from './Question.tsx';
import { useAccessChange } from './useAccessChange.tsx';

type Draft = Omit<Group, 'id'> & { id: string | null };

export function Groups(props: SectionProps) {
  const { vault, server, details, names, onChanged } = props;
  const { t } = useTranslation();
  const [draft, setDraft] = useState<Draft | null>(null);
  const [removing, setRemoving] = useState<Group | null>(null);
  const confirmed = useConfirmed(vault.security);
  const [linking, setLinking] = useState<string | null>(null);
  const [{ providers, links }, setLinks] = useState<GroupLinks>({ providers: [], links: [] });
  const [error, setError] = useState<string | null>(null);

  // Again with the details: a change there may be one of the links as well.
  useEffect(() => {
    let current = true;
    server.groupLinks().then(
      (found) => {
        if (!current) return;
        setLinks(found);
        setError(null);
      },
      (cause: unknown) => {
        if (current) setError(t(`error.${errorCode(cause)}`));
      },
    );
    return () => {
      current = false;
    };
  }, [server, details, t]);
  const linkOf = (group: string | null) => links.find((link) => link.group === group);

  return (
    <WithForm
      form={
        draft ? (
          <GroupEditor
            key={draft.id}
            {...props}
            initial={draft}
            link={linkOf(draft.id)}
            onClose={() => {
              setDraft(null);
            }}
          />
        ) : (
          <button
            type="button"
            className="primary"
            onClick={() => {
              setDraft({ id: null, name: '', members: [] });
            }}
          >
            {t('organization.newGroup')}
          </button>
        )
      }
    >
      <h2>{t('organization.groups')}</h2>
      <p className="error" role="alert">
        {error}
      </p>
      {details.groups.length === 0 && <p className="hint">{t('organization.noGroups')}</p>}
      {removing && (
        <Question
          text={t('organization.removeGroupQuestion', { name: removing.name })}
          label={`${t('organization.removeGroup')}: ${removing.name}`}
          onCancel={() => {
            setRemoving(null);
          }}
          onConfirm={() => {
            setRemoving(null);
            void confirmed.run(async () => {
              await server.removeGroup(removing.id);
              await onChanged();
            });
          }}
        />
      )}
      {confirmed.status}
      <ul>
        {details.groups.map((group) => {
          const link = linkOf(group.id);
          return (
            <li key={group.id}>
              <span className="entry-text">
                <b>{group.name}</b>
                <span>{group.members.map(names.person).join(', ')}</span>
              </span>
              <button
                type="button"
                className="secondary"
                aria-label={`${t('organization.editGroup')}: ${group.name}`}
                onClick={() => {
                  setDraft(group);
                }}
              >
                {t('organization.editGroup')}
              </button>
              <button
                type="button"
                className="secondary"
                aria-label={`${t('organization.removeGroup')}: ${group.name}`}
                onClick={() => {
                  setRemoving(group);
                }}
              >
                {t('organization.removeGroup')}
              </button>
              {providers.length > 0 && linking !== group.id && (
                <button
                  type="button"
                  className="secondary"
                  aria-label={`${t(link ? 'organization.changeLink' : 'organization.linkGroup')}: ${group.name}`}
                  onClick={() => {
                    setLinking(group.id);
                  }}
                >
                  {t(link ? 'organization.changeLink' : 'organization.linkGroup')}
                </button>
              )}
              {link && linking !== group.id && (
                <LinkState {...props} group={group} link={link} providers={providers} />
              )}
              {linking === group.id && (
                <LinkEditor
                  {...props}
                  group={group}
                  link={link}
                  providers={providers}
                  onClose={() => {
                    setLinking(null);
                  }}
                />
              )}
            </li>
          );
        })}
      </ul>
    </WithForm>
  );
}

function GroupEditor({
  vault,
  server,
  details,
  names,
  onChanged,
  initial,
  link,
  onClose,
}: SectionProps & { initial: Draft; link: GroupLink | undefined; onClose: () => void }) {
  const { t } = useTranslation();
  const id = useId();
  const [name, setName] = useState(initial.name);
  const [members, setMembers] = useState(initial.members);
  const change = useAccessChange(vault.security, names, async () => {
    await onChanged();
    onClose();
  });

  /** Whether the provider would soon undo a change. The server refuses it as well. */
  function isDecided(account: string) {
    const person = link?.people.find((known) => known.account === account);
    if (!link || !person) return false;
    const isIn = initial.members.includes(account);
    if (!person.belongs) return !isIn;
    return isIn && link.automatic && !link.paused && account !== link.linkedBy;
  }

  return (
    <>
      <h2>{initial.id ? initial.name : t('organization.newGroup')}</h2>
      <form
        className="form"
        aria-label={initial.id ? initial.name : t('organization.newGroup')}
        onSubmit={(event) => {
          event.preventDefault();
          void change.run((seen) => server.saveGroup({ id: initial.id, name, members }, seen));
        }}
      >
        <div className="form-field">
          <label htmlFor={id}>{t('organization.name')}</label>
          <input
            id={id}
            type="text"
            autoComplete="off"
            required
            maxLength={100}
            value={name}
            onChange={(event) => {
              setName(event.target.value);
            }}
          />
        </div>
        <fieldset>
          <legend>{t('organization.members')}</legend>
          {details.members.map(({ account, email }) => (
            <label key={account} className="choice">
              <input
                type="checkbox"
                checked={members.includes(account)}
                disabled={isDecided(account)}
                onChange={(event) => {
                  setMembers(
                    event.target.checked
                      ? [...members, account]
                      : members.filter((member) => member !== account),
                  );
                }}
              />
              {email}
              {isDecided(account) && ` (${t('organization.providerDecides')})`}
            </label>
          ))}
        </fieldset>
        <div className="form-actions">
          <button type="submit" className="primary" disabled={change.busy}>
            {t('common.save')}
          </button>
          <button type="button" className="secondary" onClick={onClose}>
            {t('common.cancel')}
          </button>
        </div>
      </form>
      {change.status}
    </>
  );
}
