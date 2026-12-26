import type { Group } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useId, useState } from 'react';
import { useConfirmed } from '../useConfirmed.tsx';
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

  return (
    <>
      <h2>{t('organization.groups')}</h2>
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
        {details.groups.map((group) => (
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
          </li>
        ))}
      </ul>
      {draft ? (
        <GroupEditor
          key={draft.id}
          {...props}
          initial={draft}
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
      )}
    </>
  );
}

function GroupEditor({
  vault,
  server,
  details,
  names,
  onChanged,
  initial,
  onClose,
}: SectionProps & { initial: Draft; onClose: () => void }) {
  const { t } = useTranslation();
  const id = useId();
  const [name, setName] = useState(initial.name);
  const [members, setMembers] = useState(initial.members);
  const change = useAccessChange(vault.security, names, async () => {
    await onChanged();
    onClose();
  });

  return (
    <>
      <form
        className="form"
        aria-label={initial.id ? initial.name : t('organization.newGroup')}
        onSubmit={(event) => {
          event.preventDefault();
          void change.run((confirmed) =>
            server.saveGroup({ id: initial.id, name, members }, confirmed),
          );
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
                onChange={(event) => {
                  setMembers(
                    event.target.checked
                      ? [...members, account]
                      : members.filter((member) => member !== account),
                  );
                }}
              />
              {email}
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
