import type { Grant, Role } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { IconButton } from '@cyphrnex/ui';
import { treeOf } from '@cyphrnex/vault-ui';
import { useId, useState } from 'react';
import { useConfirmed } from '../useConfirmed.tsx';
import { combine, type Names } from './names.ts';
import type { SectionProps } from './Organizations.tsx';
import { Question } from './Question.tsx';
import { useAccessChange } from './useAccessChange.tsx';

const managesTop = (role: Role) => ['manager', 'administrator', 'owner'].includes(role);

export function Collections(props: SectionProps) {
  const { vault, organization, details, names } = props;
  const { t } = useTranslation();
  const id = useId();
  const [selected, setSelected] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [person, setPerson] = useState('');
  const branches = treeOf(
    details.collections
      .filter(({ workspaceOf }) => workspaceOf === null)
      .sort((a, b) => names.collection(a.id).localeCompare(names.collection(b.id))),
  );
  const owned = details.collections
    .filter(({ workspaceOf }) => workspaceOf !== null)
    .sort((a, b) => names.collection(a.id).localeCompare(names.collection(b.id)));
  const access = new Map(combine(details.reasons, 'collection').map((entry) => [entry.id, entry]));
  const ofPerson = combine(
    details.reasons.filter((reason) => reason.account === person),
    'collection',
  );
  const outdated = new Set(
    vault
      .collections()
      .filter((collection) => collection.outdated)
      .map(({ id }) => id),
  );
  // Whoever creates a collection at the top needs the role, below another one the right.
  const isManager = managesTop(organization.role);
  const parents = vault
    .collections()
    .filter((collection) => collection.organization === organization.id && collection.shares);

  return (
    <>
      <h2>{t('organization.collections')}</h2>
      {branches.length === 0 && <p className="hint">{t('organization.noCollections')}</p>}
      <ul>
        {branches.map(({ item, depth }) => (
          <li key={item.id} data-depth={Math.min(depth, 5)}>
            <span className="entry-text">
              <b>{names.collection(item.id)}</b>
              <span>
                {combine(access.get(item.id)?.reasons ?? [], 'account')
                  .map((entry) => names.person(entry.id))
                  .join(', ') || t('organization.nobody')}
              </span>
              {outdated.has(item.id) && <span className="error">{t('organization.outdated')}</span>}
            </span>
            <button
              type="button"
              className="secondary"
              aria-expanded={selected === item.id}
              aria-label={`${t('organization.manageAccess')}: ${names.collection(item.id)}`}
              onClick={() => {
                setSelected(selected === item.id ? null : item.id);
                setSaved(false);
              }}
            >
              {t('organization.manageAccess')}
            </button>
            {selected === item.id && (
              <Collection
                // Another state of the server replaces what was typed.
                key={JSON.stringify([item, details.grants])}
                {...props}
                collection={item.id}
                saved={saved}
                onSaved={setSaved}
              />
            )}
          </li>
        ))}
      </ul>
      {(isManager || parents.length > 0) && (
        <Create {...props} isManager={isManager} parents={parents} />
      )}
      {owned.length > 0 && (
        <>
          <h2>{t('organization.workspaceList')}</h2>
          <p className="hint">{t('organization.workspacesHint')}</p>
          <ul>
            {owned.map((item) => (
              <li key={item.id}>
                <span className="entry-text">
                  <b>{names.collection(item.id)}</b>
                  {item.closed && <span>{t('organization.closed')}</span>}
                  <span>
                    {combine(access.get(item.id)?.reasons ?? [], 'account')
                      .map((entry) => names.person(entry.id))
                      .join(', ') || t('organization.nobody')}
                  </span>
                </span>
                {/* Nobody can take a workspace away while somebody uses it. */}
                {item.closed && organization.role === 'owner' && (
                  <Removal {...props} collection={item.id} />
                )}
              </li>
            ))}
          </ul>
        </>
      )}
      {details.collections.length > 0 && (
        <>
          <h2>{t('organization.effectiveOf')}</h2>
          <div className="form">
            <div className="form-field">
              <label htmlFor={id}>{t('organization.person')}</label>
              <select
                id={id}
                value={person}
                onChange={(event) => {
                  setPerson(event.target.value);
                }}
              >
                <option value="" />
                {details.members.map(({ account, email }) => (
                  <option key={account} value={account}>
                    {email}
                  </option>
                ))}
              </select>
            </div>
          </div>
          {person !== '' && ofPerson.length === 0 && (
            <p role="status">{t('organization.noAccess')}</p>
          )}
          <ul>
            {ofPerson.map((entry) => (
              <li key={entry.id}>
                <span className="entry-text">
                  <b>{names.collection(entry.id)}</b>
                  <span>{names.rights(entry)}</span>
                  <Reasons names={names} reasons={entry.reasons} />
                </span>
              </li>
            ))}
          </ul>
        </>
      )}
    </>
  );
}

function Reasons({
  names,
  reasons,
}: {
  names: Names;
  reasons: SectionProps['details']['reasons'];
}) {
  const { t } = useTranslation();
  return (
    <span>
      {reasons
        .map((reason) =>
          [
            reason.kind === 'workspace'
              ? t('organization.viaWorkspace')
              : reason.kind === 'recovery'
                ? t('organization.viaRecovery')
                : reason.group === null
                  ? t('organization.direct')
                  : t('organization.viaGroup', { name: names.group(reason.group) }),
            reason.source !== reason.collection &&
              t('organization.from', { name: names.collection(reason.source) }),
          ]
            .filter(Boolean)
            .join(' '),
        )
        .join('; ')}
    </span>
  );
}

function Create({
  vault,
  server,
  onChanged,
  names,
  isManager,
  parents,
}: SectionProps & { isManager: boolean; parents: { id: string }[] }) {
  const { t } = useTranslation();
  const id = useId();
  const confirmed = useConfirmed(vault.security);
  const [name, setName] = useState('');
  const [parent, setParent] = useState(isManager ? '' : (parents[0]?.id ?? ''));
  const [inherits, setInherits] = useState(true);

  return (
    <>
      <h2>{t('organization.newCollection')}</h2>
      <form
        className="form"
        aria-label={t('organization.newCollection')}
        onSubmit={(event) => {
          event.preventDefault();
          void confirmed.run(async () => {
            await server.createCollection({
              name,
              parent: parent || null,
              inherits: parent !== '' && inherits,
            });
            setName('');
            await onChanged();
          });
        }}
      >
        <div className="form-field">
          <label htmlFor={`${id}-name`}>{t('organization.name')}</label>
          <input
            id={`${id}-name`}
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
        <ParentField
          choices={parents.map((choice) => choice.id)}
          topLevel={isManager}
          names={names}
          value={parent}
          onChange={setParent}
        />
        {parent !== '' && <Inherits value={inherits} onChange={setInherits} />}
        <button type="submit" className="primary" disabled={confirmed.busy}>
          {t('organization.newCollection')}
        </button>
      </form>
      {confirmed.status}
    </>
  );
}

function ParentField({
  choices,
  topLevel,
  names,
  value,
  onChange,
}: {
  choices: string[];
  topLevel: boolean;
  names: Names;
  value: string;
  onChange: (value: string) => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  return (
    <div className="form-field">
      <label htmlFor={id}>{t('organization.parent')}</label>
      <select
        id={id}
        value={value}
        onChange={(event) => {
          onChange(event.target.value);
        }}
      >
        {(topLevel || value === '') && <option value="">{t('organization.topLevel')}</option>}
        {choices.map((choice) => (
          <option key={choice} value={choice}>
            {names.collection(choice)}
          </option>
        ))}
      </select>
    </div>
  );
}

function Inherits({ value, onChange }: { value: boolean; onChange: (value: boolean) => void }) {
  const { t } = useTranslation();
  return (
    <label className="choice">
      <input
        type="checkbox"
        checked={value}
        onChange={(event) => {
          onChange(event.target.checked);
        }}
      />
      {t('organization.inherits')}
    </label>
  );
}

interface CollectionProps extends SectionProps {
  collection: string;
  /** Whether the access was just saved. Survives that the form starts again. */
  saved: boolean;
  onSaved: (saved: boolean) => void;
}

function Collection(props: CollectionProps) {
  const { vault, organization, details, names, collection } = props;
  const { t } = useTranslation();
  const isOwner = organization.role === 'owner';
  const shares = vault.collections().some(({ id, shares }) => id === collection && shares);
  const people = combine(
    details.reasons.filter((reason) => reason.collection === collection),
    'account',
  );

  return (
    <div className="collection">
      {shares ? (
        <>
          <Name {...props} />
          <AccessEditor {...props} />
        </>
      ) : (
        <p className="hint">{t('organization.noShareRight')}</p>
      )}
      <h3>{t('organization.effective')}</h3>
      <ul>
        {people.map((entry) => (
          <li key={entry.id}>
            <span className="entry-text">
              <b>{names.person(entry.id)}</b>
              <span>{names.rights(entry)}</span>
              <Reasons names={names} reasons={entry.reasons} />
            </span>
          </li>
        ))}
      </ul>
      {(shares || isOwner) && <Removal {...props} />}
    </div>
  );
}

function Removal({
  vault,
  organization,
  server,
  names,
  onChanged,
  collection,
}: SectionProps & { collection: string }) {
  const { t } = useTranslation();
  const confirmed = useConfirmed(vault.security);
  const [removing, setRemoving] = useState(false);
  const [withRecords, setWithRecords] = useState(false);
  const isOwner = organization.role === 'owner';

  return (
    <>
      {removing ? (
        <Question
          text={t('organization.removeCollectionQuestion', {
            name: names.collection(collection),
          })}
          label={t('organization.removeCollection')}
          onCancel={() => {
            setRemoving(false);
          }}
          onConfirm={() =>
            void confirmed.run(async () => {
              await server.removeCollection(collection, withRecords);
              await onChanged();
            })
          }
        >
          {isOwner && (
            <label className="choice">
              <input
                type="checkbox"
                checked={withRecords}
                onChange={(event) => {
                  setWithRecords(event.target.checked);
                }}
              />
              {t('organization.withRecords')}
            </label>
          )}
        </Question>
      ) : (
        <button
          type="button"
          className="secondary"
          onClick={() => {
            setRemoving(true);
          }}
        >
          {t('organization.removeCollection')}
        </button>
      )}
      {confirmed.status}
    </>
  );
}

function Name({
  vault,
  server,
  names,
  onChanged,
  collection,
}: SectionProps & { collection: string }) {
  const { t } = useTranslation();
  const id = useId();
  const confirmed = useConfirmed(vault.security);
  const [name, setName] = useState(names.collection(collection));
  return (
    <form
      className="form"
      onSubmit={(event) => {
        event.preventDefault();
        void confirmed.run(async () => {
          await server.renameCollection(collection, name);
          await onChanged();
        });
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
      <button type="submit" className="secondary" disabled={confirmed.busy}>
        {t('organization.renameSubmit')}
      </button>
      {confirmed.status}
    </form>
  );
}

const keyOf = (grant: Grant) =>
  `${grant.group ? 'group' : 'account'}:${grant.group ?? grant.account ?? ''}`;

function AccessEditor({
  vault,
  organization,
  server,
  details,
  names,
  onChanged,
  collection,
  saved,
  onSaved,
}: CollectionProps) {
  const { t } = useTranslation();
  const id = useId();
  const entry = details.collections.find((known) => known.id === collection);
  const [parent, setParent] = useState(entry?.parent ?? '');
  const [inherits, setInherits] = useState(entry?.inherits ?? false);
  const [grants, setGrants] = useState(() =>
    details.grants.filter((line) => line.collection === collection).map((line) => line.grant),
  );
  const [adding, setAdding] = useState('');
  const isManager = managesTop(organization.role);
  const change = useAccessChange(vault.security, names, async () => {
    await onChanged();
    onSaved(true);
  });
  // Only collections this person manages can take another one in.
  const parents = vault
    .collections()
    .filter(
      (known) =>
        known.organization === organization.id &&
        known.id !== collection &&
        (known.shares || known.id === entry?.parent),
    )
    .map((known) => known.id);
  if (entry?.parent && !parents.includes(entry.parent)) parents.push(entry.parent);

  const candidates: { key: string; label: string; grant: Grant }[] = [
    ...details.groups.map(({ id: group, name }) => ({ label: name, group, account: null })),
    ...details.members.map(({ account, email }) => ({ label: email, group: null, account })),
  ]
    .map(({ label, group, account }) => {
      const grant = { group, account, writes: false, shares: false };
      return { key: keyOf(grant), label, grant };
    })
    .filter(({ key }) => !grants.some((grant) => keyOf(grant) === key));
  const nameOf = (grant: Grant) =>
    grant.group ? names.group(grant.group) : names.person(grant.account ?? '');

  function update(changed: Grant) {
    onSaved(false);
    setGrants(grants.map((grant) => (keyOf(grant) === keyOf(changed) ? changed : grant)));
  }

  return (
    <>
      <h3>{t('organization.access')}</h3>
      <form
        className="form"
        aria-label={t('organization.access')}
        onSubmit={(event) => {
          event.preventDefault();
          const isInherited = parent !== '' && inherits;
          const access = {
            parent: parent || null,
            inherits: isInherited,
            grants: isInherited ? [] : grants,
          };
          onSaved(false);
          void change.run((seen) => server.changeAccess(collection, access, seen));
        }}
      >
        <ParentField
          choices={parents}
          topLevel={isManager || !entry?.parent}
          names={names}
          value={parent}
          onChange={setParent}
        />
        {parent !== '' && <Inherits value={inherits} onChange={setInherits} />}
        {!(parent !== '' && inherits) && (
          <>
            {grants.map((grant) => (
              <fieldset key={keyOf(grant)} className="grant">
                <legend>{nameOf(grant)}</legend>
                {(['writes', 'shares'] as const).map((right) => (
                  <label key={right} className="choice">
                    <input
                      type="checkbox"
                      checked={grant[right]}
                      onChange={(event) => {
                        const checked = event.target.checked;
                        // Managing access includes changing records.
                        if (right === 'shares') {
                          update({ ...grant, shares: checked, writes: checked || grant.writes });
                        } else {
                          update({ ...grant, writes: checked, shares: checked && grant.shares });
                        }
                      }}
                    />
                    {t(`organization.${right}`)}
                  </label>
                ))}
                <IconButton
                  icon="trash"
                  label={t('organization.removeGrant', { name: nameOf(grant) })}
                  onClick={() => {
                    onSaved(false);
                    setGrants(grants.filter((other) => other !== grant));
                  }}
                />
              </fieldset>
            ))}
            {candidates.length > 0 && (
              <div className="form-row">
                <div className="form-field">
                  <label htmlFor={id}>{t('organization.grantee')}</label>
                  <select
                    id={id}
                    value={adding}
                    onChange={(event) => {
                      setAdding(event.target.value);
                    }}
                  >
                    <option value="" />
                    {candidates.map(({ key, label }) => (
                      <option key={key} value={key}>
                        {label}
                      </option>
                    ))}
                  </select>
                </div>
                <button
                  type="button"
                  className="secondary"
                  disabled={adding === ''}
                  onClick={() => {
                    const added = candidates.find(({ key }) => key === adding);
                    if (added) setGrants([...grants, added.grant]);
                    setAdding('');
                    onSaved(false);
                  }}
                >
                  {t('organization.addGrant')}
                </button>
              </div>
            )}
          </>
        )}
        <button type="submit" className="primary" disabled={change.busy}>
          {t('organization.saveAccess')}
        </button>
        <p className="message" role="status">
          {saved && t('organization.accessSaved')}
        </p>
      </form>
      {change.status}
    </>
  );
}
