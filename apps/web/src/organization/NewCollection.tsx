import type { AccessEntry, Grant, GroupLinks } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useEffect, useId, useState } from 'react';
import { useConfirmed } from '../useConfirmed.tsx';
import { ExternalGroup } from './ExternalGroup.tsx';
import type { Names } from './names.ts';
import type { SectionProps } from './Organizations.tsx';

const nobody = 'nobody';

/** Creates a collection, and gives a group access in the same step. */
export function NewCollection({
  vault,
  organization,
  server,
  details,
  names,
  onChanged,
  isManager,
  parents,
}: SectionProps & {
  isManager: boolean;
  /** Collections that can take a new one in. */
  parents: string[];
}) {
  const { t } = useTranslation();
  const id = useId();
  const confirmed = useConfirmed(vault.security);
  const [name, setName] = useState('');
  const [parent, setParent] = useState(isManager ? '' : (parents[0] ?? ''));
  const [inherits, setInherits] = useState(true);
  /** `nobody`, `group:` or `provider:` with an identifier. */
  const [audience, setAudience] = useState(nobody);
  const [external, setExternal] = useState('');
  const [automatic, setAutomatic] = useState(true);
  const [writes, setWrites] = useState(false);
  const [{ providers, links }, setLinks] = useState<GroupLinks>({ providers: [], links: [] });
  const [created, setCreated] = useState<{ name: string; people: AccessEntry[] | null } | null>(
    null,
  );

  // Only they may create groups and see how they follow a company.
  const administers = ['administrator', 'owner'].includes(organization.role);
  useEffect(() => {
    if (!administers) return undefined;
    let current = true;
    server.groupLinks().then(
      (found) => {
        if (current) setLinks(found);
      },
      // Then only the groups of the organization can be chosen.
      () => undefined,
    );
    return () => {
      current = false;
    };
  }, [server, details, administers]);

  const isInherited = parent !== '' && inherits;
  const [kind, chosen] = audience.split(/:(.*)/s);
  const provider = kind === 'provider' ? providers.find((known) => known.id === chosen) : undefined;
  /** The group here that follows the chosen one already. */
  const known =
    provider &&
    links.find(
      (link) =>
        link.provider === provider.id &&
        link.external.toLowerCase() === external.trim().toLowerCase(),
    );

  /** A name for the group here that no other one has. */
  function groupName(company: string) {
    // Only directories tell a name. Escaped characters are shown as they are meant.
    const common = /^cn=((?:\\.|[^,\\])+)/i.exec(external.trim())?.[1]?.replace(/\\(.)/g, '$1');
    const wanted = (common ?? name).trim().slice(0, 60);
    const isTaken = details.groups.some(
      (group) => group.name.toLowerCase() === wanted.toLowerCase(),
    );
    return isTaken ? `${wanted} (${company})`.slice(0, 100) : wanted;
  }

  /** Either everything is there afterwards, or nothing new. */
  async function create() {
    const input = { name, parent: parent || null, inherits: isInherited };
    let group: string | null = !isInherited && kind === 'group' ? (chosen ?? null) : null;
    const undo: (() => Promise<void>)[] = [];
    try {
      if (!isInherited && provider) {
        if (known) {
          group = known.group;
        } else {
          const added = crypto.randomUUID();
          const wanted = { id: added, name: groupName(provider.name), members: [] };
          await server.saveGroup(wanted, []);
          undo.unshift(() => server.removeGroup(added));
          await server.linkGroup(added, { provider: provider.id, external, automatic });
          group = added;
        }
      }
      const collection = await server.createCollection(input);
      undo.unshift(() => server.removeCollection(collection, false));
      let people: AccessEntry[] | null = null;
      if (group) {
        const own: Grant = { account: vault.account, group: null, writes: true, shares: true };
        const grants: Grant[] = [own, { account: null, group, writes, shares: false }];
        const access = { parent: input.parent, inherits: false, grants };
        // The collection is new and empty, and the person has just named the group. Who that
        // is gets shown afterwards instead of before.
        let change = await server.changeAccess(collection, access, []);
        people = change.gained;
        if (!change.applied) change = await server.changeAccess(collection, access, people);
        if (!change.applied) throw new Error('conflict');
      }
      setCreated({ name, people });
    } catch (error) {
      for (const step of undo) await step().catch(() => undefined);
      throw error;
    }
    setName('');
    setExternal('');
    await onChanged();
  }

  return (
    <>
      <h2>{t('organization.newCollection')}</h2>
      <form
        className="form"
        aria-label={t('organization.newCollection')}
        onSubmit={(event) => {
          event.preventDefault();
          setCreated(null);
          void confirmed.run(create);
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
        {(parents.length > 0 || !isManager) && (
          <ParentField
            choices={parents}
            topLevel={isManager}
            names={names}
            value={parent}
            onChange={setParent}
          />
        )}
        {parent !== '' && <Inherits value={inherits} onChange={setInherits} />}
        {!isInherited && (details.groups.length > 0 || providers.length > 0) && (
          <div className="form-field">
            <label htmlFor={`${id}-audience`}>{t('organization.audience')}</label>
            <select
              id={`${id}-audience`}
              value={audience}
              onChange={(event) => {
                setAudience(event.target.value);
                setExternal('');
              }}
            >
              <option value={nobody}>{t('organization.audienceNobody')}</option>
              {providers.map((known) => (
                <option key={known.id} value={`provider:${known.id}`}>
                  {t('organization.audienceCompany', { name: known.name })}
                </option>
              ))}
              {details.groups.map((group) => (
                <option key={group.id} value={`group:${group.id}`}>
                  {t('organization.audienceGroup', { name: group.name })}
                </option>
              ))}
            </select>
          </div>
        )}
        {!isInherited && provider && (
          <>
            <ExternalGroup
              server={server}
              provider={provider}
              value={external}
              onChange={setExternal}
            />
            {known ? (
              <p className="hint" role="status">
                {t('organization.audienceKnown', { name: names.group(known.group) })}
              </p>
            ) : (
              <>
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
              </>
            )}
          </>
        )}
        {!isInherited && audience !== nobody && (
          <label className="choice">
            <input
              type="checkbox"
              checked={writes}
              onChange={(event) => {
                setWrites(event.target.checked);
              }}
            />
            {t('organization.audienceWrites')}
          </label>
        )}
        <button type="submit" className="primary" disabled={confirmed.busy}>
          {t(confirmed.busy ? 'common.working' : 'organization.newCollectionSubmit')}
        </button>
      </form>
      {confirmed.status}
      {created && (
        <div role="status">
          <p>{t('organization.collectionCreated', { name: created.name })}</p>
          {created.people && (
            <p>
              {created.people.length > 0
                ? t('organization.collectionReaders', {
                    names: created.people.map((entry) => names.person(entry.account)).join(', '),
                  })
                : t('organization.collectionNoReaders')}
            </p>
          )}
        </div>
      )}
    </>
  );
}

export function ParentField({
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

export function Inherits({
  value,
  onChange,
}: {
  value: boolean;
  onChange: (value: boolean) => void;
}) {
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
