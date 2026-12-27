import {
  errorCode,
  type ErrorCode,
  type Grant,
  type ImportFile,
  type OpenVault,
  type OrganizationDetails,
  type OrganizationSummary,
  type SourceAccess,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useEffect, useId, useRef, useState } from 'react';
import { useConfirmed } from '../useConfirmed.tsx';
import { compareAccess, peopleOf, type Accounts, type Rights } from './access.ts';

interface Options {
  vault: OpenVault;
  file: ImportFile;
  targets: (string | null)[];
  onTarget: (folder: number, collection: string) => void;
  onChanged: () => void;
}

const canCreate = ({ role }: OrganizationSummary) =>
  role === 'manager' || role === 'administrator' || role === 'owner';

/** What each organization tells this account, or nothing. */
type Details = Record<string, OrganizationDetails | null>;

/** The differences if there are none. */
const SAME = '[]';
/** An older file with the rights probably misses changes. In seconds. */
const OLD = 7 * 24 * 60 * 60;
const isOutdated = (created: number) => Date.now() / 1000 - created > OLD;

async function detailsOf(vault: OpenVault): Promise<Details> {
  const loading = vault.organizations().map(async ({ id }) => {
    const details = await vault
      .organization(id)
      .details()
      .catch(() => null);
    return [id, details] as const;
  });
  return Object.fromEntries(await Promise.all(loading));
}

/**
 * Who had access in Psono, from a file of its administrator. Shows it next to each folder,
 * and what would change. Nobody gains access without being named first.
 */
export function useSourceAccess({ vault, file, targets, onTarget, onChanged }: Options) {
  const { t, i18n } = useTranslation();
  const id = useId();
  const fileRef = useRef<HTMLInputElement>(null);
  const confirmed = useConfirmed(vault.security);
  const [access, setAccess] = useState<SourceAccess | null>(null);
  const [isOld, setIsOld] = useState(false);
  const [accounts, setAccounts] = useState<Accounts>({});
  const [error, setError] = useState<ErrorCode | null>(null);
  /** What the person accepted. Any other difference has to be accepted again. */
  const [accepted, setAccepted] = useState('');
  const [details, setDetails] = useState<Details>({});
  const [changes, setChanges] = useState(0);
  const [chosenArea, setChosenArea] = useState('');

  const organizations = vault.organizations();
  const collections = new Map(vault.collections().map((known) => [known.id, known]));
  const isOpen = access !== null;
  /** Where new collections can be created. */
  const areas = organizations.filter(canCreate);
  const area = areas.find((known) => known.id === chosenArea) ?? areas[0];
  const needed = organizations.map((known) => known.id).join();
  useEffect(() => {
    if (!isOpen || needed === '') return;
    let isCurrent = true;
    void detailsOf(vault).then((found) => {
      if (isCurrent) setDetails(found);
    });
    return () => {
      isCurrent = false;
    };
  }, [vault, isOpen, needed, changes]);

  const known = new Map(
    organizations.flatMap(({ people }) => people.map(({ account, email }) => [account, email])),
  );
  known.set(vault.account, vault.email);
  const nameOf = (account: string) => known.get(account) ?? account.slice(0, 8);

  async function read(chosen: File) {
    setError(null);
    try {
      const found = await file.access(chosen);
      const byEmail = new Map([...known].map(([account, email]) => [email.toLowerCase(), account]));
      // Only a suggestion, which everyone sees before anything happens.
      setAccounts(
        Object.fromEntries(
          peopleOf(found).map((name) => [name, byEmail.get(name.toLowerCase()) ?? '']),
        ),
      );
      setIsOld(isOutdated(found.created));
      setAccess(found);
    } catch (cause) {
      setError(errorCode(cause));
    }
  }

  const describe = ({ reads, writes, shares }: Rights) =>
    [
      reads && t('organization.reads'),
      writes && t('organization.writes'),
      shares && t('organization.shares'),
    ]
      .filter(Boolean)
      .join(', ');

  function compare(known: Details) {
    const compared = (access?.folders ?? []).map((folder, index) => {
      const target = targets[index] ?? null;
      const organization = (target && collections.get(target)?.organization) ?? null;
      const found = organization === null ? undefined : known[organization];
      const reasons = found?.reasons.filter(({ collection }) => collection === target) ?? [];
      return {
        ...folder,
        target,
        // Without any reason, this account is not told who has access. That includes the own
        // workspace, which somebody may be recovering.
        isUnknown: organization !== null && reasons.length === 0,
        ...compareAccess(folder.people, accounts, reasons, vault.account),
      };
    });
    const differences = compared.filter(
      ({ target, gained, isUnknown }) => target !== null && (gained.length > 0 || isUnknown),
    );
    return {
      folders: compared,
      signature: JSON.stringify(
        differences.map(({ target, gained, isUnknown }) => [target, gained, isUnknown]),
      ),
    };
  }
  const { folders, signature } = compare(details);
  const isFine = (found: string) => found === SAME || found === accepted;
  const needsAnswer = !isFine(signature);

  /** Asks the server again, because somebody may have changed the access meanwhile. */
  async function isStillTrue() {
    if (!isOpen) return true;
    const found = await detailsOf(vault);
    setDetails(found);
    return isFine(compare(found).signature);
  }

  function create(index: number, organization: OrganizationSummary) {
    const folder = folders[index];
    if (!folder) return;
    const name = file.view.folders[index]?.path.at(-1) ?? t('import.noFolder');
    const place = vault.organization(organization.id);
    let created: string | null = null;
    // Continues here if the server asks for the master password in between.
    void confirmed.run(async () => {
      created ??= await place.createCollection({ name, parent: null, inherits: false });
      const collection = created;
      const now = await place.details();
      const members = new Set(
        now.members.filter((one) => !one.suspended && !one.disabled).map((one) => one.account),
      );
      const wanted = new Map<string, Grant>();
      for (const { name: person, reads, writes, shares } of folder.people) {
        const account = accounts[person];
        if (!account || account === vault.account || !reads || !members.has(account)) continue;
        const old = wanted.get(account);
        wanted.set(account, {
          account,
          group: null,
          writes: writes || (old?.writes ?? false),
          // Sharing without changing does not exist here.
          shares: (writes && shares) || (old?.shares ?? false),
        });
      }
      const own = now.grants.filter((one) => one.collection === collection).map((one) => one.grant);
      const change = { parent: null, inherits: false, grants: [...own, ...wanted.values()] };
      if (wanted.size > 0) {
        const { gained, applied } = await place.changeAccess(collection, change, []);
        const isExpected = gained.every(
          (entry) =>
            entry.collection === collection &&
            (!entry.writes || wanted.get(entry.account)?.writes) &&
            (!entry.shares || wanted.get(entry.account)?.shares) &&
            wanted.has(entry.account),
        );
        // Otherwise it stays with this account, and the comparison says so.
        if (!applied && isExpected) await place.changeAccess(collection, change, gained);
      }
      onTarget(index, collection);
      setChanges((count) => count + 1);
      onChanged();
    });
  }

  const people = access ? peopleOf(access) : [];
  const section = file.view.source === 'psono' && (
    <div className="source-access">
      <input
        ref={fileRef}
        type="file"
        accept=".json"
        hidden
        aria-label={t('import.access.choose')}
        onChange={(event) => {
          const chosen = event.target.files?.[0];
          event.target.value = '';
          if (chosen) void read(chosen);
        }}
      />
      {!access && <p className="hint">{t('import.access.hint')}</p>}
      <button type="button" className="secondary" onClick={() => fileRef.current?.click()}>
        {t('import.access.choose')}
      </button>
      {error && (
        <p className="error" role="alert">
          {t(`error.${error}`)}
        </p>
      )}
      {access && (
        <p className={isOld ? 'error' : 'hint'}>
          {t(isOld ? 'import.access.old' : 'import.access.created', {
            time: new Intl.DateTimeFormat(i18n.language, {
              dateStyle: 'medium',
              timeStyle: 'short',
            }).format(access.created * 1000),
          })}
        </p>
      )}
      {people.length > 0 && (
        <fieldset>
          <legend>{t('import.access.people')}</legend>
          <p className="hint">{t('import.access.peopleHint')}</p>
          {people.map((person, index) => (
            <div key={person} className="form-field">
              <label htmlFor={`${id}-${String(index)}`}>{person}</label>
              <select
                id={`${id}-${String(index)}`}
                value={accounts[person] ?? ''}
                onChange={(event) => {
                  setAccounts({ ...accounts, [person]: event.target.value });
                }}
              >
                <option value="">{t('import.access.nobody')}</option>
                {[...known].map(([account, email]) => (
                  <option key={account} value={account}>
                    {email}
                  </option>
                ))}
              </select>
            </div>
          ))}
        </fieldset>
      )}
      {access && area && areas.length > 1 && (
        <div className="form-field">
          <label htmlFor={`${id}-area`}>{t('import.access.area')}</label>
          <select
            id={`${id}-area`}
            value={area.id}
            onChange={(event) => {
              setChosenArea(event.target.value);
            }}
          >
            {areas.map((known) => (
              <option key={known.id} value={known.id}>
                {known.name}
              </option>
            ))}
          </select>
        </div>
      )}
      {access && access.groups.length > 0 && (
        <details className="import-issues">
          <summary>{t('import.access.groups', { count: access.groups.length })}</summary>
          <p className="hint">{t('import.access.groupsHint')}</p>
          <ul>
            {access.groups.map(({ name, members }, index) => (
              <li key={index}>
                <span className="entry-text">
                  <b>{name}</b>
                  <span>{members.join(', ') || t('organization.nobody')}</span>
                </span>
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );

  function ofFolder(index: number) {
    const folder = folders[index];
    if (!folder) return null;
    const { people: before, differs, unknown, target, gained, lost, isUnknown } = folder;
    const temporary = before.filter((person) => person.temporary);
    return (
      <div className="folder-access">
        <p>
          <b>{t('import.access.before')}</b>{' '}
          {before
            .map(
              (person) =>
                `${person.name} (${describe(person) || t('organization.noAccess')}${person.unclear ? '?' : ''})`,
            )
            .join('; ') || t('organization.nobody')}
        </p>
        {before.some(({ unclear }) => unclear) && <p>{t('import.access.unclear')}</p>}
        {temporary.length > 0 && (
          <p>
            <b>{t('import.access.temporary')}</b> {temporary.map(({ name }) => name).join('; ')}
          </p>
        )}
        {differs && <p>{t('import.access.differs')}</p>}
        {unknown > 0 && <p>{t('import.access.unknown', { count: unknown })}</p>}
        {target !== null && isUnknown && (
          <p className="error">{t('import.access.targetUnknown')}</p>
        )}
        {target !== null && gained.length > 0 && (
          <p className="error">
            <b>{t('import.access.gained')}</b>{' '}
            {gained.map((entry) => `${nameOf(entry.account)} (${describe(entry)})`).join('; ')}
          </p>
        )}
        {target !== null && lost.length > 0 && (
          <p>
            <b>{t('import.access.lost')}</b> {lost.map(({ name }) => name).join('; ')}
          </p>
        )}
        {area && before.some(({ name }) => accounts[name] !== vault.account) && (
          <button
            type="button"
            className="link"
            disabled={confirmed.busy}
            onClick={() => {
              create(index, area);
            }}
          >
            {t('import.access.create', { name: area.name })}
          </button>
        )}
      </div>
    );
  }

  const question = signature !== SAME && (
    <label className="choice confirm">
      <input
        type="checkbox"
        checked={!needsAnswer}
        onChange={(event) => {
          setAccepted(event.target.checked ? signature : '');
        }}
      />
      {t('import.access.accept')}
    </label>
  );
  return { section, ofFolder, question, needsAnswer, isStillTrue, confirmed };
}
