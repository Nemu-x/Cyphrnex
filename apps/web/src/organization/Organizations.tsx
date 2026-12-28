import {
  errorCode,
  type ErrorCode,
  type OpenVault,
  type Organization,
  type OrganizationDetails,
  type OrganizationSummary,
} from '@cyphrnex/api-client';
import { organizationEventKinds, useTranslation } from '@cyphrnex/i18n';
import { useCallback, useEffect, useId, useMemo, useState } from 'react';
import { EventLog } from '../EventLog.tsx';
import { useConfirmed } from '../useConfirmed.tsx';
import { Collections } from './Collections.tsx';
import { Exposure } from './Exposure.tsx';
import { General } from './General.tsx';
import { Groups } from './Groups.tsx';
import { Join } from './Join.tsx';
import { useNames, type Names } from './names.ts';
import { People } from './People.tsx';
import { Recovery } from './Recovery.tsx';

interface Props {
  vault: OpenVault;
  /** Changes after a refresh in the background, which may have confirmed new people. */
  refreshed: number;
  /** An invitation link that was opened, to be joined after a question. */
  link: string | null;
  onLinkUsed: () => void;
  /** The content of the vault may be different now. */
  onChanged: () => void;
}

export interface SectionProps {
  vault: OpenVault;
  organization: OrganizationSummary;
  server: Organization;
  details: OrganizationDetails;
  names: Names;
  onChanged: () => Promise<void>;
}

export function Organizations({ vault, refreshed, link, onLinkUsed, onChanged }: Props) {
  const { t } = useTranslation();
  const id = useId();
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const organizations = vault.organizations();
  const selected = organizations.find((known) => known.id === selectedId) ?? organizations[0];

  // Rarely needed by people who have one.
  const more = (
    <>
      {vault.administration && (
        <Create
          vault={vault}
          onCreated={(created) => {
            setSelectedId(created);
            onChanged();
          }}
        />
      )}
      {link === null && (
        <Join vault={vault} link={null} onDone={onLinkUsed} onChanged={onChanged} />
      )}
    </>
  );

  return (
    <main className="settings organizations">
      <h1>{t('organization.title')}</h1>
      <p className="hint">{t('organization.hint')}</p>
      {vault.suspicious.map((email) => (
        <p key={email} className="error" role="alert">
          {t('organization.suspicious', { email })}
        </p>
      ))}
      {vault.joining.map((name) => (
        <p key={name} role="status">
          {t('organization.joining', { name })}
        </p>
      ))}
      {link !== null && (
        <Join key={link} vault={vault} link={link} onDone={onLinkUsed} onChanged={onChanged} />
      )}
      {organizations.length > 1 && (
        <div className="form">
          <div className="form-field">
            <label htmlFor={id}>{t('organization.choose')}</label>
            <select
              id={id}
              value={selected?.id}
              onChange={(event) => {
                setSelectedId(event.target.value);
              }}
            >
              {organizations.map((known) => (
                <option key={known.id} value={known.id}>
                  {known.name}
                </option>
              ))}
            </select>
          </div>
        </div>
      )}
      {selected ? (
        <Selected
          key={selected.id}
          vault={vault}
          refreshed={refreshed}
          organization={selected}
          onChanged={onChanged}
        />
      ) : (
        <p>{t('organization.none')}</p>
      )}
      {selected ? (
        <details className="more">
          <summary>
            {t(vault.administration ? 'organization.createOrJoin' : 'organization.joinTitle')}
          </summary>
          {more}
        </details>
      ) : (
        more
      )}
    </main>
  );
}

/** Answers may arrive in another order. Only the one to the last question counts. */
function latestOnly<T>(question: () => Promise<T>) {
  let last = 0;
  return (onAnswer: (answer: T) => void, onFailure: (cause: unknown) => void) => {
    last += 1;
    const own = last;
    return question().then(
      (answer) => {
        if (own === last) onAnswer(answer);
      },
      (cause: unknown) => {
        if (own === last) onFailure(cause);
      },
    );
  };
}

const nothing: OrganizationDetails = {
  members: [],
  invitations: [],
  groups: [],
  collections: [],
  grants: [],
  reasons: [],
};

type Section = 'general' | 'people' | 'groups' | 'collections' | 'events' | 'exposure' | 'recovery';

function Selected({
  vault,
  refreshed,
  organization,
  onChanged,
}: {
  vault: OpenVault;
  refreshed: number;
  organization: OrganizationSummary;
  onChanged: () => void;
}) {
  const { t } = useTranslation();
  const server = useMemo(() => vault.organization(organization.id), [vault, organization.id]);
  const [loaded, setLoaded] = useState<OrganizationDetails | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);
  const administers = organization.role === 'administrator' || organization.role === 'owner';
  const sharesSome = vault
    .collections()
    .some((collection) => collection.organization === organization.id && collection.shares);
  const { securityOfficer, auditor } = organization.duties;
  const audits = organization.role === 'owner' || securityOfficer || auditor;
  const isManager = administers || audits || sharesSome;
  // Others may not ask. A manager without collections starts with an empty list.
  const details = isManager ? loaded : nothing;
  const names = useNames(vault, organization, details);
  const sections: Section[] = [
    ...(administers ? (['people', 'groups'] as const) : []),
    ...(isManager || organization.role === 'manager' ? (['collections'] as const) : []),
    // The server decides the same way, see ADR 0021: administrators manage people only.
    ...(audits ? (['events'] as const) : []),
    ...(audits || administers ? (['exposure'] as const) : []),
    // Everyone should know who could open their workspace.
    ...(organization.recovery || organization.role === 'owner' ? (['recovery'] as const) : []),
    'general',
  ];
  const [chosen, setChosen] = useState<Section | null>(null);
  const section = chosen && sections.includes(chosen) ? chosen : sections[0];

  const ask = useMemo(() => latestOnly(() => server.details()), [server]);
  const load = useCallback(
    () =>
      ask(
        (loaded) => {
          setLoaded(loaded);
          setError(null);
        },
        (cause) => {
          setError(errorCode(cause));
        },
      ),
    [ask],
  );
  useEffect(() => {
    if (isManager) void load();
  }, [load, isManager, refreshed]);

  const props = details && {
    vault,
    organization,
    server,
    details,
    names,
    onChanged: async () => {
      onChanged();
      // Whoever left, or deleted everything, has nothing to load.
      const remains = vault.organizations().some((known) => known.id === organization.id);
      if (remains && isManager) await load();
    },
  };

  return (
    <section aria-label={organization.name}>
      <h2>{organization.name}</h2>
      <p className="hint">{t('organization.yourRole', { role: t(`role.${organization.role}`) })}</p>
      {organization.waiting > 0 && (
        <p role="status">{t('organization.waiting', { count: organization.waiting })}</p>
      )}
      {organization.recovery !== null && organization.recovery.waiting > 0 && (
        <p role="status">{t('recovery.waiting', { count: organization.recovery.waiting })}</p>
      )}
      <nav className="tabs" aria-label={t('organization.sections')}>
        {sections.map((name) => (
          <button
            key={name}
            type="button"
            aria-current={name === section ? 'page' : undefined}
            onClick={() => {
              setChosen(name);
            }}
          >
            {t(`organization.${name}`)}
          </button>
        ))}
      </nav>
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      {props && section === 'people' && <People {...props} />}
      {props && section === 'groups' && <Groups {...props} />}
      {props && section === 'collections' && <Collections {...props} />}
      {props && section === 'exposure' && <Exposure {...props} />}
      {props && section === 'recovery' && <Recovery {...props} />}
      {props && section === 'general' && <General {...props} />}
      {section === 'events' && (
        <EventLog load={server.events} kinds={organizationEventKinds} nameOf={names.collection} />
      )}
    </section>
  );
}

interface CreateProps {
  vault: OpenVault;
  onCreated: (organization: string | null) => void;
}

function Create({ vault, onCreated }: CreateProps) {
  const { t } = useTranslation();
  const id = useId();
  const [name, setName] = useState('');
  const { run, busy, status } = useConfirmed(vault.security);
  return (
    <>
      <h2>{t('organization.create')}</h2>
      <form
        className="form"
        aria-label={t('organization.create')}
        onSubmit={(event) => {
          event.preventDefault();
          void run(async () => {
            const before = new Set(vault.organizations().map((known) => known.id));
            await vault.createOrganization(name);
            setName('');
            onCreated(vault.organizations().find((known) => !before.has(known.id))?.id ?? null);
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
        <button type="submit" className="primary" disabled={busy}>
          {t('organization.createSubmit')}
        </button>
      </form>
      {status}
    </>
  );
}
