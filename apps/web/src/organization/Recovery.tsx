import {
  errorCode,
  recoveryReasons,
  type AccessRecovery,
  type ErrorCode,
  type RecoveryOverview,
  type RecoveryReason,
  type RecoverySummary,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useCallback, useEffect, useId, useState } from 'react';
import { useConfirmed } from '../useConfirmed.tsx';
import { useFormat } from '../useFormat.ts';
import type { SectionProps } from './Organizations.tsx';
import { Question } from './Question.tsx';

const MIN_TRUSTEES = 2;
const MAX_APPROVALS = 4;
const MAX_HOURS = 72;

/**
 * Corporate access recovery, see ADR 0021: trustees open single collections of the
 * organization. Everyone sees who they are and what they opened of their own.
 */
export function Recovery(props: SectionProps) {
  const { organization, server } = props;
  const { t } = useTranslation();
  const { recovery } = organization;
  const isOwner = organization.role === 'owner';
  const [overview, setOverview] = useState<RecoveryOverview | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);

  const load = useCallback(
    () =>
      server.recoveryOverview().then(
        (loaded) => {
          setOverview(loaded);
          setError(null);
        },
        (cause: unknown) => {
          setError(errorCode(cause));
        },
      ),
    [server],
  );
  useEffect(() => {
    void load();
  }, [load]);

  const inner = {
    ...props,
    onChanged: async () => {
      await props.onChanged();
      await load();
    },
  };
  const uncovered =
    overview?.collections.filter(({ records, recoverable }) => records > 0 && !recoverable) ?? [];

  return (
    <>
      <p className="hint">{t('recovery.hint')}</p>
      <OldAgreement {...inner} />
      {recovery ? <Trustees {...inner} recovery={recovery} /> : <p>{t('recovery.off')}</p>}
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      {recovery && overview && (
        <>
          <Requests {...inner} recovery={recovery} overview={overview} />
          {recovery.trustee && <Ask {...inner} overview={overview} />}
          {uncovered.length > 0 && (
            <>
              <h3>{t('recovery.uncovered')}</h3>
              <p className="hint">{t('recovery.uncoveredHint')}</p>
              {uncovered.some(({ closed }) => closed) && (
                <p className="error">{t('recovery.uncoveredClosed')}</p>
              )}
              <ul>
                {uncovered.map(({ id, workspaceOf }) => (
                  <li key={id}>{props.names.collection(id, workspaceOf)}</li>
                ))}
              </ul>
            </>
          )}
        </>
      )}
      {isOwner && <Setup key={recovery?.id} {...inner} />}
    </>
  );
}

/** Runs a change, then shows the new state. */
function useChange({ vault, onChanged }: SectionProps) {
  const { run, busy, status } = useConfirmed(vault.security);
  const perform = (action: () => Promise<void>) => {
    void run(async () => {
      try {
        await action();
      } finally {
        // Also after a failure: somebody else may have been faster.
        await onChanged();
      }
    });
  };
  return { perform, busy, status };
}

/** The way of earlier versions opened personal vaults, so what is left of it can go. */
function OldAgreement(props: SectionProps) {
  const { t } = useTranslation();
  const { perform, busy, status } = useChange(props);
  if (!props.organization.oldAgreement) return null;
  return (
    <div className="confirm" role="group" aria-label={t('recovery.oldAgreementErase')}>
      <p>{t('recovery.oldAgreement')}</p>
      <button
        type="button"
        className="primary"
        disabled={busy}
        onClick={() => {
          perform(() => props.server.eraseOldAgreement());
        }}
      >
        {t('recovery.oldAgreementErase')}
      </button>
      {status}
    </div>
  );
}

function Trustees(props: SectionProps & { recovery: RecoverySummary }) {
  const { recovery, server, organization } = props;
  const { t } = useTranslation();
  const { perform, busy, status } = useChange(props);
  const { trustees, approvals } = recovery;
  const active = trustees.filter((trustee) => trustee.active).length;
  // One asks, others approve, and the person concerned may do neither.
  const needed = approvals + 1;

  return (
    <>
      <h3>{t('recovery.trustees')}</h3>
      <ul>
        {trustees.map(({ account, email, active: isActive }) => (
          <li key={account}>
            <span className="entry-text">
              <b>{email}</b>
              {!isActive && <span>{t('recovery.inactive')}</span>}
            </span>
          </li>
        ))}
      </ul>
      <p>
        {approvals === 0
          ? t('recovery.approvalsNone')
          : t('recovery.approvalsCount', { count: approvals })}
      </p>
      {active < needed && (
        <p className="error" role="alert">
          {t('recovery.notEnough')}
        </p>
      )}
      {active === needed && organization.workspaces && (
        <p role="note">{t('recovery.ownWorkspace', { count: needed + 1 })}</p>
      )}
      <p className="hint">{t('recovery.enforced')}</p>
      {recovery.handover && (
        <div className="confirm" role="group" aria-label={t('recovery.handoverSubmit')}>
          <p>{t('recovery.handover')}</p>
          <button
            type="button"
            className="primary"
            disabled={busy}
            onClick={() => {
              perform(() => server.passOnRecovery());
            }}
          >
            {t('recovery.handoverSubmit')}
          </button>
          {status}
        </div>
      )}
    </>
  );
}

function Requests(props: SectionProps & { recovery: RecoverySummary; overview: RecoveryOverview }) {
  const { overview, recovery, server, vault, names, organization } = props;
  const { t } = useTranslation();
  const { date } = useFormat();
  const { perform, busy, status } = useChange(props);
  const [approving, setApproving] = useState<string | null>(null);
  const [opened, setOpened] = useState(false);
  const own = vault.account;
  const nameOf = ({ collection, workspaceOf }: AccessRecovery) =>
    names.collection(collection, workspaceOf);

  function stateText({ state, approvals, needed, endsAt }: AccessRecovery) {
    const time = date(endsAt);
    if (state === 'open') return t('recovery.openState', { time });
    if (state === 'over') return t('recovery.overState', { time });
    const first =
      state === 'approved'
        ? t('recovery.approvedState')
        : t('recovery.approvalsLeft', { count: Math.max(needed - approvals.length, 1) });
    return `${first} ${t('recovery.until', { time })}`;
  }

  return (
    <>
      <h3>{t('recovery.requests')}</h3>
      {opened && <p role="status">{t('recovery.opened')}</p>}
      {status}
      {overview.requests.length === 0 && <p>{t('recovery.noRequests')}</p>}
      <ul>
        {overview.requests.map((request) => {
          const { id, requester, approvals, state, note } = request;
          const name = nameOf(request);
          const isOwn = requester === own;
          const canApprove =
            recovery.trustee &&
            state === 'pending' &&
            !isOwn &&
            request.workspaceOf !== own &&
            !approvals.includes(own);
          const closed = overview.collections.some(
            (known) => known.id === request.collection && known.closed,
          );
          return (
            <li key={id}>
              <span className="entry-text">
                <b>{name}</b>
                <span>
                  {t('recovery.askedBy', {
                    requester: names.person(requester),
                    reason: t(`recoveryReason.${request.reason}`),
                  })}
                </span>
                {note && <span className="note">{note}</span>}
                {approvals.length > 0 && (
                  <span>
                    {t('recovery.approvedBy', { people: approvals.map(names.person).join(', ') })}
                  </span>
                )}
                <span>{stateText(request)}</span>
              </span>
              {canApprove && approving !== id && (
                <button
                  type="button"
                  className="secondary"
                  disabled={busy}
                  aria-label={`${t('recovery.approve')}: ${name}`}
                  onClick={() => {
                    setApproving(id);
                  }}
                >
                  {t('recovery.approve')}
                </button>
              )}
              {isOwn && recovery.trustee && state === 'approved' && (
                <button
                  type="button"
                  className="primary"
                  disabled={busy}
                  aria-label={`${t('recovery.open')}: ${name}`}
                  onClick={() => {
                    perform(async () => {
                      await server.openAccess(id);
                      setOpened(true);
                    });
                  }}
                >
                  {t('recovery.open')}
                </button>
              )}
              {state !== 'over' && (recovery.trustee || organization.role === 'owner') && (
                <button
                  type="button"
                  className="secondary"
                  disabled={busy}
                  aria-label={`${t('recovery.finish')}: ${name}`}
                  onClick={() => {
                    perform(async () => {
                      await server.finishAccess(id);
                      setOpened(false);
                    });
                  }}
                >
                  {t('recovery.finish')}
                </button>
              )}
              {approving === id && (
                <Question
                  text={t('recovery.approveQuestion', {
                    requester: names.person(requester),
                    collection: name,
                    hours: request.hours,
                  })}
                  label={t('recovery.approve')}
                  onCancel={() => {
                    setApproving(null);
                  }}
                  onConfirm={() => {
                    setApproving(null);
                    perform(() => server.approveAccess(id));
                  }}
                />
              )}
              {isOwn && state === 'open' && closed && (
                <HandOver
                  {...props}
                  busy={busy}
                  onSubmit={(account) => {
                    perform(async () => {
                      await server.handOverWorkspace(id, account);
                      setOpened(false);
                    });
                  }}
                />
              )}
            </li>
          );
        })}
      </ul>
    </>
  );
}

/** Makes somebody else responsible for a workspace whose person left. */
function HandOver({
  vault,
  organization,
  details,
  busy,
  onSubmit,
}: SectionProps & { busy: boolean; onSubmit: (account: string) => void }) {
  const { t } = useTranslation();
  const id = useId();
  const [account, setAccount] = useState('');
  // Trustees may not see the members. Former ones are then refused by the server.
  const people = details.members.length > 0 ? details.members : organization.people;
  return (
    <form
      className="form"
      onSubmit={(event) => {
        event.preventDefault();
        onSubmit(account);
      }}
    >
      <PersonField
        id={id}
        label={t('recovery.handOver')}
        people={people.filter((person) => person.account !== vault.account)}
        value={account}
        onChange={setAccount}
      />
      <p className="hint">{t('recovery.handOverHint')}</p>
      <button type="submit" className="secondary" disabled={busy}>
        {t('recovery.handOverSubmit')}
      </button>
    </form>
  );
}

function PersonField({
  id,
  label,
  people,
  value,
  onChange,
}: {
  id: string;
  label: string;
  people: { account: string; email: string }[];
  value: string;
  onChange: (account: string) => void;
}) {
  return (
    <div className="form-field">
      <label htmlFor={id}>{label}</label>
      <select
        id={id}
        required
        value={value}
        onChange={(event) => {
          onChange(event.target.value);
        }}
      >
        <option value="" />
        {people.map(({ account, email }) => (
          <option key={account} value={account}>
            {email}
          </option>
        ))}
      </select>
    </div>
  );
}

/** For trustees: the first step. One request opens exactly one collection. */
function Ask(props: SectionProps & { overview: RecoveryOverview }) {
  const { overview, server, vault, names } = props;
  const { t } = useTranslation();
  const id = useId();
  const [collection, setCollection] = useState('');
  const [reason, setReason] = useState<RecoveryReason>('departure');
  const [note, setNote] = useState('');
  const [hours, setHours] = useState(8);
  const { perform, busy, status } = useChange(props);
  const known = new Set([
    ...vault.collections().map((open) => open.id),
    ...overview.requests
      .filter(({ state }) => state !== 'over')
      .map((request) => request.collection),
  ]);
  const choices = overview.collections.filter(
    (owned) => owned.recoverable && owned.workspaceOf !== vault.account && !known.has(owned.id),
  );

  return (
    <>
      <h3>{t('recovery.ask')}</h3>
      {choices.length === 0 ? (
        <p>{t('recovery.nothingToOpen')}</p>
      ) : (
        <form
          className="form"
          aria-label={t('recovery.ask')}
          onSubmit={(event) => {
            event.preventDefault();
            perform(async () => {
              await server.requestAccess({ collection, reason, note, hours });
              setCollection('');
              setNote('');
            });
          }}
        >
          <div className="form-field">
            <label htmlFor={`${id}-collection`}>{t('recovery.collection')}</label>
            <select
              id={`${id}-collection`}
              required
              value={collection}
              onChange={(event) => {
                setCollection(event.target.value);
              }}
            >
              <option value="" />
              {choices.map((owned) => (
                <option key={owned.id} value={owned.id}>
                  {names.collection(owned.id, owned.workspaceOf)}
                </option>
              ))}
            </select>
          </div>
          <div className="form-field">
            <label htmlFor={`${id}-reason`}>{t('recovery.reason')}</label>
            <select
              id={`${id}-reason`}
              value={reason}
              onChange={(event) => {
                const next = recoveryReasons.find((other) => other === event.target.value);
                if (next) setReason(next);
              }}
            >
              {recoveryReasons.map((other) => (
                <option key={other} value={other}>
                  {t(`recoveryReason.${other}`)}
                </option>
              ))}
            </select>
          </div>
          <div className="form-field">
            <label htmlFor={`${id}-note`}>{t('recovery.note')}</label>
            <textarea
              id={`${id}-note`}
              required
              maxLength={500}
              value={note}
              onChange={(event) => {
                setNote(event.target.value);
              }}
            />
          </div>
          <div className="form-field">
            <label htmlFor={`${id}-hours`}>{t('recovery.hours')}</label>
            <input
              id={`${id}-hours`}
              type="number"
              required
              min={1}
              max={MAX_HOURS}
              value={Number.isNaN(hours) ? '' : hours}
              onChange={(event) => {
                setHours(event.target.valueAsNumber);
              }}
            />
          </div>
          <button type="submit" className="secondary" disabled={busy}>
            {t('recovery.askSubmit')}
          </button>
        </form>
      )}
      {status}
    </>
  );
}

/** For owners. Being one gives no key, so owners may name themselves or others. */
function Setup(props: SectionProps) {
  const { organization, details, server } = props;
  const { t } = useTranslation();
  const id = useId();
  const { recovery } = organization;
  const [trustees, setTrustees] = useState(
    () => new Set(recovery?.trustees.filter(({ active }) => active).map(({ account }) => account)),
  );
  const [approvals, setApprovals] = useState(recovery?.approvals ?? 1);
  const [asking, setAsking] = useState<'change' | 'turnOff' | null>(null);
  const { perform, busy, status } = useChange(props);
  // Only people whose keys the organization confirmed can get the key.
  const certified = new Set(organization.people.map(({ account }) => account));
  const candidates = details.members.filter(
    ({ account, suspended, disabled }) => !suspended && !disabled && certified.has(account),
  );
  const chosen = candidates.filter(({ account }) => trustees.has(account));
  const needed = Math.max(MIN_TRUSTEES, approvals + 1);

  function save() {
    setAsking(null);
    perform(() =>
      server.setUpRecovery(
        chosen.map(({ account }) => account),
        approvals,
      ),
    );
  }

  return (
    <>
      <h3>{t(recovery ? 'recovery.change' : 'recovery.setUp')}</h3>
      {candidates.length < MIN_TRUSTEES ? (
        <p>{t('recovery.noCandidates')}</p>
      ) : (
        <form
          className="form"
          onSubmit={(event) => {
            event.preventDefault();
            if (recovery) setAsking('change');
            else save();
          }}
        >
          <fieldset>
            <legend>{t('recovery.chooseTrustees')}</legend>
            {candidates.map(({ account, email }) => (
              <label key={account} className="choice">
                <input
                  type="checkbox"
                  checked={trustees.has(account)}
                  onChange={(event) => {
                    const next = new Set(trustees);
                    if (event.target.checked) next.add(account);
                    else next.delete(account);
                    setTrustees(next);
                  }}
                />
                {email}
              </label>
            ))}
          </fieldset>
          <div className="form-field">
            <label htmlFor={id}>{t('recovery.approvals')}</label>
            <select
              id={id}
              value={approvals}
              onChange={(event) => {
                setApprovals(Number(event.target.value));
              }}
            >
              {Array.from({ length: MAX_APPROVALS + 1 }, (_, count) => (
                <option key={count} value={count}>
                  {count}
                </option>
              ))}
            </select>
          </div>
          {organization.workspaces &&
            chosen.length === needed &&
            chosen.length === approvals + 1 && (
              <p role="note">{t('recovery.ownWorkspace', { count: needed + 1 })}</p>
            )}
          <button type="submit" className="primary" disabled={busy || chosen.length < needed}>
            {t(recovery ? 'recovery.change' : 'recovery.setUp')}
          </button>
        </form>
      )}
      {asking === 'change' && (
        <Question
          text={t('recovery.changeQuestion')}
          label={t('recovery.change')}
          onCancel={() => {
            setAsking(null);
          }}
          onConfirm={save}
        />
      )}
      {recovery && asking !== 'turnOff' && (
        <button
          type="button"
          className="danger"
          disabled={busy}
          onClick={() => {
            setAsking('turnOff');
          }}
        >
          {t('recovery.turnOff')}
        </button>
      )}
      {asking === 'turnOff' && (
        <Question
          text={t('recovery.turnOffQuestion')}
          label={t('recovery.turnOff')}
          onCancel={() => {
            setAsking(null);
          }}
          onConfirm={() => {
            setAsking(null);
            perform(() => server.turnOffRecovery());
          }}
        />
      )}
      {status}
    </>
  );
}
