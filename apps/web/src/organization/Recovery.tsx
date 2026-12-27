import type { RecoveryRequest, RecoverySummary } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useCopy } from '@cyphrnex/vault-ui';
import { useId, useState } from 'react';
import { useConfirmed } from '../useConfirmed.tsx';
import { useFormat } from '../useFormat.ts';
import type { SectionProps } from './Organizations.tsx';
import { Question } from './Question.tsx';

const MIN_OFFICERS = 2;

/** Restoring the access of members who agreed. Shows everyone who could read their vault. */
export function Recovery(props: SectionProps) {
  const { organization } = props;
  const { t } = useTranslation();
  const { recovery } = organization;
  const active = recovery?.officers.filter((officer) => officer.active).length ?? 0;
  const isOwner = organization.role === 'owner';

  return (
    <>
      <p className="hint">{t('recovery.hint')}</p>
      {recovery ? (
        <>
          <h3>{t('recovery.officers')}</h3>
          <ul>
            {recovery.officers.map((officer) => (
              <li key={officer.account}>
                <span className="entry-text">
                  <b>{officer.email}</b>
                  {!officer.active && <span>{t('recovery.officerInactive')}</span>}
                </span>
              </li>
            ))}
          </ul>
          {active < MIN_OFFICERS && <p role="status">{t('recovery.tooFewOfficers')}</p>}
          {(isOwner || recovery.officer) && <Agreed {...props} recovery={recovery} />}
          <Agreement {...props} recovery={recovery} />
          <Requests {...props} recovery={recovery} />
          {recovery.officer && <Ask {...props} recovery={recovery} />}
        </>
      ) : (
        <p>{t('recovery.off')}</p>
      )}
      {isOwner && <Setup key={recovery?.id} {...props} />}
    </>
  );
}

type Props = SectionProps & { recovery: RecoverySummary };

/** Runs a change, then shows the new state. */
function useChange({ vault, onChanged }: SectionProps) {
  const { run, busy, status } = useConfirmed(vault.security);
  const perform = (action: () => Promise<void>) => {
    void run(async () => {
      await action();
      await onChanged();
    });
  };
  return { perform, busy, status };
}

/** For owners and officers: whom they could help. Only owners know who is missing. */
function Agreed({ recovery, details }: Props) {
  const { t } = useTranslation();
  const agreed = new Set(recovery.members.map(({ account }) => account));
  const missing = details.members.filter(({ account }) => !agreed.has(account));
  const list = (people: { email: string }[]) => people.map(({ email }) => email).join(', ');
  return (
    <>
      <h3>{t('recovery.whoAgreed')}</h3>
      <p>{agreed.size > 0 ? list(recovery.members) : t('recovery.nobodyAgreed')}</p>
      {missing.length > 0 && <p>{t('recovery.missing', { people: list(missing) })}</p>}
    </>
  );
}

function Agreement(props: Props) {
  const { recovery, server } = props;
  const { t } = useTranslation();
  const { perform, busy, status } = useChange(props);
  const [withdrew, setWithdrew] = useState(false);

  return (
    <>
      <h3>{t('recovery.ownTitle')}</h3>
      <p>{t(recovery.enrolled ? 'recovery.agreed' : 'recovery.notAgreed')}</p>
      {withdrew && <p role="status">{t('recovery.withdrawn')}</p>}
      {!recovery.enrolled && <p className="hint">{t('recovery.warning')}</p>}
      <div className="form-actions">
        <button
          type="button"
          className="secondary"
          disabled={busy}
          onClick={() => {
            perform(async () => {
              if (recovery.enrolled) await server.withdrawFromRecovery();
              else await server.agreeToRecovery(recovery.id);
              setWithdrew(recovery.enrolled);
            });
          }}
        >
          {t(recovery.enrolled ? 'recovery.withdraw' : 'recovery.agree')}
        </button>
      </div>
      {status}
    </>
  );
}

function Requests(props: Props) {
  const { recovery, server } = props;
  const { t } = useTranslation();
  const { date } = useFormat();
  const { message, copy } = useCopy();
  const { perform, busy, status } = useChange(props);
  const [approving, setApproving] = useState<string | null>(null);
  const [made, setMade] = useState<{ email: string; code: string } | null>(null);
  if (recovery.requests.length === 0 && !made) return null;

  function state({ approver, prepared, requester }: RecoveryRequest) {
    if (approver === null) return t('recovery.requestAsked', { requester });
    return t(prepared ? 'recovery.requestPrepared' : 'recovery.requestApproved', {
      requester,
      approver,
    });
  }

  return (
    <>
      <h3>{t('recovery.requests')}</h3>
      {made && (
        <>
          <p>{t('recovery.codeFor', { email: made.email })}</p>
          <output className="recovery-code mono">{made.code}</output>
          <div className="form-actions">
            <button
              type="button"
              className="primary"
              onClick={() => void copy(t('recovery.code'), made.code)}
            >
              {t('field.copy', { field: t('recovery.code') })}
            </button>
          </div>
          <p className="message" role="status">
            {message}
          </p>
        </>
      )}
      <ul>
        {recovery.requests.map((request) => (
          <li key={request.id}>
            <span className="entry-text">
              <b>{request.email}</b>
              <span>{state(request)}</span>
              <span>{t('recovery.until', { time: date(request.expiresAt) })}</span>
            </span>
            {request.approvable && approving !== request.id && (
              <button
                type="button"
                className="secondary"
                disabled={busy}
                aria-label={`${t('recovery.approve')}: ${request.email}`}
                onClick={() => {
                  setApproving(request.id);
                }}
              >
                {t('recovery.approve')}
              </button>
            )}
            {request.own && request.approver !== null && !request.prepared && (
              <button
                type="button"
                className="primary"
                disabled={busy}
                aria-label={`${t('recovery.createCode')}: ${request.email}`}
                onClick={() => {
                  perform(async () => {
                    const code = await server.createRecoveryCode(request);
                    setMade({ email: request.email, code });
                  });
                }}
              >
                {t('recovery.createCode')}
              </button>
            )}
            <button
              type="button"
              className="secondary"
              disabled={busy}
              aria-label={`${t('recovery.cancel')}: ${request.email}`}
              onClick={() => {
                perform(async () => {
                  await server.cancelRecovery(request.id);
                  setMade(null);
                });
              }}
            >
              {t('recovery.cancel')}
            </button>
            {approving === request.id && (
              <Question
                text={t('recovery.approveQuestion', {
                  requester: request.requester,
                  email: request.email,
                })}
                label={t('recovery.approve')}
                onCancel={() => {
                  setApproving(null);
                }}
                onConfirm={() => {
                  setApproving(null);
                  perform(() => server.approveRecovery(request.id));
                }}
              />
            )}
          </li>
        ))}
      </ul>
      {status}
    </>
  );
}

/** For officers: the first step towards restoring access. */
function Ask(props: Props) {
  const { recovery, server, vault } = props;
  const { t } = useTranslation();
  const id = useId();
  const [account, setAccount] = useState('');
  const { perform, busy, status } = useChange(props);
  const asked = new Set(recovery.requests.map((request) => request.account));
  const members = recovery.members.filter(
    (member) => member.account !== vault.account && !asked.has(member.account),
  );

  return (
    <>
      <h3>{t('recovery.ask')}</h3>
      {members.length === 0 ? (
        <p>{t('recovery.nobody')}</p>
      ) : (
        <form
          className="form"
          onSubmit={(event) => {
            event.preventDefault();
            perform(async () => {
              await server.askForRecovery(account);
              setAccount('');
            });
          }}
        >
          <div className="form-field">
            <label htmlFor={id}>{t('recovery.member')}</label>
            <select
              id={id}
              required
              value={account}
              onChange={(event) => {
                setAccount(event.target.value);
              }}
            >
              <option value="" />
              {members.map((member) => (
                <option key={member.account} value={member.account}>
                  {member.email}
                </option>
              ))}
            </select>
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

/** For owners. */
function Setup(props: SectionProps) {
  const { organization, details, server } = props;
  const { t } = useTranslation();
  const { recovery } = organization;
  const [officers, setOfficers] = useState(
    () => new Set(recovery?.officers.filter(({ active }) => active).map(({ account }) => account)),
  );
  const [asking, setAsking] = useState<'change' | 'turnOff' | null>(null);
  const { perform, busy, status } = useChange(props);
  // Only people whose keys the organization confirmed can get the key.
  const certified = new Set(organization.people.map(({ account }) => account));
  const candidates = details.members.filter(
    ({ account, suspended, disabled }) => !suspended && !disabled && certified.has(account),
  );
  const chosen = candidates.filter(({ account }) => officers.has(account));

  function save() {
    setAsking(null);
    perform(() => server.setUpRecovery(chosen.map(({ account }) => account)));
  }

  return (
    <>
      <h3>{t(recovery ? 'recovery.change' : 'recovery.setUp')}</h3>
      {candidates.length < MIN_OFFICERS ? (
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
            <legend>{t('recovery.chooseOfficers')}</legend>
            {candidates.map(({ account, email }) => (
              <label key={account} className="choice">
                <input
                  type="checkbox"
                  checked={officers.has(account)}
                  onChange={(event) => {
                    const next = new Set(officers);
                    if (event.target.checked) next.add(account);
                    else next.delete(account);
                    setOfficers(next);
                  }}
                />
                {email}
              </label>
            ))}
          </fieldset>
          <button
            type="submit"
            className="secondary"
            disabled={busy || chosen.length < MIN_OFFICERS}
          >
            {t(recovery ? 'recovery.change' : 'recovery.setUp')}
          </button>
        </form>
      )}
      {asking && (
        <Question
          text={t(`recovery.${asking}Question`)}
          label={t(`recovery.${asking}`)}
          onCancel={() => {
            setAsking(null);
          }}
          onConfirm={() => {
            if (asking === 'change') {
              save();
              return;
            }
            setAsking(null);
            perform(() => server.turnOffRecovery());
          }}
        />
      )}
      {recovery && asking === null && (
        <div className="form-actions">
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
        </div>
      )}
      {status}
    </>
  );
}
