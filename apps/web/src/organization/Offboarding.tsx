import {
  errorCode,
  type ErrorCode,
  type MemberEntry,
  type Offboarding as Facts,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useEffect, useState } from 'react';
import { useConfirmed } from '../useConfirmed.tsx';
import type { SectionProps } from './Organizations.tsx';

interface Props extends SectionProps {
  member: MemberEntry;
  onClose: () => void;
}

/** What has to be settled before somebody leaves, so that nothing gets lost or stays open. */
export function Offboarding({
  vault,
  organization,
  server,
  names,
  onChanged,
  member,
  onClose,
}: Props) {
  const { t } = useTranslation();
  const { run, busy, status } = useConfirmed(vault.security);
  const [facts, setFacts] = useState<Facts | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);
  const [losing, setLosing] = useState(false);
  const { account, email } = member;
  const label = `${t('organization.removeMember')}: ${email}`;

  useEffect(() => {
    let current = true;
    server.offboarding(account).then(
      (loaded) => {
        if (current) setFacts(loaded);
      },
      (cause: unknown) => {
        if (current) setError(errorCode(cause));
      },
    );
    return () => {
      current = false;
    };
    // Every change of the member may change the facts.
  }, [server, account, member]);

  function perform(action: () => Promise<void>) {
    void run(async () => {
      await action();
      await onChanged();
    });
  }

  function workspaceText({ workspace }: Facts) {
    if (!workspace) return t('offboarding.noWorkspace');
    const { records: count, recoverable } = workspace;
    if (count === 0) return t('offboarding.workspaceEmpty');
    return t(recoverable ? 'offboarding.workspaceSafe' : 'offboarding.workspaceLost', { count });
  }

  const list = (ids: string[], name: (id: string) => string) => ids.map(name).join(', ');
  const collectionList = (ids: string[]) => list(ids, (id) => names.collection(id));
  // Leaving may also take away the last trustee who can open the workspaces of others.
  const mayLose =
    facts !== null &&
    (facts.neededFor > 0 || (facts.workspace !== null && !facts.workspace.recoverable));
  const isBlocked = facts === null || facts.lastOwner || facts.onlyManager.length > 0;

  return (
    <div className="confirm offboarding" role="group" aria-label={label}>
      <h3>{t('offboarding.title', { email })}</h3>
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      {facts && (
        <ul>
          <li>
            {[
              facts.disabled
                ? t('offboarding.disabled')
                : t(facts.suspended ? 'offboarding.paused' : 'offboarding.active'),
              t('offboarding.sessions', { count: facts.sessions }),
              t('offboarding.disabledHint'),
            ].join(' ')}
          </li>
          <li>{workspaceText(facts)}</li>
          <li>{t('offboarding.records', { count: facts.records })}</li>
          {facts.collections.length > 0 && (
            <li>{t('offboarding.collections', { names: collectionList(facts.collections) })}</li>
          )}
          {facts.groups.length > 0 && (
            <li>{t('offboarding.groups', { names: list(facts.groups, names.group) })}</li>
          )}
          {facts.onlyManager.length > 0 && (
            <li className="error">
              {t('offboarding.onlyManager', { names: collectionList(facts.onlyManager) })}
            </li>
          )}
          {facts.lastOwner && <li className="error">{t('offboarding.lastOwner')}</li>}
          {facts.trustee && <li>{t('offboarding.trustee')}</li>}
          {facts.neededFor > 0 && (
            <li className="error">{t('offboarding.neededFor', { count: facts.neededFor })}</li>
          )}
        </ul>
      )}
      <p>{t('organization.removeQuestion', { email })}</p>
      <p className="hint">{t('offboarding.after')}</p>
      {!member.suspended && <p className="hint">{t('offboarding.pauseHint')}</p>}
      {mayLose && organization.role === 'owner' && (
        <label className="choice">
          <input
            type="checkbox"
            checked={losing}
            onChange={(event) => {
              setLosing(event.target.checked);
            }}
          />
          {t('offboarding.lose')}
        </label>
      )}
      {status}
      {!member.suspended && (
        <button
          type="button"
          className="primary"
          disabled={busy}
          onClick={() => {
            perform(async () => {
              await server.changeMember(account, { role: member.role, suspended: true }, []);
            });
          }}
        >
          {t('organization.suspend')}
        </button>
      )}
      <button
        type="button"
        className="danger"
        disabled={busy || isBlocked}
        onClick={() => {
          perform(() => server.removeMember(account, losing));
        }}
      >
        {label}
      </button>
      <button type="button" className="secondary" autoFocus onClick={onClose}>
        {t('common.cancel')}
      </button>
    </div>
  );
}
