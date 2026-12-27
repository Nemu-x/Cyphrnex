import { exportRules, type OrganizationRules, type PersonalVaultUse } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useId, useState } from 'react';
import { useConfirmed } from '../useConfirmed.tsx';
import type { SectionProps } from './Organizations.tsx';
import { Question } from './Question.tsx';

export function General({ vault, organization, server, onChanged }: SectionProps) {
  const { t } = useTranslation();
  const id = useId();
  const [name, setName] = useState(organization.name);
  const [asking, setAsking] = useState<'leave' | 'remove' | null>(null);
  const { run, busy, status } = useConfirmed(vault.security);
  const isOwner = organization.role === 'owner';

  function perform(action: () => Promise<void>) {
    setAsking(null);
    void run(async () => {
      await action();
      await onChanged();
    });
  }

  return (
    <>
      {isOwner && (
        <form
          className="form"
          onSubmit={(event) => {
            event.preventDefault();
            perform(() => server.rename(name));
          }}
        >
          <div className="form-field">
            <label htmlFor={id}>{t('organization.rename')}</label>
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
          <button type="submit" className="secondary" disabled={busy}>
            {t('organization.renameSubmit')}
          </button>
        </form>
      )}
      {(isOwner || organization.duties.securityOfficer) && (
        <Rules
          organization={organization}
          server={server}
          busy={busy}
          onSave={(rules) => {
            perform(() => server.setRules(rules));
          }}
        />
      )}
      {asking === 'leave' && (
        <Question
          text={t('organization.leaveQuestion')}
          label={t('organization.leave')}
          onCancel={() => {
            setAsking(null);
          }}
          onConfirm={() => {
            perform(() => server.removeMember(vault.account));
          }}
        />
      )}
      {asking === 'remove' && (
        <Question
          text={t('organization.removeOrganizationQuestion', { name: organization.name })}
          label={t('organization.remove')}
          onCancel={() => {
            setAsking(null);
          }}
          onConfirm={() => {
            perform(() => server.remove());
          }}
        />
      )}
      {asking === null && (
        <div className="form-actions">
          <button
            type="button"
            className="secondary"
            disabled={busy}
            onClick={() => {
              setAsking('leave');
            }}
          >
            {t('organization.leave')}
          </button>
          {isOwner && (
            <button
              type="button"
              className="danger"
              disabled={busy}
              onClick={() => {
                setAsking('remove');
              }}
            >
              {t('organization.remove')}
            </button>
          )}
        </div>
      )}
      {status}
    </>
  );
}

/** Who owns what people save, and who may take it out. Nothing is ever converted. */
function Rules({
  organization,
  server,
  busy,
  onSave,
}: Pick<SectionProps, 'organization' | 'server'> & {
  busy: boolean;
  onSave: (rules: OrganizationRules) => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  const [rules, setRules] = useState<OrganizationRules>({
    exportRule: organization.exportRule,
    workspaces: organization.workspaces,
    personalVaults: organization.personalVaults,
  });
  const [use, setUse] = useState<PersonalVaultUse | null>(null);
  const isSame = (['exportRule', 'workspaces', 'personalVaults'] as const).every(
    (name) => rules[name] === organization[name],
  );

  return (
    <form
      className="form"
      aria-label={t('organization.rules')}
      onSubmit={(event) => {
        event.preventDefault();
        onSave(rules);
      }}
    >
      <h3>{t('organization.rules')}</h3>
      <label className="choice">
        <input
          type="checkbox"
          checked={rules.workspaces}
          onChange={(event) => {
            const workspaces = event.target.checked;
            // Otherwise people would have no place of their own at all.
            setRules({ ...rules, workspaces, personalVaults: rules.personalVaults || !workspaces });
          }}
        />
        {t('organization.workspaces')}
      </label>
      <label className="choice">
        <input
          type="checkbox"
          checked={rules.personalVaults}
          disabled={!rules.workspaces}
          onChange={(event) => {
            const personalVaults = event.target.checked;
            setRules({ ...rules, personalVaults });
            // Only a hint. The rule can be saved without it.
            if (!personalVaults) server.personalVaults().then(setUse, () => undefined);
          }}
        />
        {t('organization.personalVaults')}
      </label>
      <p className="hint">{t('organization.personalVaultsHint')}</p>
      {!rules.personalVaults && use && (
        <p role="status">
          {t('organization.personalVaultsUsed', { accounts: use.accounts, records: use.records })}
        </p>
      )}
      <div className="form-field">
        <label htmlFor={id}>{t('organization.exportRule')}</label>
        <select
          id={id}
          value={rules.exportRule}
          onChange={(event) => {
            const next = exportRules.find((known) => known === event.target.value);
            if (next) setRules({ ...rules, exportRule: next });
          }}
        >
          {exportRules.map((known) => (
            <option key={known} value={known}>
              {t(`exportRule.${known}`)}
            </option>
          ))}
        </select>
      </div>
      <p className="hint">{t('organization.exportHint')}</p>
      <button type="submit" className="secondary" disabled={busy || isSame}>
        {t('organization.exportSubmit')}
      </button>
    </form>
  );
}
