import {
  errorCode,
  type AccountSecurity,
  type Administration,
  type ErrorCode,
  type Policies,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useEffect, useId, useState } from 'react';
import { useConfirmed } from './useConfirmed.tsx';

const limits = {
  minPasswordLength: [12, 128],
  maxLockMinutes: [1, 480],
  trashDays: [1, 3650],
  historyLimit: [0, 100],
  eventDays: [1, 3650],
  attachmentMib: [0, 25],
  attachmentSpaceMib: [1, 102_400],
} as const;
const limitNames = Object.keys(limits) as (keyof typeof limits)[];

/** Rules of the server that apply to everyone. */
export function Rules({ server, security }: { server: Administration; security: AccountSecurity }) {
  const { t } = useTranslation();
  const id = useId();
  const [policies, setPolicies] = useState<Policies | null>(null);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<ErrorCode | null>(null);
  const confirmed = useConfirmed(security);

  useEffect(() => {
    server.policies().then(setPolicies, (cause: unknown) => {
      setError(errorCode(cause));
    });
  }, [server]);

  async function save(next: Policies) {
    await confirmed.run(async () => {
      await server.setPolicies(next);
      setSaved(true);
    });
  }

  function change(next: Policies) {
    setSaved(false);
    setPolicies(next);
  }

  return (
    <>
      <h2>{t('admin.rules')}</h2>
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      {policies && (
        <form
          className="form"
          aria-label={t('admin.rules')}
          onSubmit={(event) => {
            event.preventDefault();
            void save(policies);
          }}
        >
          <label className="choice">
            <input
              type="checkbox"
              checked={policies.secondFactorRequired}
              onChange={(event) => {
                change({ ...policies, secondFactorRequired: event.target.checked });
              }}
            />
            {t('admin.secondFactorRequired')}
          </label>
          <label className="choice">
            <input
              type="checkbox"
              checked={policies.companySignInRequired}
              onChange={(event) => {
                change({ ...policies, companySignInRequired: event.target.checked });
              }}
            />
            {t('admin.companySignInRequired')}
          </label>
          {limitNames.map((name) => (
            <div key={name} className="form-field">
              <label htmlFor={`${id}-${name}`}>{t(`admin.${name}`)}</label>
              <input
                id={`${id}-${name}`}
                type="number"
                min={limits[name][0]}
                max={limits[name][1]}
                required
                // An empty input stays empty instead of turning into 0.
                value={Number.isNaN(policies[name]) ? '' : policies[name]}
                onChange={(event) => {
                  change({ ...policies, [name]: event.target.valueAsNumber });
                }}
              />
            </div>
          ))}
          <p className="message" role="status">
            {saved && t('admin.rulesSaved')}
          </p>
          <button type="submit" className="primary">
            {t('common.save')}
          </button>
        </form>
      )}
      {confirmed.status}
    </>
  );
}
