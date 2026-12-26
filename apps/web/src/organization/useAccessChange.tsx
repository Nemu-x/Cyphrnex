import type { AccessChange, AccountSecurity } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useState } from 'react';
import { useConfirmed } from '../useConfirmed.tsx';
import type { Names } from './names.ts';

type Action = (confirmed: boolean) => Promise<AccessChange>;

/** Shows who gains and loses access before a change that gives anyone more rights. */
export function useAccessChange(
  security: AccountSecurity,
  names: Names,
  onApplied: () => Promise<void>,
) {
  const { t } = useTranslation();
  const confirmed = useConfirmed(security);
  const [open, setOpen] = useState<{ action: Action; change: AccessChange } | null>(null);

  function run(action: Action, isConfirmed = false) {
    setOpen(null);
    return confirmed.run(async () => {
      const change = await action(isConfirmed);
      if (change.applied) await onApplied();
      else setOpen({ action, change });
    });
  }

  const preview = open && (
    <div className="confirm" role="group" aria-label={t('organization.previewTitle')}>
      <h3>{t('organization.previewTitle')}</h3>
      {(['gained', 'lost'] as const).map(
        (kind) =>
          open.change[kind].length > 0 && (
            <div key={kind} className="preview-part">
              <b>{t(`organization.${kind}`)}</b>
              <ul>
                {open.change[kind].map((entry) => (
                  <li key={`${entry.collection}-${entry.account}`}>
                    {`${names.person(entry.account)} · ${names.collection(entry.collection)}: ${names.rights(entry)}`}
                  </li>
                ))}
              </ul>
            </div>
          ),
      )}
      <button
        type="button"
        className="primary"
        disabled={confirmed.busy}
        onClick={() => void run(open.action, true)}
      >
        {t('organization.confirmChange')}
      </button>
      <button
        type="button"
        className="secondary"
        onClick={() => {
          setOpen(null);
        }}
      >
        {t('common.cancel')}
      </button>
    </div>
  );
  const status = (
    <>
      {preview}
      {confirmed.status}
    </>
  );
  return { run, busy: confirmed.busy, status };
}
