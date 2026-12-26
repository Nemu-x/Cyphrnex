import {
  errorCode,
  type ErrorCode,
  type OpenVault,
  type RecordSummary,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { draftOf, RecordFields } from '@cyphrnex/vault-ui';
import { useState } from 'react';
import { NewPassword } from './NewPassword.tsx';
import { belongsTo } from './origin.ts';
import type { Page } from './page.ts';
import { withPassword } from './SaveLogin.tsx';

interface Props {
  vault: OpenVault;
  record: RecordSummary;
  page: Page | null;
  onChanged: () => void;
}

/** A record, and the changes that are often needed while a page is open. */
export function Details({ vault, record, page, onChanged }: Props) {
  const { t } = useTranslation();
  /** The page to add stays the one that was asked about, even if the tab moves on. */
  const [open, setOpen] = useState<'password' | Page | null>(null);
  const [password, setPassword] = useState('');
  const [error, setError] = useState<ErrorCode | null>(null);
  const [busy, setBusy] = useState(false);
  const canWrite = vault.collections().find(({ id }) => id === record.collection)?.writes ?? false;
  const hasPassword = record.fields.some(({ name }) => name === 'password');
  const other = page && hasPassword && !belongsTo(record, page.origin) ? page : null;

  async function save(draft: ReturnType<typeof draftOf>) {
    setBusy(true);
    setError(null);
    try {
      await vault.save(draft);
      setPassword('');
      setOpen(null);
      onChanged();
    } catch (cause) {
      setError(errorCode(cause));
    }
    setBusy(false);
  }

  const cancel = (
    <button
      type="button"
      className="secondary"
      disabled={busy}
      onClick={() => {
        setOpen(null);
        setPassword('');
        setError(null);
      }}
    >
      {t('common.cancel')}
    </button>
  );

  return (
    <>
      <RecordFields vault={vault} record={record} />
      {canWrite && open === null && hasPassword && (
        <button
          type="button"
          className="link block"
          onClick={() => {
            setOpen('password');
          }}
        >
          {t('extension.changePassword')}
        </button>
      )}
      {canWrite && open === null && other && (
        <button
          type="button"
          className="link block"
          onClick={() => {
            setOpen(other);
          }}
        >
          {t('extension.addSite', { site: new URL(other.origin).host })}
        </button>
      )}
      {open === 'password' && (
        <form
          className="form"
          aria-label={t('extension.changePassword')}
          onSubmit={(event) => {
            event.preventDefault();
            void save(withPassword(record, password));
          }}
        >
          <NewPassword vault={vault} page={page} value={password} onChange={setPassword} />
          <div className="form-actions">
            <button type="submit" className="primary" disabled={busy}>
              {t(busy ? 'common.saving' : 'extension.update')}
            </button>
            {cancel}
          </div>
        </form>
      )}
      {open !== null && open !== 'password' && (
        <div className="confirm" role="group" aria-label={t('extension.addSiteTitle')}>
          <p>{t('extension.addSiteQuestion', { site: open.origin, name: record.title })}</p>
          {record.urls.length > 0 && (
            <p>{t('extension.knownSites', { sites: record.urls.join(', ') })}</p>
          )}
          <button
            type="button"
            className="primary"
            disabled={busy}
            onClick={() => void save({ ...draftOf(record), urls: [...record.urls, open.origin] })}
          >
            {t('extension.addSiteConfirm')}
          </button>
          {cancel}
        </div>
      )}
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
    </>
  );
}
