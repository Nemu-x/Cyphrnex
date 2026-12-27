import {
  errorCode,
  type ErrorCode,
  type OpenVault,
  type RecordSummary,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { draftOf, RecordFields, OwnershipHint } from '@cyphrnex/vault-ui';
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
  /** The page stays the one that was open at the click, even if the tab moves on. */
  const [open, setOpen] = useState<
    { kind: 'password'; page: Page | null } | { kind: 'site'; page: Page } | null
  >(null);
  const [password, setPassword] = useState('');
  const [error, setError] = useState<ErrorCode | null>(null);
  const [busy, setBusy] = useState(false);
  const collection = vault.collections().find(({ id }) => id === record.collection);
  const canWrite = collection?.accepts ?? false;
  const isShared = collection?.organization !== null && collection?.workspaceOf !== vault.account;
  const hasPassword = record.fields.some(({ name }) => name === 'password');
  const own = page && belongsTo(record, page.origin) ? page : null;
  const other = page && hasPassword && !own ? page : null;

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
            // Never into another page: it would learn the new password.
            setOpen({ kind: 'password', page: own });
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
            setOpen({ kind: 'site', page: other });
          }}
        >
          {t('extension.addSite', { site: new URL(other.origin).host })}
        </button>
      )}
      {open?.kind === 'password' && (
        <form
          className="form"
          aria-label={t('extension.changePassword')}
          onSubmit={(event) => {
            event.preventDefault();
            void save(withPassword(record, password));
          }}
        >
          <OwnershipHint vault={vault} collection={record.collection} />
          <NewPassword vault={vault} page={open.page} value={password} onChange={setPassword} />
          <div className="form-actions">
            <button type="submit" className="primary" disabled={busy}>
              {t(busy ? 'common.saving' : 'extension.update')}
            </button>
            {cancel}
          </div>
        </form>
      )}
      {open?.kind === 'site' && (
        <div className="confirm" role="group" aria-label={t('extension.addSiteTitle')}>
          <p>{t('extension.addSiteQuestion', { site: open.page.origin, name: record.title })}</p>
          {record.urls.length > 0 && (
            <p>{t('extension.knownSites', { sites: record.urls.join(', ') })}</p>
          )}
          <OwnershipHint vault={vault} collection={record.collection} />
          {isShared && <p>{t('extension.addSiteShared')}</p>}
          <button
            type="button"
            className="primary"
            disabled={busy}
            onClick={() =>
              void save({ ...draftOf(record), urls: [...record.urls, open.page.origin] })
            }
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
