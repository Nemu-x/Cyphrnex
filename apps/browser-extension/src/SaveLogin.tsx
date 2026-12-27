import {
  errorCode,
  type ErrorCode,
  type OpenVault,
  type RecordSummary,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { draftOf, OwnershipHint, useCollectionNames } from '@cyphrnex/vault-ui';
import { useId, useState } from 'react';
import { NewPassword } from './NewPassword.tsx';
import type { Page } from './page.ts';

interface Props {
  vault: OpenVault;
  page: Page;
  /** What was typed on the page. */
  typed: { username: string; password: string };
  /** Records of this page that this account may change. */
  known: RecordSummary[];
  onSaved: () => void;
  onCancel: () => void;
}

function usernameOf(record: RecordSummary): string {
  return record.fields.find(({ name }) => name === 'username')?.value ?? '';
}

/** Saves the login of a page: as a new record, or as the new password of a known one. */
export function SaveLogin({ vault, page, typed, known, onSaved, onCancel }: Props) {
  const { t } = useTranslation();
  const id = useId();
  const { host } = new URL(page.origin);
  const { full } = useCollectionNames(vault);
  /** The collection of a record, if others can read it. */
  const sharedBy = (record: RecordSummary) =>
    vault
      .collections()
      .find(
        (c) =>
          c.id === record.collection && c.organization !== null && c.workspaceOf !== vault.account,
      );
  const writable = vault.collections().filter(({ accepts }) => accepts);
  // Neither a shared record nor a shared collection that nobody asked for: others would
  // read what is saved there.
  const [target, setTarget] = useState(
    () =>
      known.find(
        (record) =>
          typed.username !== '' && usernameOf(record) === typed.username && !sharedBy(record),
      )?.id ?? '',
  );
  const [title, setTitle] = useState(host);
  const [username, setUsername] = useState(typed.username);
  const [password, setPassword] = useState(typed.password);
  const [collection, setCollection] = useState(
    () => writable.find((candidate) => candidate.default)?.id ?? '',
  );
  const [error, setError] = useState<ErrorCode | null>(null);
  const [busy, setBusy] = useState(false);
  const record = known.find((candidate) => candidate.id === target);

  async function save() {
    setBusy(true);
    setError(null);
    try {
      if (record) {
        await vault.save(withPassword(record, password));
      } else {
        await vault.save({
          id: null,
          ...(collection ? { collection } : {}),
          kind: 'websiteLogin',
          title,
          // Exactly the origin: the rest of an address can contain secrets.
          urls: [page.origin],
          tags: [],
          favorite: false,
          notes: '',
          fields: [
            { name: 'username', concealed: false, value: username },
            { name: 'password', concealed: true, value: password },
          ],
          otps: [],
        });
      }
      onSaved();
    } catch (cause) {
      setError(errorCode(cause));
      setBusy(false);
    }
  }

  return (
    <form
      className="form"
      aria-label={t('extension.saveTitle')}
      onSubmit={(event) => {
        event.preventDefault();
        void save();
      }}
    >
      <p className="hint">{page.origin}</p>
      {known.length > 0 && (
        <div className="form-field">
          <label htmlFor={`${id}-target`}>{t('extension.saveAs')}</label>
          <select
            id={`${id}-target`}
            value={target}
            onChange={(event) => {
              setTarget(event.target.value);
            }}
          >
            <option value="">{t('extension.newRecord')}</option>
            {known.map((candidate) => {
              const name = [candidate.title, usernameOf(candidate)].filter(Boolean).join(' · ');
              const shared = sharedBy(candidate);
              return (
                <option key={candidate.id} value={candidate.id}>
                  {shared
                    ? t('extension.passwordOfShared', { name, collection: full(shared) })
                    : t('extension.passwordOf', { name })}
                </option>
              );
            })}
          </select>
        </div>
      )}
      {!record && (
        <>
          <div className="form-field">
            <label htmlFor={`${id}-title`}>{t('editor.title')}</label>
            <input
              id={`${id}-title`}
              type="text"
              autoComplete="off"
              required
              value={title}
              onChange={(event) => {
                setTitle(event.target.value);
              }}
            />
          </div>
          {writable.length > 1 && (
            <div className="form-field">
              <label htmlFor={`${id}-collection`}>{t('vault.collection')}</label>
              <select
                id={`${id}-collection`}
                required
                value={collection}
                onChange={(event) => {
                  setCollection(event.target.value);
                }}
              >
                {collection === '' && <option value="" />}
                {writable.map((candidate) => (
                  <option key={candidate.id} value={candidate.id}>
                    {full(candidate)}
                  </option>
                ))}
              </select>
            </div>
          )}
          <div className="form-field">
            <label htmlFor={`${id}-username`}>{t('field.username')}</label>
            <input
              id={`${id}-username`}
              type="text"
              autoComplete="off"
              value={username}
              onChange={(event) => {
                setUsername(event.target.value);
              }}
            />
          </div>
        </>
      )}
      <NewPassword vault={vault} page={page} value={password} onChange={setPassword} />
      <OwnershipHint vault={vault} collection={record?.collection ?? collection} />
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      <div className="form-actions">
        <button type="submit" className="primary" disabled={busy}>
          {t(busy ? 'common.saving' : record ? 'extension.update' : 'common.save')}
        </button>
        <button type="button" className="secondary" onClick={onCancel}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

/** Everything else stays. The old password remains among the earlier versions. */
export function withPassword(record: RecordSummary, value: string) {
  const draft = draftOf(record);
  const password = { name: 'password', concealed: true, value };
  const index = record.fields.findIndex(({ name }) => name === 'password');
  return {
    ...draft,
    fields:
      index < 0
        ? [...draft.fields, password]
        : draft.fields.map((field, at) => (at === index ? password : field)),
  };
}
