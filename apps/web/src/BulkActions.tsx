import {
  errorCode,
  type BulkChange,
  type OpenVault,
  type RecordSummary,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { moveTargets, useCollectionNames } from '@cyphrnex/vault-ui';
import { useId, useState } from 'react';

interface Props {
  vault: OpenVault;
  records: RecordSummary[];
  isTrash: boolean;
  /** Records have new content, or are gone. */
  onChanged: () => void;
  /** Everything worked. */
  onDone: () => void;
}

/** What can be done with several records at once. */
export function BulkActions({ vault, records, isTrash, onChanged, onDone }: Props) {
  const { t } = useTranslation();
  const id = useId();
  const { full } = useCollectionNames(vault);
  const [asking, setAsking] = useState<'move' | 'tag' | 'erase' | null>(null);
  const [target, setTarget] = useState('');
  const [added, setAdded] = useState('');
  const [removed, setRemoved] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const ids = records.map((record) => record.id);
  const count = ids.length;
  const tags = [...new Set(records.flatMap((record) => record.tags))].sort();
  const sources = records.map(({ collection }) => collection);
  const targets = moveTargets(vault, sources);
  // A trustee with limited time leaves that to the successor.
  const isErasable = vault
    .collections()
    .every(({ id, recoveredUntil }) => recoveredUntil === null || !sources.includes(id));
  const isDisabled = busy || count === 0;

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError('');
    try {
      await action();
      onChanged();
      onDone();
    } catch (cause) {
      onChanged();
      setError(t('bulk.failed', { reason: t(`error.${errorCode(cause)}`) }));
      setBusy(false);
    }
  }

  const change = (value: BulkChange) => run(() => vault.changeSeveral(ids, value));

  function action(label: string, onClick: () => void, className = 'secondary') {
    return (
      <button type="button" className={className} disabled={isDisabled} onClick={onClick}>
        {label}
      </button>
    );
  }

  const cancel = (
    <button
      type="button"
      className="secondary"
      onClick={() => {
        setAsking(null);
      }}
    >
      {t('common.cancel')}
    </button>
  );

  return (
    <div className="bulk" role="group" aria-label={t('bulk.title')}>
      <p role="status">{t('bulk.count', { count })}</p>
      {asking === null && isTrash && (
        <div className="form-actions">
          {action(t('vault.restore'), () => void run(() => vault.restoreSeveral(ids)))}
          {isErasable &&
            action(
              t('vault.erase'),
              () => {
                setAsking('erase');
              },
              'danger',
            )}
        </div>
      )}
      {asking === null && !isTrash && (
        <div className="form-actions">
          {action(t('bulk.trash'), () => void run(() => vault.removeSeveral(ids)))}
          {targets.length > 0 &&
            action(t('bulk.move'), () => {
              setAsking('move');
            })}
          {action(t('bulk.tag'), () => {
            setAsking('tag');
          })}
          {records.some((record) => !record.favorite) &&
            action(t('bulk.favorite'), () => void change({ favorite: true }))}
          {records.some((record) => record.favorite) &&
            action(t('bulk.unfavorite'), () => void change({ favorite: false }))}
        </div>
      )}
      {asking === 'erase' && (
        <>
          <p>{t('bulk.eraseQuestion', { count })}</p>
          <div className="form-actions">
            {action(
              t('vault.eraseConfirm'),
              () => void run(() => vault.eraseSeveral(ids)),
              'danger',
            )}
            {cancel}
          </div>
        </>
      )}
      {asking === 'move' && (
        <form
          className="form"
          aria-label={t('vault.move')}
          onSubmit={(event) => {
            event.preventDefault();
            void run(() => vault.moveSeveral(ids, target));
          }}
        >
          <p className="hint">{t('vault.moveHint')}</p>
          <div className="form-field">
            <label htmlFor={`${id}-target`}>{t('vault.move')}</label>
            <select
              id={`${id}-target`}
              required
              value={target}
              onChange={(event) => {
                setTarget(event.target.value);
              }}
            >
              <option value="" />
              {targets.map((known) => (
                <option key={known.id} value={known.id}>
                  {full(known)}
                </option>
              ))}
            </select>
          </div>
          <div className="form-actions">
            <button type="submit" className="primary" disabled={isDisabled}>
              {t('vault.moveSubmit')}
            </button>
            {cancel}
          </div>
        </form>
      )}
      {asking === 'tag' && (
        <form
          className="form"
          aria-label={t('bulk.tag')}
          onSubmit={(event) => {
            event.preventDefault();
            void change({
              addTags: added.trim() ? [added.trim()] : [],
              removeTags: removed ? [removed] : [],
            });
          }}
        >
          <div className="form-field">
            <label htmlFor={`${id}-add`}>{t('bulk.addTag')}</label>
            <input
              id={`${id}-add`}
              type="text"
              autoComplete="off"
              // Commas separate tags in the editor.
              pattern="[^,]*"
              value={added}
              onChange={(event) => {
                setAdded(event.target.value);
              }}
            />
          </div>
          {tags.length > 0 && (
            <div className="form-field">
              <label htmlFor={`${id}-remove`}>{t('bulk.removeTag')}</label>
              <select
                id={`${id}-remove`}
                value={removed}
                onChange={(event) => {
                  setRemoved(event.target.value);
                }}
              >
                <option value="" />
                {tags.map((tag) => (
                  <option key={tag}>{tag}</option>
                ))}
              </select>
            </div>
          )}
          <div className="form-actions">
            <button
              type="submit"
              className="primary"
              disabled={isDisabled || (!added.trim() && !removed)}
            >
              {t('bulk.apply')}
            </button>
            {cancel}
          </div>
        </form>
      )}
      <p className="error" role="alert">
        {error}
      </p>
    </div>
  );
}
