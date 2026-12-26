import {
  errorCode,
  type ErrorCode,
  type OpenVault,
  type RecordSummary,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { IconButton } from '@cyphrnex/ui';
import { RecordFields } from '@cyphrnex/vault-ui';
import { useState } from 'react';
import { History } from './History.tsx';
import { useFormat } from './useFormat.ts';

interface Props {
  vault: OpenVault;
  record: RecordSummary;
  onBack: () => void;
  onEdit: () => void;
  /** The record has new content. */
  onChanged: () => void;
  /** The record moved to or from the trash, or is gone. */
  onRemoved: () => void;
}

export function RecordDetail({ vault, record, onBack, onEdit, onChanged, onRemoved }: Props) {
  const { t } = useTranslation();
  const { date } = useFormat();
  const [confirming, setConfirming] = useState(false);
  const [showingHistory, setShowingHistory] = useState(false);
  const [error, setError] = useState<ErrorCode | null>(null);
  const { deletedAt } = record;

  async function run(action: () => Promise<void>) {
    try {
      await action();
      onRemoved();
    } catch (cause) {
      setError(errorCode(cause));
      setConfirming(false);
    }
  }

  return (
    <>
      <header className="detail-header">
        <IconButton icon="left" label={t('vault.back')} className="back" onClick={onBack} />
        <div className="detail-title">
          <h1>{record.title}</h1>
          <p>{[t(`kind.${record.kind}`), ...record.tags].join(' · ')}</p>
        </div>
        {deletedAt === null && (
          <>
            <IconButton icon="edit" label={t('vault.edit')} onClick={onEdit} />
            <IconButton
              icon="trash"
              label={t('vault.delete')}
              onClick={() => void run(() => vault.remove(record.id))}
            />
          </>
        )}
      </header>
      {deletedAt !== null && (
        <div className="confirm" role="group" aria-label={t('nav.trash')}>
          <p>
            {confirming
              ? t('vault.eraseQuestion')
              : t('vault.inTrash', {
                  time: date(deletedAt),
                  count: vault.policies.trashDays,
                })}
          </p>
          {confirming ? (
            <>
              <button
                type="button"
                className="danger"
                onClick={() => void run(() => vault.erase(record.id))}
              >
                {t('vault.eraseConfirm')}
              </button>
              <button
                type="button"
                className="secondary"
                autoFocus
                onClick={() => {
                  setConfirming(false);
                }}
              >
                {t('common.cancel')}
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                className="secondary"
                onClick={() => void run(() => vault.restore(record.id))}
              >
                {t('vault.restore')}
              </button>
              <button
                type="button"
                className="danger"
                onClick={() => {
                  setConfirming(true);
                }}
              >
                {t('vault.erase')}
              </button>
            </>
          )}
        </div>
      )}
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      <RecordFields vault={vault} record={record} />
      <p className="hint">{t('vault.changed', { time: date(record.updatedAt) })}</p>
      {deletedAt === null &&
        (showingHistory ? (
          <History
            vault={vault}
            record={record}
            onRestored={() => {
              setShowingHistory(false);
              onChanged();
            }}
          />
        ) : (
          <button
            type="button"
            className="link"
            onClick={() => {
              setShowingHistory(true);
            }}
          >
            {t('history.show')}
          </button>
        ))}
    </>
  );
}
