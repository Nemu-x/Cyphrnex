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

interface Props {
  vault: OpenVault;
  record: RecordSummary;
  onBack: () => void;
  onEdit: () => void;
  onDeleted: () => void;
}

export function RecordDetail({ vault, record, onBack, onEdit, onDeleted }: Props) {
  const { t } = useTranslation();
  const [confirming, setConfirming] = useState(false);
  const [error, setError] = useState<ErrorCode | null>(null);

  async function remove() {
    try {
      await vault.remove(record.id);
      onDeleted();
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
        <IconButton icon="edit" label={t('vault.edit')} onClick={onEdit} />
        <IconButton
          icon="trash"
          label={t('vault.delete')}
          onClick={() => {
            setConfirming(true);
          }}
        />
      </header>
      {confirming && (
        <div className="confirm" role="alertdialog" aria-label={t('vault.delete')}>
          <p>{t('vault.deleteQuestion')}</p>
          <button
            type="button"
            className="danger"
            onClick={() => {
              void remove();
            }}
          >
            {t('vault.deleteConfirm')}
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
        </div>
      )}
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      <RecordFields vault={vault} record={record} />
    </>
  );
}
