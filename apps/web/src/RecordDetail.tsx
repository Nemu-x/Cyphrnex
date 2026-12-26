import {
  errorCode,
  type ErrorCode,
  type OpenVault,
  type RecordSummary,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { ConcealedField, IconButton, TextField } from '@cyphrnex/ui';
import { useState } from 'react';
import { otpEntries } from './filter.ts';
import { OtpRow } from './OtpRow.tsx';
import { useCopy } from './useCopy.ts';
import { useFieldLabel } from './useFieldLabel.ts';

interface Props {
  vault: OpenVault;
  record: RecordSummary;
  onBack: () => void;
  onEdit: () => void;
  onDeleted: () => void;
}

export function RecordDetail({ vault, record, onBack, onEdit, onDeleted }: Props) {
  const { t } = useTranslation();
  const fieldLabel = useFieldLabel();
  const { message, copy } = useCopy();
  const [confirming, setConfirming] = useState(false);
  const [error, setError] = useState<ErrorCode | null>(null);

  function labels(field: string) {
    return {
      copy: t('field.copy', { field }),
      reveal: t('field.reveal', { field }),
      hide: t('field.hide', { field }),
    };
  }

  function onCopy(label: string) {
    return (value: string) => {
      void copy(label, value);
    };
  }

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
      {record.otps.length > 0 && (
        <ul className="otp-list">
          {otpEntries([record], '').map((entry) => (
            <OtpRow
              key={entry.index}
              vault={vault}
              entry={entry}
              onCopy={(label, code) => {
                void copy(label, code);
              }}
            />
          ))}
        </ul>
      )}
      {record.fields.map(({ name, value, concealed }, index) => {
        const label = fieldLabel(name);
        const shared = { label, labels: labels(label), onCopy: onCopy(label) };
        return concealed ? (
          <ConcealedField
            key={index}
            {...shared}
            reveal={() => vault.revealField(record.id, index)}
          />
        ) : (
          value && <TextField key={index} {...shared} value={value} />
        );
      })}
      {record.urls.map((url) => (
        <TextField
          key={url}
          label={t('field.website')}
          value={url}
          labels={labels(t('field.website'))}
          onCopy={onCopy(t('field.website'))}
        />
      ))}
      {record.hasNotes && (
        <ConcealedField
          label={t('field.notes')}
          labels={labels(t('field.notes'))}
          onCopy={onCopy(t('field.notes'))}
          reveal={() => vault.revealNotes(record.id)}
        />
      )}
      <p className="message" role="status">
        {message}
      </p>
    </>
  );
}
