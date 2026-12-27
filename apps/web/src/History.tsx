import {
  errorCode,
  type ErrorCode,
  type OpenVault,
  type RecordHistory,
  type RecordSummary,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { RecordFields } from '@cyphrnex/vault-ui';
import { useEffect, useState } from 'react';
import { Files } from './Files.tsx';
import { useFormat } from './useFormat.ts';

interface Props {
  vault: OpenVault;
  record: RecordSummary;
  onRestored: () => void;
}

export function History({ vault, record, onRestored }: Props) {
  const { t } = useTranslation();
  const { date } = useFormat();
  const [history, setHistory] = useState<RecordHistory | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);

  useEffect(() => {
    let current = true;
    let opened: RecordHistory | null = null;
    vault.history(record.id).then(
      (result) => {
        opened = result;
        if (current) setHistory(result);
        else result.close();
      },
      (cause: unknown) => {
        if (current) setError(errorCode(cause));
      },
    );
    return () => {
      current = false;
      opened?.close();
    };
  }, [vault, record.id]);

  return (
    <section className="history" aria-label={t('history.title')}>
      <h2>{t('history.title')}</h2>
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
        {history && history.rejected > 0 && t('vault.rejected', { count: history.rejected })}
      </p>
      {history?.revisions.length === 0 && <p className="hint">{t('history.empty')}</p>}
      {history?.revisions.map(({ revision, content }) => (
        <details key={revision}>
          <summary>{t('history.revision', { time: date(content.updatedAt) })}</summary>
          <h3>{content.title}</h3>
          {content.otps.length > 0 && (
            <p className="hint">{t('history.otps', { count: content.otps.length })}</p>
          )}
          <RecordFields
            vault={vault}
            record={{ ...content, otps: [] }}
            source={{
              revealField: (index) => history.revealField(revision, index),
              revealNotes: () => history.revealNotes(revision),
            }}
          />
          <Files record={content} open={(file) => history.openFile(revision, file)} />
          <button
            type="button"
            className="secondary"
            onClick={() => {
              history.restore(revision).then(onRestored, (cause: unknown) => {
                setError(errorCode(cause));
              });
            }}
          >
            {t('history.restore')}
          </button>
        </details>
      ))}
    </section>
  );
}
