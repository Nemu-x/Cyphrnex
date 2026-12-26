import {
  errorCode,
  type Administration,
  type BackupState,
  type ErrorCode,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useEffect, useState } from 'react';
import { useFormat } from './useFormat.ts';

/** Shows whether backups work. They are configured on the server itself. */
export function Backups({ server }: { server: Administration }) {
  const { t } = useTranslation();
  const { date } = useFormat();
  const [state, setState] = useState<BackupState | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);

  useEffect(() => {
    server.backups().then(setState, (cause: unknown) => {
      setError(errorCode(cause));
    });
  }, [server]);

  return (
    <>
      <h2>{t('admin.backups')}</h2>
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
        {state && !state.enabled && t('admin.backupsOff')}
        {state?.failed && t('admin.backupsFailed')}
      </p>
      {state?.enabled && (
        <p>
          {state.latestAt === null
            ? t('admin.backupsNone')
            : t('admin.backupsLatest', { time: date(state.latestAt), count: state.count })}
        </p>
      )}
    </>
  );
}
