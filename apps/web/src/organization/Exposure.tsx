import { errorCode, type ErrorCode, type ExposureReport } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useEffect, useState } from 'react';
import type { SectionProps } from './Organizations.tsx';

/** Where secrets may still be known to people who lost access. The server knows no titles. */
export function Exposure({ server, names }: SectionProps) {
  const { t } = useTranslation();
  const [report, setReport] = useState<ExposureReport | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);

  useEffect(() => {
    server.exposure().then(setReport, (cause: unknown) => {
      setError(errorCode(cause));
    });
  }, [server]);

  return (
    <>
      <h2>{t('organization.exposure')}</h2>
      <p className="hint">{t('exposure.hint')}</p>
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      {report && (
        <>
          {report.collections.length === 0 && <p role="status">{t('exposure.nothing')}</p>}
          <ul>
            {report.collections.map(({ id, workspaceOf, records, outdated }) => {
              const people = report.people.filter(({ collection }) => collection === id);
              return (
                <li key={id}>
                  <span className="entry-text">
                    <b>{names.collection(id, workspaceOf)}</b>
                    <span>{t('exposure.records', { count: records })}</span>
                    {people.length > 0 && (
                      <span>
                        {t('exposure.people', {
                          people: people.map(({ email }) => email).join(', '),
                        })}
                      </span>
                    )}
                    {outdated && <span className="error">{t('exposure.outdated')}</span>}
                  </span>
                </li>
              );
            })}
          </ul>
          {report.rotated + report.accepted > 0 && (
            <p>{t('exposure.handled', { rotated: report.rotated, accepted: report.accepted })}</p>
          )}
        </>
      )}
    </>
  );
}
