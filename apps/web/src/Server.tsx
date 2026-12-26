import {
  errorCode,
  type Administration,
  type ErrorCode,
  type SystemState,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useEffect, useState } from 'react';
import { useFormat } from './useFormat.ts';

/** Automatic certificates are renewed weeks before. So this always needs a person. */
const soon = 14 * 24 * 60 * 60;

/** Facts about the installation. The server asks nobody on the internet for them. */
export function Server({ server }: { server: Administration }) {
  const { t } = useTranslation();
  const { date } = useFormat();
  const [loaded, setLoaded] = useState<{ state: SystemState; now: number } | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);

  useEffect(() => {
    server.system().then(
      (state) => {
        setLoaded({ state, now: Date.now() / 1000 });
      },
      (cause: unknown) => {
        setError(errorCode(cause));
      },
    );
  }, [server]);

  const certificate = loaded?.state.certificate;
  const expiresAt = certificate?.expiresAt ?? null;
  const time = expiresAt === null ? '' : date(expiresAt);
  return (
    <>
      <h2>{t('admin.server')}</h2>
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
        {certificate?.failed &&
          t(certificate.automatic ? 'admin.certificateFailed' : 'admin.certificateUnreadable')}{' '}
        {loaded &&
          expiresAt !== null &&
          expiresAt < loaded.now + soon &&
          t('admin.certificateEnds', { time })}
      </p>
      {loaded && (
        <>
          <p>{t('admin.version', { version: loaded.state.version })}</p>
          <p>
            {!certificate && t('admin.certificateElsewhere')}
            {certificate &&
              expiresAt !== null &&
              t(certificate.automatic ? 'admin.certificateAutomatic' : 'admin.certificateManual', {
                issuer: certificate.issuer,
                time,
              })}
          </p>
        </>
      )}
    </>
  );
}
