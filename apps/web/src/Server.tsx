import {
  errorCode,
  type AccountSecurity,
  type Administration,
  type ErrorCode,
  type SystemState,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useCallback, useEffect, useState } from 'react';
import { CertificateFactsList, ReplaceCertificate } from './Certificate.tsx';
import { useFormat } from './useFormat.ts';

/** Automatic certificates are renewed weeks before. So this always needs a person. */
const soon = 14 * 24 * 60 * 60;

interface Props {
  server: Administration;
  security: AccountSecurity;
}

/** Facts about the installation. The server asks nobody on the internet for them. */
export function Server({ server, security }: Props) {
  const { t } = useTranslation();
  const { date } = useFormat();
  const [loaded, setLoaded] = useState<{ state: SystemState; now: number } | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);

  const load = useCallback(
    () =>
      server.system().then(
        (state) => {
          setError(null);
          setLoaded({ state, now: Date.now() / 1000 });
        },
        (cause: unknown) => {
          setError(errorCode(cause));
        },
      ),
    [server],
  );
  useEffect(() => {
    void load();
  }, [load]);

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
        {certificate?.temporary && t('admin.certificateTemporary')}{' '}
        {loaded &&
          expiresAt !== null &&
          expiresAt < loaded.now + soon &&
          t('admin.certificateEnds', { time })}
      </p>
      {loaded && (
        <>
          <p>{t('admin.version', { version: loaded.state.version })}</p>
          {!certificate && <p>{t('admin.certificateElsewhere')}</p>}
          {certificate && expiresAt !== null && (
            <CertificateFactsList
              certificate={certificate}
              expiresAt={expiresAt}
              automatic={certificate.automatic}
            />
          )}
          {certificate?.replaceable && (
            <ReplaceCertificate
              server={server}
              security={security}
              requested={certificate.requested}
              onChange={load}
            />
          )}
        </>
      )}
    </>
  );
}
