import {
  errorCode,
  type ErrorCode,
  type OpenVault,
  type SecurityOverview,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useEffect, useState } from 'react';
import { SecondFactors } from './SecondFactors.tsx';

interface Props {
  vault: OpenVault;
  onDone: () => void;
  onLock: () => void;
}

/** Shown instead of the vault until a required second factor is set up. */
export function Enrolment({ vault, onDone, onLock }: Props) {
  const { t } = useTranslation();
  const [overview, setOverview] = useState<SecurityOverview | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);

  useEffect(() => {
    vault.security.overview().then(setOverview, (cause: unknown) => {
      setError(errorCode(cause));
    });
  }, [vault]);

  return (
    <main className="settings enrolment">
      <h1>{t('secondFactor.requiredTitle')}</h1>
      <p>{t('secondFactor.requiredHint')}</p>
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      {overview && (
        <SecondFactors
          security={vault.security}
          overview={overview}
          required
          onChanged={async () => {
            try {
              await vault.reload();
              onDone();
            } catch (cause) {
              setError(errorCode(cause));
            }
          }}
        />
      )}
      <button type="button" className="link" onClick={onLock}>
        {t('nav.lock')}
      </button>
    </main>
  );
}
