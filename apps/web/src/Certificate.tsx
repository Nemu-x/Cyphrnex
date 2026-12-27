import {
  errorCode,
  type AccountSecurity,
  type Administration,
  type CertificateFacts,
  type ErrorCode,
  type NewCertificate,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useId, useState } from 'react';
import { usePlatform } from './platform.ts';
import { useConfirmed } from './useConfirmed.tsx';
import { useFormat } from './useFormat.ts';

interface FactsProps {
  certificate: Pick<CertificateFacts, 'issuer' | 'names' | 'fingerprint'>;
  expiresAt: number;
  automatic?: boolean;
}

export function CertificateFactsList({ certificate, expiresAt, automatic = false }: FactsProps) {
  const { t } = useTranslation();
  const { date } = useFormat();
  const { issuer, names, fingerprint } = certificate;
  return (
    <>
      <p>
        {t(automatic ? 'admin.certificateAutomatic' : 'admin.certificateManual', {
          issuer,
          time: date(expiresAt),
        })}
      </p>
      <p className="hint">{t('admin.certificateNames', { names: names.join(', ') })}</p>
      <p className="hint fingerprint">
        {t('admin.certificateFingerprint', {
          fingerprint: fingerprint.match(/../g)?.join(':') ?? '',
        })}
      </p>
    </>
  );
}

interface Props {
  server: Administration;
  security: AccountSecurity;
  /** Whether the key of a request waits for its certificate. */
  requested: boolean;
  onChange: () => Promise<void>;
}

/** The key only passes through: it is read from the file, sent, and forgotten. */
export function ReplaceCertificate({ server, security, requested, onChange }: Props) {
  const { t } = useTranslation();
  const id = useId();
  const { save } = usePlatform();
  const [chain, setChain] = useState<File | null>(null);
  const [key, setKey] = useState<File | null>(null);
  const [checked, setChecked] = useState<CertificateFacts | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);
  const [checking, setChecking] = useState(false);
  const [done, setDone] = useState(false);
  // A new form afterwards, because file inputs cannot be emptied otherwise.
  const [version, setVersion] = useState(0);
  const confirmed = useConfirmed(security);
  // While the password is asked for, nothing may change below what was decided.
  const busy = checking || confirmed.busy || confirmed.isWaiting;

  async function read(): Promise<NewCertificate> {
    return { chain: (await chain?.text()) ?? '', key: (await key?.text()) ?? null };
  }

  function choose(set: (file: File | null) => void) {
    return (event: React.ChangeEvent<HTMLInputElement>) => {
      set(event.target.files?.[0] ?? null);
      setChecked(null);
      setError(null);
      setDone(false);
    };
  }

  async function check() {
    setChecking(true);
    setError(null);
    setChecked(null);
    try {
      setChecked(await server.checkCertificate(await read()));
    } catch (cause) {
      setError(errorCode(cause));
    }
    setChecking(false);
  }

  function replace() {
    void confirmed.run(async () => {
      await server.replaceCertificate(await read());
      setChecked(null);
      setChain(null);
      setKey(null);
      setVersion((old) => old + 1);
      setDone(true);
      await onChange();
    });
  }

  function request() {
    void confirmed.run(async () => {
      const text = await server.requestCertificate();
      await save('cyphrnex.csr', 'application/pkcs10', text);
      await onChange();
    });
  }

  return (
    <>
      <form
        key={version}
        className="form"
        aria-labelledby={`${id}-title`}
        onSubmit={(event) => {
          event.preventDefault();
          void check();
        }}
      >
        <h3 id={`${id}-title`}>{t('admin.certificateReplace')}</h3>
        <p className="hint">{t('admin.certificateHint')}</p>
        <div className="form-field">
          <label htmlFor={`${id}-chain`}>{t('admin.certificateChain')}</label>
          <input
            id={`${id}-chain`}
            type="file"
            accept=".pem,.crt,.cer"
            disabled={busy}
            onChange={choose(setChain)}
          />
        </div>
        <div className="form-field">
          <label htmlFor={`${id}-key`}>
            {t(requested ? 'admin.certificateKeyRequested' : 'admin.certificateKey')}
          </label>
          <input
            id={`${id}-key`}
            type="file"
            accept=".pem,.key"
            disabled={busy}
            onChange={choose(setKey)}
          />
        </div>
        <button
          type="submit"
          className="secondary"
          disabled={busy || !chain || (!key && !requested)}
        >
          {t(checking || confirmed.busy ? 'common.working' : 'admin.certificateCheck')}
        </button>
      </form>
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      {checked && (
        <div className="form">
          <CertificateFactsList certificate={checked} expiresAt={checked.expiresAt} />
          {!checked.trusted && <p className="warning">{t('admin.certificateUntrusted')}</p>}
          <button type="button" className="primary" disabled={busy} onClick={replace}>
            {t(checking || confirmed.busy ? 'common.working' : 'admin.certificateUse')}
          </button>
        </div>
      )}
      <p className="message" role="status">
        {done && t('admin.certificateReplaced')}
      </p>
      <p className="hint">{t('admin.certificateRequestHint')}</p>
      <button type="button" className="secondary" disabled={busy} onClick={request}>
        {t('admin.certificateRequest')}
      </button>
      {confirmed.status}
    </>
  );
}
