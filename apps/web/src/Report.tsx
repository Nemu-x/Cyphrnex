import {
  errorCode,
  type ErrorCode,
  type Finding,
  type OpenVault,
  type RecordSummary,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useState } from 'react';
import { Question } from './organization/Question.tsx';

const problems = {
  weak: (finding: Finding) => finding.weak,
  exposed: (finding: Finding) => finding.exposed,
  reused: (finding: Finding) => finding.reused > 0,
  insecureUrl: (finding: Finding) => finding.insecureUrl,
  withoutOtp: (finding: Finding) => finding.withoutOtp,
  duplicate: (finding: Finding) => finding.duplicate,
  old: (finding: Finding) => finding.old,
};
const problemNames = Object.keys(problems) as (keyof typeof problems)[];

interface Props {
  vault: OpenVault;
  records: RecordSummary[];
  /** Records have new content. */
  onChanged: () => void;
  onSelect: (id: string) => void;
}

/** Problems found on this device. Nothing is sent anywhere. */
export function Report({ vault, records, onChanged, onSelect }: Props) {
  const { t } = useTranslation();
  const [findings, setFindings] = useState(() => vault.findings());
  const [accepting, setAccepting] = useState<string | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);
  const [busy, setBusy] = useState(false);
  const accepted = new Set(
    vault
      .collections()
      .filter(({ accepts }) => accepts)
      .map(({ id }) => id),
  );
  const isWritable = (id: string) =>
    records.some((record) => record.id === id && accepted.has(record.collection));

  async function handle(record: string, handled: 'rotated' | 'accepted') {
    setAccepting(null);
    setError(null);
    setBusy(true);
    try {
      await vault.changeSeveral([record], { handled });
    } catch (cause) {
      setError(errorCode(cause));
    }
    setBusy(false);
    setFindings(vault.findings());
    onChanged();
  }

  const titleOf = (id: string) => records.find((record) => record.id === id)?.title ?? '';

  return (
    <main className="settings">
      <h1>{t('report.title')}</h1>
      <p className="hint">{t('report.hint')}</p>
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      {findings.length === 0 && <p role="status">{t('report.nothing')}</p>}
      {problemNames.map((name) => {
        const found = findings.filter(problems[name]);
        if (found.length === 0) return null;
        return (
          <section key={name} aria-label={t(`report.${name}`)}>
            <h2>{`${t(`report.${name}`)}: ${String(found.length)}`}</h2>
            <p className="hint">{t(`report.${name}Hint`)}</p>
            {name === 'exposed' && <p className="hint">{t('report.rotatedHint')}</p>}
            <ul>
              {found.map(({ record }) => (
                <li key={record}>
                  <button
                    type="button"
                    className="link"
                    onClick={() => {
                      onSelect(record);
                    }}
                  >
                    {titleOf(record)}
                  </button>
                  {name === 'exposed' &&
                    isWritable(record) &&
                    (accepting === record ? (
                      <Question
                        text={t('report.acceptQuestion', { title: titleOf(record) })}
                        label={t('report.accept')}
                        onCancel={() => {
                          setAccepting(null);
                        }}
                        onConfirm={() => void handle(record, 'accepted')}
                      />
                    ) : (
                      <>
                        <button
                          type="button"
                          className="secondary"
                          disabled={busy}
                          aria-label={`${t('report.rotated')}: ${titleOf(record)}`}
                          onClick={() => void handle(record, 'rotated')}
                        >
                          {t('report.rotated')}
                        </button>
                        <button
                          type="button"
                          className="secondary"
                          disabled={busy}
                          aria-label={`${t('report.accept')}: ${titleOf(record)}`}
                          onClick={() => {
                            setAccepting(record);
                          }}
                        >
                          {t('report.accept')}
                        </button>
                      </>
                    ))}
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </main>
  );
}
