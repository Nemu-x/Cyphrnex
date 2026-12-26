import type { Finding, OpenVault, RecordSummary } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useState } from 'react';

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
  onSelect: (id: string) => void;
}

/** Problems found on this device. Nothing is sent anywhere. */
export function Report({ vault, records, onSelect }: Props) {
  const { t } = useTranslation();
  const [findings] = useState(() => vault.findings());
  const titleOf = (id: string) => records.find((record) => record.id === id)?.title ?? '';

  return (
    <main className="settings">
      <h1>{t('report.title')}</h1>
      <p className="hint">{t('report.hint')}</p>
      {findings.length === 0 && <p role="status">{t('report.nothing')}</p>}
      {problemNames.map((name) => {
        const found = findings.filter(problems[name]);
        if (found.length === 0) return null;
        return (
          <section key={name} aria-label={t(`report.${name}`)}>
            <h2>{`${t(`report.${name}`)}: ${String(found.length)}`}</h2>
            <p className="hint">{t(`report.${name}Hint`)}</p>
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
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </main>
  );
}
