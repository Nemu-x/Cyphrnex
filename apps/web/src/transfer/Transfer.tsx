import type { OpenVault } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { Export } from './Export.tsx';
import { Import } from './Import.tsx';

export function Transfer({ vault, onChanged }: { vault: OpenVault; onChanged: () => void }) {
  const { t } = useTranslation();
  return (
    <main className="settings">
      <h1>{t('transfer.title')}</h1>
      <section aria-label={t('import.title')}>
        <h2>{t('import.title')}</h2>
        <Import vault={vault} onChanged={onChanged} />
      </section>
      <section aria-label={t('export.title')}>
        <h2>{t('export.title')}</h2>
        <Export vault={vault} />
      </section>
    </main>
  );
}
