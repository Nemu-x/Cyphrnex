import type { OpenVault, RecordSummary } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useState, type RefObject } from 'react';
import { otpEntries } from './filter.ts';
import { OtpRow } from './OtpRow.tsx';
import { SearchField } from './SearchField.tsx';
import { useCopy } from './useCopy.ts';

interface Props {
  vault: OpenVault;
  records: RecordSummary[];
  searchRef: RefObject<HTMLInputElement | null>;
  onAdd: () => void;
}

export function Authenticator({ vault, records, searchRef, onAdd }: Props) {
  const { t } = useTranslation();
  const [query, setQuery] = useState('');
  const { message, copy } = useCopy();
  const entries = otpEntries(records, query);

  return (
    <main className="authenticator">
      <div className="page-header">
        <h1>{t('nav.authenticator')}</h1>
        <button type="button" className="primary" onClick={onAdd}>
          {t('authenticator.add')}
        </button>
      </div>
      <SearchField
        label={t('authenticator.search')}
        value={query}
        inputRef={searchRef}
        onChange={setQuery}
      />
      {entries.length === 0 && <p className="count">{t('vault.empty')}</p>}
      <ul className="otp-list">
        {entries.map((entry) => (
          <OtpRow
            key={`${entry.record}/${String(entry.index)}`}
            vault={vault}
            entry={entry}
            onCopy={(label, code) => {
              void copy(label, code);
            }}
          />
        ))}
      </ul>
      <p className="message" role="status">
        {message}
      </p>
    </main>
  );
}
