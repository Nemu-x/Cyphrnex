import { loadClientCore } from '@cyphrnex/client-core';
import { useTranslation } from '@cyphrnex/i18n';
import { IconButton } from '@cyphrnex/ui';
import { useEffect, useState, type Dispatch, type RefObject, type SetStateAction } from 'react';
import { AddOtpForm } from './AddOtpForm.tsx';
import { createDemoEntries, filterEntries, formatCode, type OtpEntry } from './otps.ts';
import { SearchField } from './SearchField.tsx';
import { useCopy } from './useCopy.ts';
import { useNow } from './useNow.ts';

const EXPIRY_WARNING_SECONDS = 5;

interface Props {
  /** Kept by the parent so that added entries survive navigation. Null until loaded. */
  entries: OtpEntry[] | null;
  setEntries: Dispatch<SetStateAction<OtpEntry[] | null>>;
  searchRef: RefObject<HTMLInputElement | null>;
}

export function Authenticator({ entries, setEntries, searchRef }: Props) {
  const { t } = useTranslation();
  const [query, setQuery] = useState('');
  const [failed, setFailed] = useState(false);
  const { message, copy } = useCopy();

  useEffect(() => {
    loadClientCore().then(
      () => {
        setEntries((current) => current ?? createDemoEntries());
      },
      () => {
        setFailed(true);
      },
    );
  }, [setEntries]);

  const visible = filterEntries(entries ?? [], query);

  return (
    <main className="authenticator">
      <h1>{t('nav.authenticator')}</h1>
      <SearchField
        label={t('authenticator.search')}
        value={query}
        inputRef={searchRef}
        onChange={setQuery}
      />
      {failed && <p role="alert">{t('authenticator.loadFailed')}</p>}
      {entries && (
        <>
          {visible.length === 0 && <p className="count">{t('vault.empty')}</p>}
          <ul className="otp-list">
            {visible.map((entry) => (
              <OtpRow
                key={entry.id}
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
          <AddOtpForm
            entries={entries}
            onAdd={(entry) => {
              setEntries([...entries, entry]);
              setQuery('');
            }}
          />
        </>
      )}
    </main>
  );
}

function OtpRow({
  entry: { totp },
  onCopy,
}: {
  entry: OtpEntry;
  onCopy: (label: string, code: string) => void;
}) {
  const { t } = useTranslation();
  const now = useNow();
  const name = totp.issuer || totp.account || t('authenticator.unnamed');
  const remaining = totp.secondsRemaining(now);
  const expiring = remaining <= EXPIRY_WARNING_SECONDS;
  const label = t('authenticator.codeFor', { name });

  return (
    <li className="otp">
      <span className="entry-text">
        <b>{name}</b>
        <span>{totp.account}</span>
      </span>
      <span className="otp-timer" data-expiring={expiring || undefined}>
        {t(expiring ? 'authenticator.expiring' : 'authenticator.remaining', { seconds: remaining })}
        <progress aria-hidden="true" value={remaining} max={totp.period} />
      </span>
      <span className="otp-code mono" role="group" aria-label={label}>
        {formatCode(totp.codeAt(now))}
      </span>
      <IconButton
        icon="copy"
        label={t('field.copy', { field: label })}
        onClick={() => {
          // Recomputed so that a code expiring this very second is not copied.
          onCopy(label, totp.codeAt(Date.now()));
        }}
      />
    </li>
  );
}
