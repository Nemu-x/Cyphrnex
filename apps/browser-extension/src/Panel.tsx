import type { OpenVault, RecordSummary } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { Icon, IconButton } from '@cyphrnex/ui';
import {
  activeRecords,
  filterRecords,
  RecordFields,
  SearchField,
  subtitleOf,
  templates,
  useAutoLock,
} from '@cyphrnex/vault-ui';
import { useRef, useState } from 'react';
import type { Login } from './fill.ts';
import { belongsTo } from './origin.ts';
import { fill, usePage, type Page } from './page.ts';

const LOCK_MINUTES = 10;

/** Reads the secrets of one record, only at the moment they are needed. */
function loginOf(vault: OpenVault, record: RecordSummary): Login {
  function valueOf(name: string): string {
    const index = record.fields.findIndex((field) => field.name === name);
    const field = record.fields[index];
    if (!field) return '';
    return field.concealed ? vault.revealField(record.id, index) : (field.value ?? '');
  }
  return {
    username: valueOf('username'),
    password: valueOf('password'),
    code: record.otps.length > 0 ? vault.otpCode(record.id, 0, Date.now()).code : '',
  };
}

interface Props {
  vault: OpenVault;
  onLock: () => void;
}

export function Panel({ vault, onLock }: Props) {
  const { t } = useTranslation();
  const page = usePage();
  const [records] = useState(() => activeRecords(vault.records()));
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<RecordSummary | null>(null);
  const [result, setResult] = useState<'filled' | 'fillNothing' | 'fillFailed' | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  useAutoLock(onLock, Math.min(LOCK_MINUTES, vault.policies.maxLockMinutes));

  const visible = filterRecords(records, { by: 'all' }, query);
  const matches = page ? records.filter((record) => belongsTo(record, page.origin)) : [];

  async function fillIn(target: Page, record: RecordSummary) {
    setResult(null);
    try {
      const count = await fill(target, loginOf(vault, record));
      setResult(count === null ? 'fillFailed' : count > 0 ? 'filled' : 'fillNothing');
    } catch {
      setResult('fillFailed');
    }
  }

  function entry(record: RecordSummary) {
    return (
      <button
        type="button"
        className="entry"
        onClick={() => {
          setSelected(record);
        }}
      >
        <span className="tile">
          <Icon name={templates[record.kind].icon} />
        </span>
        <span className="entry-text">
          <b>{record.title}</b>
          <span>{subtitleOf(record)}</span>
        </span>
      </button>
    );
  }

  const lockButton = <IconButton icon="lock" label={t('nav.lock')} onClick={onLock} />;

  if (selected) {
    return (
      <main>
        <div className="panel-header">
          <IconButton
            icon="left"
            label={t('vault.back')}
            onClick={() => {
              setSelected(null);
            }}
          />
          <h1>{selected.title}</h1>
          {lockButton}
        </div>
        <RecordFields vault={vault} record={selected} />
      </main>
    );
  }

  return (
    <main>
      <div className="panel-header">
        <div className="brand">
          <Icon name="shield" />
          cyphrnex
        </div>
        {lockButton}
      </div>
      {vault.rejected > 0 && (
        <p className="error" role="alert">
          {t('vault.rejected', { count: vault.rejected })}
        </p>
      )}
      <SearchField
        label={t('vault.search')}
        value={query}
        inputRef={searchRef}
        onChange={setQuery}
      />
      <h2>{t('extension.matches')}</h2>
      {page && matches.length > 0 ? (
        <ul>
          {matches.map((record) => (
            <li key={record.id} className="match">
              {entry(record)}
              <button
                type="button"
                className="primary"
                aria-label={t('extension.fill', { name: record.title })}
                onClick={() => {
                  void fillIn(page, record);
                }}
              >
                {t('extension.fillShort')}
              </button>
            </li>
          ))}
        </ul>
      ) : (
        <p className="hint">
          {page
            ? t('extension.noMatches', { site: new URL(page.origin).host })
            : t('extension.noPage')}
        </p>
      )}
      <p className="message" role="status">
        {result && t(`extension.${result}`)}
      </p>
      <h2>{t('extension.all')}</h2>
      {visible.length === 0 && <p className="hint">{t('vault.empty')}</p>}
      <ul>
        {visible.map((record) => (
          <li key={record.id}>{entry(record)}</li>
        ))}
      </ul>
    </main>
  );
}
