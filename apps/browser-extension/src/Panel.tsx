import type { OpenVault, RecordSummary } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { Icon, IconButton } from '@cyphrnex/ui';
import {
  activeRecords,
  filterRecords,
  isTemplate,
  SearchField,
  subtitleOf,
  templates,
  useAutoLock,
} from '@cyphrnex/vault-ui';
import { useRef, useState } from 'react';
import { Brand } from './Brand.tsx';
import { Details } from './Details.tsx';
import type { Login } from './fill.ts';
import { belongsTo } from './origin.ts';
import { access, usePage, type Page } from './page.ts';
import { SaveLogin } from './SaveLogin.tsx';

export const LOCK_MINUTES = 10;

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
  const page = usePage(answerMenu);
  const [records, setRecords] = useState(() => activeRecords(vault.records()));
  const [query, setQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  /** What was typed on a page and is about to be saved. */
  const [saving, setSaving] = useState<{
    page: Page;
    typed: { username: string; password: string };
  } | null>(null);
  const [result, setResult] = useState<
    'filled' | 'fillNothing' | 'fillFailed' | 'chooseOne' | 'saved' | 'refreshFailed' | null
  >(null);
  const searchRef = useRef<HTMLInputElement>(null);
  useAutoLock(onLock, Math.min(LOCK_MINUTES, vault.policies.maxLockMinutes));

  const visible = filterRecords(records, { by: 'all' }, query);
  const matchesOf = ({ origin }: Page) =>
    records.filter((record) => !isTemplate(record) && belongsTo(record, origin));
  const matches = page ? matchesOf(page) : [];
  const selected = records.find((record) => record.id === selectedId);
  const writable = new Set(
    vault
      .collections()
      .filter(({ accepts }) => accepts)
      .map(({ id }) => id),
  );

  function changed() {
    setRecords(activeRecords(vault.records()));
  }

  async function refresh() {
    setResult(null);
    await vault.reload().catch(() => {
      setResult('refreshFailed');
    });
    changed();
  }

  async function startSaving(target: Page) {
    setResult(null);
    // Without access to the page, the person can still type everything.
    const typed = await access(target, { kind: 'read' }).catch(() => null);
    setSaving({ page: target, typed: typed ?? { username: '', password: '' } });
  }

  async function fillIn(target: Page, record: RecordSummary) {
    setResult(null);
    try {
      const answer = await access(target, { kind: 'fill', login: loginOf(vault, record) });
      setResult(!answer ? 'fillFailed' : answer.filled > 0 ? 'filled' : 'fillNothing');
    } catch {
      setResult('fillFailed');
    }
  }

  /** The person chose the entry in the menu of an input. */
  function answerMenu(target: Page) {
    // What is typed there would get lost.
    if (saving) return;
    setSelectedId(null);
    const [only, ...others] = matchesOf(target);
    if (only && others.length === 0) void fillIn(target, only);
    else setResult(only ? 'chooseOne' : null);
  }

  function entry(record: RecordSummary) {
    return (
      <button
        type="button"
        className="entry"
        onClick={() => {
          setResult(null);
          setSelectedId(record.id);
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
              setSelectedId(null);
            }}
          />
          <h1>{selected.title}</h1>
          {lockButton}
        </div>
        <Details
          key={selected.id}
          vault={vault}
          record={selected}
          page={page}
          onChanged={changed}
        />
      </main>
    );
  }

  if (saving) {
    return (
      <main>
        <div className="panel-header">
          <h1>{t('extension.saveTitle')}</h1>
          {lockButton}
        </div>
        <SaveLogin
          vault={vault}
          page={saving.page}
          typed={saving.typed}
          known={records.filter(
            (record) =>
              !isTemplate(record) &&
              belongsTo(record, saving.page.origin) &&
              writable.has(record.collection),
          )}
          onSaved={() => {
            setSaving(null);
            changed();
            setResult('saved');
          }}
          onCancel={() => {
            setSaving(null);
          }}
        />
      </main>
    );
  }

  return (
    <main>
      <div className="panel-header">
        <Brand />
        <IconButton icon="refresh" label={t('vault.refresh')} onClick={() => void refresh()} />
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
      {page && (
        <button type="button" className="secondary" onClick={() => void startSaving(page)}>
          {t('extension.save')}
        </button>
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
