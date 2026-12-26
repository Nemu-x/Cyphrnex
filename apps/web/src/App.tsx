import {
  connect,
  recordKinds,
  type Accounts,
  type OpenVault,
  type RecordKind,
  type RecordSummary,
} from '@cyphrnex/api-client';
import { createI18n, I18nextProvider, useTranslation } from '@cyphrnex/i18n';
import { Icon, type IconName } from '@cyphrnex/ui';
import {
  activeRecords,
  filterRecords,
  setClipboardTimeout,
  templates,
  useAutoLock,
  type View,
} from '@cyphrnex/vault-ui';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Administration } from './Administration.tsx';
import { Authenticator } from './Authenticator.tsx';
import { Editor } from './Editor.tsx';
import { Enrolment } from './Enrolment.tsx';
import {
  loadClipboardSeconds,
  loadLanguage,
  loadLockMinutes,
  loadTheme,
  saveClipboardSeconds,
  saveLockMinutes,
  saveTheme,
} from './preferences.ts';
import { RecordDetail } from './RecordDetail.tsx';
import { RecordList } from './RecordList.tsx';
import { Report } from './Report.tsx';
import { Settings, type Preferences } from './Settings.tsx';
import { Welcome } from './Welcome.tsx';

const server = connect();

export function App({ accounts = server }: { accounts?: Accounts }) {
  const [i18n] = useState(() => createI18n(loadLanguage()));
  return (
    <I18nextProvider i18n={i18n}>
      <Main accounts={accounts} />
    </I18nextProvider>
  );
}

function Main({ accounts }: { accounts: Accounts }) {
  const { t, i18n } = useTranslation();
  const [theme, setTheme] = useState(loadTheme);
  const [vault, setVault] = useState<OpenVault | null>(null);
  const [enrolling, setEnrolling] = useState(false);
  const [lockMinutes, setLockMinutes] = useState(loadLockMinutes);
  const [clipboardSeconds, setClipboardSeconds] = useState(loadClipboardSeconds);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    saveTheme(theme);
  }, [theme]);

  useEffect(() => {
    document.documentElement.lang = i18n.language;
  }, [i18n.language]);

  useEffect(() => {
    saveLockMinutes(lockMinutes);
  }, [lockMinutes]);

  useEffect(() => {
    setClipboardTimeout(clipboardSeconds);
    saveClipboardSeconds(clipboardSeconds);
  }, [clipboardSeconds]);

  const lock = useCallback(() => {
    if (!vault) return;
    setVault(null);
    // The keys are gone at once. An unreachable server ends the session by itself.
    vault.lock().catch(() => undefined);
  }, [vault]);

  return (
    <div className="shell">
      <header className="preview-banner">{t('preview.banner')}</header>
      {!vault ? (
        <Welcome
          accounts={accounts}
          onOpen={(opened) => {
            setEnrolling(opened.enrolmentRequired);
            setVault(opened);
          }}
        />
      ) : (
        <>
          <AutoLock onLock={lock} minutes={Math.min(lockMinutes, vault.policies.maxLockMinutes)} />
          {enrolling ? (
            <Enrolment
              vault={vault}
              onDone={() => {
                setEnrolling(false);
              }}
              onLock={lock}
            />
          ) : (
            <Shell
              vault={vault}
              onLock={lock}
              preferences={{
                theme,
                setTheme,
                lockMinutes,
                setLockMinutes,
                clipboardSeconds,
                setClipboardSeconds,
              }}
            />
          )}
        </>
      )}
    </div>
  );
}

function AutoLock({ onLock, minutes }: { onLock: () => void; minutes: number }) {
  useAutoLock(onLock, minutes);
  return null;
}

type Page = 'vault' | 'authenticator' | 'report' | 'settings' | 'administration';

interface ShellProps {
  vault: OpenVault;
  onLock: () => void;
  preferences: Preferences;
}

function Shell({ vault, onLock, preferences }: ShellProps) {
  const { t } = useTranslation();
  const [records, setRecords] = useState(() => vault.records());
  const [page, setPage] = useState<Page>('vault');
  const [view, setView] = useState<View>({ by: 'all' });
  const [query, setQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [editing, setEditing] = useState<RecordSummary | RecordKind | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      // `code` keeps the shortcut working on non-Latin keyboard layouts.
      if ((event.ctrlKey || event.metaKey) && event.code === 'KeyK') {
        event.preventDefault();
        // An unfinished editor must not disappear by accident.
        if (editing) return;
        setPage((current) => (current === 'authenticator' ? current : 'vault'));
        setSelectedId(null);
        // Focus after the list is visible again on small screens.
        requestAnimationFrame(() => searchRef.current?.focus());
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [editing]);

  const active = activeRecords(records);
  const visible = filterRecords(records, view, query);
  const selected = records.find((record) => record.id === selectedId);
  const tags = [...new Set(active.flatMap((record) => record.tags))].sort();
  const kinds = recordKinds.filter((kind) => active.some((record) => record.kind === kind));

  function show(target: typeof page) {
    setPage(target);
    setEditing(null);
    setSelectedId(null);
  }

  function add(kind: RecordKind) {
    show('vault');
    setEditing(kind);
  }

  function navItem(label: string, icon: IconName, target: View) {
    const active = page === 'vault' && JSON.stringify(view) === JSON.stringify(target);
    return (
      <button
        key={label}
        type="button"
        className="nav-item"
        aria-current={active ? 'page' : undefined}
        onClick={() => {
          show('vault');
          setView(target);
        }}
      >
        <Icon name={icon} />
        {label}
      </button>
    );
  }

  function pageItem(label: string, icon: IconName, target: Exclude<Page, 'vault'>) {
    return (
      <button
        type="button"
        className="nav-item"
        aria-current={page === target ? 'page' : undefined}
        onClick={() => {
          show(target);
        }}
      >
        <Icon name={icon} />
        {label}
      </button>
    );
  }

  return (
    <>
      <nav className="sidebar" aria-label={t('nav.main')}>
        <div className="brand">
          <Icon name="shield" />
          cyphrnex
        </div>
        <div className="nav-primary">
          {navItem(t('nav.allItems'), 'layers', { by: 'all' })}
          {navItem(t('nav.favorites'), 'star', { by: 'favorites' })}
          {pageItem(t('nav.authenticator'), 'clock', 'authenticator')}
          {vault.administration && pageItem(t('nav.administration'), 'people', 'administration')}
          {pageItem(t('nav.settings'), 'settings', 'settings')}
          <button type="button" className="nav-item" onClick={onLock}>
            <Icon name="lock" />
            {t('nav.lock')}
          </button>
        </div>
        <div className="nav-secondary">
          {kinds.length > 0 && <h2>{t('nav.types')}</h2>}
          {kinds.map((kind) =>
            navItem(t(`kind.${kind}`), templates[kind].icon, { by: 'kind', kind }),
          )}
          {tags.length > 0 && <h2>{t('nav.tags')}</h2>}
          {tags.map((tag) => navItem(tag, 'folder', { by: 'tag', tag }))}
          <h2>{t('nav.tools')}</h2>
          {pageItem(t('report.title'), 'shield', 'report')}
          {navItem(t('nav.trash'), 'trash', { by: 'trash' })}
        </div>
      </nav>
      {page === 'administration' && vault.administration && (
        <Administration
          server={vault.administration}
          security={vault.security}
          email={vault.email}
        />
      )}
      {page === 'settings' && (
        <Settings
          vault={vault}
          preferences={preferences}
          onOpenReport={() => {
            show('report');
          }}
          onOpenTrash={() => {
            show('vault');
            setView({ by: 'trash' });
          }}
        />
      )}
      {page === 'report' && (
        <Report
          vault={vault}
          records={records}
          onSelect={(id) => {
            show('vault');
            setView({ by: 'all' });
            setQuery('');
            setSelectedId(id);
          }}
        />
      )}
      {page === 'authenticator' && (
        <Authenticator
          vault={vault}
          records={active}
          searchRef={searchRef}
          onAdd={() => {
            add('authenticator');
          }}
        />
      )}
      {page === 'vault' && (
        <main className="vault" data-pane={selected || editing ? 'detail' : 'list'}>
          <RecordList
            records={visible}
            empty={view.by === 'trash' ? 'emptyTrash' : active.length === 0 ? 'new' : 'empty'}
            query={query}
            searchRef={searchRef}
            selectedId={selected?.id}
            onQueryChange={setQuery}
            onSelect={(id) => {
              setEditing(null);
              setSelectedId(id);
            }}
            onAdd={() => {
              add('websiteLogin');
            }}
          />
          <section className="detail" aria-label={t('vault.details')}>
            {vault.rejected > 0 && (
              <p className="error" role="alert">
                {t('vault.rejected', { count: vault.rejected })}
              </p>
            )}
            {editing ? (
              <Editor
                key={typeof editing === 'string' ? editing : editing.id}
                vault={vault}
                source={editing}
                onSaved={(id) => {
                  setRecords(vault.records());
                  setEditing(null);
                  setSelectedId(id);
                }}
                onCancel={() => {
                  setEditing(null);
                }}
              />
            ) : selected ? (
              // The key resets revealed fields when another record is opened.
              <RecordDetail
                key={`${selected.id}-${String(selected.deletedAt)}`}
                vault={vault}
                record={selected}
                onBack={() => {
                  setSelectedId(null);
                }}
                onEdit={() => {
                  setEditing(selected);
                }}
                onChanged={() => {
                  setRecords(vault.records());
                }}
                onRemoved={() => {
                  setSelectedId(null);
                  setRecords(vault.records());
                }}
              />
            ) : (
              <div className="empty">
                <h2>{t('vault.selectTitle')}</h2>
                <p>{t('vault.selectHint')}</p>
              </div>
            )}
          </section>
        </main>
      )}
    </>
  );
}
