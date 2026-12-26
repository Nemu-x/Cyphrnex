import {
  connect,
  recordKinds,
  type Accounts,
  type OpenVault,
  type RecordKind,
  type RecordSummary,
} from '@cyphrnex/api-client';
import { createI18n, I18nextProvider, useTranslation } from '@cyphrnex/i18n';
import type { ThemeId } from '@cyphrnex/themes';
import { Icon, type IconName } from '@cyphrnex/ui';
import { filterRecords, templates, useAutoLock, type View } from '@cyphrnex/vault-ui';
import { useCallback, useEffect, useRef, useState } from 'react';
import { Administration } from './Administration.tsx';
import { Authenticator } from './Authenticator.tsx';
import { Editor } from './Editor.tsx';
import { loadLanguage, loadTheme, saveTheme } from './preferences.ts';
import { RecordDetail } from './RecordDetail.tsx';
import { RecordList } from './RecordList.tsx';
import { Settings } from './Settings.tsx';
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

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    saveTheme(theme);
  }, [theme]);

  useEffect(() => {
    document.documentElement.lang = i18n.language;
  }, [i18n.language]);

  const lock = useCallback(() => {
    if (!vault) return;
    setVault(null);
    // The keys are gone at once. An unreachable server ends the session by itself.
    vault.lock().catch(() => undefined);
  }, [vault]);

  return (
    <div className="shell">
      <header className="preview-banner">{t('preview.banner')}</header>
      {vault ? (
        <Shell vault={vault} onLock={lock} theme={theme} onThemeChange={setTheme} />
      ) : (
        <Welcome accounts={accounts} onOpen={setVault} />
      )}
    </div>
  );
}

type Page = 'vault' | 'authenticator' | 'settings' | 'administration';

interface ShellProps {
  vault: OpenVault;
  onLock: () => void;
  theme: ThemeId;
  onThemeChange: (theme: ThemeId) => void;
}

function Shell({ vault, onLock, theme, onThemeChange }: ShellProps) {
  const { t } = useTranslation();
  const [records, setRecords] = useState(() => vault.records());
  const [page, setPage] = useState<Page>('vault');
  const [view, setView] = useState<View>({ by: 'all' });
  const [query, setQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [editing, setEditing] = useState<RecordSummary | RecordKind | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  useAutoLock(onLock);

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

  const visible = filterRecords(records, view, query);
  const selected = records.find((record) => record.id === selectedId);
  const tags = [...new Set(records.flatMap((record) => record.tags))].sort();
  const kinds = recordKinds.filter((kind) => records.some((record) => record.kind === kind));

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
        </div>
      </nav>
      {page === 'administration' && vault.administration && (
        <Administration server={vault.administration} email={vault.email} />
      )}
      {page === 'settings' && (
        <Settings email={vault.email} theme={theme} onThemeChange={onThemeChange} />
      )}
      {page === 'authenticator' && (
        <Authenticator
          vault={vault}
          records={records}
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
            isNew={records.length === 0}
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
                key={selected.id}
                vault={vault}
                record={selected}
                onBack={() => {
                  setSelectedId(null);
                }}
                onEdit={() => {
                  setEditing(selected);
                }}
                onDeleted={() => {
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
