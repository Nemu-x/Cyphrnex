import { createI18n, I18nextProvider, useTranslation } from '@cyphrnex/i18n';
import { Icon, type IconName } from '@cyphrnex/ui';
import { Authenticator } from './Authenticator.tsx';
import { useEffect, useRef, useState } from 'react';
import { demoRecords, recordTypes, type RecordType } from './demo.ts';
import { filterRecords, type View } from './filter.ts';
import type { OtpEntry } from './otps.ts';
import { loadLanguage, loadTheme, saveTheme } from './preferences.ts';
import { RecordDetail } from './RecordDetail.tsx';
import { RecordList } from './RecordList.tsx';
import { Settings } from './Settings.tsx';

const typeIcons: Record<RecordType, IconName> = {
  login: 'key',
  ssh: 'terminal',
  api: 'code',
  note: 'note',
  card: 'credit',
};
const collections = [...new Set(demoRecords.map((record) => record.collection))].sort();

export function App() {
  const [i18n] = useState(() => createI18n(loadLanguage()));
  return (
    <I18nextProvider i18n={i18n}>
      <Shell />
    </I18nextProvider>
  );
}

function Shell() {
  const { t, i18n } = useTranslation();
  const [theme, setTheme] = useState(loadTheme);
  const [page, setPage] = useState<'vault' | 'authenticator' | 'settings'>('vault');
  const [view, setView] = useState<View>({ kind: 'all' });
  const [query, setQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [otps, setOtps] = useState<OtpEntry[] | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    saveTheme(theme);
  }, [theme]);

  useEffect(() => {
    document.documentElement.lang = i18n.language;
  }, [i18n.language]);

  useEffect(() => {
    function onKeyDown(event: KeyboardEvent) {
      // `code` keeps the shortcut working on non-Latin keyboard layouts.
      if ((event.ctrlKey || event.metaKey) && event.code === 'KeyK') {
        event.preventDefault();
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
  }, []);

  const records = filterRecords(demoRecords, view, query);
  const selected = records.find((record) => record.id === selectedId);

  function navItem(label: string, icon: IconName, target: View) {
    const active = page === 'vault' && JSON.stringify(view) === JSON.stringify(target);
    return (
      <button
        key={label}
        type="button"
        className="nav-item"
        aria-current={active ? 'page' : undefined}
        onClick={() => {
          setPage('vault');
          setView(target);
          setSelectedId(null);
        }}
      >
        <Icon name={icon} />
        {label}
      </button>
    );
  }

  function pageItem(label: string, icon: IconName, target: 'authenticator' | 'settings') {
    return (
      <button
        type="button"
        className="nav-item"
        aria-current={page === target ? 'page' : undefined}
        onClick={() => {
          setPage(target);
        }}
      >
        <Icon name={icon} />
        {label}
      </button>
    );
  }

  return (
    <div className="shell">
      <header className="preview-banner">{t('preview.banner')}</header>
      <nav className="sidebar" aria-label={t('nav.main')}>
        <div className="brand">
          <Icon name="shield" />
          cyphrnex
        </div>
        <div className="nav-primary">
          {navItem(t('nav.allItems'), 'layers', { kind: 'all' })}
          {navItem(t('nav.favorites'), 'star', { kind: 'favorites' })}
          {pageItem(t('nav.authenticator'), 'clock', 'authenticator')}
          {pageItem(t('nav.settings'), 'palette', 'settings')}
        </div>
        <div className="nav-secondary">
          <h2>{t('nav.types')}</h2>
          {recordTypes.map((type) =>
            navItem(t(`type.${type}`), typeIcons[type], { kind: 'type', type }),
          )}
          <h2>{t('nav.collections')}</h2>
          {collections.map((name) => navItem(name, 'folder', { kind: 'collection', name }))}
        </div>
      </nav>
      {page === 'settings' && <Settings theme={theme} onThemeChange={setTheme} />}
      {page === 'authenticator' && (
        <Authenticator entries={otps} setEntries={setOtps} searchRef={searchRef} />
      )}
      {page === 'vault' && (
        <main className="vault" data-pane={selected ? 'detail' : 'list'}>
          <RecordList
            records={records}
            icons={typeIcons}
            query={query}
            searchRef={searchRef}
            selectedId={selected?.id}
            onQueryChange={setQuery}
            onSelect={setSelectedId}
          />
          <section className="detail">
            {selected ? (
              // The key resets revealed fields when another record is opened.
              <RecordDetail
                key={selected.id}
                record={selected}
                onBack={() => {
                  setSelectedId(null);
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
    </div>
  );
}
