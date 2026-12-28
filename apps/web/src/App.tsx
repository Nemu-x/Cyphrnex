import {
  connect,
  errorCode,
  recordKinds,
  type Accounts,
  type CollectionSummary,
  type ErrorCode,
  type LockedVault,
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
  treeOf,
  UnlockForm,
  useAutoLock,
  useCollectionNames,
  type RecordOrder,
  type View,
} from '@cyphrnex/vault-ui';
import { Fragment, useCallback, useEffect, useRef, useState, type ComponentType } from 'react';
import { Administration } from './Administration.tsx';
import { Authenticator } from './Authenticator.tsx';
import { BulkActions } from './BulkActions.tsx';
import { Editor } from './Editor.tsx';
import { Enrolment } from './Enrolment.tsx';
import { Organizations } from './organization/Organizations.tsx';
import {
  loadClipboardSeconds,
  loadLanguage,
  loadLockMinutes,
  loadTheme,
  saveClipboardSeconds,
  saveLockMinutes,
  saveTheme,
} from './preferences.ts';
import { browser, PlatformContext, usePlatform, type Platform } from './platform.ts';
import { RecordDetail } from './RecordDetail.tsx';
import { RecordList } from './RecordList.tsx';
import { Report } from './Report.tsx';
import { useInvitationLink } from './useInvitationLink.ts';
import { Settings, type Preferences } from './Settings.tsx';
import { Transfer } from './transfer/Transfer.tsx';
import { Frame, Welcome } from './Welcome.tsx';

const server = connect();

/** For showing the interface without a server and without signing in. */
interface Demo {
  banner: 'demo.banner';
  /** Takes the place of signing in. */
  Start: ComponentType<{ onOpen: (vault: OpenVault) => void }>;
}

interface AppProps {
  accounts?: Accounts;
  platform?: Platform;
  demo?: Demo;
}

export function App({ accounts = server, platform = browser, demo }: AppProps) {
  const [i18n] = useState(() => createI18n(loadLanguage()));
  return (
    <I18nextProvider i18n={i18n}>
      <PlatformContext value={platform}>
        <Main accounts={accounts} demo={demo} />
      </PlatformContext>
    </I18nextProvider>
  );
}

function Main({ accounts, demo }: { accounts: Accounts; demo: Demo | undefined }) {
  const { t, i18n } = useTranslation();
  const [theme, setTheme] = useState(loadTheme);
  const [vault, setVault] = useState<OpenVault | null>(null);
  const { desktop } = usePlatform();
  /** A session without its keys: the vault was locked, or the page loaded again. */
  const [locked, setLocked] = useState<LockedVault | null>(null);
  /** Whether the browser may still have a session, which the server has to say. */
  const [resuming, setResuming] = useState(!demo && !desktop);
  const [expired, setExpired] = useState(false);
  const [enrolling, setEnrolling] = useState(false);
  const [link, clearLink] = useInvitationLink();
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

  /** Asked to lock while a vault was being opened, and nobody used the window since. */
  const lockNext = useRef(false);
  useEffect(() => {
    const onInput = () => {
      lockNext.current = false;
    };
    window.addEventListener('keydown', onInput, true);
    window.addEventListener('pointerdown', onInput, true);
    return () => {
      window.removeEventListener('keydown', onInput, true);
      window.removeEventListener('pointerdown', onInput, true);
    };
  }, []);

  const lock = useCallback(() => {
    if (!vault) {
      lockNext.current = true;
      return;
    }
    setVault(null);
    if (demo) {
      vault.lock().catch(() => undefined);
      return;
    }
    // The keys are gone at once. The session stays until somebody ends it, see ADR 0023.
    setLocked(vault.suspend());
  }, [demo, vault]);

  useEffect(() => {
    // Applications keep nothing that would survive a restart.
    if (demo || desktop) return undefined;
    let current = true;
    void accounts
      .resume()
      // The page for signing in says if the server cannot be reached.
      .catch(() => null)
      .then((found) => {
        if (!current) return;
        setLocked(found);
        setResuming(false);
      });
    return () => {
      current = false;
    };
  }, [accounts, demo, desktop]);

  useEffect(() => {
    desktop?.describe({
      open: t('desktop.open'),
      lock: t('nav.lock'),
      quit: t('desktop.quit'),
    });
  }, [desktop, t]);

  useEffect(() => {
    async function quit() {
      // Ends the session, so that nothing stays usable. Quitting does not wait for long.
      await (vault?.lock() ?? locked?.signOut())?.catch(() => undefined);
      desktop?.quit();
    }
    return desktop?.watch((signal) => {
      if (signal === 'lock') lock();
      else void quit();
    });
  }, [desktop, lock, locked, vault]);

  function open(opened: OpenVault) {
    setExpired(false);
    if (lockNext.current) {
      lockNext.current = false;
      setLocked(opened.suspend());
      return;
    }
    setLocked(null);
    setEnrolling(opened.enrolmentRequired);
    setVault(opened);
  }

  return (
    <div className="shell">
      <header className="preview-banner">{t(demo?.banner ?? 'preview.banner')}</header>
      {resuming ? (
        <Frame>
          <p role="status">{t('common.working')}</p>
        </Frame>
      ) : locked ? (
        <Frame>
          <UnlockForm
            locked={locked}
            onOpen={open}
            onSignedOut={(isExpired) => {
              setExpired(isExpired);
              setLocked(null);
            }}
          />
        </Frame>
      ) : !vault && demo ? (
        <demo.Start onOpen={open} />
      ) : !vault ? (
        <Welcome accounts={accounts} link={link} expired={expired} onOpen={open} />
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
              link={link}
              onLinkUsed={clearLink}
              onLock={lock}
              onSignOut={() => {
                setVault(null);
                // Usually over already. An unreachable server ends the session by itself.
                vault.lock().catch(() => undefined);
              }}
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

type Page =
  | 'vault'
  | 'authenticator'
  | 'report'
  | 'settings'
  | 'administration'
  | 'organizations'
  | 'transfer';

interface ShellProps {
  vault: OpenVault;
  link: string | null;
  onLinkUsed: () => void;
  onLock: () => void;
  onSignOut: () => void;
  preferences: Preferences;
}

function Shell({ vault, link, onLinkUsed, onLock, onSignOut, preferences }: ShellProps) {
  const { t } = useTranslation();
  const [records, setRecords] = useState(() => vault.records());
  const [page, setPage] = useState<Page>(link === null ? 'vault' : 'organizations');
  const [shownLink, setShownLink] = useState(link);
  // Another link was opened in this tab while the vault is unlocked.
  if (link !== shownLink) {
    setShownLink(link);
    if (link !== null) setPage('organizations');
  }
  const [error, setError] = useState<ErrorCode | null>(null);
  /** Counts refreshes, after which open details may show something outdated. */
  const [refreshed, setRefreshed] = useState(0);
  const [view, setView] = useState<View>({ by: 'all' });
  const [query, setQuery] = useState('');
  const [order, setOrder] = useState<RecordOrder>('name');
  /** Records chosen for a change of several at once, or null outside of that mode. */
  const [picked, setPicked] = useState<string[] | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [editing, setEditing] = useState<RecordSummary | RecordKind | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const { desktop } = usePlatform();

  useEffect(() => {
    if (!desktop) return undefined;
    // Browsers use most of these themselves.
    function onKeyDown(event: KeyboardEvent) {
      if (!(event.ctrlKey || event.metaKey) || event.altKey || event.shiftKey) return;
      if (event.code === 'KeyL') {
        onLock();
      } else if ((event.code === 'KeyN' || event.code === 'Comma') && !editing) {
        // An unfinished editor must not disappear by accident.
        const isNew = event.code === 'KeyN';
        setPage(isNew ? 'vault' : 'settings');
        setSelectedId(null);
        setEditing(isNew ? 'websiteLogin' : null);
      } else {
        return;
      }
      event.preventDefault();
    }
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [desktop, editing, onLock]);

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
  const visible = filterRecords(records, view, query, order);
  const selected = records.find((record) => record.id === selectedId);
  const tags = [...new Set(active.flatMap((record) => record.tags))].sort();
  const kinds = recordKinds.filter((kind) => active.some((record) => record.kind === kind));
  const collections = vault.collections();
  const collectionNames = useCollectionNames(vault);
  const ofOrganizations = collections.filter((collection) => collection.organization !== null);
  const workspaces = collections.filter(({ workspaceOf }) => workspaceOf === vault.account);
  // The same name for the workspaces of several organizations would say nothing.
  const shortName = (known: CollectionSummary) =>
    workspaces.length > 1 && workspaces.includes(known)
      ? collectionNames.full(known)
      : collectionNames.name(known);
  const recovered = collections.filter(({ recoveredUntil }) => recoveredUntil !== null);
  const places = [
    {
      title: 'own' as const,
      icon: 'folder' as const,
      collections: [
        ...workspaces,
        // Without the right to use it, an empty one would only confuse.
        ...collections.filter(
          ({ id, organization, accepts }) =>
            organization === null &&
            (accepts || records.some(({ collection }) => collection === id)),
        ),
      ],
    },
    {
      title: 'shared' as const,
      icon: 'people' as const,
      collections: ofOrganizations.filter(
        (known) => !workspaces.includes(known) && !recovered.includes(known),
      ),
    },
    { title: 'recovered' as const, icon: 'clock' as const, collections: recovered },
  ];
  const viewed = view.by === 'collection' ? view.collection : '';

  async function refresh() {
    setError(null);
    try {
      await vault.reload();
    } catch (cause) {
      setError(errorCode(cause));
    }
    setRecords(vault.records());
    setRefreshed(refreshed + 1);
  }

  function show(target: typeof page) {
    setPage(target);
    setPicked(null);
    setEditing(null);
    setSelectedId(null);
  }

  function add(kind: RecordKind) {
    show('vault');
    setEditing(kind);
  }

  function navItem(label: string, icon: IconName, target: View, depth = 0) {
    const active = page === 'vault' && JSON.stringify(view) === JSON.stringify(target);
    return (
      <button
        key={JSON.stringify(target)}
        type="button"
        className="nav-item"
        data-depth={Math.min(depth, 5)}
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
          {ofOrganizations.length > 0 &&
            places.map(({ title, collections: listed, icon }) => (
              <Fragment key={title}>
                {listed.length > 0 && <h2>{t(`nav.${title}`)}</h2>}
                {treeOf(listed).map(({ item, depth }) =>
                  navItem(
                    shortName(item),
                    item.organization === null ? 'lock' : icon,
                    { by: 'collection', collection: item.id },
                    depth,
                  ),
                )}
              </Fragment>
            ))}
          {kinds.length > 0 && <h2>{t('nav.types')}</h2>}
          {kinds.map((kind) =>
            navItem(t(`kind.${kind}`), templates[kind].icon, { by: 'kind', kind }),
          )}
          {tags.length > 0 && <h2>{t('nav.tags')}</h2>}
          {tags.map((tag) => navItem(tag, 'folder', { by: 'tag', tag }))}
          <h2>{t('nav.tools')}</h2>
          {pageItem(t('organization.title'), 'people', 'organizations')}
          {pageItem(t('report.title'), 'shield', 'report')}
          {pageItem(t('transfer.title'), 'layers', 'transfer')}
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
      {page === 'organizations' && (
        <Organizations
          refreshed={refreshed}
          vault={vault}
          link={link}
          onLinkUsed={onLinkUsed}
          onChanged={() => {
            setRecords(vault.records());
          }}
        />
      )}
      {page === 'settings' && (
        <Settings
          vault={vault}
          onOpenOrganizations={() => {
            show('organizations');
          }}
          preferences={preferences}
          onOpenReport={() => {
            show('report');
          }}
          onOpenTransfer={() => {
            show('transfer');
          }}
          onOpenTrash={() => {
            show('vault');
            setView({ by: 'trash' });
          }}
          onSignedOut={onSignOut}
        />
      )}
      {page === 'transfer' && (
        <Transfer
          vault={vault}
          onChanged={() => {
            setRecords(vault.records());
          }}
        />
      )}
      {page === 'report' && (
        <Report
          vault={vault}
          records={records}
          onChanged={() => {
            setRecords(vault.records());
          }}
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
            order={order}
            onOrderChange={setOrder}
            picked={picked}
            onPick={(next) => {
              // An unfinished editor must not disappear by accident.
              if (editing) return;
              setSelectedId(null);
              setPicked(next);
            }}
            bulk={
              picked && (
                <BulkActions
                  vault={vault}
                  // Only what is visible: nobody changes records without seeing them.
                  records={visible.filter(({ id }) => picked.includes(id))}
                  isTrash={view.by === 'trash'}
                  onChanged={() => {
                    setRecords(vault.records());
                  }}
                  onDone={() => {
                    setPicked(null);
                  }}
                />
              )
            }
            isWritable={(record) =>
              collections.some(({ id, writes }) => writes && id === record.collection)
            }
            searchRef={searchRef}
            selectedId={selected?.id}
            onQueryChange={setQuery}
            onSelect={(id) => {
              setEditing(null);
              setPicked(null);
              setSelectedId(id);
            }}
            onAdd={() => {
              add('websiteLogin');
            }}
            onRefresh={() => {
              // Changes nobody saved yet must not be lost.
              if (!editing) void refresh();
            }}
            collections={ofOrganizations.length > 0 ? collections : []}
            nameOf={shortName}
            collection={viewed}
            onCollectionChange={(collection) => {
              setView(collection ? { by: 'collection', collection } : { by: 'all' });
            }}
          />
          <section className="detail" aria-label={t('vault.details')}>
            {error && (
              <p className="error" role="alert">
                {t(`error.${error}`)}
              </p>
            )}
            {vault.suspicious.length > 0 && (
              <p className="error" role="alert">
                {t('organization.suspicious', { email: vault.suspicious.join(', ') })}
              </p>
            )}
            {vault.upkeepError && (
              <p className="error" role="alert">
                {t('organization.upkeepFailed', { reason: t(`error.${vault.upkeepError}`) })}
              </p>
            )}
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
                collection={viewed || undefined}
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
                key={`${selected.id}-${String(selected.deletedAt)}-${String(refreshed)}`}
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
