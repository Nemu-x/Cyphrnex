import {
  errorCode,
  type ErrorCode,
  type ImportFile,
  type ImportIssue,
  type ImportResult,
  type OpenVault,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useCollectionNames } from '@cyphrnex/vault-ui';
import { useId, useMemo, useState } from 'react';
import { useSourceAccess } from './useSourceAccess.tsx';

interface Props {
  vault: OpenVault;
  file: ImportFile;
  onChanged: () => void;
  onClose: () => void;
}

/** What is in a file, where it goes, and afterwards whether it arrived. */
export function Preview({ vault, file, onChanged, onClose }: Props) {
  const { t } = useTranslation();
  const id = useId();
  const { full } = useCollectionNames(vault);
  const { view } = file;
  const writable = vault.collections().filter(({ accepts }) => accepts);
  const usual = writable.find((known) => known.default)?.id ?? null;
  // Never a shared one that nobody asked for.
  const [targets, setTargets] = useState<(string | null)[]>(() => view.folders.map(() => usual));
  const [similar, setSimilar] = useState(true);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const [result, setResult] = useState<ImportResult | null>(null);
  const [undone, setUndone] = useState(false);
  const [busy, setBusy] = useState(false);
  const [accessChanged, setAccessChanged] = useState(false);
  const [error, setError] = useState<ErrorCode | null>(null);
  const [showsEntries, setShowsEntries] = useState(false);
  const setTarget = (folder: number, collection: string | null) => {
    setTargets((old) => old.map((known, at) => (at === folder ? collection : known)));
  };
  const access = useSourceAccess({ vault, file, targets, onTarget: setTarget, onChanged });
  const states = useMemo(() => file.compare(targets), [file, targets]);
  const count = (state: (typeof states)[number]) =>
    states.filter((known) => known === state).length;
  const total = count('new') + (similar ? count('similar') : 0);
  const shared = writable.filter(
    ({ id, organization, workspaceOf }) =>
      organization !== null && workspaceOf !== vault.account && targets.includes(id),
  );
  const nameOf = (path: string[]) => path.join(' / ') || t('import.noFolder');

  async function run() {
    setProgress({ done: 0, total });
    setError(null);
    setAccessChanged(false);
    if (!(await access.isStillTrue())) {
      setAccessChanged(true);
      setProgress(null);
      return;
    }
    try {
      const answer = await file.run({ targets, similar }, (done, all) => {
        setProgress({ done, total: all });
      });
      setResult(answer);
    } catch (cause) {
      setError(errorCode(cause));
    }
    setProgress(null);
    onChanged();
  }

  async function undo(records: string[]) {
    setBusy(true);
    setError(null);
    try {
      await vault.removeSeveral(records);
      setUndone(true);
    } catch (cause) {
      setError(errorCode(cause));
    }
    setBusy(false);
    onChanged();
  }

  if (progress) {
    return (
      <>
        <p role="status">{t('import.running', { done: progress.done, total: progress.total })}</p>
        <progress value={progress.done} max={Math.max(1, progress.total)} />
      </>
    );
  }

  if (result) {
    const isComplete = result.error === null && result.missing === 0 && result.verified;
    return (
      <>
        <p role="status">
          {undone ? t('import.undone') : t('import.done', { count: result.records.length })}
        </p>
        {!undone && isComplete && <p>{t('import.verified')}</p>}
        {!undone && !isComplete && (
          <p className="error" role="alert">
            {result.error && `${t(`error.${result.error}`)} `}
            {result.verified
              ? t('import.missing', { count: result.missing })
              : t('import.notVerified')}
          </p>
        )}
        <p className="error" role="alert">
          {error && t(`error.${error}`)}
        </p>
        {view.source !== 'cyphrnex' && <p className="hint">{t('import.deleteFile')}</p>}
        <div className="form-actions">
          <button type="button" className="primary" disabled={busy} onClick={onClose}>
            {t('import.finish')}
          </button>
          {!undone && result.records.length > 0 && (
            <button
              type="button"
              className="secondary"
              disabled={busy}
              onClick={() => void undo(result.records)}
            >
              {t(busy ? 'common.working' : 'import.undo')}
            </button>
          )}
        </div>
      </>
    );
  }

  // A form of its own, which must not be inside of the other one.
  if (access.confirmed.isWaiting) return access.confirmed.status;

  const blocking = view.issues.filter((issue) => issue.blocking);
  const warnings = view.issues.filter((issue) => !issue.blocking);
  return (
    <form
      className="form import-preview"
      aria-label={t('import.preview')}
      onSubmit={(event) => {
        event.preventDefault();
        void run();
      }}
    >
      <p>
        <b>{t(`import.source.${view.source}`)}</b>
        {': '}
        {t('vault.items', { count: view.entries.length })}
      </p>
      <Issues title={t('import.blocked', { count: view.blocked })} issues={blocking} open />
      <Issues title={t('import.warnings', { count: warnings.length })} issues={warnings} />
      {access.section}
      {view.folders.map(({ path, count: records }, index) => (
        <div key={nameOf(path)} className="form-field">
          <label htmlFor={`${id}-${String(index)}`}>
            {`${nameOf(path)} (${t('vault.items', { count: records })})`}
          </label>
          <select
            id={`${id}-${String(index)}`}
            value={targets[index] ?? ''}
            onChange={(event) => {
              setTarget(index, event.target.value || null);
            }}
          >
            {writable.map((collection) => (
              <option key={collection.id} value={collection.id}>
                {full(collection)}
              </option>
            ))}
            <option value="">{t('import.skip')}</option>
          </select>
          {access.ofFolder(index)}
        </div>
      ))}
      {shared.length > 0 && (
        <p className="confirm" role="alert">
          {t('import.shared', { names: shared.map(full).join(', ') })}
        </p>
      )}
      {access.confirmed.status}
      {access.question}
      <ul className="import-states" aria-label={t('import.comparison')}>
        {(['new', 'similar', 'present', 'repeated', 'skipped'] as const).map(
          (state) =>
            count(state) > 0 && (
              <li key={state}>
                <span className="entry-text">
                  <b>{`${t(`import.state.${state}`)}: ${String(count(state))}`}</b>
                  <span>{t(`import.stateHint.${state}`)}</span>
                </span>
              </li>
            ),
        )}
      </ul>
      {count('similar') > 0 && (
        <label className="choice">
          <input
            type="checkbox"
            checked={similar}
            onChange={(event) => {
              setSimilar(event.target.checked);
            }}
          />
          {t('import.withSimilar')}
        </label>
      )}
      <button
        type="button"
        className="link block"
        aria-expanded={showsEntries}
        onClick={() => {
          setShowsEntries(!showsEntries);
        }}
      >
        {t(showsEntries ? 'import.hideEntries' : 'import.showEntries')}
      </button>
      {showsEntries && (
        <ul className="import-entries" aria-label={t('vault.records')}>
          {view.entries.map((entry, index) => (
            <li key={index}>
              <span className="entry-text">
                <b>{entry.title}</b>
                <span>
                  {[
                    t(`kind.${entry.kind}`),
                    entry.username,
                    nameOf(view.folders[entry.folder]?.path ?? []),
                    t(`import.state.${states[index] ?? 'skipped'}`),
                  ]
                    .filter(Boolean)
                    .join(' · ')}
                </span>
              </span>
            </li>
          ))}
        </ul>
      )}
      <p className="error" role="alert">
        {accessChanged && access.needsAnswer && t('import.access.changed')}
        {error && t(`error.${error}`)}
      </p>
      <div className="form-actions">
        <button type="submit" className="primary" disabled={total === 0 || access.needsAnswer}>
          {t('import.run', { count: total })}
        </button>
        <button type="button" className="secondary" onClick={onClose}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}

function Issues({
  title,
  issues,
  open = false,
}: {
  title: string;
  issues: ImportIssue[];
  open?: boolean;
}) {
  const { t } = useTranslation();
  if (issues.length === 0) return null;
  return (
    <details className="import-issues" open={open}>
      <summary>{title}</summary>
      <ul>
        {issues.map(({ location, kind, detail }, index) => (
          <li key={index}>
            <span className="entry-text">
              {location.length > 0 && <b>{location.join(' / ')}</b>}
              <span>{t(`import.issue.${kind}`, { detail })}</span>
            </span>
          </li>
        ))}
      </ul>
    </details>
  );
}
