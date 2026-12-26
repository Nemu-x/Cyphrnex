import {
  errorCode,
  type ErrorCode,
  type EventEntry,
  type EventFilter,
  type LoadEvents,
} from '@cyphrnex/api-client';
import { eventKinds, type EventKind, useTranslation } from '@cyphrnex/i18n';
import { useEffect, useId, useState } from 'react';
import { toCsv } from './csv.ts';
import { usePlatform } from './platform.ts';
import { useFormat } from './useFormat.ts';

const EXPORT_LIMIT = 50_000;
const EXPORT_PAGE = 500;

interface Props {
  load: LoadEvents;
  /** Only the kinds that occur in this log. */
  kinds: readonly EventKind[];
  /** Name of a collection, if it is known. */
  nameOf?: (collection: string) => string;
}

/** Seconds at the start of a local day, some days later. */
function dayStart(date: string, later = 0): number | undefined {
  const [year, month, day] = date.split('-').map(Number);
  if (!year || !month || !day) return undefined;
  return new Date(year, month - 1, day + later).getTime() / 1000;
}

export function EventLog({ load, kinds, nameOf = (id) => id }: Props) {
  const { t } = useTranslation();
  const { save } = usePlatform();
  const { date } = useFormat();
  const id = useId();
  const [form, setForm] = useState({ kind: '', person: '', from: '', to: '' });
  const [filter, setFilter] = useState<EventFilter>({});
  const [page, setPage] = useState<{ events: EventEntry[]; more: boolean } | null>(null);
  const [message, setMessage] = useState('');
  const [error, setError] = useState<ErrorCode | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let current = true;
    load(filter).then(
      (loaded) => {
        if (current) setPage(loaded);
      },
      (cause: unknown) => {
        if (current) setError(errorCode(cause));
      },
    );
    return () => {
      current = false;
    };
  }, [load, filter]);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError(null);
    setMessage('');
    try {
      await action();
    } catch (cause) {
      setError(errorCode(cause));
    }
    setBusy(false);
  }

  const kindName = (kind: string) => {
    const known = eventKinds.find((name) => name === kind);
    return known ? t(`event.${known}`) : kind;
  };

  async function showOlder() {
    if (!page) return;
    const older = await load({ ...filter, before: page.events.at(-1)?.id });
    setPage({ events: [...page.events, ...older.events], more: older.more });
  }

  async function exportAll(format: 'csv' | 'json') {
    const events: EventEntry[] = [];
    let more = true;
    while (more && events.length < EXPORT_LIMIT) {
      const next = await load({ ...filter, before: events.at(-1)?.id, limit: EXPORT_PAGE });
      events.push(...next.events);
      more = next.more && next.events.length > 0;
    }
    const name = `cyphrnex-events-${new Date().toISOString().slice(0, 10)}.${format}`;
    let saved: boolean;
    if (format === 'json') {
      saved = await save(name, 'application/json', `${JSON.stringify(events, null, 2)}\n`);
    } else {
      const columns = ['id', 'time', 'actor', 'event', 'subject', 'detail', 'collection'];
      const rows = events.map((event) => [
        event.id,
        new Date(event.at * 1000).toISOString(),
        event.actor,
        event.kind,
        event.subject || (event.subjectId ?? ''),
        event.detail,
        event.collection ?? '',
      ]);
      saved = await save(name, 'text/csv', toCsv([columns, ...rows]));
    }
    if (!saved) return;
    setMessage(
      more
        ? t('events.exportLimit', { count: events.length })
        : t('events.exported', { count: events.length }),
    );
  }

  return (
    <section className="events" aria-label={t('events.title')}>
      <h2>{t('events.title')}</h2>
      <p className="hint">{t('events.hint')}</p>
      <form
        className="form filter"
        onSubmit={(event) => {
          event.preventDefault();
          setError(null);
          setMessage('');
          setFilter({
            kind: form.kind || undefined,
            person: form.person.trim() || undefined,
            from: dayStart(form.from),
            to: dayStart(form.to, 1),
          });
        }}
      >
        <div className="form-field">
          <label htmlFor={`${id}-kind`}>{t('events.kind')}</label>
          <select
            id={`${id}-kind`}
            value={form.kind}
            onChange={(event) => {
              setForm({ ...form, kind: event.target.value });
            }}
          >
            <option value="">{t('events.all')}</option>
            {kinds.map((kind) => (
              <option key={kind} value={kind}>
                {t(`event.${kind}`)}
              </option>
            ))}
          </select>
        </div>
        {(['person', 'from', 'to'] as const).map((name) => (
          <div key={name} className="form-field">
            <label htmlFor={`${id}-${name}`}>{t(`events.${name}`)}</label>
            <input
              id={`${id}-${name}`}
              type={name === 'person' ? 'text' : 'date'}
              autoComplete="off"
              value={form[name]}
              onChange={(event) => {
                setForm({ ...form, [name]: event.target.value });
              }}
            />
          </div>
        ))}
        <button type="submit" className="secondary">
          {t('events.apply')}
        </button>
      </form>
      {page?.events.length === 0 && <p role="status">{t('events.none')}</p>}
      <ul>
        {page?.events.map((event) => (
          <li key={event.id}>
            <span className="entry-text">
              <b>{kindName(event.kind)}</b>
              <span>
                {[
                  date(event.at),
                  event.actor || t('events.server'),
                  event.collection && nameOf(event.collection),
                  event.subject !== event.actor && event.subject,
                  event.detail,
                ]
                  .filter(Boolean)
                  .join(' · ')}
              </span>
            </span>
          </li>
        ))}
      </ul>
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      <p className="message" role="status">
        {message}
      </p>
      <div className="form-actions">
        {page?.more && (
          <button
            type="button"
            className="secondary"
            disabled={busy}
            onClick={() => void run(showOlder)}
          >
            {t('events.more')}
          </button>
        )}
        <button
          type="button"
          className="secondary"
          disabled={busy}
          onClick={() => void run(() => exportAll('csv'))}
        >
          {t('events.exportCsv')}
        </button>
        <button
          type="button"
          className="secondary"
          disabled={busy}
          onClick={() => void run(() => exportAll('json'))}
        >
          {t('events.exportJson')}
        </button>
      </div>
    </section>
  );
}
