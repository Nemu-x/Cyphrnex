import type { EventEntry, LoadEvents } from '@cyphrnex/api-client';

export type Note = Pick<EventEntry, 'kind'> & Partial<EventEntry>;
export type Log = ReturnType<typeof createLog>;

/** An event log in memory, with the newest entry first. */
export function createLog(actor: string, past: (Note & { daysAgo: number })[]) {
  const events: EventEntry[] = [];
  function add(note: Note) {
    events.unshift({
      id: events.length + 1,
      at: Math.floor(Date.now() / 1000),
      actor,
      collection: null,
      subjectId: null,
      subject: '',
      detail: '',
      ...note,
    });
  }
  for (const { daysAgo, ...note } of past) {
    add({ ...note, at: Math.floor(Date.now() / 1000) - daysAgo * 86_400 });
  }
  const load: LoadEvents = ({ before = Infinity, kind, person, from, to, limit = 50 }) => {
    const found = events.filter(
      (event) =>
        event.id < before &&
        (!kind || event.kind === kind) &&
        (!person || [event.actor, event.subject].some((email) => email.includes(person))) &&
        event.at >= (from ?? 0) &&
        event.at < (to ?? Infinity),
    );
    return Promise.resolve({ events: found.slice(0, limit), more: found.length > limit });
  };
  return { add, load };
}
