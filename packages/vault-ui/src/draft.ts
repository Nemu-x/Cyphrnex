import type { RecordDraft, RecordSummary } from '@cyphrnex/api-client';

/** A draft that keeps everything of a stored record. Change only what has to change. */
export function draftOf(record: RecordSummary): RecordDraft {
  return {
    id: record.id,
    revision: record.revision,
    kind: record.kind,
    title: record.title,
    urls: record.urls,
    tags: record.tags,
    favorite: record.favorite,
    notes: null,
    fields: record.fields.map(({ name, concealed }, keep) => ({ name, concealed, keep })),
    otps: record.otps.map((_, keep) => ({ keep })),
  };
}
