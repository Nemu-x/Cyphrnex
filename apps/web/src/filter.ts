import type { DemoRecord, RecordType } from './demo.ts';

export type View =
  | { kind: 'all' }
  | { kind: 'favorites' }
  | { kind: 'type'; type: RecordType }
  | { kind: 'collection'; name: string };

/** Searches visible metadata only, so a query never matches concealed values. */
export function filterRecords(records: DemoRecord[], view: View, query: string): DemoRecord[] {
  const needle = query.trim().toLocaleLowerCase();
  return records
    .filter((record) => {
      switch (view.kind) {
        case 'all':
          return true;
        case 'favorites':
          return record.favorite;
        case 'type':
          return record.type === view.type;
        case 'collection':
          return record.collection === view.name;
      }
    })
    .filter((record) =>
      [
        record.title,
        record.subtitle,
        record.collection,
        ...record.fields.filter((field) => !field.concealed).map((field) => field.value),
      ].some((text) => text.toLocaleLowerCase().includes(needle)),
    )
    .sort((a, b) => a.title.localeCompare(b.title));
}
