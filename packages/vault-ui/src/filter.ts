import type { RecordKind, RecordSummary } from '@cyphrnex/api-client';
import { parseQuery } from './search.ts';

export type View =
  | { by: 'all' }
  | { by: 'favorites' }
  | { by: 'trash' }
  | { by: 'kind'; kind: RecordKind }
  | { by: 'tag'; tag: string }
  | { by: 'collection'; collection: string };

export function subtitleOf(record: RecordSummary): string {
  const visible = record.fields.find((field) => field.value);
  return visible?.value ?? record.urls[0] ?? record.otps[0]?.account ?? '';
}

/** Everything that is not in the trash. */
export function activeRecords(records: RecordSummary[]) {
  return records.filter((record) => record.deletedAt === null);
}

export const recordOrders = ['name', 'newest', 'oldest'] as const;
export type RecordOrder = (typeof recordOrders)[number];

/** Records with one of these tags are templates of people for new records. */
const templateTags = ['template', 'шаблон'];

export function isTemplateTag(tag: string) {
  return templateTags.includes(tag.toLocaleLowerCase());
}

export function isTemplate(record: Pick<RecordSummary, 'tags'>) {
  return record.tags.some(isTemplateTag);
}

/** Queries are explained at `parseQuery`. */
export function filterRecords(
  records: RecordSummary[],
  view: View,
  query: string,
  order: RecordOrder = 'name',
) {
  const age = { name: 0, newest: -1, oldest: 1 }[order];
  return records
    .filter((record) => (record.deletedAt !== null) === (view.by === 'trash'))
    .filter((record) => {
      switch (view.by) {
        case 'all':
        case 'trash':
          return true;
        case 'favorites':
          return record.favorite;
        case 'kind':
          return record.kind === view.kind;
        case 'tag':
          return record.tags.includes(view.tag);
        case 'collection':
          return record.collection === view.collection;
      }
    })
    .filter(parseQuery(query))
    .sort((a, b) => age * (a.updatedAt - b.updatedAt) || a.title.localeCompare(b.title));
}

export interface OtpEntry {
  record: string;
  index: number;
  name: string;
  account: string;
  period: number;
}

/** All authenticator entries, including those attached to logins. */
export function otpEntries(records: RecordSummary[], query: string): OtpEntry[] {
  const needle = query.trim().toLocaleLowerCase();
  return records
    .flatMap((record) =>
      record.otps.map((otp, index) => ({
        record: record.id,
        index,
        name: otp.issuer || record.title,
        account: otp.account || subtitleOf(record),
        period: otp.period,
        text: `${otp.issuer} ${otp.account} ${record.title}`.toLocaleLowerCase(),
      })),
    )
    .filter((entry) => entry.text.includes(needle))
    .sort((a, b) => a.name.localeCompare(b.name));
}
