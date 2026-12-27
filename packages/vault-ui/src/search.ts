import type { RecordSummary } from '@cyphrnex/api-client';

type Test = (record: RecordSummary) => boolean;

const DAY = 24 * 60 * 60;

function includes(texts: string[], needle: string) {
  return texts.some((text) => text.toLocaleLowerCase().includes(needle));
}

function anywhere(record: RecordSummary) {
  return [
    record.title,
    ...record.attachments.map(({ name }) => name),
    ...record.urls,
    ...record.tags,
    ...record.fields.map((field) => field.value ?? ''),
  ];
}

/** Terms like `tag:work`. Anything else is searched for as it is, for example `https://…`. */
function keyword(key: string, value: string, now: number): Test | undefined {
  switch (key) {
    case 'title':
      return (record) => includes([record.title], value);
    case 'url':
      return (record) => includes(record.urls, value);
    case 'tag':
      return (record) => includes(record.tags, value);
    case 'type':
      return (record) => includes([record.kind], value);
    case 'user':
      return (record) =>
        includes(
          record.fields.filter(({ name }) => name === 'username').map((field) => field.value ?? ''),
          value,
        );
    case 'has':
      if (value === 'code') return (record) => record.otps.length > 0;
      if (value === 'file') return (record) => record.attachments.length > 0;
      if (value === 'notes') return (record) => record.hasNotes;
      if (value === 'tag') return (record) => record.tags.length > 0;
      return undefined;
    case 'is':
      if (value === 'favorite') return (record) => record.favorite;
      return undefined;
    // Days since the last change, as claimed by the server.
    case 'older':
      if (!/^\d{1,5}$/.test(value)) return undefined;
      return (record) => record.updatedAt < now - Number(value) * DAY;
    default:
      return undefined;
  }
}

/**
 * Reads a query. All terms have to match, `-` excludes, quotation marks keep words together.
 * Summaries contain no concealed values, so a query never matches them.
 */
export function parseQuery(query: string, now = Date.now() / 1000): Test {
  const tests = splitQuery(query).map((term): Test => {
    const isExcluded = term.startsWith('-') && term.length > 1;
    const text = (isExcluded ? term.slice(1) : term).toLocaleLowerCase();
    const [, key = '', value = ''] = /^([a-z]+):(.*)$/s.exec(text) ?? [];
    const plain = unquote(value);
    const words = unquote(text);
    const test =
      (plain && keyword(key, plain, now)) || ((record) => includes(anywhere(record), words));
    return isExcluded ? (record) => !test(record) : test;
  });
  return (record) => tests.every((test) => test(record));
}

const unquote = (text: string) => text.replaceAll('"', '');

export function splitQuery(query: string): string[] {
  // An open quotation mark counts to the end, as while typing.
  return query.match(/(?:[^\s"]|"[^"]*(?:"|$))+/g) ?? [];
}

/** Adds a term to a query, or removes it. */
export function toggleTerm(query: string, term: string): string {
  const terms = splitQuery(query);
  return (terms.includes(term) ? terms.filter((other) => other !== term) : [...terms, term]).join(
    ' ',
  );
}
