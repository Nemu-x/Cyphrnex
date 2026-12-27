import type { RecordSummary } from '@cyphrnex/api-client';
import { describe, expect, it } from 'vitest';
import { filterRecords } from './filter.ts';
import { parseQuery, toggleTerm } from './search.ts';

const NOW = 1_800_000_000;

function record(title: string, extra: Partial<RecordSummary> = {}): RecordSummary {
  return {
    id: title,
    revision: 1,
    collection: 'c',
    kind: 'websiteLogin',
    title,
    urls: [],
    tags: [],
    favorite: false,
    fields: [],
    otps: [],
    hasNotes: false,
    attachments: [],
    updatedAt: NOW,
    deletedAt: null,
    ...extra,
  };
}

const records = [
  record('Company mail', {
    urls: ['https://mail.example.com:8443/login'],
    tags: ['work', 'two words'],
    favorite: true,
    otps: [{ issuer: '', account: '', period: 30 }],
    fields: [
      { name: 'username', concealed: false, value: 'alice' },
      { name: 'password', concealed: true, value: null },
    ],
  }),
  record('Router', { kind: 'serverCredential', hasNotes: true, updatedAt: NOW - 400 * 86_400 }),
  record('alice notes', { kind: 'secureNote', tags: ['home'], updatedAt: NOW - 40 * 86_400 }),
];

const find = (query: string) => records.filter(parseQuery(query, NOW)).map(({ title }) => title);
const [mail = '', router = '', notes = ''] = records.map(({ title }) => title);

describe('search', () => {
  it.each([
    ['', [mail, router, notes]],
    ['ALICE', [mail, notes]],
    ['mail company', [mail]],
    ['"company mail"', [mail]],
    ['"mail company"', []],
    ['tag:work', [mail]],
    ['tag:"two words"', [mail]],
    ['tag:two', [mail]],
    ['-tag:work', [router, notes]],
    ['user:alice', [mail]],
    ['type:server', [router]],
    ['has:code', [mail]],
    ['-has:code alice', [notes]],
    ['has:notes', [router]],
    ['has:tag', [mail, notes]],
    ['is:favorite', [mail]],
    ['older:30', [router, notes]],
    ['older:365', [router]],
    // Not a term of the language, so ordinary text.
    ['https://mail.example.com:8443', [mail]],
    ['older:soon', []],
    ['has:', []],
    ['-', []],
  ])('understands %s', (query, titles) => {
    expect(find(query)).toEqual(titles);
  });

  it('never finds out anything about concealed values', () => {
    expect(find('password')).toEqual([]);
  });

  it('adds and removes a term', () => {
    expect(toggleTerm('mail', 'has:code')).toBe('mail has:code');
    expect(toggleTerm('has:code "a b"', 'has:code')).toBe('"a b"');
  });

  it('sorts by name or by age', () => {
    const sorted = (order: 'name' | 'newest' | 'oldest') =>
      filterRecords(records, { by: 'all' }, '', order).map(({ title }) => title);
    expect(sorted('name')).toEqual([notes, mail, router]);
    expect(sorted('newest')).toEqual([mail, notes, router]);
    expect(sorted('oldest')).toEqual([router, notes, mail]);
  });
});
