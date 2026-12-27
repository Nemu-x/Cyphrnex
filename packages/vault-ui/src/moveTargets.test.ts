import type { CollectionSummary, OpenVault } from '@cyphrnex/api-client';
import { fakePersonal } from '@cyphrnex/api-client/fake';
import { expect, it } from 'vitest';
import { moveTargets } from './moveTargets.ts';

const shared = (id: string, change: Partial<CollectionSummary> = {}) => ({
  ...fakePersonal,
  id,
  organization: 'org',
  default: false,
  ...change,
});

function targets(collections: CollectionSummary[], sources: string[]) {
  const vault = { collections: () => collections } as Partial<OpenVault> as OpenVault;
  return moveTargets(vault, sources).map(({ id }) => id);
}

it('offers every collection that takes records, except the only source', () => {
  const all = [fakePersonal, shared('a'), shared('b', { accepts: false }), shared('c')];
  expect(targets(all, ['a'])).toEqual(['personal', 'c']);
  expect(targets(all, ['a', 'c'])).toEqual(['personal', 'a', 'c']);
  expect(targets(all, [])).toEqual([]);
});

it('keeps what a trustee opened within reach of the organization', () => {
  const all = [
    fakePersonal,
    shared('opened', { workspaceOf: 'carol', recoveredUntil: 1 }),
    shared('own', { workspaceOf: 'bob' }),
    shared('team'),
    shared('foreign', { organization: 'other' }),
  ];
  expect(targets(all, ['opened'])).toEqual(['team']);
  expect(targets(all, ['team', 'opened'])).toEqual(['team']);
});
