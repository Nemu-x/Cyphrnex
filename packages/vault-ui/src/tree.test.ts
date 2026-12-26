import { expect, it } from 'vitest';
import { treeOf } from './tree.ts';

const names = (items: { id: string; parent: string | null }[]) =>
  treeOf(items).map(({ item, depth }) => `${'-'.repeat(depth)}${item.id}`);

it('puts items below their parents', () => {
  expect(
    names([
      { id: 'b', parent: 'a' },
      { id: 'a', parent: null },
      { id: 'c', parent: 'b' },
      { id: 'd', parent: 'hidden' },
    ]),
  ).toEqual(['a', '-b', '--c', 'd']);
});

it('shows every item once if parents form a circle', () => {
  expect(
    names([
      { id: 'a', parent: 'b' },
      { id: 'b', parent: 'a' },
      { id: 'c', parent: 'c' },
    ]),
  ).toEqual(['a', '-b', 'c']);
});
