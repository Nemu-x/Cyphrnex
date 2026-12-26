import { expect, it } from 'vitest';
import { en } from './en.ts';
import { createI18n } from './index.ts';
import { ru } from './ru.ts';

type Tree = { [key: string]: string | Tree };

function keys(tree: Tree, prefix = ''): string[] {
  return Object.entries(tree).flatMap(([key, value]) =>
    typeof value === 'string'
      ? [prefix + key.replace(/_(one|few|many|other)$/, '')]
      : keys(value, `${prefix}${key}.`),
  );
}

it('translates every key', () => {
  expect(new Set(keys(ru))).toEqual(new Set(keys(en)));
});

it('uses the plural forms of each language', () => {
  const russian = createI18n('ru');
  expect([1, 3, 5].map((count) => russian.t('vault.items', { count }))).toEqual([
    '1 запись',
    '3 записи',
    '5 записей',
  ]);
  expect(createI18n('en').t('vault.items', { count: 1 })).toBe('1 item');
});
