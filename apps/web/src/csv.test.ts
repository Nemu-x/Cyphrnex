import { expect, it } from 'vitest';
import { toCsv } from './csv.ts';

it('quotes every cell and defuses formulas', () => {
  expect(
    toCsv([
      ['a"b', 5, 'x,y'],
      ['=HYPERLINK("http://evil")', -1, '@SUM(A1)'],
    ]),
  ).toBe('\uFEFF"a""b","5","x,y"\r\n"\'=HYPERLINK(""http://evil"")","-1","\'@SUM(A1)"\r\n');
  for (const start of ['+', '-', '\t', '\r', '\n']) {
    expect(toCsv([[`${start}1`]])).toContain(`"'${start}1"`);
  }
});
