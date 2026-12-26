import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { themes } from './index.ts';

const css = readFileSync(join(import.meta.dirname, 'tokens.css'), 'utf8');

function tokens(theme: string): Record<string, string> {
  const block = new RegExp(`data-theme='${theme}'\\] \\{([^}]+)\\}`).exec(css)?.[1] ?? '';
  const result: Record<string, string> = {};
  for (const [, name = '', value = ''] of block.matchAll(/--([\w-]+): (#[0-9a-f]{6});/g)) {
    result[name] = value;
  }
  return result;
}

function luminance(hex: string): number {
  const [r = 0, g = 0, b = 0] = [1, 3, 5]
    .map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((c) => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a: string, b: string): number {
  const [light = 0, dark = 0] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (light + 0.05) / (dark + 0.05);
}

describe.each(themes.map((theme) => theme.id))('%s', (id) => {
  const t = tokens(id);

  it('defines the same tokens as the default theme', () => {
    expect(Object.keys(t)).toEqual(Object.keys(tokens('graphite')));
    expect(Object.keys(t)).toHaveLength(14);
  });

  it.each([
    ['text', 'bg'],
    ['text', 'panel'],
    ['text', 'raised'],
    ['text', 'selection'],
    ['muted', 'bg'],
    ['muted', 'sidebar'],
    ['muted', 'panel'],
    ['muted', 'raised'],
    ['muted', 'selection'],
    ['accent', 'panel'],
    ['accent', 'field'],
    ['accent', 'selection'],
    ['on-accent', 'accent'],
    ['success', 'panel'],
    ['warning', 'panel'],
    ['danger', 'panel'],
  ])('%s on %s meets WCAG AA', (foreground, background) => {
    expect(contrast(t[foreground] ?? '', t[background] ?? '')).toBeGreaterThanOrEqual(4.5);
  });
});
