import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { App } from './App.tsx';

const SECRET = 'synthetic-value-not-a-secret';

beforeEach(() => {
  localStorage.clear();
});
afterEach(cleanup);

function entries() {
  return within(screen.getByRole('region', { name: /records|записи/i }))
    .getAllByRole('listitem')
    .map((item) => item.querySelector('b')?.textContent);
}

describe('vault', () => {
  it('filters by search text and by collection', async () => {
    const user = userEvent.setup();
    render(<App />);
    expect(entries()).toHaveLength(8);

    await user.type(screen.getByRole('searchbox'), 'GRAF');
    expect(entries()).toEqual(['Grafana']);

    await user.clear(screen.getByRole('searchbox'));
    await user.click(screen.getByRole('button', { name: 'Personal' }));
    expect(entries()).toEqual(['GitHub', 'Travel card']);
  });

  it('never matches concealed values', async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.type(screen.getByRole('searchbox'), SECRET);
    expect(screen.getByText('No matching items')).toBeTruthy();
  });

  it('keeps secrets out of the DOM until revealed, and hides them on navigation', async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(screen.getByRole('button', { name: /GitHub/ }));
    expect(document.body.innerHTML).not.toContain(SECRET);

    await user.click(screen.getByRole('button', { name: 'Show Password' }));
    expect(screen.getByText(SECRET)).toBeTruthy();

    await user.click(screen.getByRole('button', { name: /Grafana/ }));
    expect(document.body.innerHTML).not.toContain(SECRET);
  });

  it('copies a concealed value without revealing it', async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(screen.getByRole('button', { name: /GitHub/ }));
    await user.click(screen.getByRole('button', { name: 'Copy Password' }));
    expect(await screen.findByText('Password copied')).toBeTruthy();
    expect(await navigator.clipboard.readText()).toBe(SECRET);
    expect(document.body.innerHTML).not.toContain(SECRET);
  });

  it('supports the keyboard', async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.keyboard('{Control>}k{/Control}');
    await waitFor(() => {
      expect(document.activeElement).toBe(screen.getByRole('searchbox'));
    });
    await user.tab();
    await user.keyboard('{ArrowDown}{Enter}');
    expect(screen.getByRole('heading', { level: 1, name: 'GitHub' })).toBeTruthy();
  });
});

describe('preferences', () => {
  it('persists theme and language, and nothing else', async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(screen.getByRole('button', { name: /GitHub/ }));
    await user.click(screen.getByRole('button', { name: 'Show Password' }));
    await user.click(screen.getByRole('button', { name: 'Settings' }));
    await user.click(screen.getByRole('radio', { name: 'Midnight' }));
    await user.selectOptions(screen.getByRole('combobox'), 'ru');

    expect(document.documentElement.dataset.theme).toBe('midnight');
    expect(document.documentElement.lang).toBe('ru');
    expect(JSON.parse(JSON.stringify(localStorage))).toEqual({
      'cyphrnex.theme': 'midnight',
      'cyphrnex.language': 'ru',
    });

    cleanup();
    render(<App />);
    expect(screen.getByRole('button', { name: 'Все записи' })).toBeTruthy();
  });

  it('ignores tampered preferences', () => {
    localStorage.setItem('cyphrnex.theme', '"><script>');
    render(<App />);
    expect(document.documentElement.dataset.theme).toBe('graphite');
  });
});

it('has no detectable accessibility violations', async () => {
  const user = userEvent.setup();
  render(<App />);
  await user.click(screen.getByRole('button', { name: /GitHub/ }));
  // jsdom has no layout; token contrast is covered by the themes package.
  const options = { rules: { 'color-contrast': { enabled: false } } };
  expect((await axe.run(document.body, options)).violations).toEqual([]);
  await user.click(screen.getByRole('button', { name: 'Settings' }));
  expect((await axe.run(document.body, options)).violations).toEqual([]);
});
