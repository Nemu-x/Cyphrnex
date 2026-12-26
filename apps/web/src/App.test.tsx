import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from './App.tsx';

const SECRET = 'synthetic-value-not-a-secret';

beforeEach(() => {
  localStorage.clear();
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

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

describe('authenticator', () => {
  async function open(nowMs = 59_000) {
    vi.spyOn(Date, 'now').mockReturnValue(nowMs);
    const user = userEvent.setup();
    render(<App />);
    await user.click(screen.getByRole('button', { name: 'Authenticator' }));
    await screen.findByText('Example Cloud');
    return user;
  }

  it('shows, copies and warns about codes', async () => {
    const user = await open();
    // RFC 6238 vector for 59 seconds, one second before it expires.
    expect(screen.getByRole('group', { name: 'Code for Example Cloud' }).textContent).toBe(
      '9428 7082',
    );
    expect(screen.getAllByText('Expires in 1 s')).toHaveLength(3);
    await user.click(screen.getByRole('button', { name: 'Copy Code for Example Cloud' }));
    expect(await screen.findByText('Code for Example Cloud copied')).toBeTruthy();
    expect(await navigator.clipboard.readText()).toBe('94287082');
  });

  it('keeps focus within the page when searching by shortcut', async () => {
    const user = await open();
    await user.keyboard('{Control>}k{/Control}');
    await waitFor(() => {
      expect(document.activeElement).toBe(screen.getByRole('searchbox'));
    });
    await user.keyboard('infra@');
    expect(screen.getAllByRole('listitem')).toHaveLength(1);
  });

  it('adds an entry, rejects mistakes and duplicates, and stores nothing', async () => {
    const user = await open();
    const input = screen.getByLabelText('Secret key or otpauth:// link');
    const add = screen.getByRole('button', { name: 'Add' });

    await user.type(input, 'not base32!');
    await user.click(add);
    expect(screen.getByRole('alert').textContent).toContain('Base32');

    await user.clear(input);
    await user.type(input, 'jbsw y3dp ehpk 3pxp');
    await user.click(add);
    expect(screen.getByRole('alert').textContent).toContain('already');

    await user.clear(input);
    await user.type(input, 'KRSXG5CTMVRXEZLU');
    await user.type(screen.getByLabelText('Issuer'), 'New service');
    await user.click(add);
    expect(screen.getByText('New service')).toBeTruthy();
    expect((input as HTMLInputElement).value).toBe('');

    await user.click(screen.getByRole('button', { name: 'Settings' }));
    await user.click(screen.getByRole('button', { name: 'Authenticator' }));
    expect(screen.getByText('New service')).toBeTruthy();
    expect(JSON.stringify(localStorage)).not.toMatch(/KRSXG|New service/);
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
  await user.click(screen.getByRole('button', { name: 'Authenticator' }));
  await screen.findByText('Example Cloud');
  expect((await axe.run(document.body, options)).violations).toEqual([]);
  await user.click(screen.getByRole('button', { name: 'Settings' }));
  expect((await axe.run(document.body, options)).violations).toEqual([]);
});
