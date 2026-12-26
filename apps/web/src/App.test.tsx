import { CodedError, type OpenVault, type RecordDraft } from '@cyphrnex/api-client';
import { createFakeAccounts, createFakeVault, fakeRecoveryCode } from '@cyphrnex/api-client/fake';
import { act, cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from './App.tsx';

const SECRET = 'synthetic-value-not-a-secret';
const PASSWORD = 'synthetic master password';

function login(title: string, username: string, extra: Partial<RecordDraft> = {}) {
  return {
    kind: 'websiteLogin' as const,
    title,
    urls: [`https://${title.toLowerCase()}.example.com`],
    tags: [],
    favorite: false,
    fields: [
      { name: 'username', concealed: false, value: username },
      { name: 'password', concealed: true, value: SECRET },
    ],
    otps: [],
    notes: '',
    ...extra,
  };
}

function sampleVault() {
  return createFakeVault([
    login('GitHub', 'dev-team', { favorite: true, tags: ['work'], otps: [{ secret: 'MFRGG' }] }),
    login('Grafana', 'monitor', { notes: 'synthetic-note' }),
  ]);
}

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

async function unlock(vault: OpenVault = sampleVault()) {
  const user = userEvent.setup();
  render(<App accounts={createFakeAccounts(vault, PASSWORD)} />);
  await user.type(screen.getByLabelText('Email'), 'alice@example.com');
  await user.type(screen.getByLabelText('Master password'), PASSWORD);
  await user.click(screen.getByRole('button', { name: 'Sign in and unlock' }));
  await screen.findByRole('navigation');
  return user;
}

function titles() {
  return within(screen.getByRole('region', { name: 'Records' }))
    .queryAllByRole('listitem')
    .map((item) => item.querySelector('b')?.textContent);
}

function button(name: string | RegExp) {
  return screen.getByRole('button', { name });
}

describe('account', () => {
  it('explains a wrong password and keeps the vault closed', async () => {
    const user = userEvent.setup();
    render(<App accounts={createFakeAccounts(sampleVault(), PASSWORD)} />);
    await user.type(screen.getByLabelText('Email'), 'alice@example.com');
    await user.type(screen.getByLabelText('Master password'), 'wrong');
    await user.click(button('Sign in and unlock'));
    expect((await screen.findByRole('alert')).textContent).toContain('is wrong');
    expect(screen.queryByRole('navigation')).toBeNull();
  });

  it('creates an account only after the recovery code was saved', async () => {
    const user = userEvent.setup();
    const accounts = createFakeAccounts(createFakeVault(), 'unused');
    render(<App accounts={accounts} />);
    await user.click(button('I have an invitation'));
    await user.type(screen.getByLabelText('Email'), 'alice@example.com');
    await user.type(screen.getByLabelText('Invitation code'), 'code');
    await user.type(screen.getByLabelText('Master password'), PASSWORD);
    await user.type(screen.getByLabelText('Repeat the master password'), 'different');
    await user.click(button('Create account'));
    expect(screen.getByRole('alert').textContent).toBe('The two passwords differ.');

    await user.clear(screen.getByLabelText('Repeat the master password'));
    await user.type(screen.getByLabelText('Repeat the master password'), PASSWORD);
    await user.click(button('Create account'));
    expect(await screen.findByText(fakeRecoveryCode)).toBeTruthy();

    const check = screen.getByLabelText(/last five characters/);
    await user.type(check, 'WRONG');
    await user.click(button('I saved the code'));
    expect(screen.getByRole('alert').textContent).toContain('not the last five');
    await expect(accounts.signIn('', PASSWORD)).rejects.toBeInstanceOf(CodedError);

    await user.clear(check);
    await user.type(check, 'hhhhh');
    await user.click(button('I saved the code'));
    expect(await screen.findByText(/account was created/)).toBeTruthy();
    expect(document.body.innerHTML).not.toContain(fakeRecoveryCode);
    await user.type(screen.getByLabelText('Master password'), PASSWORD);
    await user.click(button('Sign in and unlock'));
    expect(await screen.findByText(/Add the first record/)).toBeTruthy();
  });

  it('locks on request and after ten minutes without input', async () => {
    const vault = sampleVault();
    const lock = vi.spyOn(vault, 'lock');
    const user = await unlock(vault);
    await user.click(button('Lock'));
    expect(lock).toHaveBeenCalledOnce();
    expect(document.body.innerHTML).not.toContain('GitHub');
    cleanup();

    vi.useFakeTimers({ toFake: ['Date', 'setInterval', 'clearInterval'] });
    const second = sampleVault();
    const autoLock = vi.spyOn(second, 'lock');
    await unlock(second);
    act(() => {
      vi.advanceTimersByTime(9 * 60_000);
    });
    expect(autoLock).not.toHaveBeenCalled();
    act(() => {
      vi.advanceTimersByTime(70_000);
    });
    expect(autoLock).toHaveBeenCalledOnce();
    expect(screen.queryByRole('navigation')).toBeNull();
  });
});

describe('vault', () => {
  it('filters by search text, tag and kind', async () => {
    const user = await unlock();
    expect(titles()).toEqual(['GitHub', 'Grafana']);
    await user.type(screen.getByRole('searchbox'), 'GRAF');
    expect(titles()).toEqual(['Grafana']);
    await user.clear(screen.getByRole('searchbox'));
    await user.click(button('work'));
    expect(titles()).toEqual(['GitHub']);
    await user.click(button('Website logins'));
    expect(titles()).toHaveLength(2);
    await user.type(screen.getByRole('searchbox'), SECRET);
    expect(screen.getByText('No matching items')).toBeTruthy();
  });

  it('keeps secrets out of the page until revealed, and hides them on navigation', async () => {
    const user = await unlock();
    await user.click(button(/GitHub/));
    expect(document.body.innerHTML).not.toContain(SECRET);
    await user.click(button('Show Password'));
    expect(screen.getByText(SECRET)).toBeTruthy();
    await user.click(button(/Grafana/));
    expect(document.body.innerHTML).not.toMatch(/synthetic-/);
    await user.click(button('Copy Notes'));
    expect(await navigator.clipboard.readText()).toBe('synthetic-note');
    expect(document.body.innerHTML).not.toMatch(/synthetic-/);
  });

  it('adds a record and stores nothing in the browser', async () => {
    const vault = createFakeVault();
    const user = await unlock(vault);
    await user.click(button('Add record'));
    await user.type(screen.getByLabelText('Title'), 'New service');
    await user.type(screen.getByLabelText('Username'), 'alice');
    await user.type(screen.getByLabelText('Password'), SECRET);
    await user.type(screen.getByLabelText(/^Secret key/), 'not base32!');
    await user.click(button('Save'));
    expect(screen.getByRole('alert').textContent).toContain('Base32');
    await user.clear(screen.getByLabelText(/^Secret key/));
    await user.type(screen.getByLabelText(/^Secret key/), 'MFRGG');
    await user.click(button('Add concealed field'));
    await user.type(screen.getByLabelText('Field name'), 'PIN');
    await user.type(screen.getByLabelText('PIN'), '1234');
    await user.click(button('Save'));

    expect(await screen.findByRole('heading', { level: 1, name: 'New service' })).toBeTruthy();
    expect(document.body.innerHTML).not.toContain(SECRET);
    const [record] = vault.records();
    expect(record?.fields.map((field) => field.name)).toEqual(['username', 'password', 'PIN']);
    expect(vault.revealField(record?.id ?? '', 2)).toBe('1234');
    expect(JSON.stringify([localStorage, sessionStorage])).not.toMatch(
      /alice|New service|synthetic-value/,
    );
  });

  it('changes a record without touching unseen secrets', async () => {
    const vault = sampleVault();
    const save = vi.spyOn(vault, 'save');
    const user = await unlock(vault);
    await user.click(button(/Grafana/));
    await user.click(button('Edit'));
    expect(screen.getByLabelText('Password').getAttribute('placeholder')).toBe('Unchanged');
    expect(document.body.innerHTML).not.toMatch(/synthetic-/);
    await user.clear(screen.getByLabelText('Title'));
    await user.type(screen.getByLabelText('Title'), 'Grafana 2');
    await user.click(button('Save'));
    await screen.findByRole('heading', { level: 1, name: 'Grafana 2' });
    expect(JSON.stringify(save.mock.calls)).not.toContain('synthetic-');
    const id = vault.records().find((record) => record.title === 'Grafana 2')?.id ?? '';
    expect(vault.revealField(id, 1)).toBe(SECRET);
    expect(vault.revealNotes(id)).toBe('synthetic-note');
  });

  it('deletes only after confirmation and reports failures', async () => {
    const vault = sampleVault();
    const user = await unlock(vault);
    await user.click(button(/Grafana/));
    await user.click(button('Delete'));
    await user.click(button('Cancel'));
    expect(titles()).toHaveLength(2);

    vi.spyOn(vault, 'remove').mockRejectedValueOnce(new CodedError('network'));
    await user.click(button('Delete'));
    await user.click(button('Delete permanently'));
    expect((await screen.findByRole('alert')).textContent).toContain('cannot be reached');
    await user.click(button('Delete'));
    await user.click(button('Delete permanently'));
    await waitFor(() => {
      expect(titles()).toEqual(['GitHub']);
    });
  });

  it('warns about data that failed verification', async () => {
    const user = await unlock({ ...sampleVault(), rejected: 2 });
    expect(screen.getByRole('alert').textContent).toContain('2 items could not be verified');
    await user.click(button(/GitHub/));
    expect(screen.getByText(/could not be verified/)).toBeTruthy();
  });

  it('supports the keyboard', async () => {
    const user = await unlock();
    await user.keyboard('{Control>}k{/Control}');
    await waitFor(() => {
      expect(document.activeElement).toBe(screen.getByRole('searchbox'));
    });
    await user.tab();
    await user.tab();
    await user.keyboard('{ArrowDown}{Enter}');
    expect(screen.getByRole('heading', { level: 1, name: 'Grafana' })).toBeTruthy();
  });
});

describe('authenticator', () => {
  it('shows codes of all records, warns before they expire and copies them', async () => {
    vi.spyOn(Date, 'now').mockReturnValue(59_000);
    const user = await unlock();
    await user.click(button('Authenticator'));
    expect(screen.getByRole('group', { name: 'Code for GitHub' }).textContent).toBe('287 082');
    expect(screen.getByText('Expires in 1 s')).toBeTruthy();
    await user.click(button('Copy Code for GitHub'));
    expect(await navigator.clipboard.readText()).toBe('287082');
    await user.click(button('Add an authenticator'));
    const kind = screen.getByLabelText('Type');
    expect(kind instanceof HTMLSelectElement && kind.value).toBe('authenticator');
  });
});

describe('preferences', () => {
  it('persists theme and language, and nothing else', async () => {
    const user = await unlock();
    await user.click(button('Settings'));
    await user.click(screen.getByRole('radio', { name: 'Midnight' }));
    await user.selectOptions(screen.getByRole('combobox'), 'ru');
    expect(document.documentElement.dataset.theme).toBe('midnight');
    expect(document.documentElement.lang).toBe('ru');
    expect(JSON.parse(JSON.stringify(localStorage))).toEqual({
      'cyphrnex.theme': 'midnight',
      'cyphrnex.language': 'ru',
    });
    expect(screen.getByRole('link', { name: 'Исходный код' })).toBeTruthy();
  });

  it('ignores tampered preferences', () => {
    localStorage.setItem('cyphrnex.theme', '"><script>');
    render(<App />);
    expect(document.documentElement.dataset.theme).toBe('graphite');
  });
});

it('has no detectable accessibility violations', async () => {
  // jsdom has no layout; token contrast is covered by the themes package.
  const options = { rules: { 'color-contrast': { enabled: false } } };
  async function check() {
    expect((await axe.run(document.body, options)).violations).toEqual([]);
  }
  render(<App />);
  await check();
  cleanup();

  const user = await unlock();
  await user.click(button(/GitHub/));
  await user.click(button('Delete'));
  await check();
  await user.click(button('Edit'));
  await check();
  await user.click(button('Authenticator'));
  await check();
  await user.click(button('Settings'));
  await check();
});
