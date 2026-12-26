import {
  CodedError,
  type Administration,
  type OpenVault,
  type RecordDraft,
} from '@cyphrnex/api-client';
import {
  createFakeAccounts,
  createFakeVault,
  fakeBackupCodes,
  fakeCode,
  fakePolicies,
  fakeRecoveryCode,
} from '@cyphrnex/api-client/fake';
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

describe('second factor', () => {
  it('is asked for after the password', async () => {
    const user = userEvent.setup();
    render(<App accounts={createFakeAccounts(sampleVault(), PASSWORD, { secondFactor: true })} />);
    await user.type(screen.getByLabelText('Email'), 'alice@example.com');
    await user.type(screen.getByLabelText('Master password'), PASSWORD);
    await user.click(button('Sign in and unlock'));
    const code = await screen.findByLabelText('Code from your authenticator app');
    expect(screen.queryByRole('navigation')).toBeNull();
    await user.type(code, '000000');
    await user.click(button('Continue'));
    expect((await screen.findByRole('alert')).textContent).toContain('code is wrong');
    await user.clear(code);
    await user.type(code, fakeCode);
    await user.click(button('Continue'));
    await screen.findByRole('navigation');
    expect(titles()).toHaveLength(2);
  });

  it('has to be set up first if the server requires it', async () => {
    const user = userEvent.setup();
    const vault = createFakeVault([login('GitHub', 'dev-team')], { enrolmentRequired: true });
    render(<App accounts={createFakeAccounts(vault, PASSWORD)} />);
    await user.type(screen.getByLabelText('Email'), 'alice@example.com');
    await user.type(screen.getByLabelText('Master password'), PASSWORD);
    await user.click(button('Sign in and unlock'));
    await screen.findByRole('heading', { name: 'Set up a second factor' });
    await user.click(await screen.findByRole('button', { name: 'Set up' }));

    // The server wants the master password again, then the same step continues.
    await user.type(await screen.findByLabelText('Master password'), 'wrong');
    await user.click(button('Confirm it is you'));
    expect((await screen.findByText(/master password is wrong/)).textContent).toBeTruthy();
    await user.clear(screen.getByLabelText('Master password'));
    await user.type(screen.getByLabelText('Master password'), PASSWORD);
    await user.click(button('Confirm it is you'));
    await user.type(await screen.findByLabelText('Code shown by the app'), fakeCode);
    await user.click(button('Activate'));
    for (const code of fakeBackupCodes) expect(await screen.findByText(code)).toBeTruthy();
    expect(screen.queryByRole('navigation')).toBeNull();
    await user.click(button('I saved the codes'));
    await screen.findByRole('navigation');
    expect(document.body.innerHTML).not.toContain(fakeBackupCodes[0]);
  });
});

describe('security settings', () => {
  it('lists sessions and ends others', async () => {
    const user = await unlock();
    await user.click(button('Settings'));
    expect(await screen.findByText(/Firefox, Windows · this session/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Sign out: Firefox, Windows' })).toBeNull();
    await user.click(button('Sign out: Chrome, Android'));
    await waitFor(() => {
      expect(screen.queryByText('Chrome, Android')).toBeNull();
    });
  });

  it('changes the master password and renews the recovery code', async () => {
    const vault = sampleVault();
    const change = vi.spyOn(vault.security, 'changePassword');
    const user = await unlock(vault);
    await user.click(button('Settings'));
    await user.type(await screen.findByLabelText('Current master password'), PASSWORD);
    await user.type(screen.getByLabelText('New master password'), 'short');
    await user.type(screen.getByLabelText('Repeat the master password'), 'short');
    await user.click(button('Change master password'));
    expect(screen.getByText('The master password is too short.')).toBeTruthy();
    expect(change).not.toHaveBeenCalled();
    for (const label of ['New master password', 'Repeat the master password']) {
      await user.clear(screen.getByLabelText(label));
      await user.type(screen.getByLabelText(label), 'another synthetic password');
    }
    await user.click(button('Change master password'));
    expect(await screen.findByText('The master password was changed.')).toBeTruthy();
    expect(change).toHaveBeenCalledWith('another synthetic password');

    await user.click(button('Create a new recovery code'));
    await user.type(screen.getByLabelText(/last five characters/), 'hhhhh');
    await user.click(button('I saved the code'));
    expect(await screen.findByText('The new recovery code is active.')).toBeTruthy();
    expect(document.body.innerHTML).not.toContain(fakeRecoveryCode);
  });

  it('limits the time until locking to the rules of the server', async () => {
    localStorage.setItem('cyphrnex.lockMinutes', '480');
    const vault = createFakeVault([], { policies: { maxLockMinutes: 5 } });
    const user = await unlock(vault);
    await user.click(button('Settings'));
    const select = screen.getByLabelText('Lock without input after');
    expect([...select.querySelectorAll('option')].map((option) => option.textContent)).toEqual([
      '1 minute',
      '5 minutes',
    ]);
    expect(select).toHaveProperty('value', '5');
  });
});

it('lets administrators set rules and reset second factors', async () => {
  const administration = {
    people: vi.fn<Administration['people']>().mockResolvedValue({
      accounts: [
        {
          id: '1',
          email: 'bob@example.com',
          administrator: false,
          disabled: false,
          secondFactor: true,
        },
      ],
      invitations: [],
    }),
    invite: vi.fn<Administration['invite']>(),
    withdraw: vi.fn<Administration['withdraw']>(),
    change: vi.fn<Administration['change']>(),
    resetSecondFactor: vi.fn<Administration['resetSecondFactor']>().mockResolvedValue(),
    policies: vi.fn<Administration['policies']>().mockResolvedValue(fakePolicies),
    backups: vi
      .fn<Administration['backups']>()
      .mockResolvedValue({ enabled: true, latestAt: 1_700_000_000, count: 3, failed: true }),
    setPolicies: vi
      .fn<Administration['setPolicies']>()
      .mockRejectedValueOnce(new Error('confirmationRequired'))
      .mockResolvedValue(),
  };
  const user = await unlock(createFakeVault([], { administration }));
  await user.click(button('Admin'));
  await user.click(
    await screen.findByRole('button', { name: 'Reset second factor: bob@example.com' }),
  );
  expect(administration.resetSecondFactor).toHaveBeenCalledWith('1');
  expect(await screen.findByText(/failed or is overdue/)).toBeTruthy();
  expect(screen.getByText(/3 backups/)).toBeTruthy();
  await user.click(await screen.findByLabelText(/Require a second factor/));
  await user.clear(screen.getByLabelText(/Days until records/));
  await user.type(screen.getByLabelText(/Days until records/), '7');
  await user.click(button('Save'));
  await user.type(await screen.findByLabelText('Master password'), 'synthetic');
  await user.click(button('Confirm it is you'));
  expect(await screen.findByText(/Saved|saved/)).toBeTruthy();
  expect(administration.setPolicies).toHaveBeenCalledWith({
    ...fakePolicies,
    secondFactorRequired: true,
    trashDays: 7,
  });
});

it('clears the clipboard after a while', async () => {
  const user = await unlock();
  await user.click(button(/GitHub/));
  vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
  vi.spyOn(document, 'hasFocus').mockReturnValue(false);
  const write = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue();
  act(() => {
    button('Copy Password').click();
  });
  await vi.advanceTimersByTimeAsync(61_000);
  // Browsers refuse to clear it while another window is active.
  expect(write.mock.calls).toEqual([[SECRET]]);
  vi.spyOn(document, 'hasFocus').mockReturnValue(true);
  window.dispatchEvent(new Event('focus'));
  expect(write).toHaveBeenLastCalledWith('');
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

  it('moves records to the trash, restores them and erases only after confirmation', async () => {
    const vault = sampleVault();
    const user = await unlock(vault);
    await user.click(button(/Grafana/));
    vi.spyOn(vault, 'remove').mockRejectedValueOnce(new CodedError('network'));
    await user.click(button('Move to trash'));
    expect((await screen.findByRole('alert')).textContent).toContain('cannot be reached');
    await user.click(button('Move to trash'));
    await waitFor(() => {
      expect(titles()).toEqual(['GitHub']);
    });

    await user.click(button('Trash'));
    await user.click(button(/Grafana/));
    expect(screen.getByText(/Deleted for good after 30 days/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull();
    await user.click(button('Restore'));
    expect(await screen.findByText('The trash is empty.')).toBeTruthy();
    await user.click(button('All items'));
    expect(titles()).toEqual(['GitHub', 'Grafana']);

    await user.click(button(/Grafana/));
    await user.click(button('Move to trash'));
    await user.click(button('Trash'));
    await user.click(button(/Grafana/));
    await user.click(button('Delete now'));
    await user.click(button('Cancel'));
    expect(vault.records()).toHaveLength(2);
    await user.click(button('Delete now'));
    await user.click(button('Delete permanently'));
    await waitFor(() => {
      expect(vault.records()).toHaveLength(1);
    });
  });

  it('shows and restores earlier versions', async () => {
    const vault = sampleVault();
    const user = await unlock(vault);
    await user.click(button(/Grafana/));
    await user.click(button('Edit'));
    await user.type(screen.getByLabelText('Password'), 'changed');
    await user.click(button('Save'));
    await user.click(await screen.findByRole('button', { name: 'Show earlier versions' }));
    await user.click(await screen.findByText(/^Version from/));
    expect(document.body.innerHTML).not.toContain(SECRET);
    const history = within(screen.getByRole('region', { name: 'Earlier versions' }));
    await user.click(history.getByRole('button', { name: 'Show Password' }));
    expect(history.getByText(SECRET)).toBeTruthy();
    await user.click(history.getByRole('button', { name: 'Restore this version' }));
    await screen.findByRole('button', { name: 'Show earlier versions' });
    const id = vault.records().find((record) => record.title === 'Grafana')?.id ?? '';
    expect(vault.revealField(id, 1)).toBe(SECRET);
  });

  it('generates passwords and passphrases', async () => {
    const vault = createFakeVault();
    const user = await unlock(vault);
    await user.click(button('Add record'));
    await user.type(screen.getByLabelText('Title'), 'New service');
    await user.click(button('Generate'));
    for (const name of ['a–z', 'A–Z', '0–9']) await user.click(screen.getByLabelText(name));
    // The last set cannot be switched off.
    await user.click(screen.getByLabelText('Symbols'));
    expect(screen.getByLabelText('Symbols')).toHaveProperty('checked', true);
    await user.click(screen.getByRole('radio', { name: 'Passphrase' }));
    await user.click(button('Use'));
    await user.click(button('Save'));
    await screen.findByRole('heading', { level: 1, name: 'New service' });
    expect(vault.revealField(vault.records()[0]?.id ?? '', 1)).toBe('word-word-word-word-word');
  });

  it('reports problems and leads to the record', async () => {
    const vault = createFakeVault([login('GitHub', 'dev-team')], {
      findings: (records) =>
        records.map(({ id }) => ({
          record: id,
          weak: true,
          reused: 0,
          duplicate: false,
          withoutOtp: false,
          insecureUrl: false,
          old: false,
        })),
    });
    const user = await unlock(vault);
    await user.click(button('Security report'));
    expect(screen.getByRole('heading', { name: 'Weak passwords: 1' })).toBeTruthy();
    expect(screen.queryByText(/Reused/)).toBeNull();
    await user.click(within(screen.getByRole('main')).getByRole('button', { name: 'GitHub' }));
    expect(screen.getByRole('heading', { level: 1, name: 'GitHub' })).toBeTruthy();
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
    await user.selectOptions(screen.getByLabelText('Language'), 'ru');
    expect(document.documentElement.dataset.theme).toBe('midnight');
    expect(document.documentElement.lang).toBe('ru');
    expect(JSON.parse(JSON.stringify(localStorage))).toEqual({
      'cyphrnex.theme': 'midnight',
      'cyphrnex.language': 'ru',
      'cyphrnex.lockMinutes': '10',
      'cyphrnex.clipboardSeconds': '60',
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
  await user.click(button('Show earlier versions'));
  await check();
  await user.click(button('Edit'));
  await user.click(button('Generate'));
  await check();
  await user.click(button('Authenticator'));
  await check();
  await user.click(button('Settings'));
  await screen.findByText(/this session/);
  await check();
});
