import type { OpenVault, RecordDraft } from '@cyphrnex/api-client';
import {
  createFakeAccounts,
  createFakeVault,
  fakeConnectionCode,
  fakePersonal,
} from '@cyphrnex/api-client/fake';
import { draftOf } from '@cyphrnex/vault-ui';
import { act, cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from './App.tsx';
import type { PageRequest } from './fill.ts';

const PASSWORD = 'synthetic master password';
const SITE = 'https://portal.example.test';
const shared = { ...fakePersonal, id: 'shared', organization: 'org', name: 'Shared' };
const readOnly = { ...shared, id: 'read-only', name: 'Read only', writes: false, accepts: false };

function login(extra: Partial<RecordDraft> = {}): Omit<RecordDraft, 'id'> {
  return {
    kind: 'websiteLogin',
    title: 'Portal',
    urls: [`${SITE}/login`],
    tags: ['work'],
    favorite: true,
    fields: [
      { name: 'username', concealed: false, value: 'alice' },
      { name: 'password', concealed: true, value: 'old-secret' },
    ],
    otps: [{ secret: 'MFRGG' }],
    notes: 'synthetic-note',
    ...extra,
  };
}

/** The current tab, and what the extension asked it to do. */
let tab: { id: number; url: string };
let typed: { username: string; password: string };
let requests: { origin: string; request: PageRequest }[];
let removed: string[];
let onMessage: (message: unknown, sender: { id: string }) => void;

beforeEach(() => {
  localStorage.setItem('cyphrnex.server', 'https://vault.example.test');
  tab = { id: 1, url: `${SITE}/login?secret=in-the-address` };
  typed = { username: '', password: '' };
  requests = [];
  removed = [];
  const event = { addListener: () => undefined, removeListener: () => undefined };
  vi.stubGlobal('chrome', {
    permissions: {
      request: () => Promise.resolve(true),
      remove: ({ origins }: { origins: string[] }) => {
        removed.push(...origins);
        return Promise.resolve(true);
      },
    },
    runtime: {
      id: 'own',
      onMessage: {
        ...event,
        addListener: (listener: typeof onMessage) => {
          onMessage = listener;
        },
      },
    },
    tabs: { query: () => Promise.resolve([tab]), onActivated: event, onUpdated: event },
    scripting: {
      executeScript: ({ args: [origin, request] }: { args: [string, PageRequest] }) => {
        requests.push({ origin, request });
        const result = new URL(tab.url).origin === origin ? { filled: 2, ...typed } : null;
        return Promise.resolve([{ result }]);
      },
    },
  });
});
afterEach(() => {
  cleanup();
  localStorage.clear();
  vi.unstubAllGlobals();
});

const button = (name: string | RegExp) => screen.getByRole('button', { name });

/** A record of this page is in both lists. */
function first(name: RegExp) {
  const [found] = screen.getAllByRole('button', { name });
  if (!found) throw new Error('no button');
  return found;
}

async function open(vault: OpenVault) {
  const user = userEvent.setup();
  const accounts = createFakeAccounts(vault, PASSWORD);
  render(<App connector={() => accounts} />);
  await user.type(screen.getByLabelText('Email'), 'alice@example.com');
  await user.type(screen.getByLabelText('Master password'), PASSWORD);
  await user.click(button('Sign in and unlock'));
  await screen.findByRole('searchbox');
  await screen.findByRole('button', { name: 'Save login of this page' });
  return user;
}

function passwordOf(vault: OpenVault, title: string) {
  const record = vault.records().find((candidate) => candidate.title === title);
  if (!record) throw new Error(`no record ${title}`);
  const index = record.fields.findIndex(({ name }) => name === 'password');
  return { record, password: vault.revealField(record.id, index) };
}

describe('signing in', () => {
  it('accepts a code from the web vault and explains a wrong one', async () => {
    const user = userEvent.setup();
    const accounts = createFakeAccounts(createFakeVault(), PASSWORD);
    render(<App connector={() => accounts} />);
    await user.type(screen.getByLabelText('Email'), 'alice@example.com');
    await user.type(screen.getByLabelText('Master password'), PASSWORD);
    await user.click(button('Use a code from the web vault'));
    const code = screen.getByLabelText('Code from the web vault');
    await user.type(code, 'wrong');
    await user.click(button('Sign in and unlock'));
    await screen.findByText(/Create a new one in the web vault/);
    await user.clear(code);
    await user.type(code, fakeConnectionCode);
    await user.click(button('Sign in and unlock'));
    await screen.findByRole('searchbox');
  });

  it('needs only the master password after locking', async () => {
    const user = await open(createFakeVault([login()]));
    await user.click(button('Lock'));
    expect(screen.queryByText('Portal')).toBeNull();
    await user.type(screen.getByLabelText('Master password'), 'wrong');
    await user.click(button('Unlock'));
    expect((await screen.findByRole('alert')).textContent).toContain('is wrong');
    await user.clear(screen.getByLabelText('Master password'));
    await user.type(screen.getByLabelText('Master password'), PASSWORD);
    await user.click(button('Unlock'));
    await screen.findByRole('searchbox');
  });

  it('asks for everything when the session is over', async () => {
    const user = await open(createFakeVault());
    await user.click(button('Lock'));
    await user.type(screen.getByLabelText('Master password'), 'expired');
    await user.click(button('Unlock'));
    await screen.findByText(/session has ended/);
    screen.getByLabelText('Email');
  });
});

describe('saving a login', () => {
  it('stores what was typed, for the exact origin only', async () => {
    typed = { username: 'bob', password: 'typed-secret' };
    const vault = createFakeVault();
    const user = await open(vault);
    await user.click(button('Save login of this page'));
    const form = await screen.findByRole('form', { name: 'Save login' });
    expect(within(form).queryByLabelText('Collection')).toBeNull();
    await user.click(button('Save'));
    await screen.findByText('Saved.');
    const { record, password } = passwordOf(vault, 'portal.example.test');
    expect(password).toBe('typed-secret');
    expect(record.urls).toEqual([SITE]);
    expect(record.collection).toBe('personal');
    // The panel knows the new record at once.
    button('Fill in portal.example.test');
  });

  it('offers only writable collections, the personal one first', async () => {
    const user = await open(createFakeVault([], { collections: [shared, readOnly] }));
    await user.click(button('Save login of this page'));
    const select = await screen.findByLabelText<HTMLSelectElement>('Collection');
    expect(select.value).toBe('personal');
    const names = [...select.options].map(({ value }) => value);
    expect(names).toContain('shared');
    expect(names).not.toContain('read-only');
  });

  it('updates the password of a known login and keeps everything else', async () => {
    typed = { username: 'alice', password: 'new-secret' };
    const vault = createFakeVault([login()]);
    const user = await open(vault);
    await user.click(button('Save login of this page'));
    await user.click(await screen.findByRole('button', { name: 'Update password' }));
    await screen.findByText('Saved.');
    expect(vault.records()).toHaveLength(1);
    const { record, password } = passwordOf(vault, 'Portal');
    expect(password).toBe('new-secret');
    expect(record).toMatchObject({ tags: ['work'], favorite: true, urls: [`${SITE}/login`] });
    expect(record.otps).toHaveLength(1);
    expect(vault.revealNotes(record.id)).toBe('synthetic-note');
  });

  it('does not put a password into a template', async () => {
    typed = { username: 'alice', password: 'new-secret' };
    const user = await open(createFakeVault([login({ tags: ['template'] })]));
    await user.click(button('Save login of this page'));
    await screen.findByRole('form', { name: 'Save login' });
    expect(screen.queryByLabelText('Save as')).toBeNull();
  });

  it('does not offer to change records of others or of similar sites', async () => {
    typed = { username: 'alice', password: 'new-secret' };
    const records = [
      login({ title: 'Theirs', collection: 'read-only' }),
      login({ title: 'Similar', urls: ['https://portal.example.test.evil.test'], otps: [] }),
    ];
    const user = await open(createFakeVault(records, { collections: [readOnly] }));
    await user.click(button('Save login of this page'));
    await screen.findByRole('form', { name: 'Save login' });
    expect(screen.queryByLabelText('Save as')).toBeNull();
  });

  it('generates a password and fills it into the page', async () => {
    const user = await open(createFakeVault());
    await user.click(button('Save login of this page'));
    await screen.findByRole('form', { name: 'Save login' });
    await user.type(screen.getByLabelText('Password'), 'generated');
    await user.click(button('Fill into portal.example.test'));
    await screen.findByText(/Filled in as the new password/);
    expect(requests.at(-1)).toEqual({
      origin: SITE,
      request: { kind: 'fillNew', password: 'generated' },
    });
  });
});

describe('a login that others can read', () => {
  const others = login({ title: 'Team', collection: 'shared' });

  it('is only updated after an explicit choice that names the collection', async () => {
    typed = { username: 'alice', password: 'private-secret' };
    const vault = createFakeVault([others], { collections: [shared] });
    const user = await open(vault);
    await user.click(button('Save login of this page'));
    const select = await screen.findByLabelText<HTMLSelectElement>('Save as');
    expect(select.value).toBe('');
    expect(screen.queryByText(/^Everyone with access/)).toBeNull();
    await user.selectOptions(select, 'New password of Team · alice in Shared');
    screen.getByText('Belongs to org. Everyone with access to “Shared” reads it.');
    await user.click(button('Update password'));
    await screen.findByText('Saved.');
    expect(passwordOf(vault, 'Team').password).toBe('private-secret');
  });
});

describe('changing a password', () => {
  it('fills it only into the page of the record that was open', async () => {
    const vault = createFakeVault([login()]);
    const user = await open(vault);
    await user.click(first(/^Portal/));
    await user.click(button('Change password'));
    await user.type(within(screen.getByRole('form')).getByLabelText('Password'), 'generated');
    tab = { id: 1, url: 'https://evil.example.test' };
    onMessage({ kind: 'granted' }, { id: 'own' });
    await screen.findByRole('button', { name: 'Fill into portal.example.test' });
    await user.click(button('Fill into portal.example.test'));
    await screen.findByText(/cannot be filled in/);
    expect(requests.at(-1)?.origin).toBe(SITE);
  });

  it('is not offered to a page of somebody else', async () => {
    tab = { id: 1, url: 'https://evil.example.test' };
    const user = await open(createFakeVault([login()]));
    await user.click(first(/^Portal/));
    await user.click(button('Change password'));
    await user.type(within(screen.getByRole('form')).getByLabelText('Password'), 'generated');
    expect(screen.queryByRole('button', { name: /^Fill into/ })).toBeNull();
  });

  it('does not overwrite what somebody else saved meanwhile', async () => {
    const vault = createFakeVault([login()]);
    const user = await open(vault);
    await user.click(first(/^Portal/));
    await user.click(button('Change password'));
    await user.type(within(screen.getByRole('form')).getByLabelText('Password'), 'mine');
    const [record] = vault.records();
    if (!record) throw new Error('no record');
    await vault.save({ ...draftOf(record), title: 'Renamed' });
    await user.click(button('Update password'));
    await screen.findByText(/changed elsewhere/);
    expect(passwordOf(vault, 'Renamed').password).toBe('old-secret');
  });
});

it('gives the access to the former server back', async () => {
  const user = userEvent.setup();
  vi.stubGlobal('fetch', () => Promise.resolve({ ok: true }));
  render(<App connector={() => createFakeAccounts(createFakeVault(), PASSWORD)} />);
  await user.click(button('Change server'));
  await user.clear(screen.getByLabelText('Server address'));
  await user.type(screen.getByLabelText('Server address'), 'https://new.example.test');
  await user.click(button('Connect'));
  await screen.findByText('https://new.example.test');
  expect(removed).toEqual(['https://vault.example.test/*']);
});

describe('using a record for another site', () => {
  const other = login({ title: 'Other', urls: ['https://other.example.test'] });

  it('asks first, and adds the origin that was shown', async () => {
    const vault = createFakeVault([other]);
    const user = await open(vault);
    await user.click(button(/^Other/));
    await user.click(button('Also use for portal.example.test'));
    screen.getByText(/^Used so far for/);
    // The tab moves on while the person reads the question.
    tab = { id: 1, url: 'https://evil.example.test' };
    onMessage({ kind: 'granted' }, { id: 'own' });
    await waitFor(() => Promise.resolve());
    await user.click(button('Yes, it is the right page'));
    await waitFor(() => {
      expect(vault.records()[0]?.urls).toEqual(['https://other.example.test', SITE]);
    });
  });

  it('says that it applies to everyone with access', async () => {
    const vault = createFakeVault([{ ...other, collection: 'shared' }], { collections: [shared] });
    const user = await open(vault);
    await user.click(button(/^Other/));
    await user.click(button('Also use for portal.example.test'));
    screen.getByText('Belongs to org. Everyone with access to “Shared” reads it.');
    screen.getByText('The login is then offered on this page to all of them.');
  });

  it('is not offered without the right to write', async () => {
    const vault = createFakeVault([{ ...other, collection: 'read-only' }], {
      collections: [readOnly],
    });
    const user = await open(vault);
    await user.click(button(/^Other/));
    expect(screen.queryByRole('button', { name: /Also use for/ })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Change password' })).toBeNull();
  });
});

it('ignores messages of others', async () => {
  await open(createFakeVault([login()]));
  tab = { id: 1, url: 'https://evil.example.test' };
  onMessage({ kind: 'granted' }, { id: 'foreign' });
  await new Promise((resolve) => setTimeout(resolve, 20));
  button('Fill in Portal');
  onMessage({ kind: 'granted' }, { id: 'own' });
  await screen.findByText(/No record belongs to/);
});

it('has no accessibility problems', async () => {
  typed = { username: 'alice', password: 'new-secret' };
  const user = await open(createFakeVault([login()], { collections: [shared] }));
  const check = async () => {
    const { violations } = await axe.run(document.body, {
      rules: { 'color-contrast': { enabled: false }, region: { enabled: false } },
    });
    expect(violations.map(({ id, nodes }) => [id, nodes[0]?.html])).toEqual([]);
  };
  await check();
  await user.click(button('Save login of this page'));
  await screen.findByRole('form', { name: 'Save login' });
  await check();
  await user.click(button('Lock'));
  await check();
});

describe('the menu of an input', () => {
  const ask = (tabId: number, sender = 'own') => {
    act(() => {
      onMessage({ kind: 'fill', tabId }, { id: sender });
    });
  };

  it('fills the only login of the page', async () => {
    await open(
      createFakeVault([login(), login({ title: 'Other', urls: ['https://b.test'], otps: [] })]),
    );
    ask(1);
    expect(await screen.findByText(/Filled in\./)).toBeTruthy();
    expect(requests).toHaveLength(1);
    expect(requests[0]?.origin).toBe(SITE);
    expect(requests[0]?.request).toMatchObject({ kind: 'fill', login: { username: 'alice' } });
  });

  it('never chooses between several, and ignores other tabs and senders', async () => {
    const vault = createFakeVault([login(), login({ title: 'Second', otps: [] })]);
    await open(vault);
    // Another window has its own panel.
    ask(2);
    ask(1, 'foreign');
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(screen.queryByText(/Choose one/)).toBeNull();
    ask(1);
    expect(await screen.findByText(/Several records belong to this page/)).toBeTruthy();
    expect(requests).toEqual([]);
  });

  it('says if no login belongs to the page', async () => {
    await open(createFakeVault([login({ urls: ['https://portal.example.test.evil.test'] })]));
    ask(1);
    expect(await screen.findByText(/No record belongs to/)).toBeTruthy();
    expect(requests).toEqual([]);
  });
});
