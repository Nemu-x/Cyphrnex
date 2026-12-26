import type { OpenVault, RecordDraft } from '@cyphrnex/api-client';
import {
  createFakeAccounts,
  createFakeVault,
  fakeConnectionCode,
  fakePersonal,
} from '@cyphrnex/api-client/fake';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from './App.tsx';
import type { PageRequest } from './fill.ts';

const PASSWORD = 'synthetic master password';
const SITE = 'https://portal.example.test';
const shared = { ...fakePersonal, id: 'shared', organization: 'org', name: 'Shared' };
const readOnly = { ...shared, id: 'read-only', name: 'Read only', writes: false };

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
let onMessage: (message: unknown, sender: { id: string }) => void;

beforeEach(() => {
  localStorage.setItem('cyphrnex.server', 'https://vault.example.test');
  tab = { id: 1, url: `${SITE}/login?secret=in-the-address` };
  typed = { username: '', password: '' };
  requests = [];
  const event = { addListener: () => undefined, removeListener: () => undefined };
  vi.stubGlobal('chrome', {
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
    await user.click(button('Fill into the page'));
    await screen.findByText(/Filled in as the new password/);
    expect(requests.at(-1)).toEqual({
      origin: SITE,
      request: { kind: 'fillNew', password: 'generated' },
    });
  });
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
    onMessage('pageGranted', { id: 'own' });
    await waitFor(() => Promise.resolve());
    await user.click(button('Yes, it is the right page'));
    await waitFor(() => {
      expect(vault.records()[0]?.urls).toEqual(['https://other.example.test', SITE]);
    });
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
  onMessage('pageGranted', { id: 'foreign' });
  await new Promise((resolve) => setTimeout(resolve, 20));
  button('Fill in Portal');
  onMessage('pageGranted', { id: 'own' });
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
