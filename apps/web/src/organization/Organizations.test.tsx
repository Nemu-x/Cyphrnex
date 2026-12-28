import {
  CodedError,
  type AccessRecovery,
  type CollectionSummary,
  type GroupLink,
  type LoadEvents,
  type Offboarding,
  type Organization,
  type OrganizationDetails,
  type OrganizationSummary,
  type RecoverySummary,
  type Role,
} from '@cyphrnex/api-client';
import { createFakeAccounts, createFakeVault, fakeRecoveryCode } from '@cyphrnex/api-client/fake';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App.tsx';
import { button, login, PASSWORD, titles, unlock } from '../testing.tsx';

const joinLink = '#join=00000000-0000-4000-8000-000000000000.c2VjcmV0.a2V5';
const invitation = {
  organization: 'org',
  name: 'Example Ltd',
  email: 'alice@example.com',
  role: 'member' as const,
  registered: false,
};

function collection(id: string, name: string, extra: Partial<CollectionSummary> = {}) {
  return {
    id,
    organization: 'org',
    parent: null,
    name,
    workspaceOf: null,
    recoveredUntil: null,
    recoverable: true,
    default: false,
    writes: true,
    accepts: true,
    shares: true,
    exports: true,
    outdated: false,
    ...extra,
  };
}
const collections = [
  collection('servers', 'Servers'),
  collection('backup', 'Backup', {
    parent: 'servers',
    writes: false,
    accepts: false,
    shares: false,
  }),
];

const noDuties = { securityOfficer: false, auditor: false };
const nobody = { group: null, writes: false, shares: false };
const details: OrganizationDetails = {
  members: [
    {
      account: 'alice',
      email: 'alice@example.com',
      role: 'owner',
      suspended: false,
      disabled: false,
      duties: noDuties,
    },
    {
      account: 'bob',
      email: 'bob@example.com',
      role: 'member',
      suspended: false,
      disabled: false,
      duties: noDuties,
    },
  ],
  invitations: [
    {
      id: 'i1',
      email: 'carol@example.com',
      role: 'member',
      accepted: false,
      expired: true,
      groups: ['admins'],
    },
  ],
  groups: [{ id: 'admins', name: 'Admins', members: ['bob'] }],
  collections: [
    { id: 'servers', parent: null, inherits: false, workspaceOf: null, closed: false },
    { id: 'backup', parent: 'servers', inherits: true, workspaceOf: null, closed: false },
    { id: 'bobs', parent: null, inherits: false, workspaceOf: 'bob', closed: false },
  ],
  grants: [
    { collection: 'servers', grant: { ...nobody, account: 'alice', writes: true, shares: true } },
  ],
  reasons: [
    {
      collection: 'servers',
      source: 'servers',
      account: 'alice',
      group: null,
      writes: true,
      shares: true,
      kind: 'list',
    },
    {
      collection: 'backup',
      source: 'servers',
      account: 'bob',
      group: 'admins',
      writes: false,
      shares: false,
      kind: 'list',
    },
    {
      collection: 'bobs',
      source: 'bobs',
      account: 'bob',
      group: null,
      writes: true,
      shares: false,
      kind: 'workspace',
    },
  ],
};

const leaving: Offboarding = {
  account: 'bob',
  email: 'bob@example.com',
  role: 'member',
  suspended: false,
  disabled: false,
  sessions: 2,
  groups: ['admins'],
  collections: ['backup'],
  onlyManager: [],
  records: 4,
  workspace: { id: 'bobs', workspaceOf: 'bob', closed: false, records: 3, recoverable: true },
  trustee: false,
  neededFor: 0,
  lastOwner: false,
};

function teamVault(
  organization: Partial<Organization> = {},
  role: Role = 'owner',
  lacking: OrganizationSummary['lacking'] = [],
  recovery: RecoverySummary | null = null,
  extra: Partial<OrganizationSummary> = {},
  more: CollectionSummary[] = [],
) {
  const summary: OrganizationSummary = {
    id: 'org',
    name: 'Example Ltd',
    role,
    exportRule: 'everyone',
    workspaces: true,
    personalVaults: true,
    duties: noDuties,
    oldAgreement: false,
    waiting: 0,
    people: details.members.map(({ account, email }) => ({ account, email })),
    lacking,
    recovery,
    ...extra,
  };
  return createFakeVault(
    [
      login('Router', 'root', { collection: 'servers' }),
      login('Tape', 'operator', { collection: 'backup' }),
      login('Mail', 'alice'),
    ],
    {
      collections: [...collections, ...more],
      organizations: [summary],
      organization: {
        details: () => Promise.resolve(details),
        events: () => Promise.resolve({ events: [], more: false }),
        exposure: () => Promise.resolve({ collections: [], people: [], rotated: 0, accepted: 0 }),
        recoveryOverview: () => Promise.resolve({ collections: [], requests: [] }),
        offboarding: () => Promise.resolve(leaving),
        groupLinks: () => Promise.resolve({ providers: [], links: [] }),
        ...organization,
      },
    },
  );
}

beforeEach(() => {
  localStorage.clear();
  window.history.replaceState(null, '', '/');
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

async function open(section: string, vault = teamVault()) {
  const user = await unlock(vault);
  await user.click(button('Organizations'));
  await user.click(
    within(screen.getByRole('navigation', { name: /Sections/ })).getByRole('button', {
      name: section,
    }),
  );
  return user;
}

it('filters by collection and suggests it for new records', async () => {
  const vault = teamVault();
  const user = await unlock(vault);
  expect(titles()).toEqual(['Mail', 'Router', 'Tape']);
  await user.click(button('Servers'));
  expect(titles()).toEqual(['Router']);
  await user.click(button('Add record'));
  expect(screen.getByLabelText('Collection', { selector: 'form select' })).toHaveProperty(
    'value',
    'servers',
  );
  await user.type(screen.getByLabelText('Title'), 'Switch');
  await user.click(button('Save'));
  await screen.findByRole('heading', { level: 1, name: 'Switch' });
  expect(vault.records().find(({ title }) => title === 'Switch')?.collection).toBe('servers');
});

it('offers no changes for records that can only be read', async () => {
  const user = await unlock(teamVault());
  await user.click(button(/Tape/));
  expect(screen.getByText(/not change it/)).toBeTruthy();
  for (const name of ['Edit', 'Move to trash', 'Move to another collection']) {
    expect(screen.queryByRole('button', { name })).toBeNull();
  }
});

it('moves a record only into collections that can be changed', async () => {
  const vault = teamVault();
  const user = await unlock(vault);
  await user.click(button(/Mail/));
  await user.click(button('Move to another collection'));
  const select = screen.getByRole('combobox', { name: 'Move to another collection' });
  expect([...select.querySelectorAll('option')].map((option) => option.textContent)).toEqual([
    '',
    'Example Ltd / Servers',
  ]);
  await user.selectOptions(select, 'Example Ltd / Servers');
  await user.click(button('Move'));
  await user.click(button('Servers'));
  expect(titles()).toEqual(['Mail', 'Router']);
});

it('invites people with a link and manages members', async () => {
  const invite = vi.fn<Organization['invite']>().mockResolvedValue('join=synthetic-link');
  const nothing = { gained: [], lost: [], applied: true };
  const changeMember = vi.fn<Organization['changeMember']>().mockResolvedValue(nothing);
  const removeMember = vi.fn<Organization['removeMember']>().mockResolvedValue();
  const user = await open('People', teamVault({ invite, changeMember, removeMember }));
  await user.type(await screen.findByLabelText('Email'), 'dave@example.com');
  await user.selectOptions(screen.getByLabelText('Role'), 'Manager');
  await user.click(screen.getByLabelText('Admins'));
  await user.click(button('Create link'));
  expect(await screen.findByText(`${location.origin}/#join=synthetic-link`)).toBeTruthy();
  expect(invite).toHaveBeenCalledWith('dave@example.com', 'manager', ['admins']);

  await user.selectOptions(screen.getByLabelText('Role of bob@example.com'), 'Read only');
  expect(changeMember).toHaveBeenCalledWith('bob', { role: 'readOnly', suspended: false }, []);
  await user.click(await screen.findByRole('button', { name: 'Remove: bob@example.com' }));
  expect(removeMember).not.toHaveBeenCalled();
  const question = within(screen.getByRole('group', { name: 'Remove: bob@example.com' }));
  expect(await question.findByText(/workspace has 3 records\. It stays/)).toBeTruthy();
  expect(question.getByText(/Signed in on 2 devices/)).toBeTruthy();
  expect(question.getByText('Groups: Admins')).toBeTruthy();
  await user.click(question.getByRole('button', { name: 'Pause access' }));
  expect(changeMember).toHaveBeenLastCalledWith('bob', { role: 'member', suspended: true }, []);
  await user.click(question.getByRole('button', { name: 'Remove: bob@example.com' }));
  expect(removeMember).toHaveBeenCalledWith('bob', false);
  // Nobody can lock themselves out by a wrong click.
  expect(screen.queryByRole('button', { name: 'Remove: alice@example.com' })).toBeNull();
});

it('shows somebody who was confirmed in the background while the page was open', async () => {
  let current = { ...details, members: details.members.slice(0, 1) };
  let finish: () => void = () => undefined;
  const vault = teamVault({ details: () => Promise.resolve(current) });
  vault.reload = () =>
    new Promise((resolve) => {
      finish = resolve;
    });
  const user = await unlock(vault);
  await user.click(button('Refresh'));
  await user.click(button('Organizations'));
  await screen.findByText('alice@example.com');
  expect(screen.queryByText('bob@example.com')).toBeNull();
  current = details;
  finish();
  expect(await screen.findByText('bob@example.com')).toBeTruthy();
});

it('lets administrators manage only people below them', async () => {
  await open('People', teamVault({}, 'administrator'));
  const role = await screen.findByLabelText('Role');
  expect(role.textContent).not.toContain('Administrator');
  expect(role.textContent).not.toContain('Owner');
});

it('shows who gains access before a change is carried out', async () => {
  const changeAccess = vi
    .fn<Organization['changeAccess']>()
    .mockImplementation((_id, _access, seen) =>
      Promise.resolve({
        gained: [
          { collection: 'servers', account: 'bob', reads: true, writes: true, shares: false },
        ],
        lost: [],
        applied: seen.length > 0,
      }),
    );
  const user = await open('Collections', teamVault({ changeAccess }));
  await user.click(await screen.findByRole('button', { name: 'Manage: Servers' }));
  await user.selectOptions(screen.getByLabelText('Person or group'), 'Admins');
  await user.click(button('Add'));
  const grant = screen.getByRole('group', { name: 'Admins' });
  await user.click(within(grant).getByLabelText('Changes records'));
  await user.click(button('Save access'));

  const preview = await screen.findByRole('group', { name: 'Check the change' });
  expect(preview.textContent).toContain('bob@example.com · Servers: Reads, Changes records');
  expect(changeAccess).toHaveBeenCalledTimes(1);
  await user.click(button('Yes, change access'));
  const access = {
    parent: null,
    inherits: false,
    grants: [
      { ...nobody, account: 'alice', writes: true, shares: true },
      { account: null, group: 'admins', writes: true, shares: false },
    ],
  };
  await waitFor(() => {
    expect(changeAccess.mock.calls).toEqual([
      ['servers', access, []],
      ['servers', access, [expect.objectContaining({ account: 'bob' })]],
    ]);
  });
  expect(await screen.findByText('Saved.')).toBeTruthy();
});

it('ties managing access to changing records', async () => {
  const user = await open('Collections');
  await user.click(await screen.findByRole('button', { name: 'Manage: Servers' }));
  await user.selectOptions(screen.getByLabelText('Person or group'), 'Admins');
  await user.click(button('Add'));
  const grant = within(screen.getByRole('group', { name: 'Admins' }));
  const writes = grant.getByLabelText('Changes records');
  const shares = grant.getByLabelText('Manages access');
  await user.click(shares);
  expect(writes).toHaveProperty('checked', true);
  await user.click(writes);
  expect(shares).toHaveProperty('checked', false);
});

it('never suggests a shared collection that nobody chose', async () => {
  const vault = teamVault();
  const shared = vault.collections().filter(({ organization }) => organization !== null);
  const save = vi.spyOn(vault, 'save');
  const user = await unlock({ ...vault, collections: () => shared, save });
  await user.click(button('Add record'));
  const choice = screen.getByLabelText('Collection', { selector: 'form select' });
  expect(choice).toHaveProperty('value', '');
  await user.type(screen.getByLabelText('Title'), 'Private');
  await user.click(button('Save'));
  expect(save).not.toHaveBeenCalled();
  expect(choice.textContent).toContain('Example Ltd / Servers');
});

it('hands over the key of the administrators only after a decision', async () => {
  const handOver = vi.fn<Organization['handOver']>().mockResolvedValue();
  const lacking = [{ account: 'bob', email: 'bob@example.com' }];
  const user = await open('People', teamVault({ handOver }, 'owner', lacking));
  expect(await screen.findByText(/bob@example.com is an administrator but/)).toBeTruthy();
  expect(handOver).not.toHaveBeenCalled();
  await user.click(button('Hand over the key'));
  expect(handOver).toHaveBeenCalledWith('bob');
});

it('says if keys could not be replaced', async () => {
  const vault = teamVault();
  const outdated = vault.collections().map((known) => ({
    ...known,
    name: known.id === 'servers' ? '' : known.name,
    outdated: known.id === 'servers',
  }));
  const user = await unlock({
    ...vault,
    collections: () => outdated,
    upkeepError: 'forbidden' as const,
  });
  expect(screen.getByRole('alert').textContent).toContain('could not be updated');
  await user.click(button('Organizations'));
  await user.click(button('Collections'));
  expect(await screen.findByText('The key is not replaced yet')).toBeTruthy();
  expect(screen.getAllByText('Collection servers (name unreadable)').length).toBeGreaterThan(0);
});

it('explains why someone has access', async () => {
  const user = await open('Collections');
  await user.selectOptions(await screen.findByLabelText('Person'), 'bob@example.com');
  expect(screen.getByText('through Admins from Servers')).toBeTruthy();
});

it('creates and previews groups', async () => {
  const saveGroup = vi
    .fn<Organization['saveGroup']>()
    .mockResolvedValue({ gained: [], lost: [], applied: true });
  const user = await open('Groups', teamVault({ saveGroup }));
  await user.click(await screen.findByRole('button', { name: 'New group' }));
  await user.type(screen.getByLabelText('Name'), 'Support');
  await user.click(screen.getByLabelText('bob@example.com'));
  await user.click(button('Save'));
  expect(saveGroup).toHaveBeenCalledWith({ id: null, name: 'Support', members: ['bob'] }, []);
  await waitFor(() => {
    expect(screen.queryByLabelText('Name')).toBeNull();
  });
});

const entra = { id: 'entra', name: 'Entra ID', directory: false };
const person = (account: string, belongs: boolean, joined = true) => ({
  account,
  email: `${account}@example.com`,
  belongs,
  joined,
});
const link: GroupLink = {
  group: 'admins',
  provider: 'entra',
  external: 'staff-id',
  automatic: false,
  paused: false,
  linkedBy: 'carol',
  people: [person('alice', true), person('dave', true, false)],
};

it('links a group and adds people without a question only if that is chosen', async () => {
  const groupLinks = () =>
    Promise.resolve({
      providers: [entra, { id: 'ad', name: 'Office', directory: true }],
      links: [],
    });
  const linkGroup = vi.fn<Organization['linkGroup']>().mockResolvedValue();
  const user = await open('Groups', teamVault({ groupLinks, linkGroup }));
  await user.click(await screen.findByRole('button', { name: 'Link to a company group: Admins' }));
  const automatic = screen.getByRole<HTMLInputElement>('checkbox', {
    name: 'Add new people without confirmation',
  });
  expect(automatic.checked).toBe(false);
  expect(screen.getByText(/decides who reads the passwords/)).toBeTruthy();
  await user.type(screen.getByLabelText('Object ID of the group'), 'staff-id');
  await user.click(button('Save'));
  const linked = { provider: 'entra', external: 'staff-id', automatic: false };
  expect(linkGroup).toHaveBeenCalledWith('admins', linked);

  await user.click(await screen.findByRole('button', { name: 'Link to a company group: Admins' }));
  await user.selectOptions(screen.getByLabelText('Directory or provider'), 'Office');
  await user.type(screen.getByLabelText('Group in the directory'), 'cn=staff');
  await user.click(screen.getByLabelText('Add new people without confirmation'));
  await user.click(button('Save'));
  const directory = { provider: 'ad', external: 'cn=staff', automatic: true };
  expect(linkGroup).toHaveBeenLastCalledWith('admins', directory);
});

describe('a new collection for a group of the company', () => {
  const office = { id: 'ad', name: 'Office', directory: true };
  const helpdesk = 'CN=Helpdesk,OU=Groups,DC=example,DC=com';
  const applied = { gained: [], lost: [], applied: true };
  function server(links: GroupLink[] = []) {
    const gained = [
      { collection: 'new', account: 'bob', reads: true, writes: false, shares: false },
    ];
    return {
      groupLinks: () => Promise.resolve({ providers: [office], links }),
      searchGroups: vi
        .fn<Organization['searchGroups']>()
        .mockResolvedValue([{ title: 'Helpdesk', name: helpdesk }]),
      saveGroup: vi.fn<Organization['saveGroup']>().mockResolvedValue(applied),
      linkGroup: vi.fn<Organization['linkGroup']>().mockResolvedValue(),
      createCollection: vi.fn<Organization['createCollection']>().mockResolvedValue('new'),
      changeAccess: vi
        .fn<Organization['changeAccess']>()
        .mockResolvedValue(applied)
        .mockResolvedValueOnce({ gained, lost: [], applied: false }),
      removeGroup: vi.fn<Organization['removeGroup']>().mockResolvedValue(),
      removeCollection: vi.fn<Organization['removeCollection']>().mockResolvedValue(),
    };
  }
  async function fill(calls: ReturnType<typeof server>) {
    const user = await open('Collections', teamVault(calls));
    const form = within(await screen.findByRole('form', { name: 'New collection' }));
    await user.type(form.getByLabelText('Name'), 'Tickets');
    const audience = await form.findByLabelText('Who else may use it');
    await user.selectOptions(audience, 'A group of the company (Office)');
    await user.type(form.getByLabelText('Group in the directory'), 'help');
    await user.click(await form.findByRole('button', { name: /Helpdesk/ }));
    expect(calls.searchGroups).toHaveBeenCalledWith('ad', 'help');
    expect(form.getByLabelText('Group in the directory')).toHaveProperty('value', helpdesk);
    return {
      user,
      submit: () => user.click(form.getByRole('button', { name: 'Create collection' })),
    };
  }

  it('is created, linked and shared in one step', async () => {
    const calls = server();
    const { user, submit } = await fill(calls);
    // Says what adding people without a question means.
    expect(screen.getByText(/decides who reads the passwords/)).toBeTruthy();
    await user.click(screen.getByLabelText('They may also add and change records'));
    await submit();
    expect(await screen.findByText('Also have access: bob@example.com.')).toBeTruthy();
    const [group] = calls.saveGroup.mock.calls[0] ?? [];
    expect(group).toMatchObject({ name: 'Helpdesk', members: [] });
    const link = { provider: 'ad', external: helpdesk, automatic: true };
    expect(calls.linkGroup).toHaveBeenCalledWith(group?.id, link);
    const grants = [
      { account: 'alice', group: null, writes: true, shares: true },
      { account: null, group: group?.id, writes: true, shares: false },
    ];
    const access = { parent: null, inherits: false, grants };
    expect(
      calls.changeAccess.mock.calls.map(([id, given, seen]) => [id, given, seen.length]),
    ).toEqual([
      ['new', access, 0],
      ['new', access, 1],
    ]);
    expect(calls.removeGroup).not.toHaveBeenCalled();
  });

  it('uses a group that follows the same one already', async () => {
    const calls = server([{ ...link, provider: 'ad', external: helpdesk.toLowerCase() }]);
    const { submit } = await fill(calls);
    expect(screen.getByText(/Admins here already follows it/)).toBeTruthy();
    expect(screen.queryByLabelText('Add new people without confirmation')).toBeNull();
    await submit();
    await screen.findByText(/was created/);
    expect(calls.saveGroup).not.toHaveBeenCalled();
    expect(calls.linkGroup).not.toHaveBeenCalled();
    expect(calls.changeAccess.mock.calls[0]?.[1].grants[1]?.group).toBe('admins');
  });

  it('leaves nothing behind if a step fails', async () => {
    const unknown = server();
    unknown.linkGroup.mockRejectedValue(new CodedError('emptyGroup'));
    await (await fill(unknown)).submit();
    expect(await screen.findByText(/No members of this group can be seen/)).toBeTruthy();
    expect(unknown.removeGroup).toHaveBeenCalledWith(unknown.saveGroup.mock.calls[0]?.[0].id);
    expect(unknown.createCollection).not.toHaveBeenCalled();
    cleanup();

    const late = server();
    late.changeAccess.mockReset().mockRejectedValue(new CodedError('forbidden'));
    await (await fill(late)).submit();
    await waitFor(() => {
      expect(late.removeGroup).toHaveBeenCalledOnce();
    });
    expect(late.removeCollection).toHaveBeenCalledWith('new', false);
    expect(screen.queryByText(/was created/)).toBeNull();
  });
});

it('shows whom the provider suggests, and invites those who are missing', async () => {
  const saveGroup = vi
    .fn<Organization['saveGroup']>()
    .mockResolvedValue({ gained: [], lost: [], applied: true });
  const invite = vi.fn<Organization['invite']>().mockResolvedValue('join=synthetic-link');
  const unlinkGroup = vi.fn<Organization['unlinkGroup']>().mockResolvedValue();
  const groupLinks = () => Promise.resolve({ providers: [entra], links: [link] });
  const user = await open('Groups', teamVault({ groupLinks, saveGroup, invite, unlinkGroup }));
  expect(await screen.findByText(/Follows staff-id \(Entra ID\)/)).toBeTruthy();
  await user.click(button('Add: alice@example.com'));
  const members = ['bob', 'alice'];
  expect(saveGroup).toHaveBeenCalledWith({ id: 'admins', name: 'Admins', members }, []);

  await user.click(button('Invite: dave@example.com'));
  expect(screen.getByLabelText<HTMLInputElement>('Email').value).toBe('dave@example.com');
  await user.click(button('Create link'));
  expect(invite).toHaveBeenCalledWith('dave@example.com', 'member', ['admins']);

  await user.click(button('Unlink: Admins'));
  expect(unlinkGroup).not.toHaveBeenCalled();
  const question = within(screen.getByRole('group', { name: 'Unlink: Admins' }));
  await user.click(question.getByRole('button', { name: 'Unlink: Admins' }));
  expect(unlinkGroup).toHaveBeenCalledWith('admins');
});

it('leaves to the provider what it decides, and says when nobody joins', async () => {
  let current: GroupLink = {
    ...link,
    automatic: true,
    people: [person('alice', false), person('bob', true)],
  };
  const groupLinks = () => Promise.resolve({ providers: [entra], links: [current] });
  const user = await open('Groups', teamVault({ groupLinks }));
  await screen.findByText(/New people join without confirmation/);
  await user.click(button('Edit: Admins'));
  const box = (email: string) =>
    screen.getByRole<HTMLInputElement>('checkbox', { name: new RegExp(email) });
  // One is not in the group there, the other would be back at once.
  expect([box('alice').disabled, box('bob').disabled]).toEqual([true, true]);
  cleanup();

  // Whoever made the link does not come back by it.
  current = { ...current, linkedBy: 'bob' };
  const other = await open('Groups', teamVault({ groupLinks }));
  await screen.findByText(/New people join without confirmation/);
  await other.click(button('Edit: Admins'));
  expect(box('bob').disabled).toBe(false);
  cleanup();

  // Left there, but the server had to keep the access.
  current = { ...current, people: [person('bob', false)] };
  await open('Groups', teamVault({ groupLinks }));
  expect(await screen.findByText(/bob@example\.com left the group there/)).toBeTruthy();
  cleanup();
  current = {
    ...current,
    linkedBy: 'carol',
    people: [person('alice', false), person('bob', true)],
  };

  current = { ...current, paused: true };
  const again = await open('Groups', teamVault({ groupLinks }));
  expect(await screen.findByText(/At present nobody joins/)).toBeTruthy();
  await again.click(button('Edit: Admins'));
  expect([box('alice').disabled, box('bob').disabled]).toEqual([true, false]);
});

it('filters the event log and exports all pages', async () => {
  const event = (id: number, actor: string) => ({
    id,
    at: 1_700_000_000,
    actor,
    kind: 'memberInvited',
    collection: null,
    subjectId: null,
    subject: '=cmd()',
    detail: 'member',
  });
  const events = vi
    .fn<LoadEvents>()
    .mockImplementation(({ before }) =>
      Promise.resolve(
        before === undefined
          ? { events: [event(2, 'bob@example.com')], more: true }
          : { events: [event(1, 'alice@example.com')], more: false },
      ),
    );
  const files: Blob[] = [];
  Object.assign(URL, {
    createObjectURL: (file: Blob) => {
      files.push(file);
      return 'blob:synthetic';
    },
    revokeObjectURL: () => undefined,
  });
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
  const user = await open('Event log', teamVault({ events }));
  expect(await screen.findByText(/bob@example.com/)).toBeTruthy();
  await user.click(button('Show older'));
  expect(await screen.findByText(/alice@example.com/)).toBeTruthy();

  await user.selectOptions(screen.getByLabelText('Event'), 'Member invited');
  await user.type(screen.getByLabelText('Person contains'), 'bob');
  await user.click(button('Show'));
  expect(events).toHaveBeenLastCalledWith(
    expect.objectContaining({ kind: 'memberInvited', person: 'bob' }),
  );
  await user.click(button('Export CSV'));
  expect(await screen.findByText('2 events exported.')).toBeTruthy();
  const text = await files[0]?.text();
  expect(text?.trim().split('\r\n')).toHaveLength(3);
  expect(text).toContain('"\'=cmd()"');
});

it('warns about keys that do not match an invitation', async () => {
  await unlock({ ...teamVault(), suspicious: ['mallory@example.com'] });
  expect(screen.getByRole('alert').textContent).toContain('mallory@example.com');
});

it('leads new people from the link to the organization', async () => {
  window.history.replaceState(null, '', `/${joinLink}`);
  const vault = createFakeVault([], { invitation });
  const user = userEvent.setup();
  render(<App accounts={createFakeAccounts(vault, 'unused', { invitation })} />);
  expect(await screen.findByText(/Example Ltd invites you/)).toBeTruthy();
  expect(location.href).not.toContain('join');
  expect(screen.getByLabelText('Email')).toHaveProperty('value', 'alice@example.com');
  expect(screen.queryByLabelText('Invitation code')).toBeNull();
  await user.type(screen.getByLabelText('Master password'), PASSWORD);
  await user.type(screen.getByLabelText('Repeat the master password'), PASSWORD);
  await user.click(button('Create account'));
  await user.type(await screen.findByLabelText(/last five/), fakeRecoveryCode.slice(-5));
  await user.click(button('I saved the code'));
  await user.type(await screen.findByLabelText('Master password'), PASSWORD);
  await user.click(button('Sign in and unlock'));

  // Members see the address, so nobody joins without a question.
  expect(await screen.findByText(/Example Ltd invites you as: Member/)).toBeTruthy();
  expect(vault.joining).toEqual([]);
  await user.click(button('Join'));
  expect(await screen.findByText(/waiting until an administrator/)).toBeTruthy();
});

it('shows no form that the answer for a link would replace', async () => {
  window.history.replaceState(null, '', `/${joinLink}`);
  const accounts = createFakeAccounts(createFakeVault([], { invitation }), 'unused', {
    invitation,
  });
  const openInvitation = accounts.openInvitation.bind(accounts);
  let answer = () => {};
  const waiting = new Promise<void>((resolve) => {
    answer = resolve;
  });
  let asked = false;
  accounts.openInvitation = async (link) => {
    asked = true;
    await waiting;
    return openInvitation(link);
  };
  render(<App accounts={accounts} />);
  // What people typed into a form for signing in would get lost.
  await waitFor(() => {
    expect(asked).toBe(true);
  });
  expect(screen.getByText('Please wait…')).toBeTruthy();
  expect(screen.queryByLabelText('Master password')).toBeNull();
  answer();
  expect(await screen.findByLabelText('Repeat the master password')).toBeTruthy();
});

it('explains links that no longer work', async () => {
  window.history.replaceState(null, '', `/${joinLink}`);
  render(<App accounts={createFakeAccounts(createFakeVault(), PASSWORD)} />);
  expect((await screen.findByRole('alert')).textContent).toContain('invitation link is wrong');
});

it('loses records of a workspace only if an owner decides it', async () => {
  const removeMember = vi.fn<Organization['removeMember']>().mockResolvedValue();
  const lost = { ...leaving, workspace: { ...leaving.workspace, recoverable: false } };
  const offboarding = () => Promise.resolve(lost as Offboarding);
  const user = await open('People', teamVault({ removeMember, offboarding }));
  await user.click(await screen.findByRole('button', { name: 'Remove: bob@example.com' }));
  const panel = within(screen.getByRole('group', { name: 'Remove: bob@example.com' }));
  expect(await panel.findByText(/3 records that nobody else can open/)).toBeTruthy();
  await user.click(panel.getByLabelText(/^Lose records of workspaces/));
  await user.click(panel.getByRole('button', { name: 'Remove: bob@example.com' }));
  expect(removeMember).toHaveBeenCalledWith('bob', true);
});

it('does not remove somebody whom others depend on', async () => {
  const offboarding = () => Promise.resolve({ ...leaving, onlyManager: ['servers'] });
  const vault = teamVault({ offboarding }, 'administrator');
  const user = await open('People', vault);
  await user.click(await screen.findByRole('button', { name: 'Remove: bob@example.com' }));
  const panel = within(screen.getByRole('group', { name: 'Remove: bob@example.com' }));
  expect(await panel.findByText(/Nobody else can manage these collections: Servers/)).toBeTruthy();
  const remove = panel.getByRole('button', { name: 'Remove: bob@example.com' });
  expect(remove).toHaveProperty('disabled', true);
  // Administrators manage people. Losing records is up to owners.
  expect(panel.queryByLabelText(/^Lose records/)).toBeNull();
});

it('warns before the last holder of a key leaves', async () => {
  const removeMember = vi.fn<Organization['removeMember']>().mockResolvedValue();
  // Paused, so no active trustee any more.
  const offboarding = () => Promise.resolve({ ...leaving, suspended: true, neededFor: 1 });
  const user = await open('People', teamVault({ removeMember, offboarding }));
  await user.click(await screen.findByRole('button', { name: 'Remove: bob@example.com' }));
  const panel = within(screen.getByRole('group', { name: 'Remove: bob@example.com' }));
  expect(await panel.findByText(/Nobody could open 1 closed workspace/)).toBeTruthy();
  await user.click(panel.getByLabelText(/^Lose records of workspaces/));
  await user.click(panel.getByRole('button', { name: 'Remove: bob@example.com' }));
  expect(removeMember).toHaveBeenCalledWith('bob', true);
});

it('gives tasks apart from roles, only by owners', async () => {
  const setDuties = vi.fn<Organization['setDuties']>().mockResolvedValue();
  const user = await open('People', teamVault({ setDuties }));
  const duties = within(await screen.findByRole('group', { name: 'Tasks of bob@example.com' }));
  await user.click(duties.getByLabelText('Auditor'));
  expect(setDuties).toHaveBeenCalledWith('bob', { securityOfficer: false, auditor: true });
  cleanup();
  await open('People', teamVault({}, 'administrator'));
  expect(await screen.findByText('Members')).toBeTruthy();
  expect(screen.queryByLabelText('Auditor')).toBeNull();
});

const sectionNames = () =>
  within(screen.getByRole('navigation', { name: /Sections/ }))
    .getAllByRole('button')
    .map((entry) => entry.textContent);

it('shows the sections that fit the role and the tasks', async () => {
  let user = await unlock(teamVault({}, 'administrator'));
  await user.click(button('Organizations'));
  expect(sectionNames()).toEqual(['People', 'Groups', 'Collections', 'Exposure', 'General']);
  cleanup();
  const duties = { securityOfficer: true, auditor: false };
  user = await unlock(teamVault({}, 'member', [], null, { duties }));
  await user.click(button('Organizations'));
  expect(sectionNames()).toEqual(['Collections', 'Event log', 'Exposure', 'General']);
});

it('says whose secrets are exposed without knowing titles', async () => {
  const exposure = () =>
    Promise.resolve({
      collections: [
        { id: 'servers', workspaceOf: null, records: 2, outdated: false },
        { id: 'unknown', workspaceOf: 'bob', records: 0, outdated: true },
      ],
      people: [{ collection: 'servers', email: 'eve@example.com', at: 1 }],
      rotated: 5,
      accepted: 1,
    });
  await open('Exposure', teamVault({ exposure }));
  expect(await screen.findByText('Lost access: eve@example.com')).toBeTruthy();
  expect(screen.getByText('2 records')).toBeTruthy();
  expect(screen.getByText('Workspace of bob@example.com')).toBeTruthy();
  expect(screen.getByText(/5 changed at the service, 1 accepted/)).toBeTruthy();
});

it('lists workspaces apart, and nobody can take one away', async () => {
  await open('Collections');
  expect(await screen.findByText('Workspace of bob@example.com')).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Manage: Workspace of bob@example.com' })).toBeNull();
  expect(screen.queryByRole('button', { name: 'Delete collection' })).toBeNull();
});

const recovery: RecoverySummary = {
  id: 'version',
  trustees: [
    { account: 'bob', email: 'bob@example.com', active: true },
    { account: 'dave', email: 'dave@example.com', active: true },
  ],
  approvals: 1,
  trustee: false,
  handover: false,
  waiting: 0,
};
const request: AccessRecovery = {
  id: 'request',
  collection: 'bobs',
  workspaceOf: 'bob',
  requester: 'dave',
  reason: 'departure',
  note: 'synthetic note',
  hours: 8,
  approvals: [],
  needed: 1,
  state: 'pending',
  createdAt: 1_700_000_000,
  endsAt: 1_700_000_000,
};
const owned = [
  { id: 'servers', workspaceOf: null, closed: false, records: 1, recoverable: true },
  { id: 'bobs', workspaceOf: 'bob', closed: true, records: 3, recoverable: true },
  { id: 'erins', workspaceOf: 'erin', closed: true, records: 1, recoverable: true },
  { id: 'lost', workspaceOf: null, closed: false, records: 7, recoverable: false },
];

it('lets owners choose enough trustees', async () => {
  const setUpRecovery = vi.fn<Organization['setUpRecovery']>().mockResolvedValue();
  const user = await open('Recovery', teamVault({ setUpRecovery }));
  const submit = await screen.findByRole('button', { name: 'Switch on' });
  await user.click(screen.getByLabelText('alice@example.com'));
  expect(submit).toHaveProperty('disabled', true);
  await user.click(screen.getByLabelText('bob@example.com'));
  // Otherwise the own workspaces of the trustees would be lost without a warning.
  expect(screen.getByText(/Name at least 3 trustees/)).toBeTruthy();
  await user.selectOptions(screen.getByLabelText('Approvals by other trustees'), '2');
  expect(submit).toHaveProperty('disabled', true);
  await user.selectOptions(screen.getByLabelText('Approvals by other trustees'), '1');
  await user.click(submit);
  expect(setUpRecovery).toHaveBeenCalledWith(['alice', 'bob'], 1);
});

it('switches recovery off only after a question', async () => {
  const turnOffRecovery = vi.fn<Organization['turnOffRecovery']>().mockResolvedValue();
  const trustees = recovery.trustees.map((trustee) => ({ ...trustee, active: false }));
  const vault = teamVault({ turnOffRecovery }, 'owner', [], { ...recovery, trustees });
  const user = await open('Recovery', vault);
  expect(await screen.findByText(/Too few trustees can act/)).toBeTruthy();
  await user.click(button('Switch off'));
  expect(turnOffRecovery).not.toHaveBeenCalled();
  const question = screen.getByRole('group', { name: 'Switch off' });
  await user.click(within(question).getByRole('button', { name: 'Switch off' }));
  expect(turnOffRecovery).toHaveBeenCalled();
});

it('shows members the trustees, but no way to open anything', async () => {
  const recoveryOverview = () => Promise.resolve({ collections: owned, requests: [request] });
  await open('Recovery', teamVault({ recoveryOverview }, 'member', [], recovery));
  expect(await screen.findByText('dave@example.com')).toBeTruthy();
  expect(screen.getByText(/never get into a personal vault/)).toBeTruthy();
  expect(await screen.findByText('Workspace of bob@example.com')).toBeTruthy();
  for (const name of [/^Approve/, /^Open now/, /^End/, 'Ask for access', 'Change trustees']) {
    expect(screen.queryByRole('button', { name })).toBeNull();
  }
});

it('takes trustees through asking, approving, opening and handing over', async () => {
  const requestAccess = vi.fn<Organization['requestAccess']>().mockResolvedValue();
  const approveAccess = vi.fn<Organization['approveAccess']>().mockResolvedValue();
  const openAccess = vi.fn<Organization['openAccess']>().mockResolvedValue();
  const handOverWorkspace = vi.fn<Organization['handOverWorkspace']>().mockResolvedValue();
  const own = { ...request, requester: 'alice', approvals: ['dave'] };
  let requests: AccessRecovery[] = [
    { ...request, collection: 'daves', workspaceOf: 'dave', requester: 'bob' },
    { ...own, id: 'approved', state: 'approved' },
  ];
  const vault = teamVault(
    {
      requestAccess,
      approveAccess,
      openAccess,
      handOverWorkspace,
      recoveryOverview: () => Promise.resolve({ collections: owned, requests }),
    },
    'member',
    [],
    { ...recovery, trustee: true, waiting: 1 },
  );
  const user = await open('Recovery', vault);
  expect(screen.getByText('1 request waits for you.')).toBeTruthy();
  // Neither what is open already, nor what has a request, nor what cannot be opened.
  const choice = await screen.findByLabelText('Collection');
  expect([...choice.querySelectorAll('option')].map((option) => option.value)).toEqual([
    '',
    'erins',
  ]);
  expect(screen.getByText('Collection without access (lost)')).toBeTruthy();
  // Its members can still come online, unlike those of a closed workspace.
  expect(screen.queryByText(/Nobody can open a closed workspace/)).toBeNull();
  await user.selectOptions(choice, 'erins');
  await user.type(screen.getByLabelText(/^Explanation/), 'handover of work');
  await user.click(button('Ask for access'));
  expect(requestAccess).toHaveBeenCalledWith({
    collection: 'erins',
    reason: 'departure',
    note: 'handover of work',
    hours: 8,
  });

  await user.click(await screen.findByRole('button', { name: /^Approve: Workspace of dave/ }));
  expect(approveAccess).not.toHaveBeenCalled();
  expect(screen.getByText(/for 8 hours\?/)).toBeTruthy();
  await user.click(button('Approve'));
  expect(approveAccess).toHaveBeenCalledWith('request');

  requests = [{ ...own, id: 'approved', state: 'open' }];
  await user.click(button('Open now: Workspace of bob@example.com'));
  expect(openAccess).toHaveBeenCalledWith('approved');
  // Nobody makes their own access permanent.
  const successor = await screen.findByLabelText('Hand over to');
  expect(successor.textContent).toBe('bob@example.com');
  await user.selectOptions(successor, 'bob');
  await user.click(button('Make this person responsible'));
  expect(handOverWorkspace).toHaveBeenCalledWith('approved', 'bob');
});

it('offers to erase what an earlier version stored, and to pass on a key', async () => {
  const eraseOldAgreement = vi.fn<Organization['eraseOldAgreement']>().mockResolvedValue();
  const passOnRecovery = vi.fn<Organization['passOnRecovery']>().mockResolvedValue();
  const summary = { ...recovery, handover: true };
  const functions = { eraseOldAgreement, passOnRecovery };
  const user = await open(
    'Recovery',
    teamVault(functions, 'member', [], summary, { oldAgreement: true }),
  );
  await user.click(button('Erase the stored key'));
  expect(eraseOldAgreement).toHaveBeenCalled();
  await user.click(button('Pass on the key'));
  expect(passOnRecovery).toHaveBeenCalled();
});

const workspace = collection('own', 'alice@example.com', {
  workspaceOf: 'alice',
  default: true,
  shares: false,
});

it('saves in the own workspace and says whom it belongs to', async () => {
  const vault = teamVault({}, 'member', [], null, { personalVaults: false }, [workspace]);
  const known = vault
    .collections()
    .map((one) => (one.organization === null ? { ...one, default: false, accepts: false } : one));
  const user = await unlock({ ...vault, collections: () => known });
  await user.click(button('Add record'));
  const choice = screen.getByLabelText('Collection', { selector: 'form select' });
  expect(choice).toHaveProperty('value', 'own');
  expect(choice.textContent).not.toContain('Personal');
  expect(screen.getByText(/^Belongs to Example Ltd\. Others see it only/)).toBeTruthy();
  await user.selectOptions(choice, 'servers');
  expect(screen.getByText(/Everyone with access to “Servers” reads it/)).toBeTruthy();
});

it('keeps a personal vault readable after a rule prohibits it', async () => {
  const vault = teamVault({}, 'member', [], null, { personalVaults: false }, [workspace]);
  const known = vault
    .collections()
    .map((one) => (one.organization === null ? { ...one, default: false, accepts: false } : one));
  const user = await unlock({ ...vault, collections: () => known });
  const sidebar = within(screen.getByRole('navigation', { name: 'Main navigation' }));
  expect(sidebar.getByRole('button', { name: 'My workspace' })).toBeTruthy();
  await user.click(sidebar.getByRole('button', { name: 'Personal' }));
  await user.click(button(/Mail/));
  expect(screen.getByText(/^Private: only you can open it/)).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull();
  // Moving it into the organization, or deleting it, is up to the person.
  expect(button('Move to another collection')).toBeTruthy();
  expect(button('Move to trash')).toBeTruthy();
});

it('has no detectable accessibility violations', { timeout: 20_000 }, async () => {
  const options = { rules: { 'color-contrast': { enabled: false } } };
  const recoveryOverview = () => Promise.resolve({ collections: owned, requests: [request] });
  const groupLinks = () => Promise.resolve({ providers: [entra], links: [link] });
  const vault = teamVault({ recoveryOverview, groupLinks }, 'owner', [], {
    ...recovery,
    trustee: true,
  });
  const user = await open('People', vault);
  await user.click(await screen.findByRole('button', { name: 'Remove: bob@example.com' }));
  await screen.findByText(/It stays with the organization/);
  for (const section of [
    'People',
    'Groups',
    'Collections',
    'Event log',
    'Exposure',
    'Recovery',
    'General',
  ]) {
    await user.click(button(section));
    if (section === 'Collections') {
      await user.click(await screen.findByRole('button', { name: 'Manage: Servers' }));
    }
    if (section === 'Recovery') await screen.findByText('synthetic note');
    expect((await axe.run(document.body, options)).violations).toEqual([]);
  }
});

it('lets owners set rules, and says how many personal vaults are in use', async () => {
  const setRules = vi.fn<Organization['setRules']>().mockResolvedValue();
  const personalVaults = () => Promise.resolve({ accounts: 2 });
  const user = await open('General', teamVault({ setRules, personalVaults }));
  expect(button('Save rules')).toHaveProperty('disabled', true);
  await user.selectOptions(screen.getByLabelText('Who may export records'), 'nobody');
  await user.click(screen.getByLabelText(/^Members may use a personal vault/));
  expect(await screen.findByText(/People with records in a personal vault: 2/)).toBeTruthy();
  await user.click(button('Save rules'));
  await vi.waitFor(() => {
    expect(setRules).toHaveBeenCalledWith({
      exportRule: 'nobody',
      workspaces: true,
      personalVaults: false,
    });
  });
  // Nobody may be left without any place of their own.
  await user.click(screen.getByLabelText(/^Every member gets a workspace/));
  expect(screen.getByLabelText(/^Members may use a personal vault/)).toHaveProperty(
    'checked',
    true,
  );
  cleanup();
  await open('General', teamVault({}, 'administrator'));
  expect(screen.queryByLabelText('Who may export records')).toBeNull();
});

it('clears an exposure warning only after a decision', async () => {
  let exposed = true;
  const vault = teamVault();
  const changeSeveral = vi.fn(() => {
    exposed = false;
    return Promise.resolve();
  });
  const router = vault.records().find(({ title }) => title === 'Router')?.id ?? '';
  const user = await unlock({
    ...vault,
    changeSeveral,
    findings: () =>
      exposed
        ? [
            {
              record: router,
              exposed,
              weak: false,
              reused: 0,
              duplicate: false,
              withoutOtp: false,
              insecureUrl: false,
              old: false,
            },
          ]
        : [],
  });
  await user.click(button('Security report'));
  await user.click(button('Accept the risk: Router'));
  expect(changeSeveral).not.toHaveBeenCalled();
  await user.click(button('Accept the risk'));
  expect(changeSeveral).toHaveBeenCalledWith([router], { handled: 'accepted' });
  expect(await screen.findByText('No problems found.')).toBeTruthy();
});

it('opens an organization that was just created', async () => {
  const vault = teamVault();
  const [first] = vault.organizations();
  if (!first) throw new Error('no organization');
  let all = [first];
  const user = await open('General', {
    ...vault,
    administration: {} as NonNullable<typeof vault.administration>,
    organizations: () => all,
    createOrganization: (name) => {
      all = [first, { ...first, id: 'second', name }];
      return Promise.resolve();
    },
  });
  await user.click(screen.getByText('Create or join another organization'));
  const form = within(screen.getByRole('form', { name: 'New organization' }));
  await user.type(form.getByLabelText('Name'), 'Second Ltd');
  await user.click(form.getByRole('button', { name: 'Create organization' }));
  expect(await screen.findByRole('heading', { name: 'Second Ltd' })).toBeTruthy();
});
