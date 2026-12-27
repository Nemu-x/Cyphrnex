import type {
  CollectionSummary,
  LoadEvents,
  Organization,
  OrganizationDetails,
  OrganizationSummary,
  RecoverySummary,
  Role,
} from '@cyphrnex/api-client';
import { createFakeAccounts, createFakeVault, fakeRecoveryCode } from '@cyphrnex/api-client/fake';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { App } from '../App.tsx';
import { button, login, PASSWORD, titles, unlock } from '../testing.tsx';

const link = '#join=00000000-0000-4000-8000-000000000000.c2VjcmV0.a2V5';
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
    writes: true,
    shares: true,
    exports: true,
    outdated: false,
    ...extra,
  };
}
const collections = [
  collection('servers', 'Servers'),
  collection('backup', 'Backup', { parent: 'servers', writes: false, shares: false }),
];

const nobody = { group: null, writes: false, shares: false };
const details: OrganizationDetails = {
  members: [
    {
      account: 'alice',
      email: 'alice@example.com',
      role: 'owner',
      suspended: false,
      disabled: false,
    },
    { account: 'bob', email: 'bob@example.com', role: 'member', suspended: false, disabled: false },
  ],
  invitations: [
    { id: 'i1', email: 'carol@example.com', role: 'member', accepted: false, expired: true },
  ],
  groups: [{ id: 'admins', name: 'Admins', members: ['bob'] }],
  collections: [
    { id: 'servers', parent: null, inherits: false },
    { id: 'backup', parent: 'servers', inherits: true },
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
    },
    {
      collection: 'backup',
      source: 'servers',
      account: 'bob',
      group: 'admins',
      writes: false,
      shares: false,
    },
  ],
};

function teamVault(
  organization: Partial<Organization> = {},
  role: Role = 'owner',
  lacking: OrganizationSummary['lacking'] = [],
  recovery: RecoverySummary | null = null,
) {
  const summary: OrganizationSummary = {
    id: 'org',
    name: 'Example Ltd',
    role,
    exportRule: 'everyone',
    waiting: 0,
    people: details.members.map(({ account, email }) => ({ account, email })),
    lacking,
    recovery,
  };
  return createFakeVault(
    [
      login('Router', 'root', { collection: 'servers' }),
      login('Tape', 'operator', { collection: 'backup' }),
      login('Mail', 'alice'),
    ],
    {
      collections,
      organizations: [summary],
      organization: {
        details: () => Promise.resolve(details),
        events: () => Promise.resolve({ events: [], more: false }),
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
  await user.click(button('Create link'));
  expect(await screen.findByText(`${location.origin}/#join=synthetic-link`)).toBeTruthy();
  expect(invite).toHaveBeenCalledWith('dave@example.com', 'manager');

  await user.selectOptions(screen.getByLabelText('Role of bob@example.com'), 'Read only');
  expect(changeMember).toHaveBeenCalledWith('bob', { role: 'readOnly', suspended: false }, []);
  await user.click(await screen.findByRole('button', { name: 'Remove: bob@example.com' }));
  expect(removeMember).not.toHaveBeenCalled();
  const question = screen.getByRole('group', { name: 'Remove: bob@example.com' });
  await user.click(within(question).getByRole('button', { name: 'Remove: bob@example.com' }));
  expect(removeMember).toHaveBeenCalledWith('bob');
  // Nobody can lock themselves out by a wrong click.
  expect(screen.queryByRole('button', { name: 'Remove: alice@example.com' })).toBeNull();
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
  window.history.replaceState(null, '', `/${link}`);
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

it('explains links that no longer work', async () => {
  window.history.replaceState(null, '', `/${link}`);
  render(<App accounts={createFakeAccounts(createFakeVault(), PASSWORD)} />);
  expect((await screen.findByRole('alert')).textContent).toContain('invitation link is wrong');
});

const recovery: RecoverySummary = {
  id: 'version',
  officers: [
    { account: 'bob', email: 'bob@example.com', active: true },
    { account: 'dave', email: 'dave@example.com', active: true },
  ],
  officer: false,
  enrolled: false,
  members: [],
  requests: [],
};
const request = {
  id: 'request',
  account: 'carol',
  email: 'carol@example.com',
  requester: 'bob@example.com',
  approver: null,
  own: false,
  approvable: false,
  prepared: false,
  expiresAt: 1_700_000_000,
};

it('lets owners choose at least two officers', async () => {
  const setUpRecovery = vi.fn<Organization['setUpRecovery']>().mockResolvedValue();
  const user = await open('Recovery', teamVault({ setUpRecovery }));
  const submit = await screen.findByRole('button', { name: 'Switch on' });
  await user.click(screen.getByLabelText('alice@example.com'));
  expect(submit).toHaveProperty('disabled', true);
  await user.click(screen.getByLabelText('bob@example.com'));
  await user.click(submit);
  expect(setUpRecovery).toHaveBeenCalledWith(['alice', 'bob']);
});

it('ends all agreements only after a question', async () => {
  const turnOffRecovery = vi.fn<Organization['turnOffRecovery']>().mockResolvedValue();
  const officers = recovery.officers.map((officer) => ({ ...officer, active: false }));
  const vault = teamVault({ turnOffRecovery }, 'owner', [], { ...recovery, officers });
  const user = await open('Recovery', vault);
  expect(await screen.findByText(/Fewer than two officers/)).toBeTruthy();
  expect(screen.getByText('Not agreed yet: alice@example.com, bob@example.com')).toBeTruthy();
  await user.click(button('Switch off'));
  expect(turnOffRecovery).not.toHaveBeenCalled();
  const question = screen.getByRole('group', { name: 'Switch off' });
  await user.click(within(question).getByRole('button', { name: 'Switch off' }));
  expect(turnOffRecovery).toHaveBeenCalled();
});

it('names the officers and the risk before a member agrees', async () => {
  const agreeToRecovery = vi.fn<Organization['agreeToRecovery']>().mockResolvedValue();
  const user = await open(
    'Recovery',
    teamVault({ agreeToRecovery }, 'member', [], { ...recovery, requests: [request] }),
  );
  expect(screen.getByText('dave@example.com')).toBeTruthy();
  expect(screen.getByText(/can read your personal vault/)).toBeTruthy();
  for (const name of [/^Approve/, /^Create code/, 'Ask for approval', 'Change officers']) {
    expect(screen.queryByRole('button', { name })).toBeNull();
  }
  await user.click(button('I agree'));
  expect(agreeToRecovery).toHaveBeenCalledWith('version');
});

it('takes officers through asking, approving and the code', async () => {
  const askForRecovery = vi.fn<Organization['askForRecovery']>().mockResolvedValue();
  const approveRecovery = vi.fn<Organization['approveRecovery']>().mockResolvedValue();
  const createRecoveryCode = vi
    .fn<Organization['createRecoveryCode']>()
    .mockResolvedValue(fakeRecoveryCode);
  const approved = { ...request, id: 'approved', email: 'erin@example.com', own: true };
  const vault = teamVault({ askForRecovery, approveRecovery, createRecoveryCode }, 'member', [], {
    ...recovery,
    officer: true,
    members: [
      { account: 'alice', email: 'alice@example.com' },
      { account: 'carol', email: 'carol@example.com' },
      { account: 'frank', email: 'frank@example.com' },
    ],
    requests: [
      { ...request, approvable: true },
      { ...approved, approver: 'dave@example.com' },
    ],
  });
  const user = await open('Recovery', vault);
  // Neither the own account nor one with an open request.
  const member = screen.getByLabelText('Member');
  expect([...member.querySelectorAll('option')].map((option) => option.textContent)).toEqual([
    '',
    'frank@example.com',
  ]);
  await user.selectOptions(member, 'frank@example.com');
  await user.click(button('Ask for approval'));
  expect(askForRecovery).toHaveBeenCalledWith('frank');

  await user.click(button('Approve: carol@example.com'));
  expect(approveRecovery).not.toHaveBeenCalled();
  await user.click(button('Approve'));
  expect(approveRecovery).toHaveBeenCalledWith('request');

  await user.click(button('Create code: erin@example.com'));
  expect(await screen.findByText(fakeRecoveryCode)).toBeTruthy();
  expect(screen.getByText(/Code for erin@example.com/)).toBeTruthy();
});

it('has no detectable accessibility violations', { timeout: 20_000 }, async () => {
  const options = { rules: { 'color-contrast': { enabled: false } } };
  const state = {
    ...recovery,
    officer: true,
    members: [{ account: 'erin', email: 'erin@example.com' }],
    requests: [{ ...request, approvable: true }],
  };
  const user = await open('People', teamVault({}, 'owner', [], state));
  await screen.findByLabelText('Email');
  for (const section of ['People', 'Groups', 'Collections', 'Event log', 'Recovery', 'General']) {
    await user.click(button(section));
    if (section === 'Collections') {
      await user.click(await screen.findByRole('button', { name: 'Manage: Servers' }));
    }
    expect((await axe.run(document.body, options)).violations).toEqual([]);
  }
});

it('lets administrators decide who may export', async () => {
  const setExportRule = vi.fn(() => Promise.resolve());
  const user = await open('General', teamVault({ setExportRule }));
  expect(button('Save rule')).toHaveProperty('disabled', true);
  await user.selectOptions(screen.getByLabelText('Who may export records'), 'nobody');
  await user.click(button('Save rule'));
  await vi.waitFor(() => {
    expect(setExportRule).toHaveBeenCalledWith('nobody');
  });
});
