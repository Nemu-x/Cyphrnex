import { cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import { DemoApp } from './DemoApp.tsx';
import { openDemo } from './vault.ts';

// The core is loaded from disk before all tests, a page would fetch it.
vi.mock('@cyphrnex/client-core', async (original) => ({
  ...(await original<object>()),
  loadClientCore: () => Promise.resolve(),
}));
afterEach(() => {
  cleanup();
  localStorage.clear();
});

const button = (name: string | RegExp) => screen.getByRole('button', { name });

it('opens without asking for a password, and says what it is', async () => {
  const user = userEvent.setup();
  render(<DemoApp />);
  expect(screen.getByText(/Demo with invented data/)).toBeTruthy();
  expect(document.querySelector('input')).toBeNull();
  await user.click(button('Open the demo'));
  expect(await screen.findByText('Git hosting')).toBeTruthy();
  await user.click(button('Lock'));
  expect(button('Open the demo')).toBeTruthy();
  expect(document.querySelector('input')).toBeNull();
});

it('shows who gains access before somebody joins a group', async () => {
  const user = userEvent.setup();
  render(<DemoApp />);
  await user.click(button('Open the demo'));
  await user.click(await screen.findByRole('button', { name: 'Organizations' }));
  await user.click(await screen.findByRole('button', { name: 'Groups' }));
  await user.click(await screen.findByRole('button', { name: /Edit.*IT/ }));
  await user.click(screen.getByRole('checkbox', { name: 'dave@example.com' }));
  await user.click(button('Save'));
  const preview = within(await screen.findByRole('group', { name: 'Check the change' }));
  expect(preview.getByText(/dave@example.com · Servers/)).toBeTruthy();
  expect(preview.getByText(/dave@example.com · Backups/)).toBeTruthy();
});

it('takes access away with the group, and hides records without access', async () => {
  const vault = await openDemo();
  const organization = vault.organization('example');
  const access = async (account: string) =>
    (await organization.details()).reasons
      .filter((reason) => reason.account === account)
      .map(({ collection }) => collection);
  expect(await access('dave')).toEqual([]);
  expect(await access('bob')).toEqual(['servers', 'backups']);
  await organization.saveGroup({ id: 'administrators', name: 'IT', members: [] }, []);
  expect(await access('bob')).toEqual([]);

  const titles = () => vault.records().map(({ title }) => title);
  expect(titles()).toContain('Travel portal');
  const grant = { account: 'carol', group: null, writes: true, shares: true };
  const change = { parent: null, inherits: false, grants: [grant] };
  const { gained, applied } = await organization.changeAccess('office', change, []);
  expect(applied).toBe(false);
  expect(titles()).toContain('Travel portal');
  await organization.changeAccess('office', change, gained);
  expect(titles()).not.toContain('Travel portal');
});

it('never leaves a collection without somebody who manages it', async () => {
  const organization = (await openDemo()).organization('example');
  await expect(
    organization.changeAccess('office', { parent: null, inherits: false, grants: [] }, []),
  ).rejects.toMatchObject({ code: 'lastManager' });
  await expect(
    organization.changeMember('alice', { role: 'member', suspended: false }, []),
  ).rejects.toMatchObject({ code: 'lastOwner' });
});

it('refuses real files and real secrets', async () => {
  const vault = await openDemo();
  const refused = { code: 'notInDemo' };
  await expect(vault.openImport(new Blob(['{}']))).rejects.toMatchObject(refused);
  await expect(vault.exportRecords([], 'synthetic')).rejects.toMatchObject(refused);
  await expect(vault.administration?.providers()).resolves.toHaveLength(1);
  await expect(vault.administration?.removeProvider('entra')).rejects.toMatchObject(refused);
});
