import type { CollectionSummary } from '@cyphrnex/api-client';
import { createFakeVault, fakePersonal } from '@cyphrnex/api-client/fake';
import { cleanup, screen, within } from '@testing-library/react';
import axe from 'axe-core';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { button, login, SECRET, titles, unlock } from './testing.tsx';

beforeEach(() => {
  localStorage.clear();
});
afterEach(cleanup);

const shared: CollectionSummary = {
  ...fakePersonal,
  id: 'shared',
  organization: 'org',
  name: 'Servers',
};
const readable: CollectionSummary = {
  ...shared,
  id: 'readable',
  name: 'Backup',
  writes: false,
  accepts: false,
};

function vaultWithThree() {
  return createFakeVault(
    [
      login('Alpha', 'a', { tags: ['old'] }),
      login('Beta', 'b'),
      login('Gamma', 'c', { collection: 'readable' }),
    ],
    { collections: [shared, readable] },
  );
}

it('changes several records, but none that can only be read', async () => {
  const vault = vaultWithThree();
  const user = await unlock(vault);
  await user.click(button('Select several'));
  expect(screen.getByRole('checkbox', { name: 'Gamma' })).toHaveProperty('disabled', true);
  expect(button('Move to trash')).toHaveProperty('disabled', true);
  await user.click(screen.getByRole('checkbox', { name: 'Select all shown' }));
  expect(screen.getByText('2 records selected')).toBeTruthy();
  expect((await axe.run(document.body)).violations).toEqual([]);

  await user.click(button('Tags…'));
  await user.type(screen.getByLabelText('Add this tag'), 'work');
  await user.selectOptions(screen.getByLabelText('Remove a tag'), 'old');
  await user.click(button('Apply'));
  // The mode ends, so that the next click opens a record again.
  await screen.findByRole('button', { name: 'Select several' });
  expect(vault.records().map(({ title, tags }) => [title, tags])).toEqual([
    ['Alpha', ['work']],
    ['Beta', ['work']],
    ['Gamma', []],
  ]);
});

it('only touches records that are visible', async () => {
  const vault = vaultWithThree();
  const user = await unlock(vault);
  await user.click(button('Select several'));
  await user.click(screen.getByRole('checkbox', { name: 'Select all shown' }));
  await user.type(screen.getByLabelText('Search vault'), 'Beta');
  expect(screen.getByText('1 record selected')).toBeTruthy();
  await user.click(button('Move to trash'));
  await screen.findByRole('button', { name: 'Select several' }).catch(() => undefined);
  await vi.waitFor(() => {
    const trashed = vault.records().filter(({ deletedAt }) => deletedAt !== null);
    expect(trashed.map(({ title }) => title)).toEqual(['Beta']);
  });
});

it('asks before records are gone for good', async () => {
  const vault = vaultWithThree();
  const user = await unlock(vault);
  await user.click(button('Select several'));
  await user.click(screen.getByRole('checkbox', { name: 'Select all shown' }));
  await user.click(button('Move to trash'));
  await user.click(button('Trash'));
  expect(titles()).toEqual(['Alpha', 'Beta']);
  await user.click(button('Select several'));
  await user.click(screen.getByRole('checkbox', { name: 'Alpha' }));
  await user.click(button('Delete now'));
  expect(vault.records()).toHaveLength(3);
  await user.click(button('Delete permanently'));
  await vi.waitFor(() => {
    expect(titles()).toEqual(['Beta']);
  });
});

it('moves records and explains a failure', async () => {
  const vault = vaultWithThree();
  const move = vi.spyOn(vault, 'moveSeveral').mockRejectedValueOnce(new Error('conflict'));
  const user = await unlock(vault);
  await user.click(button('Select several'));
  await user.click(screen.getByRole('checkbox', { name: 'Alpha' }));
  await user.click(button('Move…'));
  const target = screen.getByLabelText('Move to another collection', { selector: 'select' });
  // Not into a collection that can only be read.
  expect(within(target).queryByText(/Backup/)).toBeNull();
  await user.selectOptions(target, 'shared');
  await user.click(button('Move'));
  expect((await screen.findByText(/may have been changed already/)).textContent).toBeTruthy();
  await user.click(button('Move'));
  await screen.findByRole('button', { name: 'Select several' });
  expect(move).toHaveBeenCalledTimes(2);
  expect(vault.records().some(({ collection }) => collection === 'shared')).toBe(true);
});

it('filters with a click or with words', async () => {
  const vault = createFakeVault([
    login('Alpha', 'a', { otps: [{ secret: 'MFRGG' }] }),
    login('Beta', 'b', { tags: ['work'] }),
  ]);
  const user = await unlock(vault);
  await user.click(button('Filter and sort'));
  await user.click(screen.getByRole('checkbox', { name: 'Without one-time codes' }));
  expect(screen.getByLabelText('Search vault')).toHaveProperty('value', '-has:code');
  expect(titles()).toEqual(['Beta']);
  await user.type(screen.getByLabelText('Search vault'), ' -tag:work');
  expect(titles()).toEqual([]);
});

it('offers own templates without their concealed values', async () => {
  const vault = createFakeVault([
    login('Our servers', 'root', {
      tags: ['template', 'work'],
      fields: [
        { name: 'username', concealed: false, value: 'root' },
        { name: 'Rack', concealed: false, value: 'A' },
        { name: 'password', concealed: true, value: SECRET },
      ],
    }),
  ]);
  const user = await unlock(vault);
  await user.click(button('Add record'));
  await user.selectOptions(screen.getByLabelText('Your template'), 'Our servers');
  expect(screen.getByLabelText('Tags, separated by commas')).toHaveProperty('value', 'work');
  await user.type(screen.getByLabelText('Title'), 'Router');
  await user.click(button('Save'));
  await screen.findByRole('heading', { name: 'Router' });
  const created = vault.records().find(({ title }) => title === 'Router');
  expect(created?.fields.map(({ name, value }) => [name, value])).toEqual([
    ['username', 'root'],
    ['Rack', 'A'],
    ['password', null],
  ]);
  expect(vault.revealField(created?.id ?? '', 2)).toBe('');
});
