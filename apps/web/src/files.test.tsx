import { createFakeVault, fakePersonal, fakePolicies } from '@cyphrnex/api-client/fake';
import { cleanup, screen, within } from '@testing-library/react';
import axe from 'axe-core';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { browser, type Platform } from './platform.ts';
import { button, login, unlock } from './testing.tsx';

beforeEach(() => {
  localStorage.clear();
});
afterEach(cleanup);

const key = new File(['synthetic key'], 'Ключ сервера.pem', { type: 'text/html' });
const large = () => {
  const file = new File([''], 'film.mkv');
  Object.defineProperty(file, 'size', { value: 10 * 1024 * 1024 + 1 });
  return file;
};

it('adds, saves, finds and removes files', async () => {
  const save = vi.fn<Platform['save']>(() => Promise.resolve(true));
  const vault = createFakeVault([login('Server', 'root'), login('Other', 'root')]);
  const user = await unlock(vault, { ...browser, save });
  await user.click(button(/^Server/));
  expect(screen.queryByRole('heading', { name: 'Files' })).toBeNull();
  await user.click(button('Edit'));
  await user.upload(screen.getByLabelText('Add files', { selector: 'input' }), [key, large()]);
  expect(screen.getByRole('group', { name: 'Files' }).textContent).toContain(key.name);
  expect(screen.getByText('Larger than 10 MB and not added: film.mkv')).toBeTruthy();
  expect((await axe.run(document.body)).violations).toEqual([]);
  await user.click(button('Save'));

  const files = await screen.findByRole('region', { name: 'Files' });
  expect(files.textContent).toContain('13 bytes');
  await user.click(within(files).getByRole('button', { name: `Save ${key.name}` }));
  const [name, , content] = save.mock.calls[0] ?? [];
  expect(name).toBe(key.name);
  expect(await (content as Blob).text()).toBe('synthetic key');

  await user.type(screen.getByLabelText('Search vault'), 'has:file');
  expect(
    within(screen.getByRole('region', { name: 'Records' })).getAllByRole('listitem'),
  ).toHaveLength(1);

  await user.click(button('Edit'));
  await user.click(button(`Remove ${key.name}`));
  await user.click(button('Save'));
  await screen.findByRole('button', { name: 'Edit' });
  expect(screen.queryByRole('region', { name: 'Files' })).toBeNull();
  // The earlier version still has it.
  await user.click(button(/earlier versions/i));
  expect(await screen.findByRole('button', { name: `Save ${key.name}` })).toBeTruthy();
});

it('offers no files where the rules forbid them', async () => {
  const vault = createFakeVault([login('Server', 'root')], {
    collections: [fakePersonal],
    policies: { ...fakePolicies, attachmentMib: 0 },
  });
  const user = await unlock(vault);
  await user.click(button(/^Server/));
  await user.click(button('Edit'));
  expect(screen.queryByRole('group', { name: 'Files' })).toBeNull();
});
