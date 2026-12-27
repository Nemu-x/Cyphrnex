import type { Vault } from '@cyphrnex/client-core';
import { expect, it, vi } from 'vitest';
import { createBulk } from './bulk.ts';
import type { Files } from './files.ts';

const files = {
  withCopies: (_records: string[], _target: string, save: () => Promise<unknown>) => save(),
} as unknown as Files;

const requests = JSON.stringify([
  { method: 'PUT', path: '/first', body: { records: [{ record: 'a' }] } },
  { method: 'PUT', path: '/second', body: { records: [{ record: 'b' }] } },
]);

it('keeps what was stored and erases the rest after a failure', async () => {
  const vault = { changeRequests: () => requests, commit: vi.fn(), forget: vi.fn() };
  const send = vi.fn((_: string, path: string) =>
    path === '/second' ? Promise.reject(new Error('conflict')) : Promise.resolve(''),
  );
  const reload = vi.fn(() => Promise.resolve());
  const bulk = createBulk(vault as unknown as Vault, send, reload, files);
  await expect(bulk.changeSeveral(['a', 'b'], { favorite: true })).rejects.toThrow('conflict');
  expect(vault.commit.mock.calls.map(([record]) => record as string)).toEqual(['a']);
  expect(vault.forget).toHaveBeenCalledWith('b');
  expect(reload).toHaveBeenCalledOnce();
});

it('loads the vault again even if moving stops halfway', async () => {
  const vault = { moveRequests: () => requests };
  const reload = vi.fn(() => Promise.resolve());
  const send = vi.fn(() => Promise.reject(new Error('network')));
  const bulk = createBulk(vault as unknown as Vault, send, reload, files);
  await expect(bulk.moveSeveral(['a', 'b'], 'c')).rejects.toThrow('network');
  expect(send).toHaveBeenCalledOnce();
  expect(reload).toHaveBeenCalledOnce();
});
