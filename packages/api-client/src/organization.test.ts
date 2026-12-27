import type { Vault } from '@cyphrnex/client-core';
import { expect, it, vi } from 'vitest';
import { organization } from './organization.ts';

const requests = '/api/organizations/org/recovery/requests/request';

function setUp(vault: Partial<Vault>) {
  const send = vi.fn<(method: string, path: string, body?: string) => Promise<string>>((_, path) =>
    Promise.resolve(path.endsWith('/open') ? 'sealed' : ''),
  );
  const reload = vi.fn(() => Promise.resolve());
  return { send, reload, server: organization(vault as Vault, send, reload, 'org') };
}

it('stores the opened key for the own account', async () => {
  const own = { method: 'POST', path: '/api/collections/c/keys', body: { keyVersion: 1 } };
  const openRecovered = vi.fn(() => JSON.stringify(own));
  const { send, reload, server } = setUp({ openRecovered });
  await server.openAccess('request');
  expect(openRecovered).toHaveBeenCalledWith('sealed');
  expect(send.mock.calls).toEqual([
    ['POST', `${requests}/open`, 'null'],
    ['POST', own.path, JSON.stringify(own.body)],
  ]);
  expect(reload).toHaveBeenCalledOnce();
});

it('reports a sealed key that does not open, and nothing else', async () => {
  const failing = (code: string) => ({
    openRecovered: () => {
      throw new Error(code);
    },
  });
  const damaged = setUp(failing('untrustedServer'));
  await expect(damaged.server.openAccess('request')).rejects.toThrow('untrustedServer');
  expect(damaged.send).toHaveBeenLastCalledWith('POST', `${requests}/unusable`, 'null');
  const other = setUp(failing('internal'));
  await expect(other.server.openAccess('request')).rejects.toThrow('internal');
  expect(other.send).toHaveBeenCalledOnce();
});

it('ends the own access only after the successor has the key', async () => {
  let requests: unknown[] = [];
  const upkeep = () => JSON.stringify({ requests, suspicious: [] });
  const { send, reload, server } = setUp({ upkeep });
  const order: string[] = [];
  send.mockImplementation((method) => {
    order.push(method);
    return Promise.resolve('');
  });
  reload.mockImplementation(() => {
    order.push('load');
    return Promise.resolve();
  });
  await server.handOverWorkspace('request', 'bob');
  expect(order).toEqual(['POST', 'load', 'DELETE', 'load']);
  // Without the key, nobody could open the collection after the time of the trustee.
  order.length = 0;
  requests = [{ method: 'POST', path: '/api/collections/c/keys', body: {} }];
  await expect(server.handOverWorkspace('request', 'bob')).rejects.toThrow('keyNotHandedOver');
  expect(order).toEqual(['POST', 'load']);
});

it('says that records of a workspace may be lost only if an owner decided it', async () => {
  const { send, server } = setUp({});
  await server.removeMember('bob');
  await server.removeMember('bob', true);
  expect(send.mock.calls.map(([, path]) => path)).toEqual([
    '/api/organizations/org/members/bob',
    '/api/organizations/org/members/bob?losingWorkspace=true',
  ]);
});

it('sends the groups of an invitation, which are no part of what is sealed', async () => {
  const invite = vi.fn(() => JSON.stringify({ message: { id: 'i' }, link: 'join=x' }));
  const { send, server } = setUp({ invite });
  expect(await server.invite('bob@example.com', 'member', ['staff'])).toBe('join=x');
  expect(send).toHaveBeenCalledWith(
    'POST',
    '/api/organizations/org/invitations',
    JSON.stringify({ id: 'i', groups: ['staff'] }),
  );
});

it('loads again after a link changed who belongs to a group', async () => {
  const { send, reload, server } = setUp({});
  const link = { provider: 'entra', external: 'staff', automatic: false };
  await server.linkGroup('g', link);
  await server.unlinkGroup('g');
  const path = '/api/organizations/org/groups/g/link';
  expect(send.mock.calls).toEqual([
    ['PUT', path, JSON.stringify(link)],
    ['DELETE', path, undefined],
  ]);
  expect(reload).toHaveBeenCalledTimes(2);
});
