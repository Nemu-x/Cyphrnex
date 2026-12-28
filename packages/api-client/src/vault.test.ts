import type { Vault } from '@cyphrnex/client-core';
import { describe, expect, it, vi } from 'vitest';
import { fakePolicies } from './fake.ts';
import { connect } from './index.ts';
import { openVault } from './vault.ts';

const session = { administrator: false, policies: fakePolicies, enrolmentRequired: false };

function setUp(send: (method: string, path: string) => Promise<string>) {
  const free = vi.fn();
  const vault = { account: 'a', email: 'alice@example.com', free } as unknown as Vault;
  return { free, open: openVault(vault, send, { ...session, token: 'synthetic-token' }, true) };
}

describe('locking with a session that stays', () => {
  it('erases the keys at once and gives back what the password allowed', () => {
    const send = vi.fn(() => Promise.resolve(''));
    const { free, open } = setUp(send);
    const locked = open.suspend();
    expect(free).toHaveBeenCalledOnce();
    expect(send.mock.calls).toEqual([['DELETE', '/api/account/confirm']]);
    expect(JSON.stringify(locked)).not.toContain('synthetic-token');
  });

  it('works without a connection, and waits before confirming again', async () => {
    let fail = () => undefined as unknown;
    const send = vi.fn((method: string) =>
      method === 'DELETE'
        ? new Promise<string>((_, reject) => {
            fail = () => {
              reject(new Error('network'));
            };
          })
        : Promise.reject(new Error('unauthenticated')),
    );
    const locked = setUp(send).open.suspend();
    const unlocked = locked.unlock('synthetic master password');
    await Promise.resolve();
    expect(send).toHaveBeenCalledOnce();
    fail();
    await expect(unlocked).rejects.toThrow('unauthenticated');
    expect(send).toHaveBeenLastCalledWith('POST', '/api/account/confirm/start', expect.any(String));
  });
});

describe('a page that was loaded again', () => {
  const answers = (owner: unknown) =>
    vi.fn((path: string, { method }: RequestInit) =>
      Promise.resolve(
        path === '/api/auth/session'
          ? Response.json(owner)
          : new Response(null, { status: method === 'DELETE' ? 204 : 500 }),
      ),
    );

  it('finds its session, and has the last confirmation forgotten', async () => {
    const transport = answers({ account: 'a', email: 'alice@example.com' });
    const locked = await connect({ transport }).resume();
    expect(locked?.email).toBe('alice@example.com');
    const [path, init] = transport.mock.calls[1] ?? [];
    expect([init?.method, path]).toEqual(['DELETE', '/api/account/confirm']);
    // Another tab may sign in to another account.
    expect(init?.headers).toMatchObject({ 'x-cyphrnex-account': 'a' });
  });

  it('has nothing to open without a session, or in clients with a token', async () => {
    const transport = answers(null);
    expect(await connect({ transport }).resume()).toBeNull();
    expect(await connect({ transport, client: 'extension' }).resume()).toBeNull();
    expect(transport).toHaveBeenCalledOnce();
  });
});
