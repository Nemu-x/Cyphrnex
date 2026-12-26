import type { Vault } from '@cyphrnex/client-core';
import { describe, expect, it, vi } from 'vitest';
import { fakePolicies } from './fake.ts';
import { openVault } from './vault.ts';

const session = { administrator: false, policies: fakePolicies, enrolmentRequired: false };

function setUp(send: (method: string, path: string) => Promise<string>) {
  const free = vi.fn();
  const vault = { account: 'a', email: 'alice@example.com', free } as unknown as Vault;
  return { free, open: openVault(vault, send, { ...session, token: 'synthetic-token' }) };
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
