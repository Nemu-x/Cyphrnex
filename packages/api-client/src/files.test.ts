import type { Vault } from '@cyphrnex/client-core';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { CodedError } from './errors.ts';
import { fakePolicies } from './fake.ts';
import { createFiles } from './files.ts';
import type { Send } from './send.ts';

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

function setUp(send: (method: string, path: string) => Promise<string>) {
  let sealed = 0;
  const vault = {
    place: () => 'c',
    sealFile: () => JSON.stringify({ id: `f${String(sealed++)}`, body: {} }),
    forgetFile: vi.fn(),
  };
  return { vault, files: createFiles(vault as unknown as Vault, send, fakePolicies) };
}
const two = [new File(['1'], 'one'), new File(['2'], 'two')];

it('waits while the server is busy, and stores the record afterwards', async () => {
  let busy = 2;
  const send = vi.fn(() =>
    busy-- > 0 ? Promise.reject(new CodedError('tooManyAttempts')) : Promise.resolve(''),
  );
  const { vault, files } = setUp(send);
  const stored = files.withNew({ id: null }, two, (ids) => Promise.resolve(ids));
  await vi.runAllTimersAsync();
  expect(await stored).toEqual(['f0', 'f1']);
  expect(send).toHaveBeenCalledTimes(4);
  expect(vault.forgetFile.mock.calls).toEqual([['f0'], ['f1']]);
});

it('takes files back if the record was refused, one after another', async () => {
  const send = vi.fn<Send>(() => Promise.resolve(''));
  const { vault, files } = setUp(send);
  const stored = files.withNew({ id: null }, two, () => Promise.reject(new CodedError('conflict')));
  const refused = expect(stored).rejects.toThrow('conflict');
  await vi.runAllTimersAsync();
  await refused;
  expect(send.mock.calls.filter(([method]) => method === 'DELETE').map(([, path]) => path)).toEqual(
    ['/api/collections/c/attachments/f0', '/api/collections/c/attachments/f1'],
  );
  expect(vault.forgetFile).toHaveBeenCalledTimes(2);
});

it('sends nothing if a file is too large', async () => {
  const send = vi.fn(() => Promise.resolve(''));
  const large = new File([], 'large');
  Object.defineProperty(large, 'size', { value: fakePolicies.attachmentMib * 1024 * 1024 + 1 });
  const stored = setUp(send).files.withNew({ id: null }, [large], () => Promise.resolve());
  await expect(stored).rejects.toThrow('fileTooLarge');
  expect(send).not.toHaveBeenCalled();
});
