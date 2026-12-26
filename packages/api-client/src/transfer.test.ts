import type { Import, Vault } from '@cyphrnex/client-core';
import { describe, expect, it, vi } from 'vitest';
import { splitOtpCodes } from './qr.ts';
import { createTransfer } from './transfer.ts';

const LINK = 'otpauth://totp/A?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const everything = { targets: ['c'], similar: true };
const none = () => undefined;

function file(count: number) {
  const items = Array.from({ length: count }, (_, index) => ({
    type: 2,
    name: `n${String(index)}`,
  }));
  return new Blob([JSON.stringify({ encrypted: false, items })]);
}

/** Real files, but a vault that only remembers titles. */
function setUp({ held = [] as string[], tooLarge = '' } = {}) {
  const stored = new Map(held.map((title) => [title, title]));
  const pending = new Map<string, string>();
  const titles = (source: Import) =>
    (JSON.parse(source.view()) as { entries: { title: string }[] }).entries.map((e) => e.title);
  const vault = {
    compareImport: (source: Import) =>
      JSON.stringify(
        titles(source).map((title) => ([...stored.values()].includes(title) ? 'present' : 'new')),
      ),
    prepareImport(source: Import, index: number, collection: string) {
      const title = titles(source)[index] ?? '';
      if (title === tooLarge) throw new Error('tooLarge');
      pending.set(`r${title}`, title);
      return JSON.stringify({ collection, record: `r${title}`, body: {} });
    },
    commit(id: string) {
      stored.set(id, pending.get(id) ?? '');
      pending.delete(id);
    },
    forget: (id: string) => pending.delete(id),
    summaries: () => JSON.stringify([...stored.keys()].map((id) => ({ id }))),
  };
  return { vault: vault as unknown as Vault, stored, pending };
}

describe('import', () => {
  it('opens nothing after locking', () => {
    const transfer = createTransfer(
      setUp().vault,
      () => Promise.resolve(''),
      () => Promise.resolve(),
    );
    transfer.lock();
    expect(() => transfer.openCodes([LINK])).toThrow('unauthenticated');
  });

  it('finishes when the page was left meanwhile, then erases the content', async () => {
    const { vault, stored } = setUp();
    const send = vi.fn(() => {
      opened.close();
      return Promise.resolve('');
    });
    const transfer = createTransfer(vault, send, () => Promise.resolve());
    const opened = await transfer.openImport(file(150));
    const result = await opened.run(everything, none);
    expect(result).toMatchObject({ missing: 0, verified: true, error: null });
    expect(stored.size).toBe(150);
    expect(() => opened.compare(['c'])).toThrow();
  });

  it('is not stopped by one record that cannot be stored', async () => {
    const { vault, stored } = setUp({ tooLarge: 'n5' });
    const transfer = createTransfer(
      vault,
      () => Promise.resolve(''),
      () => Promise.resolve(),
    );
    const result = await (await transfer.openImport(file(20))).run(everything, none);
    expect(result).toMatchObject({ missing: 1, error: 'tooLarge' });
    expect(stored.size).toBe(19);
  });

  it('notices that a record it skipped is gone', async () => {
    const { vault, stored } = setUp({ held: ['n0'] });
    const reload = () => {
      stored.delete('n0');
      return Promise.resolve();
    };
    const transfer = createTransfer(vault, () => Promise.resolve(''), reload);
    const result = await (await transfer.openImport(file(2))).run(everything, none);
    expect(result.missing).toBe(1);
  });

  it('keeps nothing of a refused request', async () => {
    const { vault, pending } = setUp();
    const send = () => Promise.reject(new Error('network'));
    const transfer = createTransfer(vault, send, () => Promise.resolve());
    const result = await (await transfer.openImport(file(3))).run(everything, none);
    expect(result).toMatchObject({ records: [], missing: 3, error: 'network' });
    expect(pending.size).toBe(0);
  });

  it('refuses a huge file before reading it', async () => {
    const transfer = createTransfer(
      setUp().vault,
      () => Promise.resolve(''),
      () => Promise.resolve(),
    );
    const arrayBuffer = vi.fn();
    const huge = { size: 5e9, arrayBuffer } as unknown as Blob;
    await expect(transfer.openImport(huge)).rejects.toThrow('fileTooLarge');
    expect(arrayBuffer).not.toHaveBeenCalled();
  });

  it('refuses a small file that would fill the memory, and keeps working', async () => {
    const transfer = createTransfer(
      setUp().vault,
      () => Promise.resolve(''),
      () => Promise.resolve(),
    );
    const items = Array<string>(12_000).fill('{"type":2,"folderId":"f"}').join(',');
    const folders = `[{"id":"f","name":"${'x'.repeat(400_000)}"}]`;
    const hostile = new Blob([`{"encrypted":false,"folders":${folders},"items":[${items}]}`]);
    await expect(transfer.openImport(hostile)).rejects.toThrow('fileTooLarge');
    expect((await transfer.openImport(file(2))).view.entries).toHaveLength(2);
  });
});

it('tells how many entries of a code cannot be used', async () => {
  // A counter for "a", and one with time for "b".
  const entry = (name: number, kind: number) => [
    ...[0x0a, 12 + 5, 0x0a, 10, ...Array<number>(10).fill(name)],
    ...[0x12, 1, name, 0x30, kind],
  ];
  const data = Buffer.from([...entry(97, 1), ...entry(98, 2)]).toString('base64');
  const link = `otpauth-migration://offline?data=${encodeURIComponent(data)}`;
  const { links, unusable } = await splitOtpCodes([link]);
  expect([links.length, unusable]).toEqual([1, 1]);
});
