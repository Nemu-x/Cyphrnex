import { drawQrCode, Import, type Vault } from '@cyphrnex/client-core';
import { CodedError, errorCode } from './errors.ts';
import { nextFrame, type Request, type Send } from './send.ts';
import type {
  ImportChoice,
  ImportFile,
  ImportResult,
  ImportState,
  ImportView,
  QrDrawing,
} from './types.ts';

/** The server accepts at most 100 records and 1 MB in one request. */
const MAX_BATCH = 100;
const MAX_BATCH_LENGTH = 700_000;

interface Prepared {
  collection: string;
  record: string;
  body: unknown;
}

/** Moving records in and out of an unlocked vault. */
export function createTransfer(vault: Vault, send: Send, reload: () => Promise<void>) {
  const open = new Set<Import>();
  let locked = false;

  function checkLock() {
    if (locked) throw new CodedError('unauthenticated');
  }

  function wrap(source: Import): ImportFile {
    open.add(source);
    const view = JSON.parse(source.view()) as ImportView;
    const compare = (targets: ImportChoice['targets']) =>
      JSON.parse(vault.compareImport(source, JSON.stringify(targets))) as ImportState[];

    async function run(
      { targets, similar }: ImportChoice,
      onProgress: (done: number, total: number) => void,
    ): Promise<ImportResult> {
      const states = compare(targets);
      const wanted = view.entries.flatMap(({ folder }, index) => {
        const state = states[index];
        const target = targets[folder];
        const isWanted = state === 'new' || (state === 'similar' && similar);
        return target && isWanted ? [{ index, target }] : [];
      });
      // Together, so that a request contains records of one collection only.
      wanted.sort((a, b) => a.target.localeCompare(b.target) || a.index - b.index);
      const prepared: string[] = [];
      let error: ImportResult['error'] = null;
      let batch: { target: string; records: string[]; bodies: string[]; length: number } | null =
        null;
      let done = 0;

      async function flush() {
        if (!batch) return;
        const { target, records, bodies } = batch;
        batch = null;
        // Also those of a failed request: the server may have stored them.
        prepared.push(...records);
        await send(
          'POST',
          `/api/collections/${target}/records`,
          `{"records":[${bodies.join(',')}]}`,
        );
        checkLock();
        for (const record of records) vault.commit(record, Date.now());
        done += records.length;
        onProgress(done, wanted.length);
      }

      onProgress(0, wanted.length);
      try {
        for (const { index, target } of wanted) {
          checkLock();
          const { record, body } = JSON.parse(
            vault.prepareImport(source, index, target),
          ) as Prepared;
          const text = JSON.stringify({ record, body });
          if (
            batch &&
            (batch.target !== target ||
              batch.records.length === MAX_BATCH ||
              batch.length + text.length > MAX_BATCH_LENGTH)
          ) {
            await flush();
          }
          batch ??= { target, records: [], bodies: [], length: 0 };
          batch.records.push(record);
          batch.bodies.push(text);
          batch.length += text.length;
        }
        await flush();
      } catch (cause) {
        error = errorCode(cause);
      }
      checkLock();
      // What counts is what the server returns, not what was sent.
      let verified = true;
      try {
        await reload();
      } catch (cause) {
        error ??= errorCode(cause);
        verified = false;
      }
      checkLock();
      const stored = new Set(
        (JSON.parse(vault.summaries()) as { id: string }[]).map(({ id }) => id),
      );
      const after = compare(targets);
      return {
        records: prepared.filter((record) => stored.has(record)),
        missing: wanted.filter(({ index }) => after[index] !== 'present').length,
        verified,
        error,
      };
    }

    return {
      view,
      compare,
      run,
      close() {
        if (open.delete(source)) source.free();
      },
    };
  }

  return {
    async openImport(file: Blob, passphrase?: string): Promise<ImportFile> {
      const content = new Uint8Array(await file.arrayBuffer());
      await nextFrame();
      checkLock();
      try {
        return wrap(Import.open(content, passphrase));
      } finally {
        content.fill(0);
      }
    },

    openCodes: (texts: string[]): ImportFile => wrap(Import.fromCodes(JSON.stringify(texts))),

    async removeSeveral(records: string[]) {
      const requests = JSON.parse(vault.trashRequests(JSON.stringify(records))) as Request[];
      for (const { method, path, body } of requests) {
        await send(method, path, JSON.stringify(body));
        checkLock();
        for (const { record } of (body as { records: { record: string }[] }).records) {
          vault.markDeleted(record, Date.now());
        }
      }
    },

    async exportRecords(collections: string[], passphrase: string): Promise<Blob> {
      // Records of others may have changed since the vault was opened.
      await reload();
      await nextFrame();
      checkLock();
      const file = vault.exportRecords(JSON.stringify(collections), passphrase);
      return new Blob([file as Uint8Array<ArrayBuffer>], { type: 'application/octet-stream' });
    },

    otpQrCode: (record: string, index: number) =>
      JSON.parse(drawQrCode(vault.otpLink(record, index))) as QrDrawing,

    /** Must be called before the vault is freed. */
    lock: () => {
      locked = true;
      for (const source of open) source.free();
      open.clear();
    },
  };
}
