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

/** Reading starts only below this. The client core checks the exact limit of 32 MiB. */
const MAX_FILE_BYTES = 33 * 1024 * 1024;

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
    let running = 0;
    let isClosed = false;
    const compare = (targets: ImportChoice['targets']) =>
      JSON.parse(vault.compareImport(source, JSON.stringify(targets))) as ImportState[];

    async function run(
      { targets, similar }: ImportChoice,
      onProgress: (done: number, total: number) => void,
    ): Promise<ImportResult> {
      const states = compare(targets);
      const expected: number[] = [];
      const wanted = view.entries.flatMap(({ folder }, index) => {
        const state = states[index];
        const target = targets[folder];
        // Somebody may have deleted it since the vault was loaded.
        if (state === 'present') expected.push(index);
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
        try {
          await send(
            'POST',
            `/api/collections/${target}/records`,
            `{"records":[${bodies.join(',')}]}`,
          );
        } catch (cause) {
          if (!locked) for (const record of records) vault.forget(record);
          throw cause;
        }
        checkLock();
        for (const record of records) vault.commit(record, Date.now());
        done += records.length;
        onProgress(done, wanted.length);
      }

      onProgress(0, wanted.length);
      try {
        for (const { index, target } of wanted) {
          checkLock();
          let next: Prepared;
          try {
            next = JSON.parse(vault.prepareImport(source, index, target)) as Prepared;
          } catch (cause) {
            // One record that cannot be stored must not keep the others out.
            error ??= errorCode(cause);
            continue;
          }
          const { record, body } = next;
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
        missing: [...expected, ...wanted.map(({ index }) => index)].filter(
          (index) => after[index] !== 'present',
        ).length,
        verified,
        error,
      };
    }

    /** An import that is running still needs the content. */
    function release() {
      if (running === 0 && open.delete(source)) source.free();
    }

    return {
      view,
      compare,
      async run(choice, onProgress) {
        running++;
        try {
          return await run(choice, onProgress);
        } finally {
          running--;
          if (isClosed) release();
        }
      },
      close() {
        isClosed = true;
        release();
      },
    };
  }

  return {
    async openImport(file: Blob, passphrase?: string): Promise<ImportFile> {
      if (file.size > MAX_FILE_BYTES) throw new CodedError('fileTooLarge');
      const content = new Uint8Array(await file.arrayBuffer());
      await nextFrame();
      checkLock();
      try {
        return wrap(Import.open(content, passphrase));
      } finally {
        content.fill(0);
      }
    },

    openCodes(texts: string[]): ImportFile {
      checkLock();
      return wrap(Import.fromCodes(JSON.stringify(texts)));
    },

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
