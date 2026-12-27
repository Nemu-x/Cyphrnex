import type { Vault } from '@cyphrnex/client-core';
import { CodedError, errorCode } from './errors.ts';
import { nextFrame, type Send } from './send.ts';
import type { Policies, RecordSummary } from './types.ts';

interface Sealed {
  id: string;
  body: unknown;
}

const MIB = 1024 * 1024;

/** Waits while the server is busy with other files, or limits the number of requests. */
function patient(send: Send): Send {
  return async (method, path, body) => {
    for (const seconds of [1, 2, 4, 8, 16]) {
      try {
        return await send(method, path, body);
      } catch (error) {
        if (errorCode(error) !== 'tooManyAttempts') throw error;
      }
      await new Promise((resolve) => setTimeout(resolve, seconds * 1000));
    }
    return send(method, path, body);
  };
}

/** Files are uploaded before the record that names them, and taken back if that fails. */
export function createFiles(vault: Vault, sendOnce: Send, policies: Policies) {
  const send = patient(sendOnce);
  const pathOf = (collection: string, file: string) =>
    `/api/collections/${collection}/attachments/${file}`;

  async function takeBack(collection: string, files: string[]) {
    for (const file of files) {
      await send('DELETE', pathOf(collection, file)).catch(() => undefined);
    }
  }

  /** Runs `save` while the files wait for their record. */
  async function lend<T>(
    collection: string,
    seals: (() => Promise<string>)[],
    save: (files: string[]) => Promise<T>,
  ): Promise<T> {
    const files: string[] = [];
    try {
      for (const seal of seals) {
        const { id, body } = JSON.parse(await seal()) as Sealed;
        files.push(id);
        await send('PUT', pathOf(collection, id), JSON.stringify(body));
      }
      return await save(files);
    } catch (error) {
      // The server refuses this for files that a record uses, and erases the rest later.
      void takeBack(collection, files);
      throw error;
    } finally {
      try {
        for (const file of files) vault.forgetFile(file);
      } catch {
        // Locked meanwhile, so nothing is left.
      }
    }
  }

  return {
    withNew<T>(
      { id, collection }: { id: string | null; collection?: string },
      added: File[],
      use: (files: string[]) => Promise<T>,
    ): Promise<T> {
      if (added.some(({ size }) => size > policies.attachmentMib * MIB)) {
        return Promise.reject(new CodedError('fileTooLarge'));
      }
      const seals = added.map((file) => async () => {
        const content = new Uint8Array(await file.arrayBuffer());
        await nextFrame();
        try {
          return vault.sealFile(file.name, content);
        } finally {
          content.fill(0);
        }
      });
      const place = vault.place(id ?? undefined, collection);
      return lend(place, seals, use);
    },

    /** Other people can read the new collection, so its files get new keys. */
    withCopies<T>(records: string[], target: string, use: () => Promise<T>): Promise<T> {
      const moved = (JSON.parse(vault.summaries()) as RecordSummary[]).filter(
        ({ id, collection, deletedAt }) =>
          records.includes(id) && collection !== target && deletedAt === null,
      );
      const seals = moved.flatMap(({ id, collection, attachments }) =>
        attachments.map((file) => async () => {
          const stored = await send('GET', pathOf(collection, file.id));
          await nextFrame();
          return vault.copyFile(id, file.id, stored);
        }),
      );
      return lend(target, seals, use);
    },

    async open(record: string, file: string, revision?: number): Promise<Blob> {
      const stored = await send('GET', pathOf(vault.place(record), file));
      await nextFrame();
      const content = vault.openFile(record, revision, file, stored);
      try {
        // Never a type that a browser would show or run.
        return new Blob([content as Uint8Array<ArrayBuffer>], { type: 'application/octet-stream' });
      } finally {
        content.fill(0);
      }
    },
  };
}

export type Files = ReturnType<typeof createFiles>;
