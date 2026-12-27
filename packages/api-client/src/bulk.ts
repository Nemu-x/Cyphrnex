import type { Vault } from '@cyphrnex/client-core';
import type { Files } from './files.ts';
import type { Request, Send } from './send.ts';
import type { BulkChange } from './types.ts';

const idsOf = ({ body }: Request) =>
  (body as { records: (string | { record: string })[] }).records.map((one) =>
    typeof one === 'string' ? one : one.record,
  );

/** Changing several records at once. The server carries out each request completely or not. */
export function createBulk(vault: Vault, send: Send, reload: () => Promise<void>, files: Files) {
  async function carryOut(text: string, apply: (record: string) => void) {
    const requests = JSON.parse(text) as Request[];
    for (const { method, path, body } of requests) {
      try {
        await send(method, path, JSON.stringify(body));
      } catch (error) {
        // Somebody else may have been faster. The next attempt needs the present state.
        await reload().catch(() => undefined);
        throw error;
      }
      for (const record of idsOf({ method, path, body })) apply(record);
    }
  }

  return {
    async changeSeveral(records: string[], change: BulkChange) {
      try {
        await carryOut(
          vault.changeRequests(JSON.stringify(records), JSON.stringify(change)),
          (record) => {
            vault.commit(record, Date.now());
          },
        );
      } catch (error) {
        try {
          for (const record of records) vault.forget(record);
        } catch {
          // Locked meanwhile, so nothing is left.
        }
        throw error;
      }
    },
    removeSeveral: (records: string[]) =>
      carryOut(vault.trashRequests(JSON.stringify(records)), (record) => {
        vault.markDeleted(record, Date.now());
      }),
    restoreSeveral: (records: string[]) =>
      carryOut(vault.trashedRequests(JSON.stringify(records), false), (record) => {
        vault.markRestored(record);
      }),
    eraseSeveral: (records: string[]) =>
      carryOut(vault.trashedRequests(JSON.stringify(records), true), (record) => {
        vault.remove(record);
      }),
    async moveSeveral(records: string[], collection: string) {
      try {
        await files.withCopies(records, collection, async () => {
          const requests = JSON.parse(
            vault.moveRequests(JSON.stringify(records), collection),
          ) as Request[];
          for (const { method, path, body } of requests) {
            await send(method, path, JSON.stringify(body));
          }
        });
      } finally {
        // The copies are new records, also those of requests before a failed one.
        await reload();
      }
    },
  };
}
