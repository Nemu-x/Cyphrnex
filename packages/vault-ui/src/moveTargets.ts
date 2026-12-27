import type { OpenVault } from '@cyphrnex/api-client';

/** Collections where records from these ones can go. */
export function moveTargets(vault: OpenVault, sources: string[]) {
  const collections = vault.collections();
  const from = collections.filter(({ id }) => sources.includes(id));
  return collections.filter(
    (target) =>
      target.accepts &&
      from.some(({ id }) => id !== target.id) &&
      // Trustees do not make their own access permanent.
      from.every(
        ({ recoveredUntil, organization }) =>
          recoveredUntil === null ||
          (target.organization === organization && target.workspaceOf === null),
      ),
  );
}
