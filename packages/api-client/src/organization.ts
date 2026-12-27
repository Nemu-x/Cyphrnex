import type { Vault } from '@cyphrnex/client-core';
import type { Request, Send } from './send.ts';
import type { AccessChange, LoadEvents, Organization, OrganizationDetails } from './types.ts';

export function eventLog(send: Send, path: string): LoadEvents {
  return async (filter) => {
    const query = new URLSearchParams();
    for (const [name, value] of Object.entries(filter) as [string, string | number | undefined][]) {
      if (value !== undefined) query.set(name, String(value));
    }
    return JSON.parse(await send('GET', `${path}?${query.toString()}`)) as Awaited<
      ReturnType<LoadEvents>
    >;
  };
}

export function organization(
  vault: Vault,
  send: Send,
  reload: () => Promise<void>,
  id: string,
): Organization {
  const base = `/api/organizations/${id}`;
  const recovery = `${base}/recovery`;

  async function change(method: string, path: string, body?: string) {
    const answer = await send(method, path, body);
    await reload();
    return answer;
  }
  async function changeAccess(method: string, path: string, body: unknown) {
    const result = JSON.parse(await send(method, path, JSON.stringify(body))) as AccessChange;
    // New readers need the key, and it is replaced after someone lost access.
    if (result.applied) await reload();
    return result;
  }

  return {
    async details() {
      return JSON.parse(await send('GET', base)) as OrganizationDetails;
    },
    events: eventLog(send, `${base}/events`),
    async rename(name) {
      await change('PUT', base, JSON.stringify({ name }));
    },
    async setExportRule(rule) {
      await change('PUT', `${base}/export-rule`, JSON.stringify({ rule }));
    },
    async remove() {
      await change('DELETE', base);
    },
    async invite(email, role) {
      const { message, link } = JSON.parse(vault.invite(id, email, role)) as {
        message: unknown;
        link: string;
      };
      await send('POST', `${base}/invitations`, JSON.stringify(message));
      return link;
    },
    async withdraw(invitation) {
      await send('DELETE', `${base}/invitations/${invitation}`);
    },
    changeMember: (account, state, seen) =>
      changeAccess('PUT', `${base}/members/${account}`, { ...state, confirmed: seen }),
    async handOver(account) {
      const { method, path, body } = JSON.parse(vault.handOver(id, account)) as Request;
      await change(method, path, JSON.stringify(body));
    },
    async removeMember(account) {
      await change('DELETE', `${base}/members/${account}`);
    },
    saveGroup: ({ id: group, name, members }, seen) =>
      changeAccess('PUT', `${base}/groups/${group ?? crypto.randomUUID()}`, {
        name,
        members,
        confirmed: seen,
      }),
    async removeGroup(group) {
      await change('DELETE', `${base}/groups/${group}`);
    },
    async createCollection({ name, parent, inherits }) {
      const message = vault.createCollection(id, parent ?? undefined, inherits, name);
      await change('POST', `${base}/collections`, message);
    },
    async renameCollection(collection, name) {
      const message = vault.renameCollection(collection, name);
      await change('PUT', `/api/collections/${collection}/name`, message);
    },
    changeAccess: (collection, access, seen) =>
      changeAccess('PUT', `/api/collections/${collection}/access`, { ...access, confirmed: seen }),
    async removeCollection(collection, withRecords) {
      await change(
        'DELETE',
        `${base}/collections/${collection}?withRecords=${String(withRecords)}`,
      );
    },
    async setUpRecovery(officers) {
      await change('PUT', recovery, vault.setUpRecovery(id, JSON.stringify(officers)));
    },
    async turnOffRecovery() {
      await change('DELETE', recovery);
    },
    async agreeToRecovery(version) {
      await change('PUT', `${recovery}/enrolment`, vault.enrolRecovery(id, version));
    },
    async withdrawFromRecovery() {
      await change('DELETE', `${recovery}/enrolment`);
    },
    async askForRecovery(account) {
      await change('POST', `${recovery}/requests`, JSON.stringify({ account }));
    },
    async approveRecovery(request) {
      await change('POST', `${recovery}/requests/${request}/approve`, 'null');
    },
    async createRecoveryCode({ id: request, account }) {
      const path = `${recovery}/requests/${request}`;
      const keys = await send('POST', `${path}/keys`, 'null');
      const made = vault.recoveryCodeFor(id, account, keys);
      const { code, message } = made;
      made.free();
      await send('PUT', path, message);
      // The code exists only here, so nothing that happens now may lose it.
      await reload().catch(() => undefined);
      return code;
    },
    async cancelRecovery(request) {
      await change('DELETE', `${recovery}/requests/${request}`);
    },
  };
}
