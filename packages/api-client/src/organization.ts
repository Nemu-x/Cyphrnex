import { newIdentifier, type Vault } from '@cyphrnex/client-core';
import type { Send } from './send.ts';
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
    async changeMember(account, state) {
      await change('PUT', `${base}/members/${account}`, JSON.stringify(state));
    },
    async removeMember(account) {
      await change('DELETE', `${base}/members/${account}`);
    },
    saveGroup: ({ id: group, name, members }, confirmed) =>
      changeAccess('PUT', `${base}/groups/${group ?? newIdentifier()}`, {
        name,
        members,
        confirmed,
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
    changeAccess: (collection, access, confirmed) =>
      changeAccess('PUT', `/api/collections/${collection}/access`, { ...access, confirmed }),
    async removeCollection(collection, withRecords) {
      await change(
        'DELETE',
        `${base}/collections/${collection}?withRecords=${String(withRecords)}`,
      );
    },
  };
}
