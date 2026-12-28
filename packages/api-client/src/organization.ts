import type { Vault } from '@cyphrnex/client-core';
import { CodedError, errorCode } from './errors.ts';
import type { Request, Send } from './send.ts';
import type {
  AccessChange,
  DirectoryGroup,
  ExposureReport,
  GroupLinks,
  LoadEvents,
  Offboarding,
  Organization,
  OrganizationDetails,
  PersonalVaultUse,
  RecoveryOverview,
} from './types.ts';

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
    async setRules({ exportRule, workspaces, personalVaults }) {
      const rules = { exportRule, workspaces, personalVaults };
      await change('PUT', `${base}/rules`, JSON.stringify(rules));
    },
    async personalVaults() {
      return JSON.parse(await send('GET', `${base}/personal-vaults`)) as PersonalVaultUse;
    },
    async setDuties(account, duties) {
      await change('PUT', `${base}/members/${account}/duties`, JSON.stringify(duties));
    },
    async offboarding(account) {
      const path = `${base}/members/${account}/offboarding`;
      return JSON.parse(await send('GET', path)) as Offboarding;
    },
    async exposure() {
      return JSON.parse(await send('GET', `${base}/exposure`)) as ExposureReport;
    },
    async remove() {
      await change('DELETE', base);
    },
    async invite(email, role, groups) {
      const { message, link } = JSON.parse(vault.invite(id, email, role)) as {
        message: object;
        link: string;
      };
      await send('POST', `${base}/invitations`, JSON.stringify({ ...message, groups }));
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
    async removeMember(account, losingWorkspace = false) {
      const options = losingWorkspace ? '?losingWorkspace=true' : '';
      await change('DELETE', `${base}/members/${account}${options}`);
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
    async groupLinks() {
      return JSON.parse(await send('GET', `${base}/group-links`)) as GroupLinks;
    },
    async linkGroup(group, link) {
      await change('PUT', `${base}/groups/${group}/link`, JSON.stringify(link));
    },
    async unlinkGroup(group) {
      await change('DELETE', `${base}/groups/${group}/link`);
    },
    async searchGroups(provider, text) {
      const body = JSON.stringify({ provider, text });
      return JSON.parse(await send('POST', `${base}/directory-groups`, body)) as DirectoryGroup[];
    },
    async createCollection({ name, parent, inherits }) {
      const message = vault.createCollection(id, parent ?? undefined, inherits, name);
      await change('POST', `${base}/collections`, message);
      return (JSON.parse(message) as { id: string }).id;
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
    async setUpRecovery(trustees, approvals) {
      const message = vault.setUpRecovery(id, JSON.stringify(trustees), approvals);
      await change('PUT', recovery, message);
    },
    async turnOffRecovery() {
      await change('DELETE', recovery);
    },
    async passOnRecovery() {
      const messages = JSON.parse(vault.passOnRecovery(id)) as unknown[];
      for (const message of messages) {
        await send('POST', `${recovery}/pass-on`, JSON.stringify(message));
      }
      await reload();
    },
    async recoveryOverview() {
      return JSON.parse(await send('GET', `${recovery}/overview`)) as RecoveryOverview;
    },
    async requestAccess(request) {
      await change('POST', `${recovery}/requests`, JSON.stringify(request));
    },
    async approveAccess(request) {
      await change('POST', `${recovery}/requests/${request}/approve`, 'null');
    },
    async openAccess(request) {
      const path = `${recovery}/requests/${request}`;
      const keys = await send('POST', `${path}/open`, 'null');
      let own: Request;
      try {
        own = JSON.parse(vault.openRecovered(keys)) as Request;
      } catch (error) {
        // Whoever has the key can then seal it again.
        if (errorCode(error) === 'untrustedServer') {
          await send('POST', `${path}/unusable`, 'null').catch(() => undefined);
        }
        throw error;
      }
      await change(own.method, own.path, JSON.stringify(own.body));
    },
    async handOverWorkspace(request, account) {
      const body = JSON.stringify({ account });
      // Loading again gives the successor the key. Then the own access is no longer needed.
      await change('POST', `${recovery}/requests/${request}/hand-over`, body);
      const { requests } = JSON.parse(vault.upkeep()) as { requests: Request[] };
      if (requests.some(({ path }) => path.endsWith('/keys'))) {
        throw new CodedError('keyNotHandedOver');
      }
      await change('DELETE', `${recovery}/requests/${request}`);
    },
    async finishAccess(request) {
      await change('DELETE', `${recovery}/requests/${request}`);
    },
    async eraseOldAgreement() {
      await change('DELETE', `${recovery}/enrolment`);
    },
  };
}
