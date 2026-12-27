import { eventLog } from './organization.ts';
import type { Send } from './send.ts';
import type {
  Administration,
  BackupState,
  CertificateFacts,
  IdentityProvider,
  PersonalVaultUse,
  Policies,
  SystemState,
} from './types.ts';

export function administration(send: Send): Administration {
  return {
    events: eventLog(send, '/api/admin/events'),
    async people() {
      return JSON.parse(await send('GET', '/api/admin/people')) as Awaited<
        ReturnType<Administration['people']>
      >;
    },
    async invite(email, administrator) {
      const body = JSON.stringify({ email, administrator });
      return JSON.parse(await send('POST', '/api/admin/invitations', body)) as Awaited<
        ReturnType<Administration['invite']>
      >;
    },
    async withdraw(invitation) {
      await send('DELETE', `/api/admin/invitations/${invitation}`);
    },
    async change(account, state) {
      await send('PUT', `/api/admin/accounts/${account}`, JSON.stringify(state));
    },
    async deleteAccount(account) {
      await send('DELETE', `/api/admin/accounts/${account}`);
    },
    async resetSecondFactor(account) {
      await send('DELETE', `/api/admin/accounts/${account}/second-factor`);
    },
    async policies() {
      return JSON.parse(await send('GET', '/api/admin/policies')) as Policies;
    },
    async system() {
      return JSON.parse(await send('GET', '/api/admin/system')) as SystemState;
    },
    async checkCertificate(certificate) {
      const body = JSON.stringify(certificate);
      return JSON.parse(
        await send('POST', '/api/admin/certificate/check', body),
      ) as CertificateFacts;
    },
    async replaceCertificate(certificate) {
      const body = JSON.stringify(certificate);
      return JSON.parse(await send('PUT', '/api/admin/certificate', body)) as CertificateFacts;
    },
    async requestCertificate() {
      const answer = JSON.parse(await send('POST', '/api/admin/certificate/request')) as {
        request: string;
      };
      return answer.request;
    },
    async mail() {
      return JSON.parse(await send('GET', '/api/admin/mail')) as Awaited<
        ReturnType<Administration['mail']>
      >;
    },
    async saveMail(settings, password) {
      await send('PUT', '/api/admin/mail', JSON.stringify({ settings, password }));
    },
    async removeMail() {
      await send('DELETE', '/api/admin/mail');
    },
    async backups() {
      return JSON.parse(await send('GET', '/api/admin/backups')) as BackupState;
    },
    async providers() {
      return JSON.parse(await send('GET', '/api/admin/identity-providers')) as IdentityProvider[];
    },
    async saveProvider({ id, ...provider }) {
      await send('PUT', `/api/admin/identity-providers/${id}`, JSON.stringify(provider));
    },
    async removeProvider(id) {
      await send('DELETE', `/api/admin/identity-providers/${id}`);
    },
    async unlinkCompany(account) {
      await send('DELETE', `/api/admin/accounts/${account}/identities`);
    },
    async personalVaults() {
      return JSON.parse(await send('GET', '/api/admin/personal-vaults')) as PersonalVaultUse;
    },
    async setPolicies(policies) {
      await send('PUT', '/api/admin/policies', JSON.stringify(policies));
    },
  };
}
