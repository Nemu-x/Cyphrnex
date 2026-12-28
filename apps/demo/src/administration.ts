import {
  CodedError,
  type AccountEntry,
  type Administration,
  type InvitationEntry,
  type Policies,
} from '@cyphrnex/api-client';
import { fakeBackupCodes } from '@cyphrnex/api-client/fake';
import type { Log } from './log.ts';

export const refuse = () => Promise.reject(new CodedError('notInDemo'));

/** People and rules in memory. Whatever would ask for a real secret is refused. */
export function createAdministration(
  accounts: AccountEntry[],
  policies: Policies,
  log: Log,
): Administration {
  const day = 86_400;
  const now = Math.floor(Date.now() / 1000);
  const invitations: InvitationEntry[] = [];

  function change(id: string, update: (account: AccountEntry) => void, kind: string) {
    const account = accounts.find((known) => known.id === id);
    if (!account) return Promise.reject(new CodedError('notFound'));
    const before = { ...account };
    update(account);
    if (!accounts.some(({ administrator, disabled }) => administrator && !disabled)) {
      Object.assign(account, before);
      return Promise.reject(new CodedError('lastAdministrator'));
    }
    log.add({ kind, subject: account.email });
    return Promise.resolve();
  }

  return {
    people: () => Promise.resolve(structuredClone({ accounts, invitations })),
    invite(email, administrator) {
      if (accounts.some((known) => known.email === email)) {
        return Promise.reject(new CodedError('emailTaken'));
      }
      invitations.push({ id: crypto.randomUUID(), email, administrator, expired: false });
      log.add({ kind: 'invited', subject: email });
      return Promise.resolve({ code: fakeBackupCodes[0] ?? '', emailed: false });
    },
    withdraw(id) {
      const index = invitations.findIndex((known) => known.id === id);
      const [gone] = index < 0 ? [] : invitations.splice(index, 1);
      if (gone) log.add({ kind: 'invitationWithdrawn', subject: gone.email });
      return Promise.resolve();
    },
    change: (id, state) => change(id, (account) => Object.assign(account, state), 'accountChanged'),
    deleteAccount: refuse,
    resetSecondFactor: (id) =>
      change(id, (account) => (account.secondFactor = false), 'factorsReset'),
    unlinkCompany: (id) => change(id, (account) => (account.linked = false), 'identityUnlinked'),
    policies: () => Promise.resolve({ ...policies }),
    setPolicies(next) {
      Object.assign(policies, next);
      log.add({ kind: 'policiesChanged' });
      return Promise.resolve();
    },
    personalVaults: () => Promise.resolve({ accounts: accounts.length }),
    system: () =>
      Promise.resolve({
        version: 'demo',
        certificate: {
          automatic: true,
          failed: false,
          expiresAt: now + 61 * day,
          issuer: 'Example Authority',
          names: ['vault.example.com'],
          fingerprint: '00'.repeat(32),
          temporary: false,
          replaceable: false,
          requested: false,
        },
      }),
    checkCertificate: refuse,
    replaceCertificate: refuse,
    requestCertificate: refuse,
    mail: () => Promise.resolve({ settings: null, failed: false }),
    saveMail: refuse,
    removeMail: refuse,
    backups: () =>
      Promise.resolve({ enabled: true, latestAt: now - 5 * 3600, count: 14, failed: false }),
    providers: () =>
      Promise.resolve([
        {
          id: 'entra',
          name: 'Example Ltd (Entra ID)',
          issuer: 'https://login.example.com/v2.0',
          clientId: 'example-client',
          directory: null,
          domains: ['example.com'],
          trustsEmail: false,
          registers: true,
          enabled: true,
        },
      ]),
    saveProvider: refuse,
    removeProvider: refuse,
    events: log.load,
  };
}
