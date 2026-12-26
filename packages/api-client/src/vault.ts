import {
  generatePassphrase,
  generatePassword,
  passwordStrength,
  type Vault,
} from '@cyphrnex/client-core';
import { administration } from './administration.ts';
import { accountSecurity } from './security.ts';
import type { Send } from './send.ts';
import type { Finding, OpenVault, Policies, RecordHistory, RecordSummary } from './types.ts';

/** The part of the session that is of interest outside the client core. */
export interface Session {
  administrator: boolean;
  policies: Policies;
  enrolmentRequired: boolean;
  token?: string;
}

export function openVault(vault: Vault, send: Send, session: Session): OpenVault {
  let rejected = 0;
  let locked = false;
  let enrolmentRequired = session.enrolmentRequired;

  async function store(prepared: string): Promise<string> {
    const { collection, record, body } = JSON.parse(prepared) as {
      collection: string;
      record: string;
      body: unknown;
    };
    const path = `/api/collections/${collection}/records/${record}`;
    await send('PUT', path, JSON.stringify(body));
    vault.commit(record, Date.now());
    return record;
  }

  return {
    email: vault.email,
    policies: session.policies,
    administration: session.administrator ? administration(send) : null,
    security: accountSecurity(vault, send),
    get enrolmentRequired() {
      return enrolmentRequired;
    },
    get rejected() {
      return rejected;
    },
    records: () => JSON.parse(vault.summaries()) as RecordSummary[],
    revealField: (record, index) => vault.revealField(record, index),
    revealNotes: (record) => vault.revealNotes(record),
    otpCode: (record, index, now) => ({
      code: vault.otpCode(record, index, now),
      remaining: vault.otpSecondsRemaining(record, index, now),
    }),
    async reload() {
      rejected = vault.load(await send('GET', '/api/vault'));
      enrolmentRequired = false;
    },
    save: (draft) => store(vault.prepare(JSON.stringify(draft))),
    async remove(record) {
      await send('DELETE', vault.deletionPath(record));
      vault.markDeleted(record, Date.now());
    },
    async restore(record) {
      await send('POST', `${vault.recordPath(record)}/trash`);
      vault.markRestored(record);
    },
    async erase(record) {
      await send('DELETE', `${vault.recordPath(record)}/trash`);
      vault.remove(record);
    },
    async history(record) {
      const history = await send('GET', `${vault.recordPath(record)}/history`);
      const view = JSON.parse(vault.openHistory(record, history)) as Pick<
        RecordHistory,
        'revisions' | 'rejected'
      >;
      return {
        ...view,
        revealField: (revision, index) => vault.revealOldField(revision, index),
        revealNotes: (revision) => vault.revealOldNotes(revision),
        async restore(revision) {
          await store(vault.prepareOld(revision));
        },
        close() {
          if (!locked) vault.closeHistory();
        },
      };
    },
    findings: () => JSON.parse(vault.checkHealth(Date.now())) as Finding[],
    generate: (rules) =>
      'words' in rules
        ? generatePassphrase(JSON.stringify(rules))
        : generatePassword(JSON.stringify(rules)),
    strength: (password) => passwordStrength(password),
    async lock() {
      if (locked) return;
      locked = true;
      vault.free();
      await send('POST', '/api/auth/logout');
    },
  };
}
