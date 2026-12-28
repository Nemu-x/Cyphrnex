import {
  generatePassphrase,
  generatePassword,
  Invitation,
  loadClientCore,
  openWithPasskey,
  passwordStrength,
  type Vault,
} from '@cyphrnex/client-core';
import { administration } from './administration.ts';
import { createBulk } from './bulk.ts';
import { errorCode, type ErrorCode } from './errors.ts';
import { createFiles } from './files.ts';
import { organization } from './organization.ts';
import { accountSecurity, hasPasskey, openPasskey, provePassword } from './security.ts';
import type { Request, Send } from './send.ts';
import { createTransfer } from './transfer.ts';
import type {
  CollectionSummary,
  Finding,
  InvitationDetails,
  LockedVault,
  OpenVault,
  OrganizationSummary,
  Policies,
  RecordHistory,
  RecordSummary,
} from './types.ts';

/** The part of the session that is of interest outside the client core. */
export interface Session {
  administrator: boolean;
  policies: Policies;
  enrolmentRequired: boolean;
  token?: string;
}

/** Confirming a member makes the next round possible, which hands over the keys. */
const UPKEEP_ROUNDS = 4;

/**
 * A vault without its keys, whose session still exists. `released` ends once the server has
 * forgotten the last confirmation.
 */
export function lockedVault(
  send: Send,
  email: string,
  released: Promise<unknown>,
  web: boolean,
): LockedVault {
  async function loaded(next: OpenVault) {
    try {
      if (!next.enrolmentRequired) await next.reload();
    } catch (error) {
      next.suspend();
      throw error;
    }
    return next;
  }
  return {
    email,
    async unlock(password) {
      await loadClientCore();
      // Otherwise it could take back the new confirmation.
      await released;
      return provePassword(send, email, password, async (proof) => {
        // Asked for again: the master password may have been changed since the last time.
        const session = JSON.parse(await send('GET', '/api/account/session')) as Session;
        return openVault(proof.open(JSON.stringify(session)), send, session, web);
      }).then(loaded);
    },
    canUsePasskey: () => hasPasskey(send, web),
    async unlockWithPasskey() {
      await loadClientCore();
      await released;
      return openPasskey(send, '/api/account/unlock', (secret, text) =>
        openVault(openWithPasskey(secret, text), send, JSON.parse(text) as Session, web),
      ).then(loaded);
    },
    async signOut() {
      await send('POST', '/api/auth/logout');
    },
  };
}

/** Asks the server to forget that the master password was proven a moment ago. */
export function forgetConfirmation(send: Send) {
  // Without a connection, the confirmation ends by itself after ten minutes.
  return send('DELETE', '/api/account/confirm').catch(() => undefined);
}

/** `web` is false for clients that are not at the address of the web vault. */
export function openVault(vault: Vault, send: Send, session: Session, web: boolean): OpenVault {
  let rejected = 0;
  let suspicious: string[] = [];
  let upkeepError: ErrorCode | null = null;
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

  const load = async () => {
    rejected = vault.load(await send('GET', '/api/vault'));
  };

  /** Does for others what only a client with the keys can do. */
  async function upkeep() {
    for (let round = 0; round < UPKEEP_ROUNDS; round++) {
      const todo = JSON.parse(vault.upkeep()) as { requests: Request[]; suspicious: string[] };
      suspicious = todo.suspicious;
      let done = 0;
      for (const { method, path, body } of todo.requests) {
        try {
          await send(method, path, JSON.stringify(body));
          done++;
        } catch (error) {
          const code = errorCode(error);
          // Otherwise someone else was faster, or the rights changed.
          if (!['conflict', 'notFound'].includes(code)) upkeepError = code;
        }
        if (locked) return;
      }
      if (done === 0) return;
      await load();
    }
  }

  async function reload() {
    await load();
    enrolmentRequired = false;
    upkeepError = null;
    await upkeep();
  }

  const files = createFiles(vault, send, session.policies);
  const { lock: closeTransfer, ...transfer } = createTransfer(vault, send, reload);

  function erase() {
    if (locked) return;
    locked = true;
    closeTransfer();
    vault.free();
  }

  return {
    ...transfer,
    ...createBulk(vault, send, reload, files),
    account: vault.account,
    email: vault.email,
    policies: session.policies,
    administration: session.administrator ? administration(send) : null,
    security: accountSecurity(vault, send, web),
    get enrolmentRequired() {
      return enrolmentRequired;
    },
    get rejected() {
      return rejected;
    },
    get suspicious() {
      return suspicious;
    },
    get upkeepError() {
      return upkeepError;
    },
    get joining() {
      return JSON.parse(vault.joining()) as string[];
    },
    collections: () => JSON.parse(vault.collections()) as CollectionSummary[],
    organizations: () => JSON.parse(vault.organizations()) as OrganizationSummary[],
    organization: (id) => organization(vault, send, reload, id),
    async createOrganization(name) {
      await send('POST', '/api/organizations', vault.createOrganization(name));
      await reload();
    },
    async openInvitation(link) {
      const invitation = Invitation.parse(link);
      try {
        const answer = await send('POST', '/api/invitations/open', invitation.message);
        return JSON.parse(answer) as InvitationDetails;
      } finally {
        invitation.free();
      }
    },
    async join(link) {
      const invitation = Invitation.parse(link);
      try {
        const details = await send('POST', '/api/invitations/open', invitation.message);
        const { method, path, body } = JSON.parse(invitation.accept(vault, details)) as Request;
        await send(method, path, JSON.stringify(body));
      } finally {
        invitation.free();
      }
      await reload();
    },
    async move(record, collection) {
      await files.withCopies([record], collection, async () => {
        const message = vault.prepareMove(record, collection);
        await send('POST', `${vault.recordPath(record)}/move`, message);
      });
      await reload();
    },
    records: () => JSON.parse(vault.summaries()) as RecordSummary[],
    revealField: (record, index) => vault.revealField(record, index),
    revealNotes: (record) => vault.revealNotes(record),
    otpCode: (record, index, now) => ({
      code: vault.otpCode(record, index, now),
      remaining: vault.otpSecondsRemaining(record, index, now),
    }),
    reload,
    save: ({ keepFiles, ...draft }, newFiles = []) =>
      files.withNew(draft, newFiles, (added) => {
        const stored =
          keepFiles ??
          (JSON.parse(vault.summaries()) as RecordSummary[])
            .find(({ id }) => id === draft.id)
            ?.attachments.map(({ id }) => id) ??
          [];
        const attachments = [...stored.map((keep) => ({ keep })), ...added.map((add) => ({ add }))];
        return store(vault.prepare(JSON.stringify({ ...draft, attachments })));
      }),
    openFile: (record, file) => files.open(record, file),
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
        openFile: (revision, file) => files.open(record, file, revision),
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
    suspend() {
      const { email } = vault;
      erase();
      // Whoever finds the token of a locked client must not change how the account is opened.
      const released = forgetConfirmation(send);
      return lockedVault(send, email, released, web);
    },
    async lock() {
      if (locked) return;
      erase();
      await send('POST', '/api/auth/logout');
    },
  };
}
