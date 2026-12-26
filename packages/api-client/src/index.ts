import { loadClientCore, Recovery, Registration, SignIn, type Vault } from '@cyphrnex/client-core';
import { CodedError, errorCode } from './errors.ts';
import type { Accounts, Administration, OpenVault, RecordDraft, RecordSummary } from './types.ts';

export * from './errors.ts';
export { readOtpImage } from './qr.ts';
export * from './types.ts';

interface Options {
  /** Origin of the server. Empty for the web vault, which the server itself delivers. */
  server?: string;
  /** Use a bearer token kept in memory. For clients that cannot use cookies. */
  useToken?: boolean;
}

type Send = (method: string, path: string, body?: string) => Promise<string>;

function createSender({ server = '', useToken = false }: Options) {
  let token: string | undefined;
  const send: Send = async (method, path, body) => {
    const headers: Record<string, string> = {};
    if (body !== undefined) headers['content-type'] = 'application/json';
    if (useToken) headers['x-cyphrnex-client'] = 'extension';
    if (token) headers['authorization'] = `Bearer ${token}`;
    let response: Response;
    let text: string;
    try {
      response = await fetch(server + path, {
        method,
        headers,
        body: body ?? null,
        cache: 'no-store',
        credentials: useToken ? 'omit' : 'same-origin',
        redirect: 'error',
        referrerPolicy: 'no-referrer',
      });
      text = await response.text();
    } catch {
      throw new CodedError('network');
    }
    if (!response.ok) throw new CodedError(serverError(response.status, text));
    return text;
  };
  return {
    send,
    setToken: (value: string | undefined) => {
      token = value;
    },
  };
}

function serverError(status: number, text: string) {
  try {
    const body = JSON.parse(text) as { error?: unknown };
    if (typeof body.error === 'string') return errorCode(new Error(body.error));
  } catch {
    // Nginx answers with HTML.
  }
  if (status === 429) return 'tooManyAttempts';
  return status >= 502 && status <= 504 ? 'network' : 'internal';
}

/** Lets the browser show a busy state before a computation blocks the page. */
async function nextFrame() {
  await new Promise((resolve) => setTimeout(resolve, 30));
}

export function connect(options: Options = {}): Accounts {
  return {
    async setupNeeded() {
      const state = await createSender(options).send('GET', '/api/setup');
      return (JSON.parse(state) as { needed: boolean }).needed;
    },

    async signIn(email, password) {
      await loadClientCore();
      const { send, setToken } = createSender(options);
      const signIn = SignIn.start(email, password);
      try {
        const challenge = await send('POST', '/api/auth/login/start', signIn.message);
        await nextFrame();
        const session = await send('POST', '/api/auth/login/finish', signIn.finish(challenge));
        const { administrator, token } = JSON.parse(session) as {
          administrator: boolean;
          token?: string;
        };
        if (options.useToken) setToken(token);
        const vault = openVault(signIn.open(session), send, administrator);
        await vault.reload();
        return vault;
      } finally {
        signIn.free();
      }
    },

    async register({ email, registrationCode, password, vaultName }) {
      await loadClientCore();
      const { send } = createSender(options);
      const registration = Registration.start(email, registrationCode, password);
      try {
        const challenge = await send('POST', '/api/auth/register/start', registration.message);
        await nextFrame();
        const message = registration.finish(challenge, vaultName);
        return pendingCode(registration.recoveryCode, () =>
          send('POST', '/api/auth/register/finish', message),
        );
      } finally {
        registration.free();
      }
    },

    async recover({ email, code, password }) {
      await loadClientCore();
      const { send } = createSender(options);
      const recovery = Recovery.start(email, code, password);
      try {
        const account = await send('POST', '/api/auth/recover/lookup', recovery.message);
        const challenge = await send('POST', '/api/auth/recover/start', recovery.prove(account));
        await nextFrame();
        const message = recovery.finish(challenge);
        return pendingCode(recovery.recoveryCode, () =>
          send('POST', '/api/auth/recover/finish', message),
        );
      } finally {
        recovery.free();
      }
    },
  };
}

function pendingCode(code: string | undefined, store: () => Promise<string>) {
  if (code === undefined) throw new CodedError('internal');
  return {
    code,
    async confirm() {
      await store();
    },
  };
}

function administration(send: Send): Administration {
  return {
    async people() {
      return JSON.parse(await send('GET', '/api/admin/people')) as Awaited<
        ReturnType<Administration['people']>
      >;
    },
    async invite(email, administrator) {
      const body = JSON.stringify({ email, administrator });
      return (JSON.parse(await send('POST', '/api/admin/invitations', body)) as { code: string })
        .code;
    },
    async withdraw(invitation) {
      await send('DELETE', `/api/admin/invitations/${invitation}`);
    },
    async change(account, state) {
      await send('PUT', `/api/admin/accounts/${account}`, JSON.stringify(state));
    },
  };
}

function openVault(vault: Vault, send: Send, administrator: boolean): OpenVault {
  let rejected = 0;
  let locked = false;
  return {
    email: vault.email,
    administration: administrator ? administration(send) : null,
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
    },
    async save(draft: RecordDraft) {
      const { collection, record, body } = JSON.parse(vault.prepare(JSON.stringify(draft))) as {
        collection: string;
        record: string;
        body: unknown;
      };
      const path = `/api/collections/${collection}/records/${record}`;
      await send('PUT', path, JSON.stringify(body));
      vault.commit(record);
      return record;
    },
    async remove(record) {
      await send('DELETE', vault.deletionPath(record));
      vault.remove(record);
    },
    async lock() {
      if (locked) return;
      locked = true;
      vault.free();
      await send('POST', '/api/auth/logout');
    },
  };
}
