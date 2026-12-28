import { drawQrCode, SignIn, type Vault } from '@cyphrnex/client-core';
import { CodedError } from './errors.ts';
import { createPasskey, getPasskey, passkeysSupported } from './passkeys.ts';
import { nextFrame, type Send } from './send.ts';
import type { AccountSecurity, QrDrawing, SecurityOverview } from './types.ts';

/** Proves the master password within the session, then uses the proof on this device. */
export async function provePassword<T>(
  send: Send,
  email: string,
  password: string,
  finish: (proof: SignIn) => T | Promise<T>,
): Promise<T> {
  const proof = SignIn.start(email, password);
  try {
    const challenge = await send('POST', '/api/account/confirm/start', proof.message);
    await nextFrame();
    await send('POST', '/api/account/confirm/finish', proof.finish(challenge));
    return await finish(proof);
  } finally {
    proof.free();
  }
}

/**
 * Proves a passkey at `path`, and passes on the answer of the server. The secret is erased
 * afterwards, whatever happens.
 */
async function provePasskey<T>(
  send: Send,
  path: string,
  opens: boolean,
  accept: (secret: Uint8Array, text: string) => T,
): Promise<T> {
  const { attempt, options } = JSON.parse(await send('POST', `${path}/start`)) as {
    attempt: string;
    options: unknown;
  };
  const { credential, secret } = await getPasskey(options, opens);
  try {
    // Before the server ends the attempt and starts a session that nobody can use.
    if (opens && !secret) throw new CodedError('passkeyCannotOpen');
    const body = JSON.stringify({ attempt, passkey: credential });
    return accept(secret ?? new Uint8Array(), await send('POST', `${path}/finish`, body));
  } finally {
    secret?.fill(0);
  }
}

/** Uses a passkey to open a vault. `open` gets the secret, which is erased afterwards. */
export function openPasskey<T>(
  send: Send,
  path: string,
  open: (secret: Uint8Array, text: string) => T,
): Promise<T> {
  return provePasskey(send, path, true, open);
}

/** Whether the account of this session has a passkey that opens the vault here. */
export async function hasPasskey(send: Send, web: boolean): Promise<boolean> {
  // Passkeys belong to the address of the web vault, not to other clients.
  if (!web || !passkeysSupported()) return false;
  const owner = JSON.parse(await send('GET', '/api/auth/session')) as { passkey: boolean } | null;
  return owner?.passkey === true;
}

export function accountSecurity(vault: Vault, send: Send, web: boolean): AccountSecurity {
  const post = (path: string, body: unknown = null) =>
    send('POST', `/api/account/${path}`, JSON.stringify(body));
  const codesFrom = (text: string) => (JSON.parse(text) as { codes: string[] }).codes;

  return {
    async overview() {
      return JSON.parse(await send('GET', '/api/account/security')) as SecurityOverview;
    },
    async confirm(password) {
      await provePassword(send, vault.email, password, () => undefined);
    },
    canConfirmWithPasskey: () => hasPasskey(send, web),
    async confirmWithPasskey() {
      await provePasskey(send, '/api/account/unlock', false, () => undefined);
    },
    async changePassword(password) {
      const change = vault.changePassword(password);
      try {
        const challenge = await send('POST', '/api/account/password/start', change.message);
        await nextFrame();
        await send('POST', '/api/account/password/finish', change.finish(vault, challenge));
      } finally {
        change.free();
      }
    },
    async changePasswordAndKeys(password) {
      const change = vault.changePassword(password);
      try {
        const [challenge, material] = await Promise.all([
          send('POST', '/api/account/password/start', change.message),
          send('GET', '/api/account/keys'),
        ]);
        await nextFrame();
        const message = change.finishWithNewKeys(vault, challenge, material);
        const code = change.recoveryCode;
        if (code === undefined) throw new CodedError('internal');
        return {
          code,
          async confirm() {
            await send('POST', '/api/account/password/finish', message);
          },
        };
      } finally {
        change.free();
      }
    },
    renewRecoveryCode() {
      const renewed = vault.renewRecoveryCode();
      const { code, message } = renewed;
      renewed.free();
      return {
        code,
        async confirm() {
          await send('PUT', '/api/account/recovery', message);
        },
      };
    },
    async endSession(id) {
      await send('DELETE', `/api/account/sessions/${id}`);
    },
    async endOtherSessions() {
      await send('DELETE', '/api/account/sessions');
    },
    async startTotp() {
      const { attempt, secret, uri } = JSON.parse(await post('totp/start')) as {
        attempt: string;
        secret: string;
        uri: string;
      };
      return {
        secret,
        qr: JSON.parse(drawQrCode(uri)) as QrDrawing,
        confirm: async (code) => codesFrom(await post('totp/finish', { attempt, code })),
      };
    },
    async removeTotp() {
      await send('DELETE', '/api/account/totp');
    },
    async addPasskey(name) {
      const { attempt, options } = JSON.parse(await post('passkeys/start')) as {
        attempt: string;
        options: unknown;
      };
      const { credential, secret } = await createPasskey(options);
      let unlock: unknown = null;
      try {
        if (secret) unlock = JSON.parse(vault.wrapForPasskey(secret));
      } finally {
        secret?.fill(0);
      }
      return codesFrom(await post('passkeys/finish', { attempt, name, credential, unlock }));
    },
    async removePasskey(id) {
      await send('DELETE', `/api/account/passkeys/${id}`);
    },
    async createConnectionCode() {
      return (JSON.parse(await post('connection-code')) as { code: string }).code;
    },
    async renewBackupCodes() {
      return codesFrom(await post('backup-codes'));
    },
  };
}
