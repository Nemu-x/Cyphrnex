import { drawQrCode, SignIn, type Vault } from '@cyphrnex/client-core';
import { createPasskey } from './passkeys.ts';
import { nextFrame, type Send } from './send.ts';
import type { AccountSecurity, QrDrawing, SecurityOverview } from './types.ts';

export function accountSecurity(vault: Vault, send: Send): AccountSecurity {
  const post = (path: string, body: unknown = null) =>
    send('POST', `/api/account/${path}`, JSON.stringify(body));
  const codesFrom = (text: string) => (JSON.parse(text) as { codes: string[] }).codes;

  return {
    async overview() {
      return JSON.parse(await send('GET', '/api/account/security')) as SecurityOverview;
    },
    async confirm(password) {
      const proof = SignIn.start(vault.email, password);
      try {
        const challenge = await send('POST', '/api/account/confirm/start', proof.message);
        await nextFrame();
        await send('POST', '/api/account/confirm/finish', proof.finish(challenge));
      } finally {
        proof.free();
      }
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
      const credential = await createPasskey(options);
      return codesFrom(await post('passkeys/finish', { attempt, name, credential }));
    },
    async removePasskey(id) {
      await send('DELETE', `/api/account/passkeys/${id}`);
    },
    async renewBackupCodes() {
      return codesFrom(await post('backup-codes'));
    },
  };
}
