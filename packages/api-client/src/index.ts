import {
  Invitation,
  loadClientCore,
  openWithPasskey,
  Recovery,
  Registration,
  SignIn,
  type Vault,
} from '@cyphrnex/client-core';
import { CodedError } from './errors.ts';
import { passkeysSupported, getPasskey } from './passkeys.ts';
import { createSender, nextFrame, type Options } from './send.ts';
import { openPasskey } from './security.ts';
import type { Accounts, InvitationDetails, ProvenIdentity, SetupState } from './types.ts';
import { forgetConfirmation, lockedVault, openVault, type Session } from './vault.ts';

export * from './errors.ts';
export { passkeysSupported } from './passkeys.ts';
export { readOtpImage, scanOtpCodes, splitOtpCodes } from './qr.ts';
export type { Options } from './send.ts';
export * from './types.ts';

/** Exactly one of the two is set. */
interface LoginResult {
  session?: Session | null;
  secondFactor?: { attempt: string; totp: boolean; passkey?: unknown } | null;
}

function identity(answer: string): ProvenIdentity {
  const found = JSON.parse(answer) as ProvenIdentity;
  return { ...found, passkey: found.passkey && passkeysSupported() };
}

/** Whether something in this answer of the server opens a session. */
function sessionIn(answer: string): Session {
  const { session } = JSON.parse(answer) as LoginResult;
  if (!session) throw new CodedError('untrustedServer');
  return session;
}

export function connect(options: Options = {}): Accounts {
  const web = !options.client;

  /** The first look into a vault after signing in. */
  async function enter(
    { send, setAccount }: Pick<ReturnType<typeof createSender>, 'send' | 'setAccount'>,
    opened: Vault,
    session: Session,
  ) {
    setAccount(opened.account);
    const vault = openVault(opened, send, session, web);
    try {
      // Without a required second factor, the server hands out no records yet.
      if (!session.enrolmentRequired) await vault.reload();
    } catch (error) {
      await vault.lock().catch(() => undefined);
      throw error;
    }
    return vault;
  }

  return {
    async setup() {
      return JSON.parse(await createSender(options).send('GET', '/api/setup')) as SetupState;
    },

    async startCompany(provider) {
      const answer = await createSender(options).send(
        'POST',
        `/api/auth/company/${provider}/start`,
      );
      const { url } = JSON.parse(answer) as { url: string };
      // Never something like `javascript:`, whatever the server says.
      if (!/^https?:\/\//.test(url)) throw new CodedError('untrustedServer');
      return url;
    },

    async signInToDirectory(provider, credentials) {
      const { send } = createSender(options);
      await send('POST', `/api/auth/company/${provider}/directory`, JSON.stringify(credentials));
      return identity(await send('GET', '/api/auth/company'));
    },

    async provenIdentity() {
      return identity(await createSender(options).send('GET', '/api/auth/company'));
    },

    async openInvitation(link) {
      await loadClientCore();
      const invitation = Invitation.parse(link);
      try {
        const answer = await createSender(options).send(
          'POST',
          '/api/invitations/open',
          invitation.message,
        );
        const details = JSON.parse(answer) as InvitationDetails;
        return { ...details, registrationCode: invitation.registrationCode };
      } finally {
        invitation.free();
      }
    },

    async resume() {
      // Other clients have their token in memory only, so that nothing is left.
      if (options.client) return null;
      const { send, setAccount } = createSender(options);
      const owner = JSON.parse(await send('GET', '/api/auth/session')) as {
        account: string;
        email: string;
      } | null;
      if (!owner) return null;
      setAccount(owner.account);
      return lockedVault(send, owner.email, forgetConfirmation(send), web);
    },

    async signIn(email, password, connectionCode) {
      await loadClientCore();
      const { send, setToken, setAccount } = createSender(options);
      const signIn = SignIn.start(email, password);
      let released = false;
      function release() {
        if (!released) signIn.free();
        released = true;
      }

      async function open(answer: string) {
        const session = sessionIn(answer);
        if (options.client) setToken(session.token);
        const opened = signIn.open(JSON.stringify(session));
        release();
        return enter({ send, setAccount }, opened, session);
      }

      try {
        const challenge = await send('POST', '/api/auth/login/start', signIn.message);
        await nextFrame();
        const proof = JSON.parse(signIn.finish(challenge)) as object;
        const answer = await send(
          'POST',
          '/api/auth/login/finish',
          JSON.stringify(connectionCode ? { ...proof, connectionCode } : proof),
        );
        const { secondFactor } = JSON.parse(answer) as LoginResult;
        if (!secondFactor) return { vault: await open(answer) };

        const { attempt, totp, passkey } = secondFactor;
        const prove = async (proof: { code: string } | { passkey: unknown }) =>
          open(
            await send(
              'POST',
              '/api/auth/login/second-factor',
              JSON.stringify({ attempt, ...proof }),
            ),
          );
        return {
          secondFactor: {
            totp,
            hasPasskey: Boolean(passkey),
            // Passkeys belong to the address of the web vault, not to other clients.
            canUsePasskey: Boolean(passkey) && !options.client && passkeysSupported(),
            withCode: (code) => prove({ code }),
            withPasskey: async () => prove({ passkey: (await getPasskey(passkey)).credential }),
            cancel: release,
          },
        };
      } catch (error) {
        release();
        throw error;
      }
    },

    async signInWithPasskey() {
      await loadClientCore();
      const sender = createSender(options);
      return openPasskey(sender.send, '/api/auth/passkey', (secret, text) => {
        const session = sessionIn(text);
        return enter(sender, openWithPasskey(secret, JSON.stringify(session)), session);
      });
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
