import { CodedError } from './errors.ts';

/** `options` come from the server as `{ publicKey }`. */
interface Wrapped<T> {
  publicKey: T;
}

/** What the server gets, and what it must never get: the secret stays in this browser. */
export interface Answer {
  credential: unknown;
  /** Only this passkey can compute it. Missing if the browser or the device cannot. */
  secret: Uint8Array | null;
}

/** The same for everybody: the result differs for each passkey. */
const input = new TextEncoder().encode('cyphrnex/v1/unlock');
const extensions = { prf: { eval: { first: input } } };

export function passkeysSupported(): boolean {
  return (
    typeof PublicKeyCredential === 'function' &&
    'parseCreationOptionsFromJSON' in PublicKeyCredential
  );
}

function answer(credential: Credential | null): Answer {
  if (!(credential instanceof PublicKeyCredential)) return failed();
  const { first } = credential.getClientExtensionResults().prf?.results ?? {};
  const secret = first instanceof ArrayBuffer ? new Uint8Array(first) : null;
  return {
    // The results contain the secret. The server needs none of them.
    credential: { ...credential.toJSON(), clientExtensionResults: {} },
    secret: secret?.length === 32 ? secret : null,
  };
}

/** Browsers explain a refusal themselves, and do not tell pages the reason. */
function failed(): never {
  throw new CodedError('passkeyFailed');
}

/** Creates a passkey, which opens the vault too if browser and device can do that. */
export async function createPasskey(options: unknown): Promise<Answer> {
  const { publicKey } = options as Wrapped<PublicKeyCredentialCreationOptionsJSON>;
  const parsed = PublicKeyCredential.parseCreationOptionsFromJSON(publicKey);
  const created = await navigator.credentials
    .create({ publicKey: { ...parsed, extensions: { ...parsed.extensions, ...extensions } } })
    .catch(failed);
  const { credential, secret } = answer(created);
  if (secret || !(created instanceof PublicKeyCredential)) return { credential, secret };
  if (!created.getClientExtensionResults().prf?.enabled) return { credential, secret };
  // Some devices compute it only when the passkey is used. This answer never leaves the browser.
  const used = await navigator.credentials
    .get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        ...(parsed.rp.id === undefined ? {} : { rpId: parsed.rp.id }),
        allowCredentials: [{ type: 'public-key', id: created.rawId }],
        userVerification: 'required',
        extensions,
      },
    })
    .catch(() => null);
  // Without it, the passkey is still a second factor.
  return { credential, secret: used && answer(used).secret };
}

/** Uses a passkey, and computes the secret that opens the vault if `opens`. */
export async function getPasskey(options: unknown, opens = false): Promise<Answer> {
  const { publicKey } = options as Wrapped<PublicKeyCredentialRequestOptionsJSON>;
  const parsed = PublicKeyCredential.parseRequestOptionsFromJSON(publicKey);
  if (opens) parsed.extensions = { ...parsed.extensions, ...extensions };
  return answer(await navigator.credentials.get({ publicKey: parsed }).catch(failed));
}
