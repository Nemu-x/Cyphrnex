import { CodedError } from './errors.ts';

/** `options` come from the server as `{ publicKey }`. */
interface Wrapped<T> {
  publicKey: T;
}

export function passkeysSupported(): boolean {
  return (
    typeof PublicKeyCredential === 'function' &&
    'parseCreationOptionsFromJSON' in PublicKeyCredential
  );
}

function toJson(credential: Credential | null): unknown {
  if (credential instanceof PublicKeyCredential) return credential.toJSON();
  throw new CodedError('passkeyFailed');
}

/** Browsers explain a refusal themselves, and do not tell pages the reason. */
function failed(): never {
  throw new CodedError('passkeyFailed');
}

export async function createPasskey(options: unknown): Promise<unknown> {
  const { publicKey } = options as Wrapped<PublicKeyCredentialCreationOptionsJSON>;
  const parsed = PublicKeyCredential.parseCreationOptionsFromJSON(publicKey);
  return toJson(await navigator.credentials.create({ publicKey: parsed }).catch(failed));
}

export async function getPasskey(options: unknown): Promise<unknown> {
  const { publicKey } = options as Wrapped<PublicKeyCredentialRequestOptionsJSON>;
  const parsed = PublicKeyCredential.parseRequestOptionsFromJSON(publicKey);
  return toJson(await navigator.credentials.get({ publicKey: parsed }).catch(failed));
}
