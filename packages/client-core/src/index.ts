import init, { Recovery, Registration, SignIn, Vault } from '../generated/cyphrnex_client.js';

export { Recovery, Registration, SignIn, Vault };

/** Must resolve before any other export is used. Repeated calls are cheap. */
export async function loadClientCore(): Promise<void> {
  await init();
}
