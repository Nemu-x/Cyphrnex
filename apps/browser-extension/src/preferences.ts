/**
 * The only module of the extension allowed to use persistent storage, and only for
 * the address of the server. Vault data, keys and sessions must never be stored.
 */
const SERVER_KEY = 'cyphrnex.server';

export function loadServer(): string | null {
  return localStorage.getItem(SERVER_KEY);
}

export function saveServer(server: string) {
  localStorage.setItem(SERVER_KEY, server);
}
