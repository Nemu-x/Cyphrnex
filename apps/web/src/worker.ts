interface TrustedTypes {
  createPolicy: (
    name: string,
    rules: { createScriptURL: () => string },
  ) => { createScriptURL: (input: string) => string };
}

/**
 * The page allows no other script address and no markup from text at all. The name
 * `cyphrnex` is the only one that the content security policy accepts, once.
 */
function workerUrl(): string {
  const { trustedTypes } = globalThis as { trustedTypes?: TrustedTypes };
  const path = '/sw.js';
  const policy = trustedTypes?.createPolicy('cyphrnex', { createScriptURL: () => path });
  return policy?.createScriptURL(path) ?? path;
}

/** Without a worker the vault works the same, but cannot be installed everywhere. */
export function registerWorker() {
  if (!('serviceWorker' in navigator)) return;
  try {
    navigator.serviceWorker.register(workerUrl()).catch(() => undefined);
  } catch {
    // The browser refused the policy, for example because an add-on took its name.
  }
}
