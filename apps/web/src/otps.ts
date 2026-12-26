import { Totp } from '@cyphrnex/client-core';

export interface OtpEntry {
  id: string;
  totp: Totp;
}

/** Public test secrets from RFC 6238 and documentation examples. */
const demoUris = [
  'otpauth://totp/Example%20Mail:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example%20Mail',
  'otpauth://totp/Example%20Cloud:infra%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8',
  'otpauth://totp/Example%20Bank:12345?secret=MFRGGZDFMZTWQ2LK&algorithm=SHA256&period=60',
];

export function createEntry(totp: Totp): OtpEntry {
  return { id: crypto.randomUUID(), totp };
}

/** The client core must be loaded first. */
export function createDemoEntries(): OtpEntry[] {
  return demoUris.map((uri) => createEntry(Totp.fromUri(uri)));
}

export function filterEntries(entries: OtpEntry[], query: string): OtpEntry[] {
  const needle = query.trim().toLocaleLowerCase();
  return entries.filter(({ totp }) =>
    `${totp.issuer} ${totp.account}`.toLocaleLowerCase().includes(needle),
  );
}

/** `123 456` is easier to read and type than `123456`. */
export function formatCode(code: string): string {
  const middle = Math.ceil(code.length / 2);
  return `${code.slice(0, middle)} ${code.slice(middle)}`;
}
