import init, { Totp } from '../generated/cyphrnex_client.js';

export { Totp };

/** Must resolve before any other export is used. Repeated calls are cheap. */
export async function loadClientCore(): Promise<void> {
  await init();
}

/** Mirrors `error_code` in crates/client-wasm. */
export const otpErrorCodes = [
  'invalidUri',
  'unsupportedType',
  'repeatedParameter',
  'missingSecret',
  'invalidSecret',
  'unsupportedAlgorithm',
  'invalidDigits',
  'invalidPeriod',
] as const;

export type OtpErrorCode = (typeof otpErrorCodes)[number];

export function otpErrorCode(error: unknown): OtpErrorCode {
  const code = otpErrorCodes.find((code) => error instanceof Error && error.message === code);
  if (!code) throw error;
  return code;
}
