/** Codes from crates/client-wasm and crates/server, plus those of this package. */
export const errorCodes = [
  'accountDisabled',
  'attemptExpired',
  'badRequest',
  'conflict',
  'duplicateOtp',
  'emailTaken',
  'foreignOrigin',
  'internal',
  'invalidCredentials',
  'invalidDigits',
  'invalidEmail',
  'invalidPeriod',
  'invalidRecoveryCode',
  'invalidSecret',
  'invalidUri',
  'lastAdministrator',
  'missingSecret',
  'missingTitle',
  'network',
  'noOtpInQrCode',
  'noQrCode',
  'notFound',
  'passwordTooLong',
  'passwordTooShort',
  'registrationClosed',
  'repeatedParameter',
  'tooLarge',
  'tooManyAttempts',
  'unauthenticated',
  'unknownRecord',
  'unsupportedAlgorithm',
  'unsupportedType',
  'untrustedServer',
  'wrongPassword',
] as const;
export type ErrorCode = (typeof errorCodes)[number];

export class CodedError extends Error {
  override name = 'CodedError';
  constructor(readonly code: ErrorCode) {
    super(code);
  }
}

/** Anything unexpected becomes `internal`: its message could contain secrets. */
export function errorCode(error: unknown): ErrorCode {
  const message = error instanceof Error ? error.message : undefined;
  return errorCodes.find((code) => code === message) ?? 'internal';
}
