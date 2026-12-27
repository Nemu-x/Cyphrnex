/** Codes from crates/client-wasm and crates/server, plus those of this package. */
export const errorCodes = [
  'accountDisabled',
  'attemptExpired',
  'badRequest',
  'cameraUnavailable',
  'certificateChainBroken',
  'certificateExpired',
  'certificateKeyUnusable',
  'certificateOtherKey',
  'certificateOtherName',
  'certificateRefused',
  'certificateUnreadable',
  'certificateWrongPurpose',
  'confirmationRequired',
  'companySignInRequired',
  'conflict',
  'damagedFile',
  'duplicateOtp',
  'emailTaken',
  'encryptedFile',
  'fileTooLarge',
  'fileNotSaved',
  'forbidden',
  'foreignOrigin',
  'internal',
  'invalidCredentials',
  'invalidDigits',
  'invalidEmail',
  'invalidInvitation',
  'invalidPeriod',
  'invalidRecoveryCode',
  'invalidRules',
  'invalidSecret',
  'invalidUri',
  'keyNotHandedOver',
  'lastAdministrator',
  'lastManager',
  'lastOwner',
  'mailApplicationRefused',
  'mailUnavailable',
  'missingSecret',
  'missingTitle',
  'network',
  'noOtpInQrCode',
  'noPlace',
  'noQrCode',
  'notEmpty',
  'notFound',
  'passkeyFailed',
  'passkeysUnavailable',
  'passphraseNeeded',
  'passwordTooLong',
  'passwordTooShort',
  'passwordTooWeak',
  'personalVaultDisabled',
  'providerUnavailable',
  'registrationClosed',
  'repeatedParameter',
  'secondFactorRequired',
  'storageFull',
  'tooLarge',
  'tooManyAttempts',
  'unauthenticated',
  'unknownFormat',
  'unknownRecord',
  'unsupportedAlgorithm',
  'unsupportedType',
  'untrustedServer',
  'workspaceNotRecoverable',
  'wrongCode',
  'wrongPassphrase',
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
