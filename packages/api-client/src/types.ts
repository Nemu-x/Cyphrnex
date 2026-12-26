export const recordKinds = [
  'websiteLogin',
  'applicationLogin',
  'secureNote',
  'authenticator',
  'sshKey',
  'serverCredential',
  'databaseCredential',
  'apiCredential',
  'paymentCard',
  'identity',
  'recoveryCodes',
  'custom',
] as const;
export type RecordKind = (typeof recordKinds)[number];

/** Everything a list may show. Concealed values are absent. */
export interface RecordSummary {
  id: string;
  kind: RecordKind;
  title: string;
  urls: string[];
  tags: string[];
  favorite: boolean;
  fields: { name: string; concealed: boolean; value: string | null }[];
  otps: { issuer: string; account: string; period: number }[];
  hasNotes: boolean;
  /** Seconds since 1970, as claimed by the server. */
  updatedAt: number;
  /** Set while the record is in the trash. */
  deletedAt: number | null;
}

/** What a record looked like earlier. Closing erases it from memory. */
export interface RecordHistory {
  revisions: { revision: number; content: RecordSummary }[];
  /** Revisions that failed verification. */
  rejected: number;
  revealField(revision: number, index: number): string;
  revealNotes(revision: number): string;
  /** Saves an earlier revision as the new current one. */
  restore(revision: number): Promise<void>;
  close(): void;
}

/** What to improve about a record. Computed on this device. */
export interface Finding {
  record: string;
  weak: boolean;
  /** Number of other records with the same password. */
  reused: number;
  duplicate: boolean;
  withoutOtp: boolean;
  insecureUrl: boolean;
  old: boolean;
}

export interface PasswordRules {
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
  avoidAmbiguous: boolean;
}

export interface PassphraseRules {
  words: number;
  separator: string;
  capitalize: boolean;
  number: boolean;
}

/** `keep` refers to a position in the stored record whose value stays unchanged. */
export interface RecordDraft {
  id: string | null;
  kind: RecordKind;
  title: string;
  urls: string[];
  tags: string[];
  favorite: boolean;
  fields: { name: string; concealed: boolean; value?: string; keep?: number }[];
  otps: { keep?: number; secret?: string; issuer?: string; account?: string }[];
  /** Null keeps the stored notes. */
  notes: string | null;
}

export interface OtpCode {
  code: string;
  remaining: number;
}

export interface AccountEntry {
  id: string;
  email: string;
  administrator: boolean;
  disabled: boolean;
  secondFactor: boolean;
}

export interface InvitationEntry {
  id: string;
  email: string;
  administrator: boolean;
  expired: boolean;
}

/** Rules of the server for everyone. */
export interface Policies {
  secondFactorRequired: boolean;
  minPasswordLength: number;
  maxLockMinutes: number;
  trashDays: number;
  historyLimit: number;
}

/** Times are seconds since 1970. */
export interface BackupState {
  enabled: boolean;
  latestAt: number | null;
  count: number;
  failed: boolean;
}

/** Managing the server. Gives no access to anyone's vault. */
export interface Administration {
  people(): Promise<{ accounts: AccountEntry[]; invitations: InvitationEntry[] }>;
  /** Returns the code for the invited person. It cannot be shown again. */
  invite(email: string, administrator: boolean): Promise<string>;
  withdraw(invitation: string): Promise<void>;
  change(account: string, state: { administrator: boolean; disabled: boolean }): Promise<void>;
  /** For people who lost their second factor. The master password stays necessary. */
  resetSecondFactor(account: string): Promise<void>;
  policies(): Promise<Policies>;
  setPolicies(policies: Policies): Promise<void>;
  backups(): Promise<BackupState>;
}

/** Times are seconds since 1970. */
export interface SecurityOverview {
  totp: boolean;
  passkeys: { id: string; name: string; createdAt: number; lastUsedAt: number | null }[];
  /** Number of unused codes. */
  backupCodes: number;
  sessions: {
    id: string;
    client: string;
    createdAt: number;
    lastUsedAt: number;
    current: boolean;
  }[];
}

export interface QrDrawing {
  size: number;
  /** Attribute `d` of an SVG path. */
  path: string;
}

/**
 * Sign-in settings. Everything except the overview and ending sessions fails with
 * `confirmationRequired` unless the master password was confirmed recently.
 */
export interface AccountSecurity {
  overview(): Promise<SecurityOverview>;
  /** Proves the master password again. */
  confirm(password: string): Promise<void>;
  /** Ends all other sessions. The recovery code stays valid. */
  changePassword(password: string): Promise<void>;
  renewRecoveryCode(): PendingRecoveryCode;
  endSession(id: string): Promise<void>;
  endOtherSessions(): Promise<void>;
  startTotp(): Promise<{
    secret: string;
    qr: QrDrawing;
    /** Returns new backup codes, or none if there are some already. */
    confirm(code: string): Promise<string[]>;
  }>;
  removeTotp(): Promise<void>;
  /** Returns new backup codes, or none if there are some already. */
  addPasskey(name: string): Promise<string[]>;
  removePasskey(id: string): Promise<void>;
  renewBackupCodes(): Promise<string[]>;
}

/** An unlocked vault. Secrets are handed out one at a time. */
export interface OpenVault {
  readonly email: string;
  readonly policies: Policies;
  /** Null for people who do not manage the server. */
  readonly administration: Administration | null;
  readonly security: AccountSecurity;
  /** A second factor has to be set up, then `reload` gives access to the records. */
  readonly enrolmentRequired: boolean;
  /** Items that failed verification when the vault was last loaded. */
  readonly rejected: number;
  /** Including those in the trash. */
  records(): RecordSummary[];
  revealField(record: string, index: number): string;
  revealNotes(record: string): string;
  otpCode(record: string, index: number, now: number): OtpCode;
  reload(): Promise<void>;
  save(draft: RecordDraft): Promise<string>;
  /** Moves a record to the trash. */
  remove(record: string): Promise<void>;
  /** Takes a record out of the trash. */
  restore(record: string): Promise<void>;
  /** Deletes a record in the trash for good. */
  erase(record: string): Promise<void>;
  history(record: string): Promise<RecordHistory>;
  findings(): Finding[];
  generate(rules: PasswordRules | PassphraseRules): string;
  /** From 0, trivial to guess, to 4. */
  strength(password: string): number;
  /** Erases the keys at once, then ends the session on the server. */
  lock(): Promise<void>;
}

/** The person has to save the code before anything is stored. */
export interface PendingRecoveryCode {
  code: string;
  confirm(): Promise<void>;
}

/** The second step of a sign-in. */
export interface SecondFactor {
  totp: boolean;
  hasPasskey: boolean;
  /** Whether a passkey of the account can be used in this browser. */
  canUsePasskey: boolean;
  /** From an authenticator app, or a backup code. */
  withCode(code: string): Promise<OpenVault>;
  withPasskey(): Promise<OpenVault>;
  /** Must be called if the sign-in is abandoned. */
  cancel(): void;
}

export interface SetupState {
  /** Whether the server still needs its first administrator. */
  needed: boolean;
  minPasswordLength: number;
}

export interface Accounts {
  setup(): Promise<SetupState>;
  signIn(
    email: string,
    password: string,
  ): Promise<{ vault: OpenVault } | { secondFactor: SecondFactor }>;
  register(input: {
    email: string;
    /** Setup code of the server for the first account, later a personal invitation. */
    registrationCode: string;
    password: string;
    vaultName: string;
  }): Promise<PendingRecoveryCode>;
  recover(input: { email: string; code: string; password: string }): Promise<PendingRecoveryCode>;
}
