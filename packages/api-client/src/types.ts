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
}

export interface InvitationEntry {
  id: string;
  email: string;
  administrator: boolean;
  expired: boolean;
}

/** Managing the server. Gives no access to anyone's vault. */
export interface Administration {
  people(): Promise<{ accounts: AccountEntry[]; invitations: InvitationEntry[] }>;
  /** Returns the code for the invited person. It cannot be shown again. */
  invite(email: string, administrator: boolean): Promise<string>;
  withdraw(invitation: string): Promise<void>;
  change(account: string, state: { administrator: boolean; disabled: boolean }): Promise<void>;
}

/** An unlocked vault. Secrets are handed out one at a time. */
export interface OpenVault {
  readonly email: string;
  /** Null for people who do not manage the server. */
  readonly administration: Administration | null;
  /** Items that failed verification when the vault was last loaded. */
  readonly rejected: number;
  records(): RecordSummary[];
  revealField(record: string, index: number): string;
  revealNotes(record: string): string;
  otpCode(record: string, index: number, now: number): OtpCode;
  reload(): Promise<void>;
  save(draft: RecordDraft): Promise<string>;
  remove(record: string): Promise<void>;
  /** Erases the keys at once, then ends the session on the server. */
  lock(): Promise<void>;
}

/** The person has to save the code before anything is stored. */
export interface PendingRecoveryCode {
  code: string;
  confirm(): Promise<void>;
}

export interface Accounts {
  /** Whether the server still needs its first administrator. */
  setupNeeded(): Promise<boolean>;
  signIn(email: string, password: string): Promise<OpenVault>;
  register(input: {
    email: string;
    /** Setup code of the server for the first account, later a personal invitation. */
    registrationCode: string;
    password: string;
    vaultName: string;
  }): Promise<PendingRecoveryCode>;
  recover(input: { email: string; code: string; password: string }): Promise<PendingRecoveryCode>;
}
