import type { ErrorCode } from './errors.ts';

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
/** A file of a record, without its content. */
export interface Attachment {
  id: string;
  name: string;
  /** In bytes. */
  size: number;
}

export interface RecordSummary {
  id: string;
  /** Which state of the record this is. */
  revision: number;
  collection: string;
  kind: RecordKind;
  title: string;
  urls: string[];
  tags: string[];
  favorite: boolean;
  fields: { name: string; concealed: boolean; value: string | null }[];
  otps: { issuer: string; account: string; period: number }[];
  hasNotes: boolean;
  attachments: Attachment[];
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
  openFile(revision: number, file: string): Promise<Blob>;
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
  /** Someone who lost access may still know the content. */
  exposed: boolean;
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

/** One change of several records. Everything else about them stays. */
export interface BulkChange {
  favorite?: boolean;
  addTags?: string[];
  removeTags?: string[];
}

/** `keep` refers to a position in the stored record whose value stays unchanged. */
export interface RecordDraft {
  id: string | null;
  /** The state that a changed record is based on. Any other one is a `conflict`. */
  revision?: number;
  /** Where a new record goes. Without it, into the personal vault. */
  collection?: string;
  kind: RecordKind;
  title: string;
  urls: string[];
  tags: string[];
  favorite: boolean;
  fields: { name: string; concealed: boolean; value?: string; keep?: number }[];
  otps: { keep?: number; secret?: string; issuer?: string; account?: string }[];
  /** Null keeps the stored notes. */
  notes: string | null;
  /** Stored files to keep. Without it, all of them. */
  keepFiles?: string[];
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
  /** Whether a company account is linked. */
  linked: boolean;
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
  eventDays: number;
  /** Everyone except administrators must also sign in at the company. */
  companySignInRequired: boolean;
  /** Largest file in MiB. No files at all with 0. */
  attachmentMib: number;
  /** Space for the files of each collection in MiB. */
  attachmentSpaceMib: number;
}

/** How to find people in a directory (LDAP, Active Directory). */
export interface Directory {
  base: string;
  filter: string;
  /** Disable accounts of people who are missing or disabled there. */
  disables: boolean;
}

/** An OpenID Connect provider or a directory. */
export interface IdentityProvider {
  id: string;
  name: string;
  issuer: string;
  clientId: string;
  /** For directories. The other fields are address and account for searching then. */
  directory: Directory | null;
  /** Accepted domains of email addresses. */
  domains: string[];
  /** Believe addresses that the provider does not mark as verified. */
  trustsEmail: boolean;
  /** People without an account may create one. */
  registers: boolean;
  enabled: boolean;
}

/** Times are seconds since 1970. */
/** Facts about the installation. */
export interface SystemState {
  version: string;
  /** Missing if another program encrypts the connections. */
  certificate: CertificateState | null;
}

export interface CertificateState {
  /** Whether it is renewed automatically. */
  automatic: boolean;
  /** Whether it is unreadable, or the last renewal failed. */
  failed: boolean;
  expiresAt: number | null;
  issuer: string;
}

/** How the server sends email. The password is never returned. */
export interface MailSettings {
  host: string;
  port: number;
  /** Whether encryption begins with STARTTLS. It is never left out. */
  startsPlain: boolean;
  /** Empty if the mail server needs no password. */
  username: string;
  sender: string;
  language: 'en' | 'ru';
}

export interface BackupState {
  enabled: boolean;
  latestAt: number | null;
  count: number;
  failed: boolean;
}

export const roles = ['readOnly', 'member', 'manager', 'administrator', 'owner'] as const;
export type Role = (typeof roles)[number];

/** A collection whose key this account has. */
export interface CollectionSummary {
  id: string;
  /** Null for the personal vault. */
  organization: string | null;
  /** The collection above it, if this account can see it. */
  parent: string | null;
  /** Empty if it cannot be decrypted. */
  name: string;
  writes: boolean;
  /** Whether access can be managed. */
  shares: boolean;
  /** Whether the organization allows to export the records. */
  exports: boolean;
  /** Someone who lost access still knows the key. Only known to those who share. */
  outdated: boolean;
}

/** Who may export records of an organization. */
export const exportRules = ['everyone', 'managers', 'nobody'] as const;
export type ExportRule = (typeof exportRules)[number];

export interface OrganizationSummary {
  id: string;
  name: string;
  role: Role;
  exportRule: ExportRule;
  /** Collections whose key somebody still has to hand over. */
  waiting: number;
  /** Everyone whose keys were certified, also former members. */
  people: { account: string; email: string }[];
  /** Administrators, according to the server, who lack the key of the administrators. */
  lacking: { account: string; email: string }[];
  /** Null while nobody can restore access for others. */
  recovery: RecoverySummary | null;
}

/** How officers of an organization restore access. Two of them have to act together. */
export interface RecoverySummary {
  /** Changes with the officers. Everyone has to agree again then. */
  id: string;
  /** Who could read the personal vaults of those who agree, confirmed by the organization. */
  officers: { account: string; email: string; active: boolean }[];
  /** Whether this account is an officer who can act. */
  officer: boolean;
  /** Whether this account agreed. */
  enrolled: boolean;
  /** Who agreed. Only known to owners and officers. */
  members: { account: string; email: string }[];
  requests: RecoveryRequest[];
}

/** An attempt to restore someone's access. Others only see those about themselves. */
export interface RecoveryRequest {
  id: string;
  account: string;
  email: string;
  requester: string;
  approver: string | null;
  /** Whether this account carries it out. */
  own: boolean;
  /** Whether this account may agree to it. */
  approvable: boolean;
  /** Whether there is a code already. */
  prepared: boolean;
  /** Seconds since 1970. */
  expiresAt: number;
}

/** Exactly one of `account` and `group` is set. Always includes reading. */
export interface Grant {
  account: string | null;
  group: string | null;
  writes: boolean;
  /** Only together with `writes`. */
  shares: boolean;
}

export interface MemberEntry {
  account: string;
  email: string;
  role: Role;
  suspended: boolean;
  disabled: boolean;
}

export interface Group {
  id: string;
  name: string;
  members: string[];
}

export interface AccessReason {
  collection: string;
  /** The collection whose list applies. */
  source: string;
  account: string;
  /** Null for a direct grant. */
  group: string | null;
  writes: boolean;
  shares: boolean;
}

/** People who only manage single collections see the access of those. */
export interface OrganizationDetails {
  members: MemberEntry[];
  invitations: { id: string; email: string; role: Role; accepted: boolean; expired: boolean }[];
  groups: Group[];
  /** Without names: the server does not know them. */
  collections: { id: string; parent: string | null; inherits: boolean }[];
  grants: { collection: string; grant: Grant }[];
  reasons: AccessReason[];
}

export interface AccessEntry {
  collection: string;
  account: string;
  reads: boolean;
  writes: boolean;
  shares: boolean;
}

/** What a change means. Unless it was applied, it has to be confirmed. */
export interface AccessChange {
  gained: AccessEntry[];
  lost: AccessEntry[];
  applied: boolean;
}

export interface EventEntry {
  id: number;
  /** Seconds since 1970. */
  at: number;
  /** Address at that time. Empty for commands on the server itself. */
  actor: string;
  kind: string;
  collection: string | null;
  subjectId: string | null;
  subject: string;
  detail: string;
}

/** Everything is optional and combined. */
export interface EventFilter {
  /** Only events with a smaller number, for the next page. */
  before?: number | undefined;
  kind?: string | undefined;
  person?: string | undefined;
  /** Seconds since 1970, the second one exclusive. */
  from?: number | undefined;
  to?: number | undefined;
  limit?: number | undefined;
}

export type LoadEvents = (filter: EventFilter) => Promise<{ events: EventEntry[]; more: boolean }>;

/**
 * One organization. Changes of access are first returned as a preview if someone gains
 * rights, and carried out when called again with what was `seen` to be gained, as long as
 * nobody gains anything else by now. The vault is up to date
 * after every change.
 */
export interface Organization {
  details(): Promise<OrganizationDetails>;
  events: LoadEvents;
  rename(name: string): Promise<void>;
  /** Needs the master password again. */
  setExportRule(rule: ExportRule): Promise<void>;
  /** Deletes all collections and records. Needs the master password again. */
  remove(): Promise<void>;
  /** Returns the link for the invited person. It cannot be shown again. */
  invite(email: string, role: Role): Promise<string>;
  withdraw(invitation: string): Promise<void>;
  changeMember(
    account: string,
    state: { role: Role; suspended: boolean },
    seen: AccessEntry[],
  ): Promise<AccessChange>;
  /** Gives an administrator the key that decides whose keys are trusted. */
  handOver(account: string): Promise<void>;
  /** With the own account, leaves the organization. */
  removeMember(account: string): Promise<void>;
  saveGroup(
    group: { id: string | null; name: string; members: string[] },
    seen: AccessEntry[],
  ): Promise<AccessChange>;
  removeGroup(group: string): Promise<void>;
  createCollection(input: {
    name: string;
    parent: string | null;
    inherits: boolean;
  }): Promise<void>;
  renameCollection(collection: string, name: string): Promise<void>;
  changeAccess(
    collection: string,
    access: { parent: string | null; inherits: boolean; grants: Grant[] },
    seen: AccessEntry[],
  ): Promise<AccessChange>;
  /** Deleting records as well is up to owners and needs the master password again. */
  removeCollection(collection: string, withRecords: boolean): Promise<void>;
  /** Makes these members the officers. Ends all agreements. Needs the master password again. */
  setUpRecovery(officers: string[]): Promise<void>;
  turnOffRecovery(): Promise<void>;
  /** Lets the officers of this version read the personal vault. Needs the master password. */
  agreeToRecovery(recovery: string): Promise<void>;
  withdrawFromRecovery(): Promise<void>;
  askForRecovery(account: string): Promise<void>;
  approveRecovery(request: string): Promise<void>;
  /** Returns the code for the member. It cannot be shown again. */
  createRecoveryCode(request: { id: string; account: string }): Promise<string>;
  cancelRecovery(request: string): Promise<void>;
}

/** What an invitation link is for. */
export interface InvitationDetails {
  organization: string;
  name: string;
  email: string;
  role: Role;
  /** Whether the address already has an account. */
  registered: boolean;
}

/** Managing the server. Gives no access to anyone's vault. */
export interface Administration {
  people(): Promise<{ accounts: AccountEntry[]; invitations: InvitationEntry[] }>;
  /** Returns the code for the invited person. It cannot be shown again. */
  invite(email: string, administrator: boolean): Promise<{ code: string; emailed: boolean }>;
  withdraw(invitation: string): Promise<void>;
  change(account: string, state: { administrator: boolean; disabled: boolean }): Promise<void>;
  /**
   * Erases a disabled account with its personal vault, and organizations nobody else belongs
   * to. What the person wrote for others stays.
   */
  deleteAccount(account: string): Promise<void>;
  /** For people who lost their second factor. The master password stays necessary. */
  resetSecondFactor(account: string): Promise<void>;
  policies(): Promise<Policies>;
  setPolicies(policies: Policies): Promise<void>;
  system(): Promise<SystemState>;
  mail(): Promise<{ settings: MailSettings | null; failed: boolean }>;
  /** Sends a test message first. Without a password, the stored one stays. */
  saveMail(settings: MailSettings, password: string | null): Promise<void>;
  removeMail(): Promise<void>;
  backups(): Promise<BackupState>;
  providers(): Promise<IdentityProvider[]>;
  /** Without a client secret, the stored one stays. It cannot be read again. */
  saveProvider(provider: IdentityProvider & { clientSecret: string | null }): Promise<void>;
  removeProvider(id: string): Promise<void>;
  /** For people whose company account was replaced. */
  unlinkCompany(account: string): Promise<void>;
  events: LoadEvents;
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
  /**
   * Also replaces the keys of the account, for when someone may have known the old password.
   * Afterwards every session has ended, this one as well.
   */
  changePasswordAndKeys(password: string): Promise<PendingRecoveryCode>;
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
  /** Connects the browser extension. Works once, for five minutes. */
  createConnectionCode(): Promise<string>;
}

/** An unlocked vault. Secrets are handed out one at a time. */
export type ImportSource = 'psono' | 'bitwarden' | 'keePass' | 'csv' | 'codes' | 'cyphrnex';

/** What a file contains. Never includes concealed values. */
export interface ImportView {
  source: ImportSource;
  folders: { path: string[]; count: number }[];
  entries: {
    /** Position of its folder. */
    folder: number;
    kind: RecordKind;
    title: string;
    username: string | null;
    otps: number;
  }[];
  /** Records that cannot be imported. The issues tell why. */
  blocked: number;
  issues: ImportIssue[];
}

export const importIssueKinds = [
  'unsupportedType',
  'malformedField',
  'invalidOtp',
  'deleted',
  'unmappedField',
  'attachments',
  'history',
  'missingCodes',
  'severalFolders',
  'weakOtp',
  'duplicateOtp',
] as const;

export interface ImportIssue {
  /** Folders and title. Empty if it concerns the whole file. */
  location: string[];
  kind: (typeof importIssueKinds)[number];
  /** A name or number that belongs to it, never a value of a record. */
  detail: string;
  /** Whether the record is left out because of it. */
  blocking: boolean;
}

/**
 * How a record of a file relates to the vault: `present` is exactly the same in the chosen
 * collection, `similar` has the same name and user or authenticator but other content,
 * `repeated` occurs earlier in the file.
 */
export type ImportState = 'new' | 'similar' | 'repeated' | 'present' | 'skipped';

export interface ImportChoice {
  /** The collection for each folder, or null to leave it out. */
  targets: (string | null)[];
  /** Whether to add similar records too. */
  similar: boolean;
}

export interface ImportResult {
  /** The new records, for undoing. */
  records: string[];
  /** Chosen records that are not in the vault afterwards. */
  missing: number;
  /** Whether the vault could be loaded again to check. */
  verified: boolean;
  error: ErrorCode | null;
}

/** An opened file. Nothing is stored before `run`. */
export interface ImportFile {
  readonly view: ImportView;
  /** One state for each entry. */
  compare(targets: ImportChoice['targets']): ImportState[];
  run(
    choice: ImportChoice,
    onProgress: (done: number, total: number) => void,
  ): Promise<ImportResult>;
  /** Erases the content from memory. */
  close(): void;
}

/** A vault without its keys, whose session still exists. */
export interface LockedVault {
  readonly email: string;
  /** Needs the master password only. Fails with `unauthenticated` when the session is over. */
  unlock(password: string): Promise<OpenVault>;
  signOut(): Promise<void>;
}

export interface OpenVault {
  readonly account: string;
  readonly email: string;
  readonly policies: Policies;
  /** Null for people who do not manage the server. */
  readonly administration: Administration | null;
  readonly security: AccountSecurity;
  /** A second factor has to be set up, then `reload` gives access to the records. */
  readonly enrolmentRequired: boolean;
  /** Items that failed verification when the vault was last loaded. */
  readonly rejected: number;
  /** Addresses of invited people whose keys do not match their invitation. */
  readonly suspicious: string[];
  /** Why keys could not be handed over or replaced when loading, or null. */
  readonly upkeepError: ErrorCode | null;
  /** Names of organizations that still have to confirm this account. */
  readonly joining: string[];
  /** The personal vault and all shared collections. */
  collections(): CollectionSummary[];
  organizations(): OrganizationSummary[];
  organization(id: string): Organization;
  /** Only for administrators of the server. */
  createOrganization(name: string): Promise<void>;
  openInvitation(link: string): Promise<InvitationDetails>;
  /** Accepts an invitation link. An administrator then has to come online once. */
  join(link: string): Promise<void>;
  /** Copies a record into another collection. The original goes to the trash. */
  move(record: string, collection: string): Promise<void>;
  /** Including those in the trash. */
  records(): RecordSummary[];
  revealField(record: string, index: number): string;
  revealNotes(record: string): string;
  otpCode(record: string, index: number, now: number): OtpCode;
  /** Also hands keys to people who are waiting for them. */
  reload(): Promise<void>;
  /** Encrypts and uploads new files first. */
  save(draft: RecordDraft, newFiles?: File[]): Promise<string>;
  /** Fetches, verifies and decrypts a file. */
  openFile(record: string, file: string): Promise<Blob>;
  /** Moves a record to the trash. */
  remove(record: string): Promise<void>;
  /** Moves several records to the trash. */
  removeSeveral(records: string[]): Promise<void>;
  /** Takes several records out of the trash. */
  restoreSeveral(records: string[]): Promise<void>;
  /** Deletes several records in the trash for good. */
  eraseSeveral(records: string[]): Promise<void>;
  changeSeveral(records: string[], change: BulkChange): Promise<void>;
  /** Copies several records into another collection. The originals go to the trash. */
  moveSeveral(records: string[], collection: string): Promise<void>;
  /** Reads a file of another program, or an export, which needs its passphrase. */
  openImport(file: Blob, passphrase?: string): Promise<ImportFile>;
  /** Reads the texts of QR codes with authenticators. */
  openCodes(texts: string[]): ImportFile;
  /** All records of the collections in an encrypted file. */
  exportRecords(collections: string[], passphrase: string): Promise<Blob>;
  /** Contains the secret key. Ask for the master password first. */
  otpQrCode(record: string, index: number): QrDrawing;
  /** Takes a record out of the trash. */
  restore(record: string): Promise<void>;
  /** Deletes a record in the trash for good. */
  erase(record: string): Promise<void>;
  history(record: string): Promise<RecordHistory>;
  findings(): Finding[];
  generate(rules: PasswordRules | PassphraseRules): string;
  /** From 0, trivial to guess, to 4. */
  strength(password: string): number;
  /** Erases the keys at once, but keeps the session, in memory only. */
  suspend(): LockedVault;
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
  companySignInRequired: boolean;
  /** Companies to sign in with, in addition to the master password. */
  providers: { id: string; name: string; directory: boolean }[];
}

/** Who the identity provider says is using this browser. */
export interface ProvenIdentity {
  /** Name of the provider. */
  provider: string;
  /** Address of the account, or the one for a new account. */
  email: string;
  registered: boolean;
  /** An account can be created without an invitation. */
  registers: boolean;
}

export interface Accounts {
  setup(): Promise<SetupState>;
  /** Returns the address at the provider that has to be opened in this tab. */
  startCompany(provider: string): Promise<string>;
  /** Proves the identity with the password of a directory. It is not the master password. */
  signInToDirectory(
    provider: string,
    credentials: { name: string; password: string },
  ): Promise<ProvenIdentity>;
  /** The result, after the provider sent the person back. */
  provenIdentity(): Promise<ProvenIdentity>;
  /** Looks up an invitation link of an organization. */
  openInvitation(link: string): Promise<InvitationDetails & { registrationCode: string }>;
  signIn(
    email: string,
    password: string,
    /** From the web vault, instead of the second factor and the company account. */
    connectionCode?: string,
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
