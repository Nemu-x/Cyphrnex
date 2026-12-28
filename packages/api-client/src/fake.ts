/** In-memory stand-in for tests of the interface. No server, no encryption. */
import { CodedError } from './errors.ts';
import type {
  Accounts,
  AccountSecurity,
  Administration,
  CollectionSummary,
  Finding,
  ImportFile,
  ImportIssue,
  ImportSource,
  ImportState,
  InvitationDetails,
  OpenVault,
  Organization,
  OrganizationSummary,
  Policies,
  ProvenIdentity,
  RecordDraft,
  RecordSummary,
  SecurityOverview,
  SourceAccess,
} from './types.ts';

interface Content extends Omit<
  RecordDraft,
  'id' | 'revision' | 'collection' | 'fields' | 'otps' | 'notes' | 'keepFiles'
> {
  fields: { name: string; concealed: boolean; value: string }[];
  otps: { issuer: string; account: string; secret: string }[];
  notes: string;
  files: { id: string; file: File }[];
}
interface Stored {
  collection: string;
  revisions: Content[];
  deletedAt: number | null;
}

export const fakeRecoveryCode = 'AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF-GGGGG-HHHHH';
export const fakeConnectionCode = 'CCCC-OOOO-DDDD-EEEE';
export const fakeBackupCodes = ['AAAA-BBBB-CCCC-DDDD', 'EEEE-FFFF-GGGG-HHHH'];
/** Accepted wherever a code of an authenticator app is needed. */
export const fakeCode = '123456';
export const fakePolicies: Policies = {
  secondFactorRequired: false,
  minPasswordLength: 12,
  maxLockMinutes: 60,
  trashDays: 30,
  historyLimit: 20,
  eventDays: 365,
  companySignInRequired: false,
  attachmentMib: 10,
  attachmentSpaceMib: 1024,
  profile: 'personal',
  personalVaults: true,
};
export const fakePersonal: CollectionSummary = {
  id: 'personal',
  organization: null,
  parent: null,
  name: 'Personal',
  workspaceOf: null,
  recoveredUntil: null,
  recoverable: false,
  default: true,
  writes: true,
  accepts: true,
  shares: false,
  exports: true,
  outdated: false,
};

function required<T>(value: T | undefined): T {
  if (value === undefined) throw new CodedError('unknownRecord');
  return value;
}

function summary(
  id: string,
  content: Content,
  { deletedAt, collection }: Pick<Stored, 'deletedAt' | 'collection'>,
  revision: number,
): RecordSummary {
  const { notes, otps, fields, files, ...rest } = content;
  return {
    ...rest,
    id,
    revision,
    collection,
    fields: fields.map((field) => ({ ...field, value: field.concealed ? null : field.value })),
    otps: otps.map(({ issuer, account }) => ({ issuer, account, period: 30 })),
    hasNotes: notes !== '',
    attachments: files.map(({ id, file }) => ({ id, name: file.name, size: file.size })),
    updatedAt: 1_700_000_000,
    deletedAt,
  };
}

function createFakeSecurity(): AccountSecurity {
  let password: string | null = null;
  const state: SecurityOverview = {
    totp: false,
    passkeys: [],
    backupCodes: 0,
    sessions: [
      { id: '1', client: 'Firefox, Windows', createdAt: 1, lastUsedAt: 2, current: true },
      { id: '2', client: 'Chrome, Android', createdAt: 1, lastUsedAt: 1, current: false },
    ],
  };
  /** Like the server, which wants the master password again after ten minutes. */
  async function change<T>(action: () => T): Promise<T> {
    await Promise.resolve();
    if (password === null) throw new CodedError('confirmationRequired');
    return action();
  }
  function firstCodes() {
    if (state.backupCodes > 0) return [];
    state.backupCodes = fakeBackupCodes.length;
    return fakeBackupCodes;
  }
  return {
    overview: () => Promise.resolve(structuredClone(state)),
    canConfirmWithPasskey: () => Promise.resolve(state.passkeys.some(({ unlocks }) => unlocks)),
    async confirmWithPasskey() {
      await Promise.resolve();
      password = '';
    },
    async confirm(entered) {
      await Promise.resolve();
      if (entered === 'wrong') throw new CodedError('wrongPassword');
      password = entered;
    },
    changePassword: () => change(() => undefined),
    changePasswordAndKeys: () =>
      change(() => ({ code: fakeRecoveryCode, confirm: () => change(() => undefined) })),
    renewRecoveryCode: () => ({
      code: fakeRecoveryCode,
      confirm: () => change(() => undefined),
    }),
    async endSession(id) {
      await Promise.resolve();
      state.sessions = state.sessions.filter((session) => session.id !== id);
    },
    async endOtherSessions() {
      await Promise.resolve();
      state.sessions = state.sessions.filter((session) => session.current);
    },
    startTotp: () =>
      change(() => ({
        secret: 'MFRGG',
        qr: { size: 21, path: 'M0 0h1v1h-1z' },
        confirm: (code) =>
          change(() => {
            if (code !== fakeCode) throw new CodedError('wrongCode');
            state.totp = true;
            return firstCodes();
          }),
      })),
    removeTotp: () =>
      change(() => {
        state.totp = false;
      }),
    addPasskey: (name) =>
      change(() => {
        state.passkeys.push({ id: name, name, createdAt: 1, lastUsedAt: null, unlocks: true });
        return firstCodes();
      }),
    removePasskey: (id) =>
      change(() => {
        state.passkeys = state.passkeys.filter((passkey) => passkey.id !== id);
      }),
    renewBackupCodes: () => change(() => fakeBackupCodes),
    createConnectionCode: () => change(() => fakeConnectionCode),
  };
}

export interface FakeImport {
  /** Whether it can only be opened with a passphrase. Any but `wrong` fits. */
  encrypted?: boolean;
  folders: { path: string[]; records: Omit<RecordDraft, 'id'>[] }[];
  issues?: ImportIssue[];
  /** Titles of records that the server loses. */
  lost?: string[];
  source?: ImportSource;
  /** The content of every file with rights. */
  access?: SourceAccess;
}

interface FakeOptions {
  administration?: Administration;
  policies?: Partial<Policies>;
  enrolmentRequired?: boolean;
  findings?: (records: RecordSummary[]) => Finding[];
  collections?: CollectionSummary[];
  organizations?: OrganizationSummary[];
  organization?: Partial<Organization>;
  suspicious?: string[];
  /** What every invitation link is for. */
  invitation?: InvitationDetails;
  /** The content of every file. */
  importFile?: FakeImport;
}

export function createFakeVault(
  drafts: Omit<RecordDraft, 'id'>[] = [],
  {
    administration,
    policies,
    enrolmentRequired = false,
    findings,
    collections = [],
    organizations = [],
    organization = {},
    suspicious = [],
    invitation,
    importFile,
  }: FakeOptions = {},
) {
  const stored = new Map<string, Stored>();
  let locked = false;

  function get(id: string): Stored {
    if (locked) throw new Error('used after locking');
    return required(stored.get(id));
  }

  function current(id: string): Content {
    return required(get(id).revisions[0]);
  }

  function store(draft: RecordDraft, newFiles: File[] = []): string {
    if (!draft.title.trim()) throw new CodedError('missingTitle');
    const old = draft.id === null ? undefined : current(draft.id);
    if (draft.id !== null && draft.revision !== get(draft.id).revisions.length) {
      throw new CodedError('conflict');
    }
    const id = draft.id ?? crypto.randomUUID();
    const others = [...stored.keys()].filter((other) => other !== id).map(current);
    const content = {
      kind: draft.kind,
      title: draft.title,
      urls: draft.urls,
      tags: draft.tags,
      favorite: draft.favorite,
      fields: draft.fields.map(({ name, concealed, value, keep = -1 }) => ({
        name,
        concealed,
        value: value ?? required(old?.fields[keep]).value,
      })),
      otps: draft.otps.map(({ keep = -1, secret, issuer, account }) => {
        if (secret === undefined) return required(old?.otps[keep]);
        if (/[^a-z2-7 ]/i.test(secret)) throw new CodedError('invalidSecret');
        if (others.some((record) => record.otps.some((otp) => otp.secret === secret))) {
          throw new CodedError('duplicateOtp');
        }
        return { secret, issuer: issuer ?? draft.title, account: account ?? '' };
      }),
      notes: draft.notes ?? old?.notes ?? '',
      files: [
        ...(old?.files ?? []).filter(({ id }) => draft.keepFiles?.includes(id) ?? true),
        ...newFiles.map((file) => ({ id: crypto.randomUUID(), file })),
      ],
    };
    stored.set(id, {
      collection: stored.get(id)?.collection ?? draft.collection ?? fakePersonal.id,
      revisions: [content, ...(stored.get(id)?.revisions ?? [])],
      deletedAt: null,
    });
    return id;
  }

  for (const draft of drafts) store({ ...draft, id: null });

  function openFake({
    folders,
    issues = [],
    lost = [],
    source = 'bitwarden',
    access,
  }: FakeImport): ImportFile {
    const entries = folders.flatMap(({ records }, folder) =>
      records.map((record) => ({ folder, record })),
    );
    const compare = (targets: (string | null)[]) =>
      entries.map(({ folder, record }): ImportState => {
        const target = targets[folder];
        if (!target) return 'skipped';
        const known = [...stored.values()].filter(
          ({ revisions, deletedAt }) => deletedAt === null && revisions[0]?.title === record.title,
        );
        if (known.some(({ collection }) => collection === target)) return 'present';
        return known.length > 0 ? 'similar' : 'new';
      });
    return {
      view: {
        source,
        folders: folders.map(({ path, records }) => ({ path, count: records.length })),
        entries: entries.map(({ folder, record: { kind, title, fields, otps } }) => ({
          folder,
          kind,
          title,
          username: fields.find(({ name }) => name === 'username')?.value ?? null,
          otps: otps.length,
        })),
        blocked: issues.filter(({ blocking }) => blocking).length,
        issues,
      },
      compare,
      async access() {
        await Promise.resolve();
        if (!access) throw new CodedError('unknownFormat');
        return access;
      },
      async run({ targets, similar }, onProgress) {
        const states = compare(targets);
        const wanted = entries.filter(
          (_, index) => states[index] === 'new' || (similar && states[index] === 'similar'),
        );
        onProgress(0, wanted.length);
        await Promise.resolve();
        const kept = wanted.filter(({ record }) => !lost.includes(record.title));
        const records = kept.map(({ folder, record }) =>
          store({ ...record, id: null, collection: targets[folder] ?? fakePersonal.id }),
        );
        const missing = wanted.length - kept.length;
        return { records, missing, verified: true, error: missing > 0 ? 'network' : null };
      },
      close: () => undefined,
    };
  }

  const joining: string[] = [];
  const vault: OpenVault = {
    account: 'alice',
    email: 'alice@example.com',
    policies: { ...fakePolicies, ...policies },
    administration: administration ?? null,
    security: createFakeSecurity(),
    enrolmentRequired,
    rejected: 0,
    suspicious,
    upkeepError: null,
    joining,
    collections: () => [fakePersonal, ...collections],
    organizations: () => organizations,
    // Tests provide the functions they need. Any other one fails.
    organization: () => organization as Organization,
    createOrganization: () => Promise.reject(new CodedError('forbidden')),
    openInvitation: () =>
      invitation ? Promise.resolve(invitation) : Promise.reject(new CodedError('notFound')),
    async join() {
      await Promise.resolve();
      if (invitation) joining.push(invitation.name);
    },
    async move(id, collection) {
      await Promise.resolve();
      const { revisions } = get(id);
      stored.set(crypto.randomUUID(), {
        collection,
        revisions: [required(revisions[0])],
        deletedAt: null,
      });
      get(id).deletedAt = 1_700_000_100;
    },
    records: () =>
      [...stored].map(([id, entry]) => summary(id, current(id), entry, entry.revisions.length)),
    revealField: (id, index) => required(current(id).fields[index]).value,
    revealNotes: (id) => current(id).notes,
    otpCode: (id, index, now) => {
      required(current(id).otps[index]);
      return { code: '287082', remaining: 30 - (Math.floor(now / 1000) % 30) };
    },
    reload: () => Promise.resolve(),
    save: (draft, newFiles) => Promise.resolve().then(() => store(draft, newFiles)),
    openFile: (id, file) =>
      Promise.resolve().then(() => required(current(id).files.find((f) => f.id === file)).file),
    async remove(id) {
      await Promise.resolve();
      get(id).deletedAt = 1_700_000_100;
    },
    async removeSeveral(ids) {
      await Promise.resolve();
      for (const id of ids) get(id).deletedAt = 1_700_000_100;
    },
    async restoreSeveral(ids) {
      await Promise.resolve();
      for (const id of ids) get(id).deletedAt = null;
    },
    async eraseSeveral(ids) {
      await Promise.resolve();
      for (const id of ids) stored.delete(id);
    },
    async changeSeveral(ids, { favorite, addTags = [], removeTags = [] }) {
      await Promise.resolve();
      for (const id of ids) {
        const old = current(id);
        const tags = [...old.tags.filter((tag) => !removeTags.includes(tag)), ...addTags];
        get(id).revisions.unshift({ ...old, favorite: favorite ?? old.favorite, tags });
      }
    },
    async moveSeveral(ids, collection) {
      for (const id of ids) await vault.move(id, collection);
    },
    async openImport(_, passphrase) {
      await Promise.resolve();
      if (!importFile) throw new CodedError('unknownFormat');
      if (importFile.encrypted && passphrase === undefined) {
        throw new CodedError('passphraseNeeded');
      }
      if (passphrase === 'wrong') throw new CodedError('wrongPassphrase');
      return openFake(importFile);
    },
    openCodes: () => openFake(importFile ?? { folders: [] }),
    exportRecords: () => Promise.resolve(new Blob(['synthetic export'])),
    otpQrCode: (id, index) => {
      required(current(id).otps[index]);
      return { size: 21, path: 'M0 0h1v1h-1z' };
    },
    async restore(id) {
      await Promise.resolve();
      get(id).deletedAt = null;
    },
    async erase(id) {
      await Promise.resolve();
      stored.delete(id);
    },
    async history(id) {
      await Promise.resolve();
      const { revisions, collection } = get(id);
      const numbered = revisions.map((content, index) => ({
        revision: revisions.length - index,
        content,
      }));
      const at = (revision: number) =>
        required(numbered.find((entry) => entry.revision === revision)).content;
      return {
        revisions: numbered.slice(1).map(({ revision, content }) => ({
          revision,
          content: summary(id, content, { deletedAt: null, collection }, revision),
        })),
        rejected: 0,
        revealField: (revision, index) => required(at(revision).fields[index]).value,
        revealNotes: (revision) => at(revision).notes,
        openFile: (revision, file) =>
          Promise.resolve(required(at(revision).files.find((f) => f.id === file)).file),
        async restore(revision) {
          await Promise.resolve();
          revisions.unshift(at(revision));
        },
        close: () => undefined,
      };
    },
    findings: () => findings?.(vault.records()) ?? [],
    generate: (rules) =>
      'words' in rules
        ? Array.from({ length: rules.words }, () => 'word').join(rules.separator)
        : 'x'.repeat(rules.length),
    strength: () => 4,
    suspend: () => {
      locked = true;
      return {
        email: 'alice@example.com',
        async unlock(password) {
          await Promise.resolve();
          if (password === 'expired') throw new CodedError('unauthenticated');
          if (password === 'wrong') throw new CodedError('wrongPassword');
          locked = false;
          return vault;
        },
        canUsePasskey: () => vault.security.canConfirmWithPasskey(),
        async unlockWithPasskey() {
          await Promise.resolve();
          locked = false;
          return vault;
        },
        signOut: () => Promise.resolve(),
      };
    },
    lock: () => {
      locked = true;
      return Promise.resolve();
    },
  };
  return vault;
}

interface FakeAccountOptions {
  setupNeeded?: boolean;
  /** Ask for a code after the password. */
  secondFactor?: boolean;
  invitation?: InvitationDetails;
  /** Requires a company sign-in, which returned this identity. */
  company?: ProvenIdentity;
  /** The company has a directory, which accepts the code as password. */
  directory?: boolean;
  /** The browser still has a session. */
  resumed?: boolean;
}

export function createFakeAccounts(
  vault: OpenVault,
  password: string,
  {
    setupNeeded = false,
    secondFactor = false,
    invitation,
    company,
    directory = false,
    resumed = false,
  }: FakeAccountOptions = {},
): Accounts {
  let current = password;
  const pending = (next: string) =>
    Promise.resolve({
      code: fakeRecoveryCode,
      confirm: () => {
        current = next;
        return Promise.resolve();
      },
    });
  return {
    setup: () =>
      Promise.resolve({
        needed: setupNeeded,
        minPasswordLength: 12,
        companySignInRequired: company !== undefined,
        providers: company ? [{ id: 'company', name: company.provider, directory }] : [],
      }),
    startCompany: () => Promise.reject(new CodedError('providerUnavailable')),
    signInToDirectory: (_provider, { password: entered }) =>
      company && entered === fakeCode
        ? Promise.resolve(company)
        : Promise.reject(new CodedError('invalidCredentials')),
    provenIdentity: () =>
      company ? Promise.resolve(company) : Promise.reject(new CodedError('attemptExpired')),
    openInvitation: () =>
      invitation
        ? Promise.resolve({ ...invitation, registrationCode: 'code' })
        : Promise.reject(new CodedError('notFound')),
    resume: () => Promise.resolve(resumed ? vault.suspend() : null),
    async signIn(_email, entered, connectionCode) {
      await Promise.resolve();
      if (entered !== current) throw new CodedError('wrongPassword');
      if (connectionCode === fakeConnectionCode) return { vault };
      if (connectionCode !== undefined) throw new CodedError('wrongCode');
      if (!secondFactor) return { vault };
      return {
        secondFactor: {
          totp: true,
          hasPasskey: true,
          canUsePasskey: true,
          withCode: (code) =>
            code === fakeCode
              ? Promise.resolve(vault)
              : Promise.reject(new CodedError('wrongCode')),
          withPasskey: () => Promise.resolve(vault),
          cancel: () => undefined,
        },
      };
    },
    signInWithPasskey: () => Promise.resolve(vault),
    register: ({ password: next }) => pending(next),
    recover: ({ password: next }) => pending(next),
  };
}
