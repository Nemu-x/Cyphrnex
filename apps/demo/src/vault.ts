/**
 * An invented company in the memory of the page. No server and no encryption: this shows
 * the interface only. Reloading the page forgets every change.
 */
import {
  CodedError,
  type Finding,
  type OpenVault,
  type OrganizationSummary,
  type QrDrawing,
  type RecordDraft,
  type RecordSummary,
  type Role,
} from '@cyphrnex/api-client';
import { createFakeVault, fakeCode, fakePersonal, fakePolicies } from '@cyphrnex/api-client/fake';
import {
  drawQrCode,
  generatePassphrase,
  generatePassword,
  loadClientCore,
  passwordStrength,
} from '@cyphrnex/client-core';
import { createAdministration, refuse } from './administration.ts';
import { createLog } from './log.ts';
import { createDemoOrganization, type State } from './organization.ts';

const DAY = 86_400;
const ORGANIZATION = 'example';
const noDuties = { securityOfficer: false, auditor: false };
/** Leads nowhere. Whoever scans it gets an entry that is called Demo. */
const QR_TEXT = 'otpauth://totp/Demo:alice?secret=DEMODEMODEMODEMO&issuer=Demo';

const people = [
  { account: 'alice', email: 'alice@example.com', role: 'owner' as Role },
  { account: 'bob', email: 'bob@example.com', role: 'administrator' as Role },
  { account: 'carol', email: 'carol@example.com', role: 'member' as Role },
  { account: 'dave', email: 'dave@example.com', role: 'member' as Role },
];

type Seed = Omit<RecordDraft, 'id'> & { daysAgo: number };

function seed(
  collection: string,
  title: string,
  daysAgo: number,
  { username, password, ...rest }: Partial<Seed> & { username?: string; password?: string },
): Seed {
  return {
    collection,
    title,
    daysAgo,
    kind: 'websiteLogin',
    urls: [],
    tags: [],
    favorite: false,
    fields: [
      ...(username ? [{ name: 'username', concealed: false, value: username }] : []),
      ...(password ? [{ name: 'password', concealed: true, value: password }] : []),
    ],
    otps: [],
    notes: '',
    ...rest,
  };
}

function seeds(): Seed[] {
  const strong = () =>
    generatePassword(
      JSON.stringify({
        length: 20,
        lowercase: true,
        uppercase: true,
        digits: true,
        symbols: true,
        avoidAmbiguous: true,
      }),
    );
  const weak = 'sunshine1';
  return [
    seed(fakePersonal.id, 'Example Mail', 12, {
      username: 'alice@example.com',
      password: strong(),
      urls: ['https://mail.example.com'],
      otps: [{ secret: 'DEMOMAILAAAAAAAA', issuer: 'Example Mail', account: 'alice' }],
      favorite: true,
      tags: ['private'],
    }),
    seed(fakePersonal.id, 'Example Shop', 610, {
      username: 'alice',
      password: weak,
      urls: ['http://shop.example.com'],
      tags: ['private'],
    }),
    seed(fakePersonal.id, 'Example Forum', 45, {
      username: 'alice',
      password: weak,
      urls: ['https://forum.example.com'],
      tags: ['private'],
    }),
    seed(fakePersonal.id, 'Alarm system', 200, {
      kind: 'secureNote',
      notes: 'An invented note.\nIt is hidden until you ask for it.',
      tags: ['private'],
    }),
    seed('servers', 'web-01', 30, {
      kind: 'serverCredential',
      username: 'admin',
      password: strong(),
      urls: ['https://web-01.example.com'],
      tags: ['production'],
      favorite: true,
    }),
    seed('servers', 'Orders database', 90, {
      kind: 'databaseCredential',
      username: 'orders',
      password: strong(),
      tags: ['production'],
    }),
    seed('servers', 'Git hosting', 7, {
      username: 'it@example.com',
      password: strong(),
      urls: ['https://git.example.com'],
      otps: [{ secret: 'DEMOGITAAAAAAAAA', issuer: 'Git hosting', account: 'it@example.com' }],
      tags: ['tools'],
    }),
    seed('backups', 'Backup storage', 400, {
      kind: 'apiCredential',
      username: 'backup-writer',
      password: strong(),
      tags: ['production'],
    }),
    seed('office', 'Wi-Fi for guests', 60, {
      kind: 'custom',
      username: 'Example-Guests',
      password: 'welcome-guests',
      tags: ['office'],
    }),
    seed('office', 'Travel portal', 20, {
      username: 'office@example.com',
      password: strong(),
      urls: ['https://travel.example.com'],
      otps: [{ secret: 'DEMOTRAVELAAAAAA', issuer: 'Travel portal', account: 'office' }],
      tags: ['office'],
    }),
    seed('alices', 'My test server', 3, {
      kind: 'serverCredential',
      username: 'alice',
      password: strong(),
      tags: ['tools'],
    }),
  ];
}

function createState(): State {
  const list = (collection: string, grant: Partial<State['grants'][number]['grant']>) => ({
    collection,
    grant: { account: null, group: null, writes: false, shares: false, ...grant },
  });
  const all = { writes: true, shares: true };
  const shared = { workspaceOf: null, parent: null, inherits: false };
  return {
    members: people.map((person) => ({
      ...person,
      suspended: false,
      disabled: false,
      duties: noDuties,
    })),
    invitations: [
      {
        id: 'erin',
        email: 'erin@example.com',
        role: 'member',
        accepted: false,
        expired: false,
        groups: ['office'],
      },
    ],
    groups: [
      { id: 'administrators', name: 'IT', members: ['bob'] },
      { id: 'office', name: 'Office', members: ['carol'] },
    ],
    collections: [
      { ...shared, id: 'servers', name: 'Servers' },
      { ...shared, id: 'backups', name: 'Backups', parent: 'servers', inherits: true },
      { ...shared, id: 'office', name: 'Office' },
      { ...shared, id: 'alices', name: 'Workspace', workspaceOf: 'alice' },
      { ...shared, id: 'carols', name: 'Workspace', workspaceOf: 'carol' },
    ],
    grants: [
      list('servers', { account: 'alice', ...all }),
      list('servers', { group: 'administrators', writes: true }),
      list('office', { account: 'alice', ...all }),
      list('office', { group: 'office' }),
    ],
  };
}

/** Six digits that change every 30 seconds. Only the look of a code, not a real one. */
function inventedCode(seed: string, now: number): string {
  let state = Math.floor(now / 30_000);
  for (const letter of seed) state = (state * 31 + letter.charCodeAt(0)) % 1_000_003;
  return String((state * 7_919) % 1_000_000).padStart(6, '0');
}

export async function openDemo(): Promise<OpenVault> {
  await loadClientCore();
  const now = () => Math.floor(Date.now() / 1000);
  const drafts = seeds();
  const base = createFakeVault(drafts);
  const plan = 'An invented file.\n\nweb-01  10.0.0.11\n';
  const web = base.records().find(({ title }) => title === 'web-01');
  if (!web) throw new CodedError('internal');
  await base.save(
    {
      ...web,
      fields: web.fields.map((field, keep) => ({
        name: field.name,
        concealed: field.concealed,
        keep,
      })),
      otps: [],
      notes: null,
    },
    [new File([plan], 'network.txt', { type: 'text/plain' })],
  );

  const times = new Map(
    base.records().map(({ id }, index) => [id, now() - (drafts[index]?.daysAgo ?? 0) * DAY]),
  );
  const known = new Map(base.records().map(({ id, revision }) => [id, revision]));
  const deleted = new Map<string, number>();
  /** The fake knows no times. */
  function withTimes(record: RecordSummary): RecordSummary {
    const { id, revision } = record;
    if (known.get(id) !== revision) {
      known.set(id, revision);
      times.set(id, now());
    }
    if (record.deletedAt === null) deleted.delete(id);
    else if (!deleted.has(id)) deleted.set(id, now());
    return {
      ...record,
      updatedAt: times.get(id) ?? now(),
      deletedAt: deleted.get(id) ?? null,
    };
  }

  const summary: OrganizationSummary = {
    id: ORGANIZATION,
    name: 'Example Ltd',
    role: 'owner',
    duties: noDuties,
    exportRule: 'managers',
    workspaces: true,
    personalVaults: true,
    waiting: 0,
    people: people.map(({ account, email }) => ({ account, email })),
    lacking: [],
    oldAgreement: false,
    recovery: {
      id: 'trustees',
      trustees: people.slice(1, 3).map(({ account, email }) => ({ account, email, active: true })),
      approvals: 1,
      trustee: false,
      handover: false,
      waiting: 0,
    },
  };
  const { organization, collections } = createDemoOrganization(
    'alice',
    createState(),
    summary,
    [
      {
        group: 'office',
        provider: 'entra',
        external: 'Office staff',
        automatic: false,
        paused: false,
        linkedBy: 'alice',
        // Dave is suggested, as long as nobody adds him.
        people: people
          .slice(2)
          .map(({ account, email }) => ({ account, email, belongs: true, joined: true })),
      },
    ],
    createLog('alice@example.com', [
      { kind: 'organizationCreated', daysAgo: 420 },
      { kind: 'memberConfirmed', subject: 'bob@example.com', daysAgo: 419 },
      { kind: 'memberConfirmed', subject: 'carol@example.com', daysAgo: 300 },
      { kind: 'groupLinked', detail: 'Office staff', daysAgo: 14 },
      { kind: 'recordChanged', actor: 'bob@example.com', collection: 'servers', daysAgo: 7 },
      { kind: 'memberInvited', subject: 'erin@example.com', daysAgo: 1 },
    ]),
    { all: () => base.records(), erase: (records) => base.eraseSeveral(records) },
  );

  const policies = { ...fakePolicies, profile: 'enterprise' as const, secondFactorRequired: true };
  const administration = createAdministration(
    people.map(({ account, email }, index) => ({
      id: account,
      email,
      administrator: index < 2,
      disabled: false,
      secondFactor: index < 3,
      linked: index > 0,
    })),
    policies,
    createLog('alice@example.com', [
      { kind: 'accountCreated', daysAgo: 420 },
      { kind: 'identityProviderChanged', daysAgo: 400 },
      { kind: 'policiesChanged', daysAgo: 100 },
      { kind: 'wrongSecondFactor', actor: 'dave@example.com', daysAgo: 2 },
      { kind: 'signedIn', daysAgo: 0 },
    ]),
  );

  function records() {
    const visible = new Set([fakePersonal.id, ...collections().map(({ id }) => id)]);
    return base
      .records()
      .filter(({ collection }) => visible.has(collection))
      .map(withTimes);
  }

  function findings(): Finding[] {
    const active = records()
      .filter(({ deletedAt }) => deletedAt === null)
      .map((record) => {
        const index = record.fields.findIndex(({ name }) => name === 'password');
        return { record, password: index < 0 ? null : base.revealField(record.id, index) };
      });
    return active
      .map(({ record, password }) => ({
        record: record.id,
        weak: password !== null && passwordStrength(password) < 3,
        reused:
          password === null ? 0 : active.filter((other) => other.password === password).length - 1,
        duplicate: false,
        withoutOtp: record.kind === 'websiteLogin' && record.otps.length === 0,
        insecureUrl: record.urls.some((url) => url.startsWith('http://')),
        old: password !== null && record.updatedAt < now() - 365 * DAY,
        exposed: false,
      }))
      .filter(
        ({ weak, reused, withoutOtp, insecureUrl, old }) =>
          weak || reused > 0 || withoutOtp || insecureUrl || old,
      );
  }

  const qr = () => JSON.parse(drawQrCode(QR_TEXT)) as QrDrawing;
  return {
    ...base,
    policies,
    administration,
    security: {
      ...base.security,
      // Any password is right, so that nobody has to try a real one.
      confirm: () => base.security.confirm(''),
      async startTotp() {
        const started = await base.security.startTotp();
        return {
          secret: 'DEMODEMODEMODEMO',
          qr: qr(),
          confirm: (code) => started.confirm(/^\d{6}$/.test(code.trim()) ? fakeCode : ''),
        };
      },
      changePasswordAndKeys: refuse,
    },
    collections: () => [fakePersonal, ...collections()],
    organizations: () => [{ ...summary }],
    organization: () => organization,
    createOrganization: refuse,
    openInvitation: refuse,
    join: refuse,
    // Whoever tries a real file should not find invented records.
    openImport: refuse,
    exportRecords: refuse,
    records,
    findings,
    otpCode: (id, index, time) => ({
      code: inventedCode(`${id}${String(index)}`, time),
      remaining: base.otpCode(id, index, time).remaining,
    }),
    otpQrCode: qr,
    generate: (rules) =>
      'words' in rules
        ? generatePassphrase(JSON.stringify(rules))
        : generatePassword(JSON.stringify(rules)),
    strength: (password) => passwordStrength(password),
  };
}
