/** In-memory stand-in for tests of the interface. No server, no encryption. */
import { CodedError } from './errors.ts';
import type { Accounts, Administration, OpenVault, RecordDraft, RecordSummary } from './types.ts';

interface Stored extends Omit<RecordDraft, 'fields' | 'otps' | 'notes'> {
  id: string;
  fields: { name: string; concealed: boolean; value: string }[];
  otps: { issuer: string; account: string; secret: string }[];
  notes: string;
}

export const fakeRecoveryCode = 'AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-FFFFF-GGGGG-HHHHH';

export function createFakeVault(
  drafts: Omit<RecordDraft, 'id'>[] = [],
  administration: Administration | null = null,
) {
  const stored = new Map<string, Stored>();
  let locked = false;

  function get(id: string): Stored {
    if (locked) throw new Error('used after locking');
    const record = stored.get(id);
    if (!record) throw new CodedError('unknownRecord');
    return record;
  }

  function required<T>(value: T | undefined): T {
    if (value === undefined) throw new CodedError('unknownRecord');
    return value;
  }

  function store(draft: RecordDraft): string {
    if (!draft.title.trim()) throw new CodedError('missingTitle');
    const old = draft.id === null ? undefined : get(draft.id);
    const id = draft.id ?? crypto.randomUUID();
    const others = [...stored.values()].filter((record) => record.id !== id);
    stored.set(id, {
      ...draft,
      id,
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
    });
    return id;
  }

  for (const draft of drafts) store({ ...draft, id: null });

  const vault: OpenVault = {
    email: 'alice@example.com',
    administration,
    rejected: 0,
    records: () =>
      [...stored.values()].map(({ notes, otps, fields, ...rest }): RecordSummary => ({
        ...rest,
        fields: fields.map((field) => ({
          ...field,
          value: field.concealed ? null : field.value,
        })),
        otps: otps.map(({ issuer, account }) => ({ issuer, account, period: 30 })),
        hasNotes: notes !== '',
      })),
    revealField: (id, index) => required(get(id).fields[index]).value,
    revealNotes: (id) => get(id).notes,
    otpCode: (id, index, now) => {
      required(get(id).otps[index]);
      return { code: '287082', remaining: 30 - (Math.floor(now / 1000) % 30) };
    },
    reload: () => Promise.resolve(),
    save: (draft) => Promise.resolve().then(() => store(draft)),
    remove: (id) => {
      stored.delete(get(id).id);
      return Promise.resolve();
    },
    lock: () => {
      locked = true;
      return Promise.resolve();
    },
  };
  return vault;
}

export function createFakeAccounts(
  vault: OpenVault,
  password: string,
  setupNeeded = false,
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
    setupNeeded: () => Promise.resolve(setupNeeded),
    signIn: (_email, entered) =>
      entered === current
        ? Promise.resolve(vault)
        : Promise.reject(new CodedError('wrongPassword')),
    register: ({ password: next }) => pending(next),
    recover: ({ password: next }) => pending(next),
  };
}
