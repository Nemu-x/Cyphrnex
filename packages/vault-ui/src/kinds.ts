import type { RecordKind } from '@cyphrnex/api-client';
import type { IconName } from '@cyphrnex/ui';

interface Template {
  icon: IconName;
  hasUrls?: true;
  fields: FieldTemplate[];
}

export interface FieldTemplate {
  name: KnownField;
  concealed?: true;
  multiline?: true;
}

/** Stored under these names and translated for display. Other names are shown as they are. */
export const knownFields = [
  'username',
  'password',
  'host',
  'port',
  'database',
  'privateKey',
  'publicKey',
  'passphrase',
  'token',
  'cardholder',
  'cardNumber',
  'expiry',
  'securityCode',
  'fullName',
  'phone',
  'email',
  'address',
  'codes',
] as const;
export type KnownField = (typeof knownFields)[number];

export function isKnownField(name: string): name is KnownField {
  return knownFields.some((known) => known === name);
}

const username: FieldTemplate = { name: 'username' };
const password: FieldTemplate = { name: 'password', concealed: true };

export const templates: Record<RecordKind, Template> = {
  websiteLogin: { icon: 'key', hasUrls: true, fields: [username, password] },
  applicationLogin: { icon: 'layers', fields: [username, password] },
  secureNote: { icon: 'note', fields: [] },
  authenticator: { icon: 'clock', fields: [] },
  sshKey: {
    icon: 'terminal',
    fields: [
      username,
      { name: 'privateKey', concealed: true, multiline: true },
      { name: 'passphrase', concealed: true },
      { name: 'publicKey', multiline: true },
    ],
  },
  serverCredential: {
    icon: 'terminal',
    fields: [{ name: 'host' }, { name: 'port' }, username, password],
  },
  databaseCredential: {
    icon: 'layers',
    fields: [{ name: 'host' }, { name: 'port' }, { name: 'database' }, username, password],
  },
  apiCredential: {
    icon: 'code',
    hasUrls: true,
    fields: [username, { name: 'token', concealed: true }],
  },
  paymentCard: {
    icon: 'credit',
    fields: [
      { name: 'cardholder' },
      { name: 'cardNumber', concealed: true },
      { name: 'expiry' },
      { name: 'securityCode', concealed: true },
    ],
  },
  identity: {
    icon: 'shield',
    fields: [
      { name: 'fullName' },
      { name: 'email' },
      { name: 'phone' },
      { name: 'address', multiline: true },
    ],
  },
  recoveryCodes: { icon: 'shield', fields: [{ name: 'codes', concealed: true, multiline: true }] },
  custom: { icon: 'folder', fields: [] },
};

const multilineFields = new Set<string>(
  Object.values(templates).flatMap(({ fields }) =>
    fields.filter((field) => field.multiline).map((field) => field.name),
  ),
);

export function isMultiline(name: string): boolean {
  return multilineFields.has(name);
}
