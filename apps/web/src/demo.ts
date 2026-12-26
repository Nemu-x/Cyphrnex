/** Synthetic records for interface development. Replaced by the vault client later. */
export const recordTypes = ['login', 'ssh', 'api', 'note', 'card'] as const;
export type RecordType = (typeof recordTypes)[number];

export type FieldName =
  | 'username'
  | 'password'
  | 'website'
  | 'privateKey'
  | 'token'
  | 'note'
  | 'cardholder'
  | 'cardNumber';

export interface DemoRecord {
  id: string;
  type: RecordType;
  title: string;
  subtitle: string;
  collection: string;
  favorite: boolean;
  fields: { name: FieldName; value: string; concealed?: boolean }[];
}

const SECRET = 'synthetic-value-not-a-secret';

function login(id: string, title: string, username: string, site: string, collection: string) {
  return {
    id,
    type: 'login',
    title,
    subtitle: username,
    collection,
    favorite: false,
    fields: [
      { name: 'username', value: username },
      { name: 'password', value: SECRET, concealed: true },
      { name: 'website', value: site },
    ],
  } satisfies DemoRecord;
}

export const demoRecords: DemoRecord[] = [
  {
    ...login('1', 'Cloudflare', 'infra@example.com', 'dash.example.com', 'Infrastructure'),
    favorite: true,
  },
  { ...login('2', 'GitHub', 'dev-team', 'git.example.com', 'Personal'), favorite: true },
  login('3', 'Grafana', 'monitor@example.com', 'grafana.example.com', 'Infrastructure'),
  login('4', 'Microsoft 365', 'admin@example.com', 'admin.example.com', 'IT Operations'),
  {
    id: '5',
    type: 'ssh',
    title: 'Production SSH',
    subtitle: 'deploy',
    collection: 'Infrastructure',
    favorite: false,
    fields: [
      { name: 'username', value: 'deploy' },
      { name: 'privateKey', value: SECRET, concealed: true },
    ],
  },
  {
    id: '6',
    type: 'note',
    title: 'Service recovery',
    subtitle: 'Recovery notes',
    collection: 'IT Operations',
    favorite: false,
    fields: [{ name: 'note', value: SECRET, concealed: true }],
  },
  {
    id: '7',
    type: 'api',
    title: 'Internal API',
    subtitle: 'svc-api',
    collection: 'Infrastructure',
    favorite: false,
    fields: [{ name: 'token', value: SECRET, concealed: true }],
  },
  {
    id: '8',
    type: 'card',
    title: 'Travel card',
    subtitle: 'Example Holder',
    collection: 'Personal',
    favorite: false,
    fields: [
      { name: 'cardholder', value: 'Example Holder' },
      { name: 'cardNumber', value: SECRET, concealed: true },
    ],
  },
];
