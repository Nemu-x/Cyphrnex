import {
  CodedError,
  type AccessChange,
  type AccessEntry,
  type AccessReason,
  type CollectionSummary,
  type Grant,
  type Group,
  type GroupLink,
  type MemberEntry,
  type Organization,
  type OrganizationDetails,
  type OrganizationSummary,
  type RecordSummary,
} from '@cyphrnex/api-client';
import { refuse } from './administration.ts';
import type { Log } from './log.ts';

export interface DemoCollection {
  id: string;
  name: string;
  parent: string | null;
  inherits: boolean;
  workspaceOf: string | null;
}

export interface State {
  members: MemberEntry[];
  invitations: OrganizationDetails['invitations'];
  groups: Group[];
  collections: DemoCollection[];
  grants: OrganizationDetails['grants'];
}

interface Records {
  /** All of them, whoever may see them. */
  all: () => RecordSummary[];
  erase: (records: string[]) => Promise<void>;
}

/**
 * Who has access and why, with the rules of the server in short: the list of a
 * collection counts, or the one it inherits, for active members only.
 */
function reasonsOf({ members, groups, collections, grants }: State): AccessReason[] {
  const active = members.filter(({ suspended, disabled }) => !suspended && !disabled);
  return collections.flatMap((collection): AccessReason[] => {
    let source = collection;
    while (source.inherits) {
      const parent = collections.find(({ id }) => id === source.parent);
      if (!parent) return [];
      source = parent;
    }
    const base = { collection: collection.id, source: source.id };
    return active.flatMap(({ account, role }): AccessReason[] => {
      if (collection.workspaceOf !== null) {
        if (collection.workspaceOf !== account) return [];
        return [{ ...base, account, group: null, writes: true, shares: false, kind: 'workspace' }];
      }
      return grants
        .filter(({ collection: id }) => id === source.id)
        .filter(({ grant }) =>
          grant.group === null
            ? grant.account === account
            : groups.some(({ id, members }) => id === grant.group && members.includes(account)),
        )
        .map(({ grant: { group, writes, shares } }) => ({
          ...base,
          account,
          group,
          writes: writes && role !== 'readOnly',
          shares: shares && role !== 'readOnly',
          kind: 'list' as const,
        }));
    });
  });
}

export function accessOf(state: State): AccessEntry[] {
  const entries = new Map<string, AccessEntry>();
  for (const { collection, account, writes, shares } of reasonsOf(state)) {
    const key = `${collection} ${account}`;
    const entry = entries.get(key) ?? {
      collection,
      account,
      reads: true,
      writes: false,
      shares: false,
    };
    entry.writes ||= writes;
    entry.shares ||= shares;
    entries.set(key, entry);
  }
  return [...entries.values()];
}

const same = (one: AccessEntry, other: AccessEntry) =>
  one.collection === other.collection && one.account === other.account;
const covers = (one: AccessEntry, other: AccessEntry) =>
  same(one, other) && one.writes >= other.writes && one.shares >= other.shares;

function required<T>(value: T | undefined): T {
  if (value === undefined) throw new CodedError('notFound');
  return value;
}

/** One organization in memory. Everything about access works, handing over keys does not. */
export function createDemoOrganization(
  own: string,
  state: State,
  summary: OrganizationSummary,
  links: GroupLink[],
  log: Log,
  records: Records,
) {
  const emailOf = (account: string) =>
    summary.people.find((person) => person.account === account)?.email ?? '';
  const providers = [{ id: 'entra', name: 'Example Ltd (Entra ID)', directory: false }];

  /** Refuses what the server refuses, and shows first who gains something. */
  function change(update: (draft: State) => void, seen: AccessEntry[] | null): AccessChange {
    const draft = structuredClone(state);
    update(draft);
    const before = accessOf(state);
    const after = accessOf(draft);
    if (!draft.members.some(({ role, suspended }) => role === 'owner' && !suspended)) {
      throw new CodedError('lastOwner');
    }
    const orphaned = draft.collections.some(
      ({ id, workspaceOf }) =>
        workspaceOf === null && !after.some((entry) => entry.collection === id && entry.shares),
    );
    if (orphaned) throw new CodedError('lastManager');
    const gained = after.filter((entry) => !before.some((known) => covers(known, entry)));
    const lost = before
      .filter((entry) => !after.some((left) => covers(left, entry)))
      .map(
        (entry) =>
          after.find((left) => same(left, entry)) ?? {
            ...entry,
            reads: false,
            writes: false,
            shares: false,
          },
      );
    const applied =
      seen === null || gained.every((entry) => seen.some((known) => covers(known, entry)));
    if (applied) {
      Object.assign(state, draft);
      for (const [kind, entries] of [
        ['accessGained', gained],
        ['accessLost', lost],
      ] as const) {
        for (const { collection, account } of entries) {
          log.add({ kind, collection, subject: emailOf(account) });
        }
      }
    }
    return { gained, lost, applied };
  }

  const countIn = (collection: string) =>
    records.all().filter((record) => record.collection === collection && record.deletedAt === null)
      .length;
  const owned = ({ id, workspaceOf }: DemoCollection) => ({
    id,
    workspaceOf,
    closed: false,
    records: countIn(id),
    recoverable: true,
  });

  const organization: Organization = {
    details: () =>
      Promise.resolve(
        structuredClone({
          ...state,
          collections: state.collections.map(({ id, parent, inherits, workspaceOf }) => ({
            id,
            parent,
            inherits,
            workspaceOf,
            closed: false,
          })),
          reasons: reasonsOf(state),
        }),
      ),
    events: log.load,
    async rename(name) {
      await Promise.resolve();
      summary.name = name;
      log.add({ kind: 'organizationRenamed', detail: name });
    },
    async setRules(rules) {
      await Promise.resolve();
      Object.assign(summary, rules);
      log.add({ kind: 'rulesChanged' });
    },
    personalVaults: () => Promise.resolve({ accounts: state.members.length }),
    async setDuties(account, duties) {
      await Promise.resolve();
      required(state.members.find((member) => member.account === account)).duties = duties;
      if (account === own) summary.duties = duties;
      log.add({ kind: 'dutiesChanged', subject: emailOf(account) });
    },
    async offboarding(account) {
      await Promise.resolve();
      const member = required(state.members.find((known) => known.account === account));
      const access = accessOf(state);
      const collections = access
        .filter((entry) => entry.account === account)
        .map(({ collection }) => required(state.collections.find(({ id }) => id === collection)));
      const shared = collections.filter(({ workspaceOf }) => workspaceOf === null);
      const workspace = collections.find(({ workspaceOf }) => workspaceOf !== null);
      return {
        account,
        email: member.email,
        role: member.role,
        suspended: member.suspended,
        disabled: member.disabled,
        sessions: 1,
        groups: state.groups.filter(({ members }) => members.includes(account)).map(({ id }) => id),
        collections: shared.map(({ id }) => id),
        onlyManager: shared
          .filter(({ id }) =>
            access
              .filter((entry) => entry.collection === id && entry.shares)
              .every((entry) => entry.account === account),
          )
          .map(({ id }) => id),
        records: collections.reduce((sum, { id }) => sum + countIn(id), 0),
        workspace: workspace ? owned(workspace) : null,
        trustee: summary.recovery?.trustees.some((known) => known.account === account) ?? false,
        neededFor: 0,
        lastOwner:
          member.role === 'owner' &&
          state.members.filter(({ role }) => role === 'owner').length < 2,
      };
    },
    exposure: () => Promise.resolve({ collections: [], people: [], rotated: 0, accepted: 0 }),
    remove: refuse,
    async invite(email, role, groups) {
      await Promise.resolve();
      if (state.members.some((member) => member.email === email)) {
        throw new CodedError('emailTaken');
      }
      state.invitations = state.invitations.filter((open) => open.email !== email);
      const id = crypto.randomUUID();
      state.invitations.push({ id, email, role, accepted: false, expired: false, groups });
      log.add({ kind: 'memberInvited', subject: email });
      return `https://vault.example.com/#join=${id}.demo`;
    },
    async withdraw(id) {
      await Promise.resolve();
      const open = required(state.invitations.find((known) => known.id === id));
      state.invitations = state.invitations.filter((known) => known !== open);
      log.add({ kind: 'memberInvitationWithdrawn', subject: open.email });
    },
    async changeMember(account, { role, suspended }, seen) {
      await Promise.resolve();
      const result = change((draft) => {
        const member = required(draft.members.find((known) => known.account === account));
        Object.assign(member, { role, suspended });
      }, seen);
      if (result.applied) log.add({ kind: 'memberChanged', subject: emailOf(account) });
      return result;
    },
    handOver: refuse,
    async removeMember(account) {
      await Promise.resolve();
      if (account === own) throw new CodedError('notInDemo');
      change((draft) => {
        draft.members = draft.members.filter((member) => member.account !== account);
        draft.grants = draft.grants.filter(({ grant }) => grant.account !== account);
        for (const group of draft.groups) {
          group.members = group.members.filter((member) => member !== account);
        }
      }, null);
      for (const { people } of links) {
        for (const person of people) if (person.account === account) person.joined = false;
      }
      log.add({ kind: 'memberRemoved', subject: emailOf(account) });
    },
    async saveGroup({ id, name, members }, seen) {
      await Promise.resolve();
      const result = change((draft) => {
        if (id === null) draft.groups.push({ id: crypto.randomUUID(), name, members });
        else {
          Object.assign(required(draft.groups.find((group) => group.id === id)), { name, members });
        }
      }, seen);
      if (result.applied) {
        log.add({ kind: id === null ? 'groupCreated' : 'groupChanged', detail: name });
      }
      return result;
    },
    async removeGroup(id) {
      await Promise.resolve();
      const { name } = required(state.groups.find((group) => group.id === id));
      change((draft) => {
        draft.groups = draft.groups.filter((group) => group.id !== id);
        draft.grants = draft.grants.filter(({ grant }) => grant.group !== id);
      }, null);
      await organization.unlinkGroup(id);
      log.add({ kind: 'groupDeleted', detail: name });
    },
    groupLinks: () => Promise.resolve(structuredClone({ providers, links })),
    async linkGroup(group, link) {
      await organization.unlinkGroup(group);
      // As if the group there had the same people.
      const { members } = required(state.groups.find(({ id }) => id === group));
      const people = members.map((account) => ({
        account,
        email: emailOf(account),
        belongs: true,
        joined: true,
      }));
      links.push({ ...link, group, paused: false, linkedBy: own, people });
      log.add({ kind: 'groupLinked', detail: link.external });
    },
    async unlinkGroup(group) {
      await Promise.resolve();
      const index = links.findIndex((link) => link.group === group);
      if (index < 0) return;
      links.splice(index, 1);
      log.add({ kind: 'groupUnlinked' });
    },
    async searchGroups(_provider, text) {
      await Promise.resolve();
      return ['Designers', 'Finance', 'Helpdesk', 'Network administrators']
        .filter((title) => title.toLowerCase().includes(text.toLowerCase()))
        .map((title) => ({ title, name: `CN=${title},OU=Groups,DC=example,DC=com` }));
    },
    async createCollection({ name, parent, inherits }) {
      await Promise.resolve();
      const id = crypto.randomUUID();
      const grant: Grant = { account: own, group: null, writes: true, shares: true };
      change((draft) => {
        draft.collections.push({ id, name, parent, inherits, workspaceOf: null });
        if (!inherits) draft.grants.push({ collection: id, grant });
      }, null);
      log.add({ kind: 'collectionCreated', collection: id });
      return id;
    },
    async renameCollection(id, name) {
      await Promise.resolve();
      required(state.collections.find((known) => known.id === id)).name = name;
      log.add({ kind: 'collectionRenamed', collection: id });
    },
    async changeAccess(id, { parent, inherits, grants }, seen) {
      await Promise.resolve();
      const result = change((draft) => {
        // A collection cannot lie in itself.
        for (let at: string | null = parent; at !== null;) {
          if (at === id) throw new CodedError('badRequest');
          at = required(draft.collections.find((known) => known.id === at)).parent;
        }
        const collection = required(draft.collections.find((known) => known.id === id));
        Object.assign(collection, { parent, inherits });
        draft.grants = draft.grants.filter((known) => known.collection !== id);
        if (!inherits) draft.grants.push(...grants.map((grant) => ({ collection: id, grant })));
      }, seen);
      if (result.applied) log.add({ kind: 'collectionAccessChanged', collection: id });
      return result;
    },
    async removeCollection(id, withRecords) {
      const inside = records.all().filter(({ collection }) => collection === id);
      if (
        state.collections.some(({ parent }) => parent === id) ||
        (inside.length > 0 && !withRecords)
      ) {
        throw new CodedError('notEmpty');
      }
      await records.erase(inside.map((record) => record.id));
      state.collections = state.collections.filter((known) => known.id !== id);
      state.grants = state.grants.filter(({ collection }) => collection !== id);
      log.add({ kind: 'collectionDeleted', collection: id });
    },
    recoveryOverview: () =>
      Promise.resolve({ collections: state.collections.map(owned), requests: [] }),
    setUpRecovery: refuse,
    turnOffRecovery: refuse,
    passOnRecovery: refuse,
    requestAccess: refuse,
    approveAccess: refuse,
    openAccess: refuse,
    handOverWorkspace: refuse,
    finishAccess: refuse,
    eraseOldAgreement: refuse,
  };

  /** What the account sees now. */
  function collections(): CollectionSummary[] {
    const access = accessOf(state).filter(({ account }) => account === own);
    return access.map(({ collection, writes, shares }) => {
      const { id, name, parent, workspaceOf } = required(
        state.collections.find((known) => known.id === collection),
      );
      return {
        id,
        organization: summary.id,
        parent: access.some((entry) => entry.collection === parent) ? parent : null,
        name,
        workspaceOf,
        recoveredUntil: null,
        recoverable: true,
        default: false,
        writes,
        accepts: writes,
        shares,
        exports: true,
        outdated: false,
      };
    });
  }

  return { organization, collections };
}
