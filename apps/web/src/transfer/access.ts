import type { AccessReason, SourceAccess, SourcePerson } from '@cyphrnex/api-client';
import { combine } from '../organization/names.ts';

/** The account of each person of the other program, or empty for nobody. */
export type Accounts = Record<string, string>;

export interface Rights {
  reads: boolean;
  writes: boolean;
  shares: boolean;
}

export interface Difference {
  /** An account that can do more than the same person could before. */
  gained: (Rights & { account: string })[];
  /** People of the other program who can do less, or who have no account here. */
  lost: SourcePerson[];
}

const none: Rights = { reads: false, writes: false, shares: false };

/** Everyone in the file, once. */
export function peopleOf({ folders }: SourceAccess) {
  const names = folders.flatMap(({ people }) => people.map(({ name }) => name));
  return [...new Set(names)].sort((a, b) => a.localeCompare(b));
}

/** Compares who could use a folder with who can use a collection. */
export function compareAccess(
  people: SourcePerson[],
  accounts: Accounts,
  reasons: AccessReason[],
  self: string,
): Difference {
  const before = new Map<string, Rights>();
  for (const { name, reads, writes, shares } of people) {
    const account = accounts[name];
    if (!account) continue;
    const known = before.get(account) ?? none;
    before.set(account, {
      reads: known.reads || reads,
      writes: known.writes || writes,
      shares: known.shares || shares,
    });
  }
  const now = new Map(
    combine(reasons, 'account').map(({ id, writes, shares }) => [
      id,
      { reads: true, writes, shares },
    ]),
  );
  const gained = [...now].flatMap(([account, rights]) => {
    const old = before.get(account) ?? none;
    const more = {
      reads: rights.reads && !old.reads,
      writes: rights.writes && !old.writes,
      shares: rights.shares && !old.shares,
    };
    // Whoever imports has the content already.
    const isMore = account !== self && (more.reads || more.writes || more.shares);
    return isMore ? [{ account, ...more }] : [];
  });
  const lost = people.filter(({ name, reads, writes, shares }) => {
    const account = accounts[name];
    if (account === self) return false;
    const rights = (account && now.get(account)) || none;
    return (reads && !rights.reads) || (writes && !rights.writes) || (shares && !rights.shares);
  });
  return { gained, lost };
}
