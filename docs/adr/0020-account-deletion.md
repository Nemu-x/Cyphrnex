# ADR 0020: Deleting accounts

- Status: Ordered by the owner on 2026-12-27. The details were decided while building it
- Date: 2026-12-27

## Decision

- Administrators of the server can delete an account, after entering their master password again. The account must be disabled first. Disabling can be undone, so a mistake shows before anything is lost. Nobody can delete the own account.
- The row in the database is really deleted, with the personal vault, files, sessions, factors, codes, company accounts and memberships.
- In organizations, it is the same as removing the member: records stay, and the next client that may share replaces the keys the person knew. An organization where the person was the only member is erased, because nobody else has its keys.
- The deletion is refused while the person is the last owner of an organization with other members, or the last one who can share a collection. Someone else has to take over first.

**What remains**

- The certificates in organizations: address, identifier and public keys, signed by the organization. Without them, records that the person wrote for others could not be verified any more.
- The address in the event log, until the events expire.
- Everything in backups, until they are deleted. A restored backup brings the account back.

The address can be used again. Whoever registers with it is a new account without any rights of the old one.

## Alternatives

- *Keep an emptied account.* Every place that lists people would have to know about it. Forgetting one would bring somebody back to life.
- *Delete the certificates too.* Clients would refuse shared records.

## Consequences

- People cannot delete their own account yet. They ask an administrator.
- An organization whose only owner is gone cannot be given to somebody else. Name two owners.
