# Authorization model

Status: **implemented** in version 0.3, not externally reviewed. Decisions: [ADR 0006](../adr/0006-administrators.md) for server administrators, [ADR 0009](../adr/0009-teams.md) for organizations. The only definition of access is the view `access_reasons` in `crates/server/migrations/0004_teams.sql`.

## Two questions, answered separately

- **May you?** The server checks rights on every request.
- **Can you?** Only someone holding the right key can decrypt.

A role never implies a key. An administrator who manages members cannot read a collection until someone who holds its key shares it with them.

## Roles

| Role | Manage organization | Manage members | Manage a collection | Read and write |
| --- | --- | --- | --- | --- |
| Owner | yes | yes | where granted | where granted |
| Administrator | name, groups, event log | below administrator | where granted | where granted |
| Manager | no | no | creates collections, otherwise where granted | where granted |
| Member | no | no | where granted | as granted |
| Read-only member | no | no | no | read as granted, never write |

Server administrators configure the installation and create organizations. They get no rights inside the organizations of others.

## Collections and inheritance

- Rights are `read`, `write` and `share`, granted to users or groups on a collection.
- `share` requires `write`, which requires `read`.
- A child collection either **inherits** all grants of its parent or defines **its own complete list**. There is no mixture, so effective access is always explainable from one place.
- Within one list, a user's own and group grants add up. There are no deny rules.
- Personal vaults belong to no organization and never appear in its administration.

- Whoever creates a collection gets all rights in it. Someone who manages access and has the key must always remain.
- Rights inside a collection that is above or below another one never follow from the position alone, only through inheritance.
- Suspended members and disabled accounts have no access. Their entries stay, so that access can be given back.

Psono allows overrides per user. The migration represents them by writing the computed list explicitly on the child collection.

## Invariants

Tested in `authorization.rs` and `hostile_members.rs` in `crates/e2e/tests/e2e`: every role and right against every request, attempts across organizations, and random structures compared with an independent model.

1. Default is denial; unknown users, groups and resources get nothing.
2. No request can reference a resource of another organization, directly or through a group, collection or import.
3. Invited, suspended and removed members have no access.
4. Nobody can widen their own access, manage a collection without the right to share it, or change someone of the same or a higher role. Owners can change everyone.
5. The last owner cannot be removed or demoted.
6. Moving a collection, changing a list, group or role, and ending a pause show who gains access, and require confirmation when anyone does. Moving a record names the target and its organization.
7. Every change of access creates an audit event without secret contents.

These cover the classes of defects published for comparable products, see [ADR 0001](../adr/0001-backend-approach.md).
