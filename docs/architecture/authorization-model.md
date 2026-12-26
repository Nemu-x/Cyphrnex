# Authorization model

Status: **draft for review**. Only server administrators ([ADR 0006](../adr/0006-administrators.md)) and personal vaults are implemented.

## Two questions, answered separately

- **May you?** The server checks rights on every request.
- **Can you?** Only someone holding the right key can decrypt.

A role never implies a key. An administrator who manages members cannot read a collection until someone who holds its key shares it with them.

## Roles

| Role | Manage organization | Manage members | Manage a collection | Read and write |
| --- | --- | --- | --- | --- |
| Owner | yes | yes | where granted | where granted |
| Administrator | policies and identity | below administrator | where granted | where granted |
| Collection manager | no | no | assigned collections | assigned collections |
| Member | no | no | no | as granted |
| Read-only member | no | no | no | read as granted, never write |

Server administrators configure the installation. They get no rights inside organizations.

## Collections and inheritance

- Rights are `read`, `write` and `share`, granted to users or groups on a collection.
- `write` and `share` both require `read`.
- A child collection either **inherits** all grants of its parent or defines **its own complete list**. There is no mixture, so effective access is always explainable from one place.
- Within one list, a user's own and group grants add up. There are no deny rules.
- Personal vaults belong to no organization and never appear in its administration.

Psono allows overrides per user. The migration represents them by writing the computed list explicitly on the child collection.

## Invariants to test

1. Default is denial; unknown users, groups and resources get nothing.
2. No request can reference a resource of another organization, directly or through a group, collection or import.
3. Invited, suspended and removed members have no access.
4. Nobody can grant more than they hold, or change someone of a higher role.
5. The last owner cannot be removed or demoted.
6. Moving a record or collection shows who gains access, and requires confirmation when anyone does.
7. Every change of access creates an audit event without secret contents.

These cover the classes of defects published for comparable products, see [ADR 0001](../adr/0001-backend-approach.md).
