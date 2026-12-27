# ADR 0022: Groups of a directory or identity provider

- Status: **Proposed.** Needs a decision of the owner. Nothing of this is implemented
- Date: 2026-12-27

## Context

Companies manage membership in Active Directory or Entra ID and expect the same groups here. [ADR 0011](0011-directories.md) left that out for a reason: when somebody joins a group, the next client that may share its collections hands over the keys without asking. If the directory decided about groups, **whoever controls the directory could read every collection that a mapped group can read**. Today, the directory cannot open anything.

Leaving is different. Taking access away never reveals anything.

## Options

| | Joining | Leaving | A compromised directory can |
| --- | --- | --- | --- |
| 1. As today | by hand | by hand, disabled accounts lose access automatically | disable accounts |
| **2. Suggest joining, automate leaving** | the server lists who should join, a person who manages the group confirms | automatic | take access away |
| 3. Fully automatic | automatic | automatic | **read what mapped groups read** |

## Proposal

Option 2:

1. An owner connects a group here with *one* group there, by its immutable identifier (`objectGUID`, or the object ID in Entra ID), never by name.
2. The server reads members from the directory every hour, or from the group claim at sign-in. Only accounts already linked by identity count, never by email address.
3. Someone who is new there appears as a suggestion. A person who may manage the group confirms, sees which collections open, and can confirm several at once.
4. Whoever is missing there leaves the group here automatically. Keys are replaced as after any other removal.
5. If the answer is incomplete or empty, nothing changes, as with disabling accounts. Entra ID leaves the claim out for people in many groups and refers to Microsoft Graph instead. That counts as incomplete.
6. Roles, duties and trustees are never mapped.
7. Everything is logged with its origin.

Option 3 could be offered later for single groups with a warning, if someone needs it.

## Consequences

- New employees wait until somebody confirms. That is the price for keeping the directory out of the trust boundary.
- Entra ID needs a setting for group claims in the application. Permissions for Microsoft Graph are not needed for the proposal.
- A directory with an error can take access from many people at once. Nothing is lost, but it has to be given back. A limit, for example half of a group, should stop and ask.
