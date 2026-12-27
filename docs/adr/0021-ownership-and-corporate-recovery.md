# ADR 0021: Vault ownership and corporate access recovery

- Status: Ordered by the owner on 2026-12-27. The details below were decided while building it. **Not externally reviewed, so not ready for production**
- Date: 2026-12-27
- Replaces the recovery of [ADR 0019](0019-organization-recovery.md). Its part about new account keys stays

## Context

ADR 0019 sealed the **account key** of a member to officers. That key opens everything: the personal vault, and every organization the person belongs to, also other ones. So the design cannot tell personal from corporate secrets, whatever the interface promises. It also needed the consent of each member, and helped nobody whose employee had left without agreeing.

## Decision

### Who owns a record

The collection decides, never the author. There are three kinds:

| | Personal vault | Individual workspace | Shared collection |
| --- | --- | --- | --- |
| Owner | the person | the organization | the organization |
| Normal access | the person | the assigned employee only | whoever is listed |
| Key protected by | account key | HPKE to the employee | HPKE to each reader |
| Corporate recovery | **impossible**, nothing is sealed to anyone else | yes, if switched on | yes, if switched on |
| After the person leaves | stays with the account | stays, closed, until recovered | stays |

Ownership and access are independent. Owners and administrators see that a workspace exists, not what is in it, and hold no key to it.

A workspace is a collection of the organization with an assigned person and **no list of access**. It has nothing above or below it and cannot be shared. To share a record, it is moved. Whoever leaves and comes back gets a new workspace, not the old one.

### Profiles and personal vaults

- The server has a profile, *personal* or *enterprise*. It sets defaults for new organizations: enterprise means workspaces on, personal vaults off. Existing installations stay *personal*.
- The administrator of the server can prohibit personal vaults for everyone, an organization for its members. The strictest rule wins.
- Prohibited means: the server accepts no new or changed record in a personal vault. **What is there stays the property of the person.** They can read, export, move and delete it. Nothing is ever converted. Before the rule applies, the interface says how many people have such records.
- Where personal vaults are allowed, they stay the default place for new records, also beside a workspace. The interface says whom a record belongs to before it is saved.
- Without a personal vault, new records go to the workspace. The client core decides the default, so that web, extension and desktop cannot differ.

### Corporate access recovery

**Keys.** The organization has a recovery key pair. Its private half is sealed to the trustees. Clients seal the key of each **collection of the organization** to the public half. The account key is never involved, so the mechanism has nothing that could open a personal vault, or a collection of another organization.

**Statement.** The key of the organization signs: recovery key, trustees, number of approvals and the previous version. Clients verify it before they seal anything.

**Procedure.**

1. A trustee asks for *one* collection, with a reason. They choose for how long, up to 72 hours.
2. Other trustees approve, as many as the policy says: 0 to 4. The person who asks never counts, nor does the person whose workspace it is. An unanswered request expires after 24 hours.
3. The trustee who asked opens the collection, after confirming the master password. From then on the limited time runs.
4. During that time they can move records to shared collections of the organization, or name a successor. That works for closed workspaces, which become shared collections, and for collections without a working manager. They can neither move records into a workspace, erase them for good, export them nor decide who else has access.
5. They finish, or the time runs out. The next client that may share the collection replaces its key. Records count as exposed until their secrets are changed.

Every step is an event. The employee hears about it by email and cannot stop it, unlike with ADR 0019: the records belong to the organization.

**Trustees** are named by an owner, at least two. Being an owner or administrator does not make anyone a trustee. Whoever leaves, is suspended or disabled stops counting at once, also in open requests: their approvals disappear, and access that depends on them ends.

**New trustees** mean a new key pair. A trustee of the previous version passes the old private key on, sealed to the new public key. Without that, only collections whose readers come online are sealed again. An owner who is no trustee therefore cannot give themselves the old workspaces by naming new trustees.

**Nothing is lost by accident.** Switching recovery off is refused while a closed workspace with records exists. So is removing a member or deleting an account if nobody else would hold a key to such a workspace. What counts is who holds a key, not who can act: a paused or disabled trustee still counts, also an earlier one who has not passed the key on. An owner can decide to lose the records nevertheless.

### Kept apart

| What | How | Gives access to records |
| --- | --- | --- |
| Restoring sign-in | recovery code, or a new second factor from an administrator | only the person's own |
| Personal vault | the person's recovery code. Without it, lost | the person only |
| Corporate access | the procedure above | one collection of the organization |
| Membership | owner or administrator | nobody new |
| Ending sessions | the person, or disabling the account | nobody |
| Handing over ownership | end of a corporate recovery | the named successor |

Somebody who lost master password **and** recovery code gets a new account. Their workspace is recovered and handed over. Their personal vault is lost, which is what "personal" means.

### Administrative duties

Roles stay as they are for keys, and get narrower. *Duties* are added to a role by an owner:

- **Administrator** manages people: invitations, groups, roles below, suspending. No longer the event log and rules.
- **Security officer**: rules of the organization, event log, exposed records. Administrators see the numbers of exposed records as well, because they deal with people who leave.
- **Auditor**: reads event log, structure and rights. Changes nothing.
- **Trustee**: only corporate recovery.

Existing administrators keep both duties, visibly, until an owner takes them away or the role becomes a lower one. No role or duty contains a key, except that administrators share the key that certifies members.

### Secrets that somebody may still know

Records of a collection whose key was replaced used to count as known to former readers until the next change, whatever that was. Now each record contains since which version of the key each of its secrets is the same.

- Changing a title, tag or address, or moving the record, keeps the warning. So does moving a secret between fields and notes, making it visible, or changing the settings of the same authenticator.
- It ends with new secrets, or when a person says that the secret was changed at the service or accepts the risk. Both are logged, nobody verifies them.
- Notes count if there is no other secret, or if they are known to hold an exposed one.
- The server knows only the oldest version for each record, as a number that the client reports. It shows how many records are affected, never which secrets are the same.

### The old recovery

- The migration switches it off: no new agreement, request, approval or code. Existing sealed account keys **stay in the database**, untouched and unreachable, because a migration must not destroy recovery material.
- Members who agreed are told, and can erase their sealed key. Everyone can replace their account key, which erases it as well and makes copies in backups useless for later records.
- The new mechanism uses new key pairs, tables and purposes. An old recovery key opens nothing new.

## What enforces what

| Property | Enforced by |
| --- | --- |
| Recovery cannot open personal vaults | encryption: no key for it exists |
| Recovery cannot open other organizations | encryption: another key pair |
| Only trustees can open a sealed key | encryption |
| Server cannot replace trustees or key | signature of the organization |
| Number of approvals, reason, time limit | **server only** |
| Only one collection per request | **server only**: a trustee's key fits all sealed keys of the organization |

**A trustee who also controls the server or its database can read every collection of the organization that is sealed, alone.** The interface says so to owners and trustees. The number of approvals protects against a single dishonest trustee with an honest server.

### Why no threshold encryption

Looked for on 2026-12-27. [vsss-rs](https://docs.rs/crate/vsss-rs/4.3.7) says that its audit is not finished, [shamirs](https://github.com/wavefnx/shamirs) and [sskr](https://docs.rs/crate/sskr/0.3.2/source/SECURITY-REVIEW.md) had no formal one, and we found no maintained and reviewed implementation of threshold decryption for X25519. Sharing a secret is also only a part: distributing, checking, replacing and combining the shares would be a protocol of our own. So the number of approvals is a rule of the server, and nothing in the interface calls it more.

A question for the external review: sealing each key once for every sufficient group of trustees, in layers, would need only HPKE. With 3 of 5 that is 10 layered copies, and any change of trustees needs all of them again.

## Limits

- Owners name the trustees. An owner who names accomplices gets access to what is sealed from then on. The log and all trustees see it.
- Everyone with the signing key of the organization, which includes administrators, could sign a statement. That only owners may is a rule of the server.
- A malicious server can show an old statement, with trustees who were removed. Clients have no memory between sessions to notice it.
- A collection is recoverable only after a client that may share it was online once with recovery switched on. The interface shows which are not.
- Losing all trustees loses closed workspaces. Name one more than the policy needs. A backup copy of the recovery key on paper was considered and left out: one sheet would open everything, without any approval or trace.
- Nothing that somebody read can be taken back. Changing the key in Cyphrnex does not change a password at a website.
- Whoever delivers modified web code can read everything, see the [threat model](../THREAT-MODEL.md).

- A malicious employee can seal garbage instead of the key of the own workspace. That is noticed when a trustee opens it.
- An earlier trustee can pass on garbage as well. The present trustees then believe that they can open old workspaces.
- A malicious server decides who counts as a reader of a **shared** collection, see [ADR 0009](0009-teams.md). For a workspace, clients seal keys only to its person and to confirmed trustees. A server that calls a shared collection a workspace, and hides its readers, can still make somebody save a record there.
- A trustee who joins the readers while others are online gets the key from their clients, too, not only from the sealed copy.
- Naming other trustees does not replace the keys of collections. Somebody who opened one as a trustee knows its key until it is replaced, which happens when their access ends.
- The workspace of a trustee can only be recovered if enough others remain: two more than the number of approvals. The interface says so.
- Typing an old password again, after another one in between, is not recognized as old. Exports do not contain since when a secret is the same, so an import starts anew.
- Records from before this version count as exposed by their last change, even if they have no secrets, until they are saved again.

## Consequences

- The interface must say "belongs to the organization, and can be opened by trustees" wherever a workspace is offered.
- Formats: purposes 28 to 34 in `crates/crypto/src/context.rs`, with test vectors of the second implementation.
- Older clients do not know workspaces. They must be updated together with the server.
