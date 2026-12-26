# Internal security review, milestone 0.3

2026-12-26. Scope: organizations, invitations, groups, collections, key handover and rotation, event log, in the server, the client core and the web vault. A second reviewer who had not written the code did it. That was another automated review. **It does not replace an independent audit.**

## Fixed

The reviewer reproduced the findings about the server and the client core with tests that passed while the defect existed, except where noted. Their counterparts in `crates/e2e/tests/e2e/hostile_members.rs` demand the correct behaviour. The interface is covered by `apps/web/src/organization/Organizations.test.tsx`.

| Severity | Finding | Fix |
| --- | --- | --- |
| **High** | Someone who managed access, but was not allowed to change records, could make a collection unreadable for everyone: with a name that cannot be decrypted, or by replacing the key with garbage | Managing access now includes changing records, also enforced by the database, so nobody destroys more than they may delete anyway. A broken name or chain of old keys no longer hides the collection |
| **High** | The only person who could share a collection could be removed after pausing them first, or while their successor had no key yet. Nobody could read the records any more | Removing someone needs another active manager **who has the key**. Pausing still always works |
| **Medium** | A key that does not open locked its recipient out for ever, because a stored key was never replaced | The client reports it and the next manager seals it again. The event log shows the report |
| **Medium** | A malicious server could name any member as an administrator, and clients would hand over the key that decides whose keys are trusted, without asking | Never automatic. An administrator sees the certified address and decides |
| **Medium** | One member with an invalid certificate stopped the replacement of keys after someone had left, without any message | Such readers are left out and wait. Failures are shown, and collections whose key is still to be replaced are marked |
| **Medium** | A stolen session could invite an owner, or give someone a higher role | The master password is needed again |
| **Medium** | Invitations stayed valid after the person who sent them had been removed, paused or demoted | They count only as long as the inviter may still send them. Accepted ones expire after 30 days |
| **Medium** | Raising a role or ending a pause brought stored rights back without a preview or an event. Changing a list without an immediate effect left no trace | Both show who gains access first and are logged. Every change of a list has its own event |
| **Medium** | The editor saved new records into a shared collection if the personal vault was missing, without showing it. Found by reading, not reproduced before the fix | Only the personal vault or the collection being viewed is suggested. Otherwise a choice is necessary. Choices name the organization |
| Low | A change could be saved while its author was being removed | Writing and changing access wait for each other |
| Low | A new organization with the identifier of a deleted one could read its events | Such identifiers are refused |
| Low | Handing over the key of the administrators was not logged. Repeated recipients filled the log | Logged. Only keys that were stored count |
| Low | Administrators could replace the open invitation of an owner | Needs the same rights as withdrawing it |
| Low | Managers of a nested collection could move it to the top level without the role for it | Needs the role |

## Accepted or open

| Severity | Finding | Decision |
| --- | --- | --- |
| Medium | Whoever manages access to a collection can still make it unusable, by replacing the key with garbage or deleting everything | Inherent to the right. Grant it to few people and keep [backups](../operations/backup.md) |
| Medium | Roles are only claimed by the server, not signed | The interface asks before the decisive key is handed over. Signed roles would extend the cryptographic design, which needs a decision of the owner |
| Low | The confirmation of a change is not tied to the preview. If someone else changes a group in between, more people may gain access than shown | Fixed in 0.4: only what the preview has shown is carried out, otherwise there is a new preview |
| Low | A malicious server can ignore that an invitation was withdrawn or is too old | Documented. The person still needs the link |
| Low | Administrators of an organization learn from an invitation link whether an address has an account | Accepted: they invite these people, and it decides whether an account has to be created |
| Info | The events of a deleted organization can no longer be read in the interface. The log of the server shows who deleted it | They stay in the database until they expire |

## Checked without findings

Isolation of organizations; binding of certificates, invitations, pinned and sealed keys to their context; single use of invitations; ending of access on the server; export as CSV; who may read events; cycles and empty values in the computation of access.

Not covered: load, side channels, the extension with shared collections, an upgrade of a real installation of 0.2.
