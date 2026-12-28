# ADR 0022: Groups of a directory or identity provider

- Status: **Accepted** by the owner on 2026-12-27: option 2, and option 3 as a switch for each group. External review pending
- Date: 2026-12-27

## Context

Companies manage membership in Active Directory or Entra ID and expect the same groups here. [ADR 0011](0011-directories.md) left that out for a reason: when somebody joins a group, the next client that may share its collections hands over the keys without asking. If the directory decides about a group, **whoever controls the directory can read every collection that this group can read**.

Leaving is different. Taking access away never reveals anything.

## Options

| | Joining | Leaving | A compromised directory can |
| --- | --- | --- | --- |
| 1. As before | by hand | by hand, disabled accounts lose access automatically | disable accounts |
| **2. Suggest joining, automate leaving** | the server lists who should join, a person who manages the group confirms | automatic | take access away |
| **3. Fully automatic, for single groups** | automatic | automatic | **read what these groups read** |

## Decision

**Option 2 for every linked group, and a switch for option 3, off at first.** The page says next to the switch what it means.

1. A group here follows *one* group there. In a directory it is known by its identifier (`objectGUID` or `entryUUID`), so that it can be renamed or moved. To link another group with the same name, remove the link first. At other providers it is known by what they state, in Entra ID the object ID.
2. A directory is asked every hour and at every sign-in with it. Other providers are only heard at sign-in, through the claim `groups` in the ID token. **Microsoft Graph is not used**, so no permissions are needed.
3. Statements count only for accounts that are linked with this provider, never for an email address. Everybody else in the group is managed by hand as before.
4. Whoever belongs there appears as a suggestion. Adding them is the usual change of a group, with the preview of who gains what.
5. Whoever does not belong there any more leaves here without a question. Keys are replaced as after any other removal.
6. An incomplete answer changes nothing: a directory that does not answer, a group it no longer finds, a claim with another form, or the reference that Entra ID sends instead when somebody has too many groups. An answer that is older than a known one is ignored. A missing claim means "no groups" only if this provider has named groups before.
7. With the switch, the server adds people itself, but only confirmed members of the organization. It never invites anybody.
8. Whoever makes a link has the same limits as when changing the group by hand: **nobody joins through an own link**. If that person stops managing people, the automatic joining pauses until another administrator saves the link.
9. Making a link needs the master password. Pointing the provider at another address removes its links.
10. By hand, nobody can contradict the provider: the change is refused with the reason.
11. Roles, duties and trustees are never taken from a provider.
12. Links, joining, leaving and the access that follows are in the event log.

**Amendment of 2026-12-28.** The owner asked for sharing with a group of the company in one step:

- **New collection** can be shared with a group while it is created. For a group of the company, the page creates the group here, its link, the collection and the access, and undoes everything if one of them fails. The account that does this needs the same rights and confirmations as for the single steps.
- In this form, joining without confirmation is **preselected**, with the warning next to it, because sharing with a group of the directory is what the person just asked for. In the form for links it stays off at first.
- Groups of a directory can be found by a part of their name. Their names tell something about the company, so only administrators of an organization may search who have an account linked with this directory, or manage the server. At most 20 are returned, and what is typed is escaped.

**Invitations** can name groups as well. The person joins them when the client of an administrator confirms the invitation, with the rights and limits of whoever invited. Invitations are independent of any provider.

## Consequences

- Without the switch, new employees wait until somebody confirms. With it, the directory belongs to those who have to be trusted, for this group.
- Without a directory, leaving a group in Entra ID takes effect at the next sign-in. Only a required company account makes that certain, and an open session lasts up to twelve hours.
- A mistake in the directory can take access from many people at once. Nothing is lost, but it has to be given back. A limit that stops and asks is not implemented.
- People who are in the group there but not in the organization here are shown to administrators who belong to the same company or manage the server, so that they can be invited. Others do not learn about them.
- In Active Directory, the *primary group* of a person, usually Domain Users, does not list its members. A group without visible members cannot be linked.
- Tested with a synthetic OpenID Connect provider and OpenLDAP. **Nested groups in Active Directory and a real Entra ID are untested.**
