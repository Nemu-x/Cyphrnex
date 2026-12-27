# ADR 0011: Directories (LDAP and Active Directory)

Status: **accepted** within the approved roadmap, 2026-12-26. Not externally reviewed. Reversible.

## Context

Many companies run Active Directory or another LDAP directory without an OpenID Connect provider in front of it. LDAP has no redirect: somebody has to pass the password to the directory.

## Decision

1. **A directory is another identity provider.** Everything in [ADR 0010](0010-company-sign-in.md) applies: it proves an identity, the master password stays, links need both.
2. **The server passes the directory password on** and forgets it. It is asked for on a page of its own, so that nobody confuses it with the master password. **A compromised server can read it.** With an OpenID Connect provider it could not, so that is the better choice where one exists.
3. **Connections are always encrypted**, with `ldaps` or StartTLS, and the certificate is always checked. There is no setting to turn that off. Companies with an own certificate authority add its certificate.
4. **People are found by an account for searching**, by address, user principal name, account name or `uid`. Exactly one person must match. Then the server signs in as that person to check the password. Empty passwords are refused, because directories treat them as anonymous.
5. **The identity is `objectGUID` or `entryUUID`**, which stay when somebody gets another name or address.
6. **A filter decides who may sign in**, for example the members of a group.
7. **Five wrong passwords for a person in 15 minutes**, under whichever name, stop further attempts, so that nobody can lock people out of the directory through Cyphrnex.
8. **People who leave are disabled**, if switched on: every hour the server looks for the linked people. Whoever is missing, disabled or outside the filter loses the account and all sessions. The directory must first prove that it works by finding anybody. Administrators are never disabled this way, and nobody is enabled automatically.

## Alternatives

- *Kerberos or NTLM.* No password would reach the server, but it needs a domain membership and native libraries, and works only in the office.
- *Copying all people of the directory.* Not needed: accounts exist only for people with a master password.
- *Groups of the directory as groups of organizations.* Useful, but adding someone to a group hands over keys. Whoever controls the directory could then read collections. Has a design of its own since: [ADR 0022](0022-groups-of-directories.md).

## Consequences

- A directory whose filter still finds somebody, but not everybody, disables the others. An administrator can enable them again. Nothing is deleted.
- Accounts that expired in Active Directory cannot sign in, but are only disabled automatically once the directory marks them as disabled.
- `ldap3` (MIT or Apache-2.0) uses the same TLS library as the rest of the server.
