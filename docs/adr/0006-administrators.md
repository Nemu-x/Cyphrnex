# ADR 0006: Administrators

Status: **accepted**, 2026-12-26. The owner asked for a self-hosted product that an IT department sets up through a first administrator. The details below are reversible.

## Context

Cyphrnex is installed by companies for themselves, not offered as a service. Open registration has no place there. Somebody has to manage people and, later, identity providers, without gaining access to vaults.

## Decision

1. **First start.** While a server has no administrator, it shows a setup page. The first account becomes the administrator. It needs the setup code from the server's `.env`, because otherwise the first stranger who finds the address would own the server. Afterwards the code is useless.
2. **Everyone else needs an invitation.** It belongs to one email address, works once, expires after seven days, and is stored as a hash. There is no open registration.
3. **Ways to become an administrator:** the setup, an invitation, the decision of another administrator, or the command `grant-admin` for people with access to the server. A group from the identity provider follows with single sign-on.
4. **One active administrator always remains.** One local administrator must stay usable when the identity provider fails.
5. **Administrators hold no keys.** They manage accounts but cannot open vaults or see master passwords. Organization recovery stays optional and visible, see [ADR 0005](0005-cryptographic-design.md).
6. Rights are read from the database for every request, so withdrawing them takes effect at once.

## Identity providers

All of them are configured in the administration, and all of them only prove identity. The master password is still needed to decrypt, as decided in ADR 0005.

| Protocol | Notes |
| --- | --- |
| OpenID Connect | Done, see [ADR 0010](0010-company-sign-in.md). Covers Microsoft Entra ID, Keycloak, Authentik, Google |
| LDAP and Active Directory | Done, see [ADR 0011](0011-directories.md). Sign-in, limited to a group if wanted, and disabling accounts that disappear |
| SAML 2.0 | Last. Its XML signatures have a long history of severe flaws, and common libraries bring C code. Needs its own ADR and library review |

A directory can narrow rights automatically, but an unreachable directory never widens them.

## Consequences

- Someone who controls the administrator's account can lock people out, but not read their records. MFA for administrators therefore comes first in milestone 0.2.
- Email delivery is not required. Administrators pass on the codes themselves.
