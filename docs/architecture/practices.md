# Security practices compared with Bitwarden

Bitwarden documents its practices publicly. We adopt what fits, but **no code**: its server is under AGPL-3.0 and its clients under GPL-3.0, except for the `bitwarden_license` directories, which have a separate commercial license. Our protocol and data model differ anyway. Sources, read on 2026-12-26: [white paper](https://bitwarden.com/help/bitwarden-security-white-paper/), [policies](https://bitwarden.com/help/policies/), [KDF](https://bitwarden.com/help/kdf-algorithms/), [account recovery](https://bitwarden.com/help/account-recovery/).

| Practice | Bitwarden | Cyphrnex |
| --- | --- | --- |
| Password hardening | PBKDF2 with 600,000 rounds, or Argon2id with 32 MiB, 6 passes, 4 lanes | Argon2id with at least 64 MiB, 3 passes, 1 lane |
| What the server learns at sign-in | A hash of the master password | Nothing that can be replayed, through OPAQUE |
| Administrators and vaults | Cannot see master passwords | Same, tested |
| Two-step login | Recommended, can be required by policy | Authenticator apps and passkeys. Always required for administrators, for others by rule |
| Check for leaked master passwords | Have I Been Pwned | Left out: installations may be offline, and no part of a password may leave the device. Easily guessed ones are refused |
| Session and vault timeout | Policy | Choice of the person, limited by a rule |
| Master password requirements | Policy | At least 12 characters, more by rule, and not easy to guess |
| Event log | Paid plans | For everyone, with filter and export |
| Required single sign-on | Policy | Planned with identity providers |
| Account recovery by the organization | Optional enrolment, visible to members | Different: nobody recovers accounts. Trustees open single collections of the organization, never personal vaults, see [ADR 0021](../adr/0021-ownership-and-corporate-recovery.md) |
| Restricting export and sharing | Policies | Sharing by right and role. Rules for export come with the export |
| Trusted devices instead of a master password | Yes | Needs its own ADR |
