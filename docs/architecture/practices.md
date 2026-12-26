# Security practices compared with Bitwarden

Bitwarden documents its practices publicly. We adopt what fits, but **no code**: its server is under AGPL-3.0 and its clients under GPL-3.0, except for the `bitwarden_license` directories, which have a separate commercial license. Our protocol and data model differ anyway. Sources, read on 2026-12-26: [white paper](https://bitwarden.com/help/bitwarden-security-white-paper/), [policies](https://bitwarden.com/help/policies/), [KDF](https://bitwarden.com/help/kdf-algorithms/), [account recovery](https://bitwarden.com/help/account-recovery/).

| Practice | Bitwarden | Cyphrnex |
| --- | --- | --- |
| Password hardening | PBKDF2 with 600,000 rounds, or Argon2id with 32 MiB, 6 passes, 4 lanes | Argon2id with at least 64 MiB, 3 passes, 1 lane |
| What the server learns at sign-in | A hash of the master password | Nothing that can be replayed, through OPAQUE |
| Administrators and vaults | Cannot see master passwords | Same, tested |
| Two-step login | Recommended, can be required by policy | **Missing**, first in 0.2, required for administrators |
| Check for leaked master passwords | Have I Been Pwned | Planned for 0.2, optional, because installations may be offline |
| Session and vault timeout | Policy | Fixed at 10 minutes, session 1 hour. Policy in 0.2 |
| Master password requirements | Policy | At least 12 characters. Policy in 0.2 |
| Event log | Paid plans | Planned for 0.3, for everyone |
| Required single sign-on | Policy | Planned with identity providers |
| Account recovery by the organization | Optional enrolment, visible to members | Same principle, decided in ADR 0005, not built |
| Restricting export and sharing | Policies | With organizations |
| Trusted devices instead of a master password | Yes | Needs its own ADR |
