# ADR 0005: Cryptographic design

- Status: **Proposed**, needs the project owner's approval, then an external review
- Date: 2026-12-26
- Design: [cryptography.md](../architecture/cryptography.md)

## Already decided by the project owner

- A personal recovery code is the default. Organization recovery is optional, enabled explicitly and visible to members.
- A separate master password is required even when signing in through Microsoft 365 or LDAP.

## Proposed decisions

| Question | Decision | Rejected alternative and reason |
| --- | --- | --- |
| How does the server verify the master password? | OPAQUE | Splitting an Argon2id result into a sign-in key and an unlock key is simpler and has no server secret to lose. However, a stolen database is enough to start guessing passwords, and the scheme is not a published standard |
| Which keys protect shared data? | One key per collection and one per record | One key per organization: separation would rest on the server alone, unlike in Psono |
| Do groups have keys? | Not in version 1 | Group keys scale better, but complicate removal and nesting |
| Who vouches for public keys? | Secret in the invitation link plus signed membership | Trusting the server's directory would let it read shared data |
| Are records signed? | Yes, from the first version | Adding signatures later would leave old records unverifiable |
| Post-quantum protection? | Prepared through suite identifiers, not included | The available hybrid methods are still drafts |

## Consequences

- Losing the OPAQUE server secret locks out every master password. Backup and restore must cover it before anyone relies on the system.
- Sharing with a new member may wait until an authorized member is online.
- opaque-ke 4.0.1 depends on an older generation of the RustCrypto crates, so two generations coexist for now.
- The design combines published standards, but the combination is ours. That is why an external review is a release gate.

## Implementation order after approval

1. `crates/crypto`: formats, key wrapping, record encryption and test vectors, without network or storage.
2. PostgreSQL schema, registration, OPAQUE sign-in, sessions and MFA.
3. Personal vault, end to end.
4. Organizations, invitations, sharing and rotation.
5. Organization recovery.
