# ADR 0007: Second factors, sessions and changes to an account

Status: **accepted** within the approved roadmap, 2026-12-26. Reversible except for the stored formats.

## Decision

Amended on 2026-12-29 by [ADR 0024](0024-company-accounts-without-a-master-password.md): a passkey can also open the vault and confirm sensitive changes.

1. **A second factor protects the sign-in, not the encryption.** It is checked by the server after OPAQUE has verified the master password. Until then the server releases no key material and no records. It does not help against someone who holds the database *and* the server secret.
2. **Factors:** authenticator apps (TOTP, RFC 6238), any number of passkeys, and ten single-use backup codes with 80 random bits each. Passkeys require user verification, so holding a device is not enough. Email and SMS codes are left out: they are weaker, and email is not required to run Cyphrnex.
3. **Administrators always need one**, others if a rule says so. Whoever lacks a required factor can only set one up; everything else is denied on the server.
4. **TOTP secrets are encrypted with a key derived from the server secret** (HKDF-SHA256, XChaCha20-Poly1305, bound to the account). The server has to know them to check codes, so this protects a stolen database only. Backup codes are stored as SHA-256 hashes, which is sufficient for random values of that size.
5. **Every code works once.** The server stores the last accepted time step.
6. **Attempts are limited** to five per sign-in and ten wrong ones in 15 minutes per account, whatever address they come from, counted separately from the password. A successful sign-in of the owner does not reset the counter. Someone who knows the password can therefore lock the owner out for 15 minutes. That is preferable to unlimited guessing.
7. **Sensitive changes need the master password again** if it was last proven more than ten minutes ago: password, recovery code, factors, backup codes, and for administrators inviting people, changing accounts and rules, and resetting factors. Confirming the password and changing credentials **replace the session token**, so a stolen copy ends when the session gains rights. A copy stolen within ten minutes after signing in can still be used until then.
8. **Changing credentials ends all other sessions** and invalidates every sign-in and recovery that was started earlier, through a version number on the account.
9. **Recovery codes do not remove the second factor.** Someone who has lost both factor and backup codes needs an administrator, or the command `reset-second-factor` on the server. A reset ends all sessions and gives nobody access to the vault.

## Libraries

- `totp-rs` for codes, `webauthn-rs` for passkeys. The latter is under MPL-2.0, which may be combined with AGPL-3.0 code; changed files would have to be published. Neither is altered.
- `zxcvbn` estimates the strength of passwords on the device. A new master password needs at least 3 of 4 points. It does not know leaked passwords, and rates several related words joined together too generously. It adds about 1 MB to the download.

## Consequences

- Passkeys belong to the domain name. After moving a server to another domain, people need a backup code or a reset.
- Passkeys do not work in the extension yet, because it has an origin of its own. A code is needed there.
- The TOTP secret is sent to the browser once, during setup.
