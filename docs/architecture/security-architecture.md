# Security architecture

Status: **draft for review**. Password sign-in, second factors, sessions, the web baseline and the recovery code are implemented; OIDC, LDAP and trusted devices are not. Real secrets must not be stored before this design is approved and externally reviewed. See the [threat model](../THREAT-MODEL.md).

## Authentication is not decryption

Two separate steps, always:

1. **Sign in** proves identity to the server: local password, OIDC or LDAP, plus a second factor ([ADR 0007](../adr/0007-second-factors-and-sessions.md)). The result is a session that may fetch ciphertext.
2. **Unlock** produces keys on the device, from the master password. The server cannot perform or observe it.

SSO therefore never unlocks a vault by itself. Unlocking without a master password, for example through trusted devices or WebAuthn PRF, needs its own ADR.

LDAP has a particular weakness: the server sees the directory password. The master password must be different from it, and the interface has to say so.

## Keys, recovery and sharing

Specified in the [cryptographic design](cryptography.md), with the decisions in [ADR 0005](../adr/0005-cryptographic-design.md).

Backups contain ciphertext and server secrets, including the OPAQUE secret without which no master password works. They are encrypted to a public key whose private part the server never has, see [ADR 0008](../adr/0008-backups.md).

## Web security baseline

Server-set `HttpOnly`, `Secure`, `SameSite=Strict` session cookies; origin checks on writes; `no-store` on API responses; CSP without inline scripts, with `'wasm-unsafe-eval'` for the client core; no cross-origin access. The extension uses a bearer token in memory instead of a cookie.

## Testing strategy

| Layer | Method | State |
| --- | --- | --- |
| Primitives and formats | Official vectors, tampering tests | TOTP done |
| Parsers | Property tests, later continuous fuzzing | Property tests done |
| Authorization | Matrix of role, resource and action, including cross-tenant and revoked users | Personal vaults done, organizations missing |
| Client | No secrets in storage or DOM, accessibility | Tested in a real browser |
| Deployment | Restore from backup, certificate rollback, offline TLS mode | Restore automated, certificates missing |
| Whole system | Independent audit | Before any production claim |
