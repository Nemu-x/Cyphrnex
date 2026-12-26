# Security architecture

Status: **draft for review**, nothing here is implemented. Real secrets must not be stored before this design is approved and externally reviewed. See the [threat model](threat-model.md).

## Authentication is not decryption

Two separate steps, always:

1. **Sign in** proves identity to the server: local password, OIDC or LDAP, plus MFA. The result is a session that may fetch ciphertext.
2. **Unlock** produces keys on the device, from the master password. The server cannot perform or observe it.

SSO therefore never unlocks a vault by itself. Unlocking without a master password, for example through trusted devices or WebAuthn PRF, needs its own ADR.

LDAP has a particular weakness: the server sees the directory password. The master password must be different from it, and the interface has to say so.

## Key hierarchy (proposal)

```
master password --Argon2id--> unlock key --wraps--> account key (random)
                                                      |-- wraps --> personal vault key
                                                      '-- wraps --> private key (X25519)
collection key (random, versioned) --HPKE--> each authorized member's public key
collection key --wraps--> record key --encrypts--> record fields, title and URLs
```

| Purpose | Candidate | Standard |
| --- | --- | --- |
| Password-based derivation | Argon2id, parameters stored per account and enforced as a minimum by the client | RFC 9106 |
| Encryption | XChaCha20-Poly1305, with record id, type and key version as associated data | RFC 8439 construction, extended nonce |
| Key sharing | HPKE with X25519 | RFC 9180 |
| Password sign-in | OPAQUE, or a key derived separately from the unlock key | RFC 9807 |

Properties this gives us: changing the master password rewraps one key; a collection can be shared without exposing others; associated data stops the server from swapping ciphertexts between records.

## Key lifecycle

- **Invitation**: an authorized member wraps the collection key for the new member's public key. The server cannot do this.
- **Removal**: revoke access at once, then rotate the collection key. New data is protected; old data must be considered known.
- **Recovery**: off by default. If an organization enables it, members see it and enrol explicitly.
- **Backup**: contains ciphertext and server secrets, so backups are encrypted with a separate key that is not stored beside them.

## Open questions

1. **Public key authenticity.** A malicious server could substitute its own public key during sharing. Options: fingerprint comparison, keys signed by the organization, or a transparency log. This must be solved before sharing is implemented.
2. **Write authenticity.** Possessing a key allows encryption, so read-only access is enforced by the server only. Should clients sign changes?
3. **OPAQUE or a derived sign-in key?** OPAQUE is stronger; mature, audited Rust and WebAssembly support must be confirmed.
4. **Metadata.** Titles and URLs should be encrypted. Which metadata does the server need for audit logs and permissions?
5. **Offline access** and **WebAuthn unlock** need separate designs.
6. **Groups.** Should a group have its own key pair, as in Psono, or should keys be wrapped for each member?

## Web security baseline

Server-set `HttpOnly`, `Secure`, `SameSite=Strict` session cookies; origin checks on writes; `no-store` on API responses; CSP without inline scripts, with `'wasm-unsafe-eval'` for the client core; no cross-origin access. The API already sends restrictive headers; the rest arrives with authentication and Nginx.

## Testing strategy

| Layer | Method | State |
| --- | --- | --- |
| Primitives and formats | Official vectors, tampering tests | TOTP done |
| Parsers | Property tests, later continuous fuzzing | Property tests done |
| Authorization | Matrix of role, resource and action, including cross-tenant and revoked users | With the first endpoint |
| Client | No secrets in storage or DOM, accessibility | Started |
| Deployment | Restore from backup, certificate rollback, offline TLS mode | Stage 4 |
| Whole system | Independent audit | Before any production claim |
