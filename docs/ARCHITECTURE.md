# Architecture

One page to find your way. Details are in the linked documents.

```
 browser, installed web app, extension        server host
 +------------------------------------+      +--------------------------------------------+
 | interface (React, TypeScript)      |      | container "cyphrnex"                       |
 |   apps/web, apps/browser-extension |      |   Nginx: TLS, static files, limits         |
 | client core (Rust as WebAssembly)  | HTTPS|   API server (Rust): accounts, rights,     |
 |   keys, encryption, codes, report  |----->|     ciphertext                             |
 |   crates/client, crypto, vault     |      |   backup: encrypted dumps on a schedule    |
 +------------------------------------+      +---------------------+----------------------+
                                                                   | private network
                                              +--------------------v----------------------+
                                              | container "postgres"                      |
                                              +-------------------------------------------+
```

| Rule | Where it is enforced |
| --- | --- |
| Plaintext and keys exist only on the device. The server cannot depend on the crates that handle them | `deny.toml`, [ADR 0003](adr/0003-client-core-and-encryption-boundary.md) |
| The server learns neither the master password nor anything it could replay | OPAQUE, [cryptographic design](architecture/cryptography.md) |
| Signing in and decrypting are separate steps | [Security architecture](architecture/security-architecture.md) |
| Access is denied unless a rule allows it | `crates/server/src/access.rs`, [authorization model](architecture/authorization-model.md) |
| At most two containers, no Docker socket, no mandatory internet access | `deploy/docker` |

Further reading: [threat model](THREAT-MODEL.md), [testing](TESTING.md), [decisions](adr/README.md), [repository layout](DEVELOPMENT.md#layout).
