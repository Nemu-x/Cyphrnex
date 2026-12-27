# Guide for an independent reviewer

For somebody who knows cryptography or web security and has never seen this repository. It says what to read first, who holds which key, how data moves and what we doubt ourselves.

**No independent person has reviewed Cyphrnex.** The files `audit-0.*.md` record internal reviews, most of them automated and assisted by AI. Treat them as a list of what was looked at, not as evidence that the rest is fine.

## Where to start

| Time | Read | Question to answer |
| --- | --- | --- |
| 1 hour | [Architecture](../ARCHITECTURE.md), [threat model](../THREAT-MODEL.md) | Are attackers missing? Are the accepted limits acceptable? |
| Half a day | [Cryptographic design](cryptography.md) with its [questions](cryptography.md#questions-for-the-external-reviewer), [ADR 0021](../adr/0021-ownership-and-corporate-recovery.md) | Is the design sound? |
| 1 to 2 days | `crates/crypto`, `crates/client`, `crates/protocol/src/password.rs` | Does the code do what the design says? |
| 1 to 2 days | [Authorization model](authorization-model.md), `crates/server/src/access.rs` and its callers | Can anybody do more than the matrix allows? |
| 1 day | `apps/browser-extension`, `apps/desktop/src-tauri`, [ADR 0016](../adr/0016-extension-sessions.md), [ADR 0017](../adr/0017-desktop.md) | Can a website or an injected script reach an open vault? |
| Half a day | `deploy/docker`, [production](../operations/production.md), [certificates](../adr/0012-certificates.md) | Is a normal installation safe without extra knowledge? |

The times are guesses for reading, not for a complete audit.

## Who holds what

| Key or secret | Device, while unlocked | Program around the desktop window | Server process | Database | Backup |
| --- | --- | --- | --- | --- | --- |
| Master password | while it is typed | no | **never** | no | no |
| Recovery code | while it is shown or typed | no | a proof derived from it, once | hash of the proof | as in the database |
| Account key, private keys of a person | yes | no | no | encrypted with password and recovery code | encrypted |
| Key of a personal vault | yes | no | no | encrypted with the account key | encrypted |
| Key of a collection | yes, for its readers | no | no | sealed to each reader, and to the trustees if recovery is on | encrypted |
| Private recovery key | only of trustees, while they use it | no | no | sealed to each trustee | encrypted |
| Management and signing key of an organization | only of owners and administrators | no | no | sealed to each of them | encrypted |
| Contents of records and files | yes | what is copied, exported or saved as a file | no | ciphertext | ciphertext |
| Token of the session | in the web vault an `HttpOnly` cookie, in the extension in memory | yes | while it answers | hash | hash |
| OPAQUE secret of the server | no | no | **yes** | only a fingerprint | yes, inside the encrypted backup |
| Secrets for the second factor of accounts, of identity providers and of the mail server | no | no | **yes** | encrypted with a key from the server secret | encrypted |
| Password of a directory (LDAP) | while it is typed | no | **passes through**, not stored | no | no |
| Private key of the certificate | no | no | **yes**, a file on its disk | no | no |
| Private key for backups | no | no | no | no | kept elsewhere by the administrator |

"Encrypted" in the last column means twice: as in the database, and the whole backup with `age`.

## How data moves

### Signing in and unlocking

```mermaid
sequenceDiagram
    participant P as Person
    participant D as Device
    participant S as Server
    P->>D: email, master password
    D->>S: OPAQUE start (password blinded)
    S-->>D: OPAQUE answer
    Note over D: Argon2id, OPAQUE export key, HKDF: unlock key
    D->>S: OPAQUE finish
    S-->>D: asks for the second factor, if there is one
    D->>S: code or passkey
    S-->>D: session, encrypted account key, ciphertext
    Note over D: unlock key opens the account key,<br/>which opens the vault keys
```

With a company account, the identity provider proves who somebody is first. The exchange with the master password follows in every case.

### Sharing a collection

```mermaid
sequenceDiagram
    participant A as Device of someone who may share
    participant S as Server
    participant B as Device of the new reader
    A->>S: gives a person or group access
    S-->>A: who lacks the key, with certificates
    Note over A: checks the certificate against<br/>the key of the organization
    A->>S: collection key, sealed to the reader and signed
    B->>S: loads the vault
    S-->>B: sealed key, ciphertext
    Note over B: checks sender and signature, opens the key
```

The weak point is the first contact: a new member learns the key of the organization from the invitation link, which must not travel through the server.

### Corporate recovery

```mermaid
flowchart LR
    C[Collection key] -->|sealed by clients| R[Recovery key of the organization]
    R -->|private half sealed| T1[Trustee 1]
    R -->|private half sealed| T2[Trustee 2]
    T1 -->|asks, with a reason| Q{Enough approvals?<br/>Time left?}
    T2 -->|approves| Q
    Q -->|yes: server hands out one sealed key| T1
    V[Key of a personal vault] -.-|no connection exists| R
```

The question in the middle is answered by the server. **It is a rule, not encryption**: a trustee who also controls the server needs no approval.

### When somebody leaves

```mermaid
flowchart TD
    A[Look at what depends on the person] --> B[Pause the membership:<br/>access to the organization ends at once.<br/>Disabling the account also ends all sessions]
    B --> C[Remove the member:<br/>the workspace is closed, its records stay]
    C --> D[A trustee recovers the workspace and<br/>names a successor or moves the records]
    C --> E[Next client that may share<br/>replaces the keys of the collections]
    D --> F
    E --> F[Change the passwords that the person knew.<br/>The report lists them until it is done]
```

Removing a member is refused while a workspace with records would become unreadable. The personal vault stays with the account, and nobody else can open it.

## What we ask you to doubt

1. The [questions about the cryptography](cryptography.md#questions-for-the-external-reviewer).
2. The first contact with an organization, and that clients remember nothing between sessions. A malicious server can show old statements.
3. That approvals and time limits of a recovery depend on the server only.
4. Exact-origin matching and the reading of forms in the extension: `apps/browser-extension/src`.
5. The rules for exposed secrets, `crates/vault/src/secrets.rs`: does any change end a warning too early?
6. All processes of the container run as one user, so a flaw in Nginx reaches the API and its secret.
7. Import files. The parsers in `crates/migration` get property tests, but no continuous fuzzing.

## Try it yourself

[Development](../DEVELOPMENT.md) explains the tools and every command. The most useful ones:

```sh
node scripts/check.mjs                      # everything that has to pass before a change
cargo test -p cyphrnex-crypto               # formats against vectors of a second implementation
cargo test -p cyphrnex-e2e --test e2e       # real server and client, needs DATABASE_URL
```

`hostile_members.rs`, `authorization.rs`, `routes.rs` and `ownership.rs` in `crates/e2e/tests/e2e` show how the denied cases are tested, and are a good place for attempts of your own. Use an installation of your own with invented data.

[Testing](../TESTING.md) says what was never tried, [status](../STATUS.md) what is missing, [releases](../operations/releases.md#known-vulnerabilities-of-components) which known vulnerabilities remain in components.

## Reporting

Please write to the maintainer privately, see the [security policy](../../SECURITY.md). For each finding we record what it was, the fix, and a test that failed before.

## Where the usual documents are

| Looking for | Here |
| --- | --- |
| Vault ownership, enterprise recovery | [ADR 0021](../adr/0021-ownership-and-corporate-recovery.md) |
| Groups that follow a directory or identity provider | [ADR 0022](../adr/0022-groups-of-directories.md) |
| Permissions | [Authorization model](authorization-model.md) |
| Security reviews | `audit-0.2.md` to [`audit-0.10.md`](audit-0.10.md) |
| Deployment | [Trial](../operations/docker.md), [server](../operations/production.md), [closed network](../operations/closed-network.md) |
| Backup and restore | [Backup](../operations/backup.md) |
| Migration | [Formats](../migration/README.md), [Psono](../migration/psono.md) |
| Company sign-in | [Guide](../operations/company-sign-in.md), [ADR 0010](../adr/0010-company-sign-in.md), [ADR 0011](../adr/0011-directories.md) |
| Security of the extension | [ADR 0016](../adr/0016-extension-sessions.md), [privacy](../privacy/browser-extension.md) |
| Test matrix | [Testing](../TESTING.md) |
| Release checklist | [Release readiness](../RELEASE-READINESS.md) |
