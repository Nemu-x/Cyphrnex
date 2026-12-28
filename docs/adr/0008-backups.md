# ADR 0008: Backups

Status: **accepted** within the approved roadmap, 2026-12-26. Reversible, but the format has to stay readable.

## Context

A backup needs the database and the server secret. Whoever has both can guess master passwords offline, so a plain backup would undo the reason for storing the secret separately.

## Decision

- Backups are **always encrypted**, with [age](https://age-encryption.org) to a public key. The server never has the private key, so taking over the server does not open older backups.
- One stream holds a format line, the server secret and a PostgreSQL dump. Nothing is written to disk unencrypted.
- The schedule runs inside the existing container. No third container, no Docker socket.
- Restoring works only into an empty installation. The whole file is checked first, and the database is filled in a single transaction. All sessions end, because some of them may have been ended on purpose after the backup.
- Copying backups to another place stays the task of the administrator, because every company has its own tools for that.

## Consequences

- **Without the private key, backups are worthless.** The documentation asks for a test restore before relying on them.
- The server cannot check that its backups can be opened. It checks that they were written completely; `backup verify` checks the rest where the key is.
- The image contains the PostgreSQL client and age, about 26 MB more on disk.
