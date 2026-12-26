# ADR 0018: Encrypted attachments

- Status: **Proposed.** It goes beyond [ADR 0005](0005-cryptographic-design.md), so no code depends on it until the owner approves it
- Date: 2026-12-27

## Context

People keep key files, certificates and scans next to passwords. The server must learn neither the content nor the names. The content of a record is limited to 300 KB and is loaded with the vault, so files need a place of their own.

## Proposal

**Encryption**

- Each file is encrypted with [age](https://age-encryption.org/v1) for a new X25519 key pair that is used for this file only. The library is already in use for backups and exports. age encrypts in chunks of 64 KB and notices changed, missing and reordered ones.
- The private key of the file, its name, its size and the SHA-256 hash of the encrypted file stand in the encrypted and signed content of the record. Whoever can read the record can open the file, nobody else.
- The hash ties the file to the signed record. A malicious server can withhold a file, but not exchange it for another one or an earlier one.
- Records with attachments get document version 2. Older clients refuse to open them, instead of dropping the attachments when they save.
- Changing the record does not encrypt the file again. Someone who lost access keeps the keys of files they could read before, as with every content they could read. The server no longer gives them the file.
- Moving a record into another collection encrypts its files again with new keys, because the readers differ.

**Server**

- Encrypted files are stored in PostgreSQL, so that backups and restore cover them.
- Uploading needs the right to write in the collection, downloading the right to read, and the file must belong to a revision of a record there. Everything else is reported as missing.
- Saving a record names the files of the new revision. They must belong to the same collection.
- Files that no revision uses any more are erased after a day. That covers interrupted uploads, deleted records and history that has expired.
- Limits set by administrators: size of a file (10 MiB, at most 25), space for each collection (1 GiB). Uploads count from the start, so that unused ones cannot exceed the limit.

**What the server sees**: number, approximate size, time and uploader of files, and to which records they belong. Not names, types or contents.

## Alternatives

- *The approved record encryption for whole files.* No new format, but no chunks: the whole file has to be in memory several times, and a second use of the record key would have to be specified and reviewed.
- *A chunked format of our own.* Not acceptable, see the security rules.
- *Files on disk or in object storage.* Better for large amounts, but backups would have to keep two places consistent. Possible later without changing the encryption.

## Consequences

- Backups grow by the size of all files.
- Files pass through the memory of the client. The limit keeps that acceptable on phones.
- Exports contain no files at first, and say so.
- The external review has to cover this design.

## Question for the owner

May files be encrypted in this way?
