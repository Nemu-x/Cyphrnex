# ADR 0015: Import and encrypted export

Status: **proposed**, 2026-12-27. Implemented within milestone 0.5, as the approved roadmap asks for it. The format of the export is a choice of ours: the owner should confirm it before the first release, because files that people keep have to stay readable.

## Context

People bring passwords from other programs, and must be able to leave. Files of other programs contain everything in plain text. An export of our own must not repeat that mistake, and must not need a cryptographic format of our own.

## Decision

**Import**

- Files are read, converted and encrypted on the device. The server receives the same encrypted records as from the editor.
- Nothing is stored before a preview. A record is imported completely or listed with a reason. What cannot be carried over from an imported record is listed as well.
- Records go to the personal vault unless the person chooses a collection for a folder. A shared one shows a warning with its name. **Rights of the other program are never derived from a file.**
- Afterwards the vault is loaded again and compared with the file. The interface claims success only for what the server returned. The same comparison makes a second import harmless: identical records are skipped.
- An import can be undone: its records move to the trash.
- Requests carry up to 100 records. Each request is stored completely or not at all.

**Export**

- One file in the format of [age](https://age-encryption.org/v1), encrypted with a passphrase (scrypt with 128 MiB, ChaCha20-Poly1305). Backups use the same format, ADR 0008. Anyone can open it with the free program `age`, so leaving does not depend on us.
- The passphrase must be hard to guess. The master password is asked for again, but is not used for the file.
- Content: records with folders named after collections, as JSON with a version number. Without the trash, earlier versions, members and rights.

**QR codes**

- The QR code of a stored authenticator can be shown again after the master password was entered.
- The camera and pictures are read on the device. Exports of Google Authenticator with several accounts are supported.

## Alternatives

- *Plain JSON or CSV.* Easiest to use elsewhere, and the most common way in which whole vaults leak. Whoever needs it can decrypt the file with `age`.
- *Encrypt the export with the keys of the account.* Useless without the server and the account, which is exactly when an export is needed.
- *Reading `.kdbx` directly.* Convenient, but adds the cryptography of KeePass to every client. Perhaps later.

## Consequences

- The question for the master password protects against somebody at an unlocked device who uses the interface. It is no cryptographic barrier: the client already holds the keys, so malicious software or script injection is not stopped by it.
- Everyone who can read a shared collection can export it, as they could copy it by hand. Rules for organizations follow in 0.8. The server cannot notice an export.
- The client download grows by about 200 KB, compressed.
- The memory of parsers holds plain text and is not erased explicitly.
