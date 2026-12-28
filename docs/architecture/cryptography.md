# Cryptographic design, version 1

Status: **accepted**, 2026-12-26, not externally reviewed. `crates/crypto` implements the formats, key wrapping, records, sealing of collection keys and the recovery code; `crates/protocol` and `crates/client` add OPAQUE with Argon2id. Decisions and alternatives: [ADR 0005](../adr/0005-cryptographic-design.md), for recovery and new account keys [ADR 0019](../adr/0019-organization-recovery.md), for organizations [ADR 0009](../adr/0009-teams.md), for files [ADR 0018](../adr/0018-attachments.md). An external cryptographic review is required before real secrets are stored.

## Building blocks

| Purpose | Choice | Standard | Library and review status |
| --- | --- | --- | --- |
| Password verification | OPAQUE, ristretto255 | RFC 9807 | opaque-ke 4.0.1; NCC Group audited an early version in 2021, not the current one |
| Password hardening | Argon2id, 64 MiB, 3 passes, 1 lane | RFC 9106 | argon2; no audit known to us |
| Encryption | XChaCha20-Poly1305, random 192-bit nonce | RFC 8439, with the widely used extended nonce, which is not an RFC | chacha20poly1305; NCC Group audit in 2020 |
| Sealing to a public key | HPKE base mode: X25519, HKDF-SHA256, ChaCha20-Poly1305 | RFC 9180 | hpke; its authors know of no paid audit, Cloudflare reviewed version 0.8 |
| Signatures | Ed25519 | RFC 8032 | ed25519-dalek |
| Key separation | HKDF-SHA256 with a distinct label per purpose | RFC 5869 | hkdf |

Random values come from the operating system or the browser's `crypto.getRandomValues`.

**Argon2id cost.** Measured in WebAssembly on a desktop (Core i7-14700K, V8, median of three runs): 19 MiB and 2 passes 19 ms, 64 MiB and 3 passes 114 ms, 128 MiB and 3 passes 234 ms. Phones have not been measured and must be before the parameters are final. Parameters are stored per account and can be raised at the next unlock. Clients refuse values below the built-in minimum, so a server cannot weaken them.

## Keys

```
master password --OPAQUE + Argon2id--> export key --HKDF--> unlock key --.
recovery code (160 random bits) --HKDF--> recovery key ------------------+--> each wraps the account key
output of a passkey (WebAuthn prf, 32 bytes) --HKDF--> passkey key ------+
                                                                          |
account key (random) --wraps--> X25519 and Ed25519 private keys <---------+
                     '--wraps--> personal vault key, which nothing else can open

collection key (random, versioned) --HPKE, signed by the sender--> X25519 public key of each member
                                 '--HPKE, signed by the sender--> recovery public key of the organization
recovery private key (random, one for each choice of trustees) --HPKE, signed--> X25519 public key of each trustee
collection key --wraps--> record key (random) --encrypts--> record content
               '--wraps--> previous collection key

management key (random, one per organization) --HPKE, signed--> X25519 public key of each administrator
               |--wraps--> Ed25519 signing key of the organization --signs--> membership certificates
               '--wraps--> secrets of open invitations
```

A personal vault is a collection with a single member.

## Accounts

**Registration.** The client creates the account key, both key pairs and the personal vault key. It registers the master password through OPAQUE, so the server never receives the password or anything it could log in with. The client shows the recovery code once and asks for part of it, to confirm that it was saved.

**Sign-in and unlock** are separate steps in every configuration:

| | Local account | OIDC or LDAP account |
| --- | --- | --- |
| Identity | OPAQUE with the master password, then MFA | Identity provider, then MFA if configured |
| Unlock | Same OPAQUE exchange provides the unlock key | Separate OPAQUE exchange with the master password |

The server releases ciphertext only after OPAQUE or a passkey has succeeded. A stolen corporate account alone therefore yields neither keys nor ciphertext to attack offline.

**A passkey** can take the place of the second exchange, and of the master password when a locked vault is opened, see [ADR 0024](../adr/0024-company-accounts-without-a-master-password.md). The extension `prf` of WebAuthn computes 32 bytes that only this passkey can compute. HKDF derives a key from them for this purpose (36) and account, which wraps the account key (purpose 35). The input is the fixed text `cyphrnex/v1/unlock`. The server checks the passkey before it hands out the wrapped key, and never receives the output.

**Changing the master password** registers a new OPAQUE record and rewraps the account key. Other sessions end, and attempts that started earlier fail. Data is not re-encrypted. If somebody may know the old password, the person can replace the keys in the same step.

**Replacing the account key** creates a new account key, new keys for the personal vault and a new recovery code. The client encrypts the private keys and the remembered keys of organizations again. Each earlier vault key is encrypted with its successor, so older records stay readable without encrypting them again. The server accepts all of it or nothing, forgets the keys wrapped for passkeys, and ends every session. The two key pairs stay the same, because certificates and signatures refer to them, which [limits](../adr/0019-organization-recovery.md#limits) what this achieves.

### The server's OPAQUE secret

Each installation holds one OPAQUE server setup.

- A stolen database **without** this secret does not allow password guessing. It is therefore stored outside the database.
- **If it is lost, no master password can unlock anything.** Only recovery codes still work.

Backups must include it, encrypted, and a restore test must unlock a test account. This is the main operational cost of OPAQUE.

## Recovery

**Personal recovery code** (default). 160 random bits in Base32 with a checksum. It opens the account key and forces a new master password, a new account key and a new code. The key and a separate proof are both derived from the code. The server stores only the SHA-256 hash of the proof, so it can require a valid code and limit attempts. Without the password and the code, a personal vault is lost.

**Corporate access recovery** (off by default), see [ADR 0021](../adr/0021-ownership-and-corporate-recovery.md). It opens collections of an organization, never an account or a personal vault.

1. An owner names at least two trustees. The client creates a recovery key pair and seals the private key to each of them. The key of the organization signs the public key, the trustees, the number of approvals and the previous version.
2. Clients verify that signature. Then every client that may share a collection of the organization seals its key to the recovery public key. The library refuses to do this with a personal vault.
3. A trustee asks for one collection. The server hands out the sealed key after the approvals and for a limited time.
4. Other trustees mean another key pair. A trustee of the previous version seals the old private key to the new public key.

Approvals, reason and time are enforced by the server, not by cryptography: a trustee who also controls the server can read every collection that is sealed. The [ADR](../adr/0021-ownership-and-corporate-recovery.md#why-no-threshold-encryption) says why there is no threshold encryption.

The earlier recovery of [ADR 0019](../adr/0019-organization-recovery.md) sealed account keys. Its purposes 23 to 27 are not used any more and are never assigned again.

## Records

- Every revision of a record has its own random 256-bit key, wrapped by the current collection key. Someone who kept an old record key cannot read later changes.
- Content is limited to 256 KiB.
- Encrypted together: type, title, URLs, fields, TOTP, notes and tags. Collection names are encrypted with the collection key.
- Content is padded to multiples of 256 bytes, to hide exact lengths.
- Associated data binds each ciphertext to its purpose, format version, organization, collection, record, revision and key version. It has one fixed binary encoding with test vectors.
- The author signs the associated data, their account and hashes of the wrapped key and the ciphertext with Ed25519. Readers verify that a current or former member wrote it.

The signature stops the server from inventing or altering records. Whether that member *was allowed to write* at the time still depends on the server.

**What the server can read**: account names and email addresses, organization and group names, roles and grants, identifiers, timestamps, revisions, approximate sizes and who changed what. Client-side search needs all accessible records on the device, which is acceptable for the intended sizes.

## Files

A file of a record is encrypted with [age](https://age-encryption.org/v1) (X25519, HKDF-SHA256, ChaCha20-Poly1305 in parts of 64 KiB) for a key pair of its own. The private key, the name, the length and the SHA-256 hash of the encrypted file stand in the encrypted and signed content of the record. Whoever reads the record can open the file, and the server cannot exchange it. Records with files use document version 2, which older clients refuse to open. A move into another collection encrypts the files again with new keys. The server sees number, approximate size, time and uploader of files. Files were exchanged with the program `age` in both directions. See [ADR 0018](../adr/0018-attachments.md).

## Sharing

**Trusting public keys.** Otherwise a malicious server could hand out its own key and read everything shared afterwards.

1. The inviting administrator's client creates an invitation link. Its fragment, which browsers do not send to servers, contains a one-time secret and the public signing key of the organization.
2. The administrator sends the link through a channel the server does not control, such as a corporate messenger.
3. The new member's client authenticates its public keys with the one-time secret and pins the organization key.
4. The administrator's client verifies this and signs a membership certificate. All other members accept only certified keys.

The secret is never used directly. HKDF derives one value that the person shows to the server, which stores only its SHA-256 hash, and an independent key that authenticates the public keys.

If the server itself sent the link by email, this protection would be lost, so it does not. A web client delivered by a malicious server can defeat all of this; see the [threat model](../THREAT-MODEL.md).

**Sharing a key.** The sender seals the collection key to the member's public key and signs the result together with the collection, its key version, both accounts and the recipient's public key. Sealing alone does not show who sealed, so without the signature the server could plant a collection key of its own. Recipients accept keys only from certified members. Whether that member was allowed to share still depends on the server.

**Groups** have no keys of their own in version 1. The collection key is sealed to each member. When a group gains a member, for example through a [link with a directory](../adr/0022-groups-of-directories.md), the server lists who lacks a key, and the client of any member allowed to share hands it over when online. Access through directory synchronization is therefore not instant. For organizations of the intended size this is simpler than keys for nested groups.

**Removing someone** takes effect on the server immediately. The next client of a member allowed to share then creates a new collection key version for the remaining members. It encrypts the previous version with the new one, so that the remaining members can still read older records. New and changed records use the new version. Old content must be treated as known to the removed member, so the security report lists these records until their secrets are changed. Each record contains, encrypted, since which version of the collection key each secret is the same, see [ADR 0021](../adr/0021-ownership-and-corporate-recovery.md#secrets-that-somebody-may-still-know).

## Binary formats

Each ciphertext starts with the format byte `1`, which selects all algorithms above. Integers are big-endian.

| Data | Layout (bytes) |
| --- | --- |
| Encrypted value | format (1), nonce (24), ciphertext, tag (16) |
| Shared collection key, recovery key for a trustee or for the next recovery key, collection key for the trustees | format (1), HPKE encapsulated key (32), ciphertext and tag (48), signature (64) |
| Record revision | encrypted record key (73), signature (64), encrypted content |
| Recovery code | secret (20), checksum (5), as Base32 |

The associated data, HPKE info, HKDF info and signed messages all start with `cyphrnex`, the format byte and a purpose byte. The purpose determines the following fields, whose lengths are fixed. The exact fields are defined in `crates/crypto/src/context.rs` and, independently, in `crates/crypto/tests/vectors/generate.mjs`, a second implementation in JavaScript whose output the Rust tests must open.

Padding is `0x80` followed by zeros.

## Exports

An export is a file in the format of [age](https://age-encryption.org/v1) with a passphrase, written by the crate `age` with a work factor of 2^17. Files with more than 2^19 are refused: whoever wrote the file chose the cost. No key of the account is involved. See [ADR 0015](../adr/0015-import-and-export.md).

## On the device

- Keys exist only in the memory of the client core. Locking erases them. JavaScript receives single values on reveal or copy.
- Version 1 keeps no vault data on the device after locking and needs a connection to unlock. Offline access gets its own design.
- Keys kept on a device are not included and get their own ADR.

## Known limits

- A server or administrator that delivers modified web code can capture the master password.
- The server can withhold updates or serve an old revision. A client notices only if it has already seen a newer one in the current session.
- Someone holding both the database and the OPAQUE secret can guess passwords offline, slowed by Argon2id. Weak master passwords remain weak.
- X25519 does not resist future quantum computers. HPKE libraries offer hybrid methods whose specifications are still drafts. Every ciphertext carries a suite identifier so they can be added later.
- XChaCha20-Poly1305 does not commit to its key: a crafted ciphertext can decrypt under two keys. Record signatures reduce the impact; the reviewer is asked to confirm that this is sufficient.

## Questions for the external reviewer

1. Is OPAQUE's export key a sound basis for the unlock key, including for accounts that sign in through an identity provider?
2. Is authenticating keys by a one-time secret in the invitation link sound, and is there an established protocol we should adopt instead?
3. Is non-committing encryption acceptable here?
4. Are the signature scope and the associated data complete, for records and for shared collection keys?
5. Are the current opaque-ke and hpke releases acceptable without a recent audit?

## Verification during implementation

Official vectors for every primitive; fixed vectors for our formats; tampering with every field of associated data; the denied cases of recovery, invitation and rotation; property tests for all decoders; and a restore test covering the OPAQUE secret.
