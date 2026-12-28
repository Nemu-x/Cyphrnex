# Roadmap

Updated 2026-12-27. Everything is experimental. **Do not store real secrets.** What was tested how: [implementation status](STATUS.md).

## What works today

| Area | State |
| --- | --- |
| Accounts | OPAQUE sign-in, recovery code, change of password and code, list of sessions. Replacing the account key. Administrators delete disabled accounts |
| Second factors | Authenticator apps, passkeys, backup codes. Required for administrators, optionally for everyone. Reset by administrators |
| Administration | First administrator at the first start, invitations, disabling accounts, rules, state of the backups, commands for emergencies |
| Personal vault | Twelve record types with own fields, notes, tags, websites and one-time codes. Earlier versions, trash, generator with one click, security report, own templates, search with filters, changes of several records at once. Encrypted files, which exports do not contain |
| Import and export | Psono, Bitwarden, KeePass (XML), CSV, QR codes and own exports, with preview, comparison, verification and undo. Export encrypted with a passphrase. **Importers tested with synthetic files only**, for Psono written by the real program. Folders of Psono keep who has access |
| Company accounts | OpenID Connect or a directory (LDAP, Active Directory) in addition to the master password, optionally required, optionally with creation of accounts. Disables accounts of people who left the directory. **Tested with a synthetic provider and OpenLDAP**, signing in also with a real Active Directory |
| Teams | Organizations with roles, invitations by link, groups, nested collections with inherited or own lists, inspection of access with reasons, preview before anyone gains access, automatic handover and replacement of keys, moving records, event log with filter and export |
| Ownership | Personal vaults, workspaces that belong to the organization, shared collections. Trustees open single collections of the organization with approvals and a time limit, never personal vaults. Offboarding, and an overview of secrets that former members may know |
| Authenticator | Codes, countdown, search, adding by secret, link, picture or camera, also exports of Google Authenticator. Shows the QR code of a record again after the master password |
| Web interface | Four themes, English and Russian, phone layout, installable. Automatic locking. Opens offline, but the vault itself needs the server |
| Browser extension | Chrome, Edge, Firefox: search, copy, codes, filling in on request, saving and updating logins, generator. Connects with a code from the web vault where a passkey or company account is needed. Tested in all three. Not in any store |
| Desktop application | Windows and Linux: everything of the web vault except company sign-in and passkeys, tray icon, shortcuts. Its code does not come from the server. Packages without signatures. **macOS: never tried** |
| Docker | One image with Nginx for AMD64 and ARM64, plus PostgreSQL. Encrypted scheduled backups with tested restore. Own certificate, one from an authority with ACME, or none behind a proxy |
| Email | Invitations and notices through your own mail server. **Tested with a synthetic one only** |
| Demo | The interface with invented data for GitHub Pages, [without server and encryption](DEVELOPMENT.md#demo) |
| Releases | Workflow for image, extension archives, desktop applications, deployment files and checksums, with proof of their origin |
| SAML, Safari | Not started, after the first beta |

The encryption is **not externally reviewed**. Test coverage and untested platforms: [testing](TESTING.md). Known weaknesses: [review of 0.2](architecture/audit-0.2.md), [review of 0.3](architecture/audit-0.3.md), [review of 0.4](architecture/audit-0.4.md), [review of 0.5](architecture/audit-0.5.md), [review of 0.6](architecture/audit-0.6.md), [review of 0.7](architecture/audit-0.7.md), [review of 0.8](architecture/audit-0.8.md), [review of 0.9](architecture/audit-0.9.md).

## Plan

Each milestone ends with something that can be started and tried locally in Docker. It is complete when it is implemented, tested, reviewed, documented and committed.

| Milestone | Contents | State |
| --- | --- | --- |
| **0.1 Personal vault** | Sign-in, records, recovery code, container, installable web app, first extension | Done |
| **0.2 Account security** | Second factors, password change, sessions, rules, generator, history, trash, report, backups | Done |
| **0.3 Teams** | Organizations, collections, groups, rights and their inspection, key rotation, event log, isolation tests | Done |
| **0.4 Company sign-in** | OpenID Connect, Entra ID, LDAP and Active Directory, then SAML 2.0. Identity providers and email in the administration. Certificates through ACME | Done. SAML comes [after the first beta](adr/0014-saml.md) |
| **0.5 Migration** | Psono with dry run and comparison of rights, Bitwarden, CSV, KeePass, encrypted export. Camera and several QR codes at once, showing a QR code again | Done |
| **0.6 Clients** | Extension saves and updates logins, generates passwords, is ready for the stores. Stricter web app | Done. Nothing submitted to a store |
| **0.7 Desktop** | Windows, macOS, Linux with Tauri | Done for Windows and Linux. For macOS, GitHub builds a package that nobody has tried |
| **0.8 Completeness** | Encrypted attachments, bulk changes, templates, export rules, search. Designs for sending, emergency access, stored passkeys, command line, SCIM and webhooks | Done, except the designs, which moved behind 0.9 |
| **0.9 Hardening** | Complete review, clean-room run of all functions, [release readiness](RELEASE-READINESS.md) | |
| **0.10.0-alpha.1** | First public release, [published](https://github.com/Nemu-x/Cyphrnex/releases/tag/v0.10.0-alpha.1) on 2026-12-28 | |
| **0.10.0-alpha.2** | Version for the store of Mozilla, [published](https://github.com/Nemu-x/Cyphrnex/releases/tag/v0.10.0-alpha.2) on 2026-12-28 | |
| **1.0.0-beta.1** | After trying it with real products, only with the approval of the owner | |
| **1.0** | Meant for after an external cryptographic review and security audit, which are not planned at the moment | |

Safari and native mobile applications follow later. Phones use the installable web app.

## Notes on 0.9

Not complete. Done so far:

- Ownership and corporate recovery: [ADR 0021](adr/0021-ownership-and-corporate-recovery.md), ordered by the owner on 2026-12-27. It replaces a recovery by officers that would have opened personal vaults. That one was never released. **Its sealed keys stay stored** until each person erases them.
- Older clients cannot save records any more. Update extension and desktop application together with the server.
- Replacing the account key: [ADR 0019](adr/0019-organization-recovery.md). The key pairs of an account stay the same, which has limits that are named there.
- Deleting accounts: [ADR 0020](adr/0020-account-deletion.md).
- [Internal review](architecture/audit-0.9.md) of these parts. It found one vulnerability of high severity, fixed before the merge.
- What is left: [implementation status](STATUS.md#against-the-development-plan).

## Notes on 0.8

- Changes of several records are encrypted on the device and stored in batches of up to 100, each completely or not at all.
- Templates of people are ordinary records with the tag `template` or `шаблон`. They are encrypted and shared like any other record, and concealed values are never copied from them.
- Files: [ADR 0018](adr/0018-attachments.md). Encrypted on the device, stored in PostgreSQL and part of every backup. Administrators limit the size of a file and the space of each vault and collection.
- The [internal review](architecture/audit-0.8.md) found nothing of high severity. Two findings of medium severity were fixed before the merge.
- Search runs on the device. Words like `tag:`, `has:` or `older:` are explained next to the filter.
- An organization can limit exports to people who manage a collection, or forbid them. Its [limits](architecture/authorization-model.md#who-may-do-what) are explained in the interface.

## Notes on 0.7

- Decisions: [ADR 0017](adr/0017-desktop.md). Instructions: [desktop application](operations/desktop.md).
- Left out on purpose: automatic updates, unlocking with a fingerprint, keeping the session in the credential store of the system. The reasons are in the ADR.
- The [internal review](architecture/audit-0.7.md) found nothing of high severity. Six findings of medium severity were fixed before the merge.
- Known gap: only on Windows does the vault lock together with the system. Elsewhere it locks after its own time.

## Notes on 0.6

- Decisions: [ADR 0016](adr/0016-extension-sessions.md). Instructions: [browser extension](operations/browser-extension.md).
- The extension never asks by itself whether to save a login. That needs permanent access to all pages, which it does not request.
- The [internal review](architecture/audit-0.6.md) found nothing of high severity. Three findings of medium severity were fixed before the merge.
- Texts, reasons for permissions and open steps for the stores: [publishing](operations/extension-stores.md). Nothing was submitted.
- Web app: Trusted Types forbid markup and scripts from text, the page is isolated from others, and an open page keeps its files during an update.

## Notes on 0.5

- Decisions: [ADR 0015](adr/0015-import-and-export.md). Instructions: [import and export](migration/README.md).
- Shares and rights of Psono: added on 2026-12-27. A query reads them from its database, and the import compares them with the chosen collection, see [Psono](migration/psono.md#reading-the-rights).
- Not included: files, passkeys of other programs, `.kdbx` files, dates of creation and change.
- New requests add up to 100 records at once or move them to the trash. Bulk changes in 0.8 will use them.

## Notes on 0.4

- OpenID Connect: [ADR 0010](adr/0010-company-sign-in.md), [setup](operations/company-sign-in.md). A test with a real Entra ID needs an app registration of the owner.
- LDAP and Active Directory: [ADR 0011](adr/0011-directories.md). Groups here can follow those of a directory or provider since 2026-12-27: [ADR 0022](adr/0022-groups-of-directories.md).
- Certificates and proxies: [ADR 0012](adr/0012-certificates.md). Tested with the test server of Let's Encrypt, not with the real one. [Internal review](architecture/audit-0.10.md) of certificates in the administration.
- Email: [ADR 0013](adr/0013-email.md). Tested with a synthetic mail server, not with Microsoft 365.
- The [internal review](architecture/audit-0.4.md) found nothing of high severity. Five findings of medium severity were fixed before the merge.
- The **redirect address for providers changed** and now contains a number. Nothing was released, so no installation is affected.
- Moved to 0.9: monitoring, and a hint about updates that asks nobody without permission.

## Notes on 0.3

- Decisions and limits: [ADR 0009](adr/0009-teams.md). Access rules: [authorization model](architecture/authorization-model.md).
- Replacing the account key came later, see the [notes on 0.9](#notes-on-09).
- The signing key of an organization is not replaced when an administrator leaves, see the ADR.
- The [internal review](architecture/audit-0.3.md) found two vulnerabilities of high severity, both fixed before the merge.
- For the migration: rights in Psono that allow sharing without writing have no equivalent and must be reported, not widened.
- People get access when a client that holds the keys is next online, not instantly.

## Notes on 0.2

- Decisions: [ADR 0007](adr/0007-second-factors-and-sessions.md) and [ADR 0008](adr/0008-backups.md).
- Two vulnerabilities were found and fixed, one of high severity: [internal review](architecture/audit-0.2.md).
- Left out on purpose: checking for leaked passwords at an online service, because nothing may leave the device.
- Changing the parameters of Argon2id happens with the next password change, not automatically.
- The download of the client core grew from about 0.4 to 1.4 MB, mostly for the strength estimate.

## Decisions needed

| Decision | Blocks |
| --- | --- |
| How vaults open [without a separate master password](adr/0024-company-accounts-without-a-master-password.md) | Signing in with only the company account |
| Publish the repository or buy GitHub Pro | Enforcing the [branch rules](operations/releases.md#branch-rules), free verifiable build attestations |
| Somebody with a Mac | Trying the desktop application for macOS |
| Certificates for signing on Windows and macOS (paid yearly) | Installing the desktop application without warnings |
| Access to a Mac with Xcode, and an Apple Developer membership (paid yearly) | Building, testing and distributing the Safari extension |
| Publish the extension in the stores. Mozilla has signed version 0.10.0 | Installing it simply |
| Who performs the external cryptographic review | Storing real secrets |
| A test installation of Psono Enterprise, or its version, see [migration](migration/psono.md) | Knowing whether its rights are stored in the same way |
