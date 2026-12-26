# Roadmap

Updated 2026-12-26. Everything is experimental. **Do not store real secrets.**

## What works today

| Area | State |
| --- | --- |
| Accounts | OPAQUE sign-in, recovery code, change of password and code, list of sessions. No deletion of accounts by administrators |
| Second factors | Authenticator apps, passkeys, backup codes. Required for administrators, optionally for everyone. Reset by administrators |
| Administration | First administrator at the first start, invitations, disabling accounts, rules, state of the backups, commands for emergencies |
| Personal vault | Twelve record types with own fields, notes, tags, websites and one-time codes. Earlier versions, trash, generator, security report. **No attachments, export or sharing** |
| Authenticator | Codes, countdown, search, adding by secret, link or QR code picture. No camera, no Google Authenticator export |
| Web interface | Four themes, English and Russian, phone layout, installable. Automatic locking. Opens offline, but the vault itself needs the server |
| Browser extension | Chrome, Edge, Firefox: search, copy, codes, filling in on request. Read-only, not in any store, no passkeys |
| Docker | One image with Nginx for AMD64 and ARM64, plus PostgreSQL. Encrypted scheduled backups with tested restore. Own certificate or none |
| Releases | Workflow for image, extension archives, deployment files and checksums. **Never run** |
| Psono import planning and effective rights | Rust libraries without an interface |
| Organizations, sharing, single sign-on, LDAP, SAML, automatic certificates, desktop, Safari | Not started |

The encryption is **not externally reviewed**. Test coverage and untested platforms: [testing](TESTING.md). Known weaknesses: [internal review](architecture/audit-0.2.md).

## Plan

Each milestone ends with something that can be started and tried locally in Docker. It is complete when it is implemented, tested, reviewed, documented and committed.

| Milestone | Contents | State |
| --- | --- | --- |
| **0.1 Personal vault** | Sign-in, records, recovery code, container, installable web app, first extension | Done |
| **0.2 Account security** | Second factors, password change, sessions, rules, generator, history, trash, report, backups | Done |
| **0.3 Teams** | Organizations, collections, groups, rights and their inspection, key rotation, event log, isolation tests | **Next** |
| **0.4 Company sign-in** | OpenID Connect, Entra ID, LDAP and Active Directory, then SAML 2.0. Identity providers and email in the administration. Certificates through ACME | |
| **0.5 Migration** | Psono with dry run and comparison of rights, Bitwarden, CSV, KeePass, encrypted export. Camera and several QR codes at once, showing a QR code again | |
| **0.6 Clients** | Extension saves and updates logins, generates passwords, is ready for the stores. Stricter web app | |
| **0.7 Desktop** | Windows, macOS, Linux with Tauri | |
| **0.8 Completeness** | Encrypted attachments, bulk changes, templates, export rules, search. Designs for sending, emergency access, stored passkeys, command line, SCIM and webhooks | |
| **0.9 Hardening** | Complete review, clean-room run of all functions, [release readiness](RELEASE-READINESS.md) | |
| **1.0.0-beta.1** | First public release, only with the approval of the owner | |
| **1.0** | After an external cryptographic review and security audit | |

Safari and native mobile applications follow later. Phones use the installable web app.

## Notes on 0.2

- Decisions: [ADR 0007](adr/0007-second-factors-and-sessions.md) and [ADR 0008](adr/0008-backups.md).
- Two vulnerabilities were found and fixed, one of high severity: [internal review](architecture/audit-0.2.md).
- Left out on purpose: checking for leaked passwords at an online service, because nothing may leave the device; rotation of the account key after a leaked password, which comes with the key rotation of 0.3.
- Changing the parameters of Argon2id happens with the next password change, not automatically.
- The download of the client core grew from about 0.4 to 1.4 MB, mostly for the strength estimate.

## Decisions needed

| Decision | Blocks |
| --- | --- |
| Fix the billing of GitHub Actions, or publish the repository | Automatic checks, the release workflow |
| Publish the repository or buy GitHub Pro | Enforcing the [branch rules](operations/releases.md#branch-rules), free verifiable build attestations |
| Access to a Mac with Xcode, and an Apple Developer membership (paid yearly) | Building, testing and distributing the Safari extension |
| Sign the extension at Mozilla and publish it in the stores | Installing it permanently in Firefox, and simply everywhere else |
| Who performs the external cryptographic review | Storing real secrets |
| Psono version, edition and size, see [migration](migration/psono.md) | Planning of milestone 0.5 |
