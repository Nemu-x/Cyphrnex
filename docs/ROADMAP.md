# Roadmap

Updated 2026-12-26. Everything is experimental. **Do not store real secrets.**

## What works today

| Area | State |
| --- | --- |
| Accounts | Registration with a code from the administrator, OPAQUE sign-in, sessions, new master password through the recovery code. **No MFA, no password change, no account deletion** |
| Personal vault | Records of twelve types with own fields, notes, tags, websites and one-time codes. Encrypted in the browser, stored in PostgreSQL. **No attachments, history, export or sharing** |
| Authenticator | Codes, countdown, search, adding by secret, link or QR code. QR codes from pasted, dropped or chosen pictures. No camera, no Google Authenticator export |
| Web interface | Themes, English and Russian, phone layout, installable as an app. It opens offline, but the vault itself needs the server |
| Browser extension | Chrome, Edge, Firefox: search, copy, codes, filling in on request. Read-only, not in any store |
| Docker | One image with Nginx for AMD64 and ARM64, plus PostgreSQL. Local use or own certificate. Manual backup and restore, tried once |
| Releases | Built from a tag: image, extension archives, deployment files, checksums |
| Psono import planning and effective rights | Rust libraries without an interface |
| Organizations, sharing, MFA, SSO, LDAP, administration, ACME, desktop, Safari | Not started |

The encryption is **not externally reviewed**.

## Plan

Each milestone ends with something that can be started and tried locally in Docker. Discovery, the interface foundation and 0.1 are done, 0.2 is next.

| Milestone | Result | Contents |
| --- | --- | --- |
| **0.1 Personal vault** | `docker compose up`, register, store records, sign in again | PostgreSQL, registration, OPAQUE sign-in, sessions, recovery code, record editing, TOTP in records, container with Nginx, installable PWA, first browser extension, release pipeline |
| **0.2 Account security** | Safe daily use by one person | MFA, password change, session list, automatic checks of backup and restore, camera scanning, password generator, record history |
| **0.3 Organizations** | A team shares records | Organizations, invitations, membership certificates, collections, groups, rights, key rotation, audit log, isolation tests |
| **0.4 Migration** | Psono data moved with equal or narrower rights | Import wizard, dry run, comparison of rights, verification |
| **0.5 Administration and identity** | Operated by an IT team | Console, certificates in three modes including ACME, OIDC and Entra ID, LDAP, organization recovery |
| **0.6 Clients** | Daily use everywhere | Extension autofill and saving, Safari extension for macOS and iOS, desktop applications |
| **1.0** | Ready for real secrets | External cryptographic review, security audit, reproducible signed releases |

Real secrets stay out until the external review, whatever the milestone.

## Decisions needed

| Decision | Blocks |
| --- | --- |
| Publish the repository or buy GitHub Pro | Enforcing the [branch rules](operations/releases.md#branch-rules), free verifiable build attestations |
| Access to a Mac with Xcode, and an Apple Developer membership (paid yearly) | Building, testing and distributing the Safari extension |
| Sign the extension at Mozilla and publish it in the stores | Installing it permanently in Firefox, and simply everywhere else |
| Who performs the external cryptographic review | Storing real secrets |
| Psono version, edition and size, see [migration](migration/psono.md) | Planning of milestone 0.4 |
