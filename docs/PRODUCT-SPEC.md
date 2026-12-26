# Product specification

Cyphrnex is an independent, self-hosted, open-source password and access management platform for individuals and corporate IT teams. This document lists requirements. For what exists today, see the [roadmap](ROADMAP.md). The original handoff documents are kept in `design/prototype/docs/`; this specification takes precedence.

## 1. Principles

- Fully open source: no subscription, no artificial limits, no paid-only SSO, LDAP, TOTP or organization features.
- Self-hosted first, no mandatory cloud service or telemetry, usable in isolated networks.
- Simple to deploy and maintain. Secure by design. Independent brand and architecture.
- Donations or commercial support may follow later and are not a current goal.

## 2. Platforms

| Platform | Approach |
| --- | --- |
| Web | React, TypeScript, Vite: complete vault and administration console |
| Desktop | Tauri: Windows, macOS (Apple Silicon and Intel), Linux |
| Browser extensions | Plain Vite ([ADR 0004](adr/0004-toolchain-and-dependencies.md)): Chrome, Edge and other Chromium browsers, Firefox, Safari |
| Android, iOS, iPadOS | PWA from the shared responsive web application; no native app for now |

**Extensions**: autofill, saving and updating credentials, password generation, TOTP filling, phishing-resistant origin matching, protected messaging between components, minimal permissions. Page and content scripts never receive the whole decrypted vault.

**PWA**: manifest and icons, mobile navigation and editing, QR scanning and import, themes, locking, controlled caching of static files. The service worker must never cache decrypted data, secret API responses or keys. Offline vault access is a separate security-sensitive feature. System-wide autofill is not possible from a PWA; native credential providers may follow.

## 3. Interface

Style: **Graphite + Enterprise**. Themes: Graphite Sakura, Pure OLED, Snow Sakura, Midnight.

- A shared design system: components, tokens, icons, responsive layouts, accessibility, keyboard navigation.
- Desktop vault in three compact columns: navigation, searchable list, details.
- Ctrl+K search, favorites, recent items, quick actions, context menus, shortcuts, advanced search, bulk operations.
- Collections, folders, shared records, access management, record history.
- Copying passwords and TOTP codes; configurable automatic locking.
- No excessive whitespace, decorative dashboards or needless badges.
- English by default, with internationalization including Russian from the start.

## 4. Records

Types: website login, application login, secure note, authenticator, SSH credentials and keys, API keys and tokens, payment card, identity, database credentials, server credentials, recovery codes, custom secrets, custom templates.

Records support several URLs, custom fields, tags, attachments, favorites, timestamps, permissions, audit events, and several credentials and TOTP entries where appropriate. Sensitive fields are always encrypted.

## 5. Authenticator

A mandatory core feature.

- Input: camera QR scan, screenshot upload, drag and drop, clipboard image, `otpauth://` URI, manual Base32, Psono import.
- Standalone entries and entries attached to logins, several per record.
- Codes with countdown, one-click copying, a warning shortly before expiry.
- A dedicated view, with search by issuer, account and related record.
- QR code generation from existing entries, recovery code storage, duplicate detection during migration.
- SHA-1, SHA-256 and SHA-512, verified against the RFC vectors. HOTP is a separate mechanism if it is ever added.
- Migration preserves secret, issuer, account, algorithm, digits and period. No existing enrolment may be lost.

QR images are decoded locally and never uploaded or kept. Revealing or exporting a secret or QR code needs authorization and, where configured, re-authentication. Decrypted TOTP secrets never reach logs, browser storage, caches, analytics or monitoring.

## 6. Organizations and access

Organizations, users, groups, shared collections, personal vaults, group sharing, granular rights, administrative roles, inspection of effective rights, direct and inherited access, invitations, deactivation, session and device management, audit log, organization policies.

Roles: owner, administrator, collection manager, member, read-only member. Administrators cannot automatically decrypt personal vaults. Reorganizing or migrating never widens access silently. See the [authorization model](architecture/authorization-model.md).

## 7. Identity

Local accounts, master password unlocking, MFA, Microsoft Entra ID, OpenID Connect, SAML 2.0, LDAP and LDAPS, Active Directory, WebAuthn where appropriate, sessions, security policies. SCIM and further providers later. SSO never implies decryption. Recovery, enterprise account management and organization key lifecycle are designed before they are implemented.

## 8. Migration

Psono first: see [Psono migration](migration/psono.md). The wizard covers source selection, format detection, local validation, preview, user, group and collection mapping, comparison of effective rights, duplicates, unsupported records, dry run, explicit confirmation, verification, rollback guidance. Imports can be repeated where practical, and ambiguity never grants access.

Later: Bitwarden, KeePass, CSV, interoperable encrypted formats.

## 9. Deployment

At most two containers by default: `cyphrnex` (API, web files, Nginx, optional isolated ACME process) and `postgres`. No Docker socket, least privilege inside the container, no microservices.

Required: Dockerfile, Compose file, documented variables, persistent volumes, health checks, database migrations, upgrade, backup and restore procedures, defined startup and shutdown, images for AMD64 and ARM64. Never the `latest` tag. A single-container SQLite variant may be evaluated later.

## 10. TLS

Nginx, in three modes:

1. **Manual** (mandatory): certificate, chain and key supplied by the administrator, including from a corporate CA. Works without internet or public DNS and makes no external request. Configurable through mounted files before the first HTTPS login and later through the console. Expiry is monitored.
2. **ACME**: HTTP-01 and DNS-01, issuance and renewal, configurable provider, staging mode, scoped DNS credentials, Cloudflare first. DNS-01 must work behind NAT.
3. **External proxy**: Nginx, HAProxy, Traefik or load balancers, with explicitly trusted forwarding.

Replacement: validate, keep the previous certificate, replace atomically, test the Nginx configuration, reload gracefully, roll back on failure, and audit without exposing keys. Nothing is exposed to the internet automatically.

## 11. Administration console

Overview, users, organizations, groups, access, authentication, identity providers, policies, networking and TLS, certificates, email, backups, import and migration, monitoring, audit logs, updates, appearance, integrations, system configuration.

Most settings are manageable in the browser, with environment overrides, validation, clear errors and audit events, and without operating system or Docker privileges.

## 12. Security

Required before real secrets are stored: threat model, security and cryptographic architecture, authorization model, key lifecycle and recovery, testing strategy, dependency and license inventory. See [architecture](architecture/).

Established libraries and reviewed protocols only. No unverified claims of zero knowledge or complete protection against a compromised server. Everything is experimental until independently audited.
