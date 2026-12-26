# Roadmap

Updated 2026-12-26. Everything is experimental. **Do not store real secrets.**

## What works today

| Area | State |
| --- | --- |
| Authenticator: codes, countdown, copying, search, adding by secret or `otpauth://` link | Works in the web interface through WebAssembly, tested with RFC 6238 vectors. **Entries stay in memory only.** No QR import, editing or export |
| Psono JSON import planning | Implemented as a Rust library. No interface, imports nothing |
| Psono effective rights | Implemented as a Rust library. No data source |
| Encryption formats: key wrapping, signed records, shared collection keys, recovery code | Implemented as a Rust library with official and independently generated vectors. **Not used by any interface yet, not externally reviewed** |
| API server | Liveness endpoint, security headers, limits, graceful shutdown |
| Web interface | Vault layout, search, themes, English and Russian, phone layout. **Synthetic data only** |
| Accounts, storage, sharing, Docker, TLS, extensions, desktop | Not started |

## Plan

Each milestone ends with something that can be started and tried locally in Docker. Discovery and the interface foundation are done.

| Milestone | Result | Contents |
| --- | --- | --- |
| **0.1 Personal vault** | `docker compose up`, register, store records, sign in again | PostgreSQL, registration, OPAQUE sign-in, sessions, recovery code, record editing, TOTP in records, container with Nginx, installable PWA, first browser extension, release pipeline |
| **0.2 Account security** | Safe daily use by one person | MFA, password change, session list, automatic checks of backup and restore, QR import, password generator, record history |
| **0.3 Organizations** | A team shares records | Organizations, invitations, membership certificates, collections, groups, rights, key rotation, audit log, isolation tests |
| **0.4 Migration** | Psono data moved with equal or narrower rights | Import wizard, dry run, comparison of rights, verification |
| **0.5 Administration and identity** | Operated by an IT team | Console, certificates in three modes including ACME, OIDC and Entra ID, LDAP, organization recovery |
| **0.6 Clients** | Daily use everywhere | Extension autofill and saving, Safari, desktop applications |
| **1.0** | Ready for real secrets | External cryptographic review, security audit, reproducible signed releases |

Real secrets stay out until the external review, whatever the milestone.

## Decisions needed

| Decision | Blocks |
| --- | --- |
| Who performs the external cryptographic review | Storing real secrets |
| Psono version, edition and size, see [migration](migration/psono.md) | Stage 5 planning |
