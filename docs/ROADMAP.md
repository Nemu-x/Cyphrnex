# Roadmap

Updated 2026-12-26. Everything is experimental. **Do not store real secrets.**

## What works today

| Area | State |
| --- | --- |
| TOTP: `otpauth://` parsing and creation, SHA-1/256/512 codes | Implemented as a Rust library, tested with RFC 6238 vectors. No interface |
| Psono JSON import planning | Implemented as a Rust library. No interface, imports nothing |
| Psono effective rights | Implemented as a Rust library. No data source |
| API server | Liveness endpoint, security headers, limits, graceful shutdown |
| Web interface | Vault layout, search, themes, English and Russian, phone layout. **Synthetic data only** |
| Accounts, encryption, storage, sharing, Docker, TLS, extensions, desktop | Not started |

## Stages

- [x] **0. Discovery**: prototype preserved, Vaultwarden and Psono reviewed, ADRs, threat model, repository
- [ ] **1. Foundation**
  - [x] Rust and TypeScript workspaces, pinned dependencies, CI
  - [x] Theme tokens, first shared components, responsive vault shell, i18n
  - [ ] Owner decisions on ADR 0001 to 0003
  - [ ] Remaining components: dialog, menu, form controls, toast, item editor
  - [ ] WebAssembly build of the client core; authenticator view using it
- [ ] **2. Secure vault**: approved cryptographic design, accounts and sessions, central authorization, PostgreSQL schema, integration tests
- [ ] **3. Vault and organizations**: record editing, TOTP and QR import, sharing, groups, policies, audit events, tenant isolation tests
- [ ] **4. Deployment and administration**: container, Nginx, three TLS modes, console, backup and restore
- [ ] **5. Migration and identity**: complete Psono migration, OIDC and Entra ID, LDAP
- [ ] **6. Clients**: PWA hardening, extensions, desktop applications
- [ ] **7. Release readiness**: security review, reproducible signed releases, SBOM, independent audit

## Decisions needed

| Decision | Blocks |
| --- | --- |
| [ADR 0001](adr/0001-backend-approach.md): independent backend | Stage 2 |
| [ADR 0002](adr/0002-license.md): license | Publication, outside contributions |
| [ADR 0003](adr/0003-client-core-and-encryption-boundary.md): Rust client core | WebAssembly work in Stage 1 |
| Open questions in the [security architecture](architecture/security-architecture.md) | Encryption and sharing |
| Psono version, edition and size, see [migration](migration/psono.md) | Stage 5 planning |
