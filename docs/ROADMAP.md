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

## Stages

- [x] **0. Discovery**: prototype preserved, Vaultwarden and Psono reviewed, ADRs, threat model, repository
- [ ] **1. Foundation**
  - [x] Rust and TypeScript workspaces, pinned dependencies, CI
  - [x] Theme tokens, first shared components, responsive vault shell, i18n
  - [x] Owner decisions on ADR 0001 to 0003
  - [ ] Remaining components: dialog, menu, form controls, toast, item editor
  - [x] WebAssembly build of the client core; authenticator view using it
- [ ] **2. Secure vault**
  - [x] Approved cryptographic design, `crates/crypto`
  - [ ] PostgreSQL schema, registration, OPAQUE sign-in, sessions, MFA
  - [ ] Central authorization, personal vault end to end, integration tests
- [ ] **3. Vault and organizations**: record editing, TOTP and QR import, sharing, groups, policies, audit events, tenant isolation tests
- [ ] **4. Deployment and administration**: container, Nginx, three TLS modes, console, backup and restore
- [ ] **5. Migration and identity**: complete Psono migration, OIDC and Entra ID, LDAP
- [ ] **6. Clients**: PWA hardening, extensions, desktop applications
- [ ] **7. Release readiness**: security review, reproducible signed releases, SBOM, independent audit

## Decisions needed

| Decision | Blocks |
| --- | --- |
| Who performs the external cryptographic review | Storing real secrets |
| Psono version, edition and size, see [migration](migration/psono.md) | Stage 5 planning |
