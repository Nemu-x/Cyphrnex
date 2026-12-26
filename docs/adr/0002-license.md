# ADR 0002: Project license

- Status: **Accepted** by the project owner on 2026-12-26
- Date: 2026-12-26

## Context

The project must be fully open source without paid-only features. It is a network service, and the repository is private until the owner approves publication. Changing a license later requires the consent of every contributor.

## Options

- **AGPL-3.0-only**: anyone offering a modified version over a network must publish their changes. This prevents closed hosted forks and permits reuse of Vaultwarden code. Some companies avoid AGPL software.
- **Apache-2.0 or MIT**: the widest adoption, but closed commercial forks are allowed, and Vaultwarden code could not be reused.
- **AGPL server with permissive client libraries**: easier third-party integrations, at the price of managing two licenses.

## Decision

**AGPL-3.0-only for the whole repository.** It best protects the goal of keeping every feature free, and leaves the choice in [ADR 0001](0001-backend-approach.md) open.

## Consequences

- `LICENSE` holds the unmodified license text, and all package manifests declare `AGPL-3.0-only`.
- The running application must offer its users the corresponding source code (section 13). Add a source link before the first deployable version.
- Dependencies must be AGPL-compatible. CI enforces allowlists for Rust (`deny.toml`) and npm (`scripts/check-licenses.mjs`).
- Psono is Apache-2.0. We studied its behaviour and copied no code.
- Contributions are accepted under the same license. Whether they need a sign-off (DCO) is decided before publication.
