# ADR 0002: Project license

- Status: **Proposed**, needs the project owner's approval before any publication
- Date: 2026-12-26

## Context

The project must be fully open source without paid-only features. It is a network service, and the repository is private until the owner approves publication. Changing a license later requires the consent of every contributor.

## Options

- **AGPL-3.0-only**: anyone offering a modified version over a network must publish their changes. This prevents closed hosted forks and permits reuse of Vaultwarden code. Some companies avoid AGPL software.
- **Apache-2.0 or MIT**: the widest adoption, but closed commercial forks are allowed, and Vaultwarden code could not be reused.
- **AGPL server with permissive client libraries**: easier third-party integrations, at the price of managing two licenses.

## Proposed decision

**AGPL-3.0-only for the whole repository.** It best protects the goal of keeping every feature free, and leaves the choice in [ADR 0001](0001-backend-approach.md) open.

## Consequences

- There is deliberately no `LICENSE` file yet. Until one is added, no license is granted.
- Dependencies must be AGPL-compatible. CI enforces allowlists for Rust (`deny.toml`) and npm (`scripts/check-licenses.mjs`).
- Psono is Apache-2.0. We studied its behaviour and copied no code.
- Whether contributions need a sign-off (DCO) should be decided together with this ADR.
