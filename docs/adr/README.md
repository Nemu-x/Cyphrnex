# Architecture decision records

An ADR records one decision, the evidence behind it and its consequences. *Proposed* means the project owner has not approved it yet; irreversible work must not depend on it.

| ADR | Decision | Status |
| --- | --- | --- |
| [0001](0001-backend-approach.md) | Independent Rust backend instead of a Vaultwarden fork | Proposed |
| [0002](0002-license.md) | License Cyphrnex under AGPL-3.0-only | Proposed |
| [0003](0003-client-core-and-encryption-boundary.md) | One Rust client core; the server never handles plaintext | Proposed |
| [0004](0004-toolchain-and-dependencies.md) | Toolchain, dependency and version policy | Accepted |
