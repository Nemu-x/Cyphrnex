# ADR 0001: Backend approach

- Status: **Proposed**, needs the project owner's approval
- Date: 2026-12-26
- Evidence: source review of Vaultwarden 1.38.0 (`7a10c27`), psono-server (`72cb250`) and psono-client (`631d36e`)

## Context

Cyphrnex needs a Rust backend for personal and corporate vaults. It must import an existing Psono deployment without widening anyone's access, and stay independent in the long term. Three approaches were compared.

## What the review found

**Vaultwarden is a server for Bitwarden's clients.** Its API, data model and encryption follow whatever those clients expect, and its images bundle a patched build of Bitwarden's web client. Cyphrnex plans its own web, desktop and extension clients, so compatibility would be a constraint with little benefit.

**Its organization encryption does not fit Psono's.** Vaultwarden's threat model states that every confirmed member holds the same key for the whole organization, so only the server separates collections, and that the key is not rotated when a member leaves. In Psono every share has its own key, wrapped for each user or group. Importing Psono shares into a single organization would replace cryptographic separation with a server-side check.

**Its authorization model differs.** Psono shares form a tree with separate read, write and grant rights, where a direct right replaces an inherited one. Vaultwarden has flat collections and organization roles.

**Authorization is where the risk is.** Vaultwarden is actively maintained and handles reports openly. Even so, many of its 2026 advisories concern organization access, for example GHSA-569v-845w-g82p (cross-organization group binding), GHSA-xwf8-pjh7-h589 (cross-organization cipher access) and GHSA-69q9-v8p6-xvx3 (revoked member keeps access). A fork would need to merge such fixes quickly and forever, into code that diverges further each month. An independent backend can make the same mistakes, without a community finding them.

**Size.** Vaultwarden is about 44,600 lines of Rust on Rocket and Diesel under AGPL-3.0-only.

## Options

| | Fork Vaultwarden | Reuse components | Independent backend |
| --- | --- | --- | --- |
| Time to a first working vault | Shortest | Medium | Longest |
| Works with Bitwarden clients | Yes | No | No |
| Per-collection keys, Psono semantics | Deep rewrite of its core | Yes | Yes |
| Upstream security fixes | Permanent merge duty | Through library updates | Through library updates |
| Exposure to new design mistakes | Low at first, grows with changes | Medium | Highest |
| License | AGPL-3.0-only | That of each component | Free choice |
| Long-term independence | Weak | Strong | Strong |

## Proposed decision

Build an **independent backend with Axum, Tokio and PostgreSQL**, and take every security-sensitive primitive from maintained libraries (the second option applied inside the third). Copy no Vaultwarden code; use its public advisories as a list of cases our authorization tests must cover.

The deciding factor is the key model. Per-collection keys are needed to migrate Psono faithfully, and retrofitting them into Vaultwarden would rewrite the part that makes a fork attractive.

## Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| Design flaws in our own protocol composition | Published standards only, written design before code, external review before real secrets |
| Authorization bugs | One central policy module, deny by default, a test matrix over role, resource and action including cross-tenant cases |
| No Bitwarden clients as a fallback | Web vault first; an import and export path so users are never locked in |
| Longer time to a usable product | Staged roadmap; Psono stays in operation meanwhile |

## When to revisit

If compatibility with existing Bitwarden clients becomes a requirement, or if a usable product is needed sooner than our own clients can be finished, a fork becomes the better choice. That would also require an upstream patch workflow and AGPL compliance from the first commit.
