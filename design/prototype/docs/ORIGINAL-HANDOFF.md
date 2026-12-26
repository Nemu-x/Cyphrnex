# Cyphrnex — Claude Code handoff

Read README.md and docs/PRODUCT-SPEC.md first. This repository is a UI design reference only.
Use it to inspect desktop/mobile interactions and extract design tokens and component anatomy.
Do not promote app.js/mobile.js, simulated TOTP, password reveal, permissions, fake auth, or demo
persistence into production. Keep the prototype usable while building the actual app separately.

## Working agreement
- Build a single independent, open-source monorepo; no paid feature gating or mandatory cloud.
- First produce an architecture decision record after assessing Vaultwarden, including licensing,
  maintenance, API compatibility, encryption boundary, and Psono share/permission mapping.
  Vaultwarden is a candidate starting point, not a locked-in backend decision.
- Default target: Rust service, React + TypeScript shared UI, desktop Tauri, WXT extensions,
  PWA-first Android/iOS. Use latest stable releases at implementation kickoff, pin versions,
  use lockfiles, signed releases, reproducible builds and dependency updates with CI.
- Exactly two default deployment containers: Cyphrnex (app, frontend, Nginx, optional ACME
  process isolated by least privilege) and PostgreSQL. Do not expose Docker socket to web UI.
  Optional existing external proxy and SQLite single-container mode can follow.
- Manual TLS upload works on closed networks with zero external HTTP/DNS validation.
  Local checks only; preserve certificate chain, protect private key and use safe reload.
  Also support automated ACME HTTP-01 and DNS-01 and external reverse proxy.
- First-class Psono migration: dry-run, explicitly map users/groups, compare effective permissions,
  do not widen access silently, and handle attachments separately.
- No custom cryptographic protocols. Threat-model the entire stack (including browser-delivered
  client, key custody, authorization, extensions, backup/recovery and migration) and select reviewed
  libraries / protocols before handling real secrets. A production release requires independent
  security review.
- PWA uses the same React frontend; no native mobile clients in initial scope.
  System-wide autofill on Android/iOS is not available to a PWA alone.
  Retain option of native integration later.
- Use tests and synthetic fixtures only. Protect secrets from logs, telemetry, clipboard and caches.
  Never put actual user credentials in this sample project.

Start by reviewing the existing prototype, documenting architecture alternatives and asking any
blocking questions. Then scaffold the production monorepo with a shared UI, test fixtures
and a clear separation from this demo. Do not claim features are production-ready until tested.
