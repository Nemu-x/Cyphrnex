# Cyphrnex: product specification and implementation brief
## 1. Intent
Independent open-source password and access management platform, self-hosted first, equally at
home in a personal deployment and a corporate closed network. No mandatory vendor service or
paywall for SSO, LDAP, TOTP, organizations or administration. Donations / support optional, not MVP.
Primary migration target: an existing Psono instance running beside Cyphrnex, with reversible
migration and preserved effective access. Project owner will develop on a local computer using
Claude Code; this archive is the approved direction for discussion / implementation, not a working
production backend.

## 2. Decisions and open questions
| Area | Agreed direction |
|---|---|
| Brand | Cyphrnex — Graphite + Enterprise, Sakura accent. |
| UI | React / TypeScript / Vite, shared design system, dense desktop three-column vault, touch-first mobile navigation. |
| Backend | Rust preferred; evaluate Vaultwarden as starting base, retain independence. Do not commit to an incompatible access model until Psono investigation. |
| Data | PostgreSQL default; optional SQLite single-container later. |
| TLS / gateway | Nginx, not Caddy; manual upload, ACME, external proxy. |
| Deployment | 1–2 containers, default app + PostgreSQL. OCI images and Compose. |
| Desktop | Windows / macOS / Linux with Tauri. |
| Browser | Chrome / Firefox / Safari / Edge via shared WebExtension source (WXT candidate). Safari packaging/signing constraints apply. |
| Mobile | Responsive installable PWA for Android and iOS; no native app MVP. |
| Licensing | OSS; AGPL compliance if Vaultwarden derivative. Decide project/module license after upstream dependency review. |

Open decisions: Vaultwarden fork vs independent implementation; exact client key management,
SSO unlock and recovery design; how to map nested Psono shares; domain/bootstrap configuration
recovery; chosen ACME backend, supported DNS providers, release and audit process.
No new cryptography or simplistic homegrown E2EE. Establish a threat model first.

## 3. UX and design system
Use prototype as reference, not production code. Colors: Graphite base #15171D, sidebar #1B1D24,
surface #1E2028, raised #282A34, border #343640, text #EEEFF3, muted #A2A5B2, Sakura #EDAAC5,
success #7BD4AC. Theme options Graphite Sakura, Pure OLED, Snow Sakura and Midnight.
Keep shared design tokens, consistent iconography, responsive layouts, keyboard/focus support,
accessible contrast and internationalization (English default; Russian useful; additional locales
prepared). Default dense desktop view: navigation / list / detail, global Ctrl+K, quick actions,
record activity and access tabs. Mobile: Vault / Folders / Generate / Settings bottom nav.
Mobile record details, per-record permission review, search, filter, favorites, copy,
TOTP display and QR image import when supported. Parse QR locally; do not store/upload screenshots.
Avoid excessive decorative cards or large empty dashboards.

## 4. Functional scope
Personal and organization vaults, credentials, secure notes, SSH keys, API tokens, TOTP,
custom fields, collections/folders, sharing and explicit permissions, groups, users, policies,
audit events, sync, secure backup/restore and import/export. No passwords or secret plaintext in
server-side audit logs. Enterprise identity: OIDC/Entra ID first, LDAP/AD next; SCIM later.
SSO authentication and vault decryption are separate; do not imply SSO alone supplies unlock keys.
Define organization key lifecycle, invitation and removal, record sharing and recovery,
revocation limits (already obtained plaintext cannot be recalled), and administrative boundaries.
Client-side search operates on data the authorized user can decrypt.
Use mature libraries for standard password generation and RFC TOTP; protect seed metadata.

## 5. TLS and deployment requirements
Default two services:
1. Cyphrnex: Rust API, Web Vault, Admin Console, Nginx and optional least-privileged ACME manager.
2. PostgreSQL: separate network and persistent database volume.

No privileged containers or Docker socket. Nginx health checks, versioned images, nonroot where
feasible, least privileges and isolated DNS token/private-key access, persistent data volumes,
upgrade/rollback documented and tested. External reverse proxy option for existing infrastructure.

TLS modes:
- Manual upload certificate/full chain and private key, including corporate CA, no DNS or HTTP checks;
  import via protected bootstrap volume before first HTTPS login or authorized web replacement
  under existing HTTPS. Locally validate key pairing, hostname, validity period, chain as appropriate
  to configured trust roots; prevent arbitrary config injection. Never log private keys.
  Alert on expiry. No outbound network requests in manual / closed-network mode.
- Automated ACME: HTTP-01 when reachable, DNS-01 through scoped credentials for public authoritative
  DNS (also behind NAT); renew and verify, staging option, rate limiting, avoid exposing server
  simply to acquire a cert. Explicitly communicate that DNS-01 does not provide remote connectivity.
- External proxy: documented trusted forwarding, secure backend exposure and TLS termination.
Validate replacement material, keep old certificate until tests pass, atomically apply, Nginx config
test and graceful reload, roll back on failure. Permit admin setup/management through web securely;
retain environment overrides for controlled deployment configuration and recovery.

## 6. PWA-first
Real mobile touch-first responsive UI, standalone manifest and icons, no native mobile client MVP.
The browser's ability to install varies by platform. Trusted HTTPS or local development secure
context required for service workers; private CA trust must be configured on client devices.
No system-wide autofill on Android/iOS from PWA alone. Native credential provider path is deferred.
Support mobile vault access, search, copy, TOTP and local QR decode. Decouple offline static shell
from vault data. Offline encrypted vault access is a distinct security design task, not simply
service worker caching. Do not cache API responses or plaintext/vault keys; do not store plaintext
in IndexedDB/localStorage. Sensitive API responses use no-store as appropriate. Model browser
storage eviction, lock and session expiry, CSP/XSS, clipboard risk, device loss, recovery and updates.
Do not claim WebAuthn authentication alone guarantees vault decryption or biometric unlock; design
and test those flows explicitly. Test real Android Chrome and iOS Safari home-screen installation,
orientation, safe areas, virtual keyboard, accessibility and storage eviction.

## 7. Psono migration acceptance criteria
Use synthetic Psono fixtures for discovery before touching production export.
Inspect real format versions; never request or upload real production secrets into an external service.
- Map supported record types, metadata, folders/collections, TOTP seeds and custom fields.
- Enumerate account identities, groups, direct and inherited permissions, shared records.
- Explicitly compare effective access before and after for every principal and migrated object.
  Fail closed on unresolved identities or unsupported sharing semantics.
- Attachments not assumed present in standard export; design and test a separate authorized transfer.
- Preview counts, duplicates, errors and unsupported types. Dry run, idempotent reruns and reversible
  mapping. User reviews mismatches before committing. Encrypt at client boundary and dispose of
  temporary plaintext safely. Do not mutate Psono.
- Run parallel with original system; require reconciliation and rollback plan before switching.

## 8. Security and release gates
Start with assets, trust boundaries, likely adversaries (XSS, malicious server-delivered JS,
compromised admin, stolen endpoint, dependency or extension update, malicious import,
cross-tenant authorization, DNS token/database theft) and explicit security goals.
Evaluate well-reviewed primitives and formats, versioning, key derivation, RNG, authenticated
encryption, key rotation, access control, session lifecycle, CSRF/CORS and WebAuthn.
Server compromised and malicious-delivery risks of Web/PWA need explicit treatment; desktop
and extensions need their own update signing and trust model.
No telemetry by default, no third-party assets at runtime; separate operational telemetry
from vault data. No hardcoded secrets, sensitive logs, exposed databases, or unauthenticated
setup in production. Security checks, dependency/license inventory, SBOM, fuzz testing of
parsers, authz matrix tests, reproducible builds, signed images/installers, vulnerability
disclosure and independent security review before critical secrets are stored.

## 9. Proposed implementation stages
1. Discovery: Vaultwarden license/architecture, Psono data mapping, threat model + ADRs;
   select backend approach with owner approval.
2. Monorepo scaffold: Rust workspace + React/TypeScript workspace, shared components, tokens,
   localization, mock API contract, CI; convert design prototype to typed UI using synthetic fixtures.
3. Minimal development vault with reviewed encryption model, identity, synchronization,
   organization isolation and permission tests. No production use.
4. Nginx deployment, Compose, bootstrap, manual TLS, ACME and proxy modes, admin UI,
   backups and restore tests.
5. Import/migration, Psono reconciliation, TOTP and QR locally, identity integration.
6. PWA production security review, browser extensions, Tauri desktop; Safari signing and
   physical-device testing. Native mobile Autofill integration deferred.
7. Independent security audit and remediation; packaging and release documentation,
   explicit readiness criteria. Until then, all builds experimental.

## 10. Files and implementation boundaries
Prototype in dist/ is static demo: HTML, CSS, JS, manifest, service worker and icons.
Demo TOTP is artificial, lock/auth/share/sync are simulated, no actual secrets persisted,
theme is browser-local. Do not mistake sample UI actions for security functionality.
Real implementation separate from prototype, preferably new git repository/monorepo with
apps/web, apps/admin (or shared shell), apps/desktop, apps/browser-extension,
packages/ui, packages/api-client, packages/i18n, crates/server, crates/identity,
crates/migration and deploy/. Avoid premature dependency choices beyond approved tools;
lock stable versions after checking official release documentation at kickoff.
