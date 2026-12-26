# ADR 0004: Toolchain, dependencies and versions

- Status: Accepted
- Date: 2026-12-26

## Decision

- Use current stable releases, pinned: exact npm versions, `Cargo.lock`, `pnpm-lock.yaml`, `rust-toolchain.toml`, and GitHub Actions by commit hash.
- npm install scripts are disabled, and releases younger than one day are refused (`pnpm-workspace.yaml`).
- Create a crate or package when it gets real content. Empty placeholders suggest features that do not exist.

| Component | Version | Reason |
| --- | --- | --- |
| Rust | 1.101.0 | Current stable |
| axum, tokio | 0.8.9, 1.55.0 | Small, maintained, no custom macros around handlers |
| totp-rs | 6.0.0 | RFC 6238 implementation, checked against the official vectors |
| wasm-bindgen | 0.2.131 | Browser bindings; crate and CLI versions must match exactly |
| secrecy | 0.10.3 | Erases secrets on drop and redacts them in debug output |
| React, Vite, Vitest | 19.3.1, 8.4.6, 5.1.2 | Current stable |
| TypeScript | 6.0.3, not 7.1 | typescript-eslint 8.77 supports versions below 6.1 only, and its type-aware rules matter more |
| jsdom | 29.1.1, not 31 | Version 30 and later need Node 24.15 |
| pnpm | 10.34.6 | Maintained release line; moving to 12 is a separate change |

`eslint-plugin-jsx-a11y` does not support ESLint 10. Accessibility is tested with axe-core and contrast tests instead.

## Planned, not yet installed

sqlx (PostgreSQL), argon2, chacha20poly1305, hpke, openidconnect, webauthn-rs, ldap3, rqrr (QR decoding), WXT, Tauri. Each is evaluated again when its stage begins.

Evaluated for 0.1: the browser extension uses plain Vite instead of WXT. It consists of one page and one short background script, and the manifests of all browsers fit into one file, so WXT would add many build dependencies without need.

`rqrr` decodes QR codes inside the WebAssembly client. It works the same in every browser, unlike the `BarcodeDetector` interface, which Firefox lacks. Its ISC license is compatible.
