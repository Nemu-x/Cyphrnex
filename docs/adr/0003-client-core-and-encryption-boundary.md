# ADR 0003: Client core and encryption boundary

- Status: **Accepted** by the project owner on 2026-12-26
- Date: 2026-12-26

## Context

Web, desktop, extensions and PWA all need the same encryption, TOTP and import logic. Separate TypeScript and Rust versions would drift apart, and a drift in cryptographic code is a vulnerability or data loss.

## Decision

1. Security-sensitive client logic lives in Rust crates. It will be compiled to WebAssembly for browsers and linked natively by Tauri.
2. The server stores and authorizes ciphertext. `cyphrnex-server` must not depend on `cyphrnex-vault` or `cyphrnex-migration`, which handle plaintext.
3. QR decoding, TOTP generation and import parsing run on the client only.
4. TypeScript owns presentation. It receives individual values when the user reveals or copies them, not the whole decrypted vault.

## Implementation

- `crates/client-wasm` exposes the core to browsers through wasm-bindgen, and `packages/client-core` wraps it for TypeScript. JavaScript holds opaque handles; the interface has no way to read a stored TOTP secret back.
- `cargo deny` fails if the server depends on a plaintext crate (`deny.toml`).

## Consequences

- The content security policy needs `'wasm-unsafe-eval'` in `script-src`. It permits compiling WebAssembly but not evaluating JavaScript strings.
- One implementation is tested against official vectors once.
- WebAssembly memory is readable by any script on the page, so this does not mitigate XSS.
- Rust can erase its own buffers. JavaScript strings cannot be erased reliably, which is why point 4 matters.
- The WebAssembly bundle has to be loaded before the vault can be unlocked.
