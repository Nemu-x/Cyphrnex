# Development

## Requirements

- Rust through rustup. The version in `rust-toolchain.toml` is installed automatically.
- Node.js 24 and pnpm 10.
- wasm-bindgen CLI, exactly the version in `Cargo.toml`: `cargo install wasm-bindgen-cli --version 0.2.131 --locked`

On Windows, use the MSVC toolchain. If rustup's default host is `gnu`, builds fail with `dlltool.exe: program not found`. Select MSVC for the current shell:

```powershell
$env:RUSTUP_TOOLCHAIN = '1.101.0-x86_64-pc-windows-msvc'
```

## Run

```sh
pnpm install
pnpm build:wasm                   # once, and after changes to the client crates
pnpm dev                          # web interface with synthetic data
cargo run -p cyphrnex-server      # API on 127.0.0.1:8080
```

Server settings are listed in `.env.example`. The server reads real environment variables and does not load `.env` files.

## Check

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
node crates/crypto/tests/vectors/generate.mjs --check
pnpm format:check && pnpm typecheck && pnpm lint && pnpm test && pnpm build
```

CI also runs `cargo deny check`, `pnpm audit`, `pnpm run licenses` and gitleaks.

## Layout

| Path | Content |
| --- | --- |
| `apps/web` | Web vault, later also the PWA |
| `packages/ui`, `themes`, `i18n` | Shared components, colour tokens, translations |
| `crates/server` | API server; handles ciphertext only |
| `crates/vault` | Client-side record model and TOTP |
| `crates/crypto` | Client-side key handling and encryption formats |
| `crates/client-wasm`, `packages/client-core` | Client core for browsers: WebAssembly interface and its TypeScript wrapper |
| `crates/migration` | Client-side import planning |
| `design/prototype` | Original design reference, not production code |

Planned, created together with their first real content: `apps/admin`, `apps/desktop`, `apps/browser-extension`, `apps/safari`, `crates/identity`, `crates/sync`, `packages/api-client`, `deploy/docker`, `deploy/nginx`.
