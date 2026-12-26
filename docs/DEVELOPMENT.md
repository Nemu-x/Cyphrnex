# Development

## Requirements

- Rust through rustup. The version in `rust-toolchain.toml` is installed automatically.
- Node.js 24 and pnpm 10.
- PostgreSQL 18, most easily as a container.
- wasm-bindgen CLI, exactly the version in `Cargo.toml`: `cargo install wasm-bindgen-cli --version 0.2.131 --locked`

On Windows, use the MSVC toolchain. If rustup's default host is `gnu`, builds fail with `dlltool.exe: program not found`. Select MSVC for the current shell:

```powershell
$env:RUSTUP_TOOLCHAIN = '1.101.0-x86_64-pc-windows-msvc'
```

## Run

```sh
pnpm install
pnpm build:wasm                   # once, and after changes to the client crates
docker run --rm --detach --name cyphrnex-dev-db --publish 127.0.0.1:55432:5432 --env POSTGRES_PASSWORD=synthetic postgres:18.1-alpine
export CYPHRNEX_DATABASE_URL=postgres://postgres:synthetic@127.0.0.1:55432/postgres
export CYPHRNEX_SETUP_CODE=synthetic-setup-code
cargo run -p cyphrnex-server      # API on 127.0.0.1:8080
pnpm dev                          # web vault on http://localhost:5173, in a second terminal
```

Server settings are listed in `.env.example`. The server reads real environment variables and does not load `.env` files. The whole stack runs with [Docker](operations/docker.md).

## Check

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
DATABASE_URL=postgres://postgres:synthetic@127.0.0.1:55432/postgres cargo test --workspace --locked
node crates/crypto/tests/vectors/generate.mjs --check
pnpm format:check && pnpm typecheck && pnpm lint && pnpm test && pnpm build
```

The Rust tests create and remove their own databases. The browser tests use a Docker stack of their own on port 8089, with synthetic data:

```sh
pnpm exec playwright-core install --no-shell chromium
pnpm --filter @cyphrnex/browser-extension build
docker compose --project-name cyphrnex-test --env-file deploy/docker/test.env --file deploy/docker/compose.yaml up --detach --wait --build
pnpm test:browser
```

CI also runs `cargo deny check`, `pnpm audit`, `pnpm run licenses` and gitleaks.

## Layout

| Path | Content |
| --- | --- |
| `apps/web` | Web vault, installable as an app |
| `apps/browser-extension` | Side panel for Chrome, Edge and Firefox, see [its documentation](operations/browser-extension.md) |
| `packages/vault-ui` | Vault components shared by the web vault and the extension |
| `packages/api-client` | Accounts and vault operations for all TypeScript clients |
| `packages/ui`, `themes`, `i18n` | Shared components, colour tokens, translations |
| `crates/server` | API server; handles ciphertext only |
| `crates/protocol` | Messages and the OPAQUE configuration shared by server and clients |
| `crates/client` | Client-side accounts, vault, recovery |
| `crates/e2e` | Tests of the client against the server and PostgreSQL |
| `crates/vault` | Client-side record model and TOTP |
| `crates/crypto` | Client-side key handling and encryption formats |
| `crates/client-wasm`, `packages/client-core` | Client core for browsers: WebAssembly interface and its TypeScript wrapper |
| `crates/migration` | Client-side import planning |
| `deploy/docker` | Image and Compose files |
| `tests/browser` | Tests of the running stack in Chromium |
| `design/prototype` | Original design reference, not production code |

Planned, created together with their first real content: `apps/admin`, `apps/desktop`, `apps/safari`, `crates/identity`, `crates/sync`.
