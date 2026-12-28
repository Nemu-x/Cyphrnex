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
docker run --rm --detach --name cyphrnex-dev-db --publish 127.0.0.1:55432:5432 --env POSTGRES_PASSWORD=synthetic postgres:18.7-alpine
export CYPHRNEX_DATABASE_URL=postgres://postgres:synthetic@127.0.0.1:55432/postgres
export CYPHRNEX_SETUP_CODE=synthetic-setup-code
cargo run -p cyphrnex-server      # API on 127.0.0.1:8080
pnpm dev                          # web vault on http://localhost:5173, in a second terminal
```

`pnpm --filter @cyphrnex/desktop tauri dev` starts the desktop application. On Windows it needs the C++ build tools of Visual Studio, on Linux the packages that `apps/desktop/linux/Dockerfile` installs.

Server settings are listed in `.env.example`. The server reads real environment variables and does not load `.env` files. The whole stack runs with [Docker](operations/docker.md).

## Check

```sh
pnpm exec playwright-core install --no-shell chromium   # once
node scripts/check.mjs
```

This runs everything that CI runs: formatting, lints, tests, licences, advisories, builds, and browser tests against a Docker stack of their own (project `cyphrnex-test`, port 8089, which starts empty each time). It needs `cargo-deny` and `gitleaks` in the path. Single commands are in the script, what they cover is in [testing](TESTING.md).

The Rust tests create and remove their own databases. To run them alone, start a database as above and set `DATABASE_URL`. The tests of directories also need `node scripts/test-directory.mjs`, which starts OpenLDAP and prints the variable to set.

## Demo

`apps/demo` is the web vault with invented data in the memory of the page. It has no server and no encryption, and its content security policy forbids connections to any other address.

```sh
pnpm --filter @cyphrnex/demo dev   # http://localhost:5175
```

The workflow `pages.yml` publishes it with every change on `main`, but only while the repository is public. Whatever needs a server or would ask for a real secret is refused there: other programs' files, exports, email, certificates, new organizations, corporate recovery.

## Layout

| Path | Content |
| --- | --- |
| `apps/web` | Web vault, installable as an app |
| `apps/demo` | The web vault with invented data, for GitHub Pages. No part of an installation |
| `apps/browser-extension` | Side panel for Chrome, Edge and Firefox, see [its documentation](operations/browser-extension.md) |
| `apps/desktop` | Desktop application, see [its documentation](operations/desktop.md). `src-tauri` is a Rust project of its own |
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
| `tests/desktop` | Tests of the desktop application on Windows and Linux |
| `design/prototype` | Original design reference, not production code |

Planned, created together with its first real content: `apps/safari`.
