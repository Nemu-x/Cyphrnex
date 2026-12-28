# Third-party notices

No third-party source code is copied into this repository. Dependencies are listed with exact versions in `Cargo.lock` and `pnpm-lock.yaml`, and CI checks their licenses against allowlists (`deny.toml`, `scripts/check-licenses.mjs`).

The passphrase generator contains the [EFF large wordlist](https://www.eff.org/dice) (`crates/vault/src/eff_large_wordlist.txt`) by the Electronic Frontier Foundation, [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/), without the dice numbers.

The server uses the unmodified `webauthn-rs` crates under MPL-2.0. Their source is available on crates.io in the versions listed in `Cargo.lock`.

The desktop application uses unmodified crates under MPL-2.0 and BSL-1.0, listed in `apps/desktop/src-tauri/deny.toml` with versions in its `Cargo.lock`. Its packages do **not** contain the license texts yet. They must before anyone else gets them. The AppImage also contains WebKitGTK and other libraries of Ubuntu under their own licenses.

Releases contain the complete license texts: in the image under `/usr/share/doc/cyphrnex`, in the extension archives and next to the demo as `rust-licenses.txt` and `npm-licenses.txt`. The base images of nginx, Alpine and PostgreSQL keep their own notices.

Studied for design and compatibility, without copying code: Vaultwarden (AGPL-3.0-only), Psono client and server (Apache-2.0). Bitwarden, Vaultwarden, Psono and other names are trademarks of their owners. Cyphrnex is not affiliated with them.
