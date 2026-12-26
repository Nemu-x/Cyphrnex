# Third-party notices

No third-party source code is copied into this repository. Dependencies are listed with exact versions in `Cargo.lock` and `pnpm-lock.yaml`, and CI checks their licenses against allowlists (`deny.toml`, `scripts/check-licenses.mjs`).

Releases contain the complete license texts: in the image under `/usr/share/doc/cyphrnex`, in the extension archives as `rust-licenses.txt` and `npm-licenses.txt`. The base images of nginx, Alpine and PostgreSQL keep their own notices.

Studied for design and compatibility, without copying code: Vaultwarden (AGPL-3.0-only), Psono client and server (Apache-2.0). Bitwarden, Vaultwarden, Psono and other names are trademarks of their owners. Cyphrnex is not affiliated with them.
