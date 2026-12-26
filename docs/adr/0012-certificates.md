# ADR 0012: Certificates and reverse proxies

Status: **accepted** within the approved roadmap, 2026-12-26. Not externally reviewed. Reversible.

## Context

The vault needs HTTPS. Some installations have a certificate already and no way to the internet, some want one from Let's Encrypt without further work, and some have a reverse proxy in front.

## Decision

1. **Three modes**, chosen with `CYPHRNEX_TLS`: `manual`, `acme` and `off` for a proxy in front. **Only `acme` contacts anybody.** Manual mode makes no request, neither to an authority nor to the DNS.
2. **ACME runs as a command of its own** (`cyphrnex-server certificate`) inside the same container. A failure there cannot disturb the running vault. There is no third container and no access to Docker. This is not a security boundary: all processes in the container run as the same user, so whoever takes over the API server can also read the key and the DNS token.
3. **Two kinds of proof**: a file on port 80, or a record at Cloudflare for servers without access from the internet. Other DNS providers can follow behind the same interface.
4. **The administrator accepts the terms of the authority**, not Cyphrnex. Without `CYPHRNEX_ACME_TERMS=agreed` nothing happens.
5. **A new certificate is checked before it is used**: name, time, and that the key fits. A link then switches in one step, Nginx tests its configuration, reloads without interrupting connections, and the health check has to pass. **Otherwise the previous certificate comes back.**
6. **A failure changes nothing** about the certificate in use. It is tried again after an hour, and administrators see it. Renewal starts when a third of the lifetime is left, so there are weeks to react.
7. **Until the first certificate exists, only the proof is served.** Everything else answers 503 instead of showing the vault without encryption.
8. **`X-Forwarded-For` counts only from proxies that the administrator named** in `CYPHRNEX_TRUSTED_PROXIES`. By default nobody is trusted, because anyone could otherwise invent addresses and avoid the limits.

## Alternatives

- *Certbot or lego in the image.* Another runtime or binary to update, with far more functions than needed.
- *The ACME module of Nginx.* Young, needs its own build, and does not support proofs by DNS.
- *Caddy.* Ruled out by the owner.
- *Changing certificates in the web vault.* Would let the web application write the key that protects it. The administration only shows the state.

## Consequences

- The Cloudflare token is in the environment of the container. It should only be able to edit the DNS of one zone. Whoever steals it can get certificates for all names in that zone.
- Keys are in the volume `data`, readable only by the user of the container. They are not part of the backups, because a new certificate can be obtained at any time.
- `instant-acme`, `rcgen` and `x509-parser` are new dependencies (MIT or Apache-2.0). They use `ring`, like the rest of the server.
