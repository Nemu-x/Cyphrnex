# ADR 0012: Certificates and reverse proxies

Status: **accepted** within the approved roadmap, 2026-12-26. Amended on 2026-12-27 by order of the owner: certificates can be replaced in the administration. Not externally reviewed. Reversible.

## Context

The vault needs HTTPS. Some installations have a certificate already and no way to the internet, some want one from Let's Encrypt without further work, and some have a reverse proxy in front.

## Decision

1. **Three modes**, chosen with `CYPHRNEX_TLS`: `manual`, `acme` and `off` for a proxy in front. **Only `acme` contacts anybody.** Manual mode makes no request, neither to an authority nor to the DNS.
2. **ACME runs as a command of its own** (`cyphrnex-server certificate`) inside the same container. A failure there cannot disturb the running vault. There is no third container and no access to Docker. This is not a security boundary: all processes in the container run as the same user, so whoever takes over the API server can also read the key and the DNS token.
3. **Two kinds of proof**: a file on port 80, or a record at Cloudflare for servers without access from the internet. Other DNS providers can follow behind the same interface.
4. **The administrator accepts the terms of the authority**, not Cyphrnex. Without `CYPHRNEX_ACME_TERMS=agreed` nothing happens.
5. **A new certificate is checked before it is used**: name, time, and that the key fits. A link then switches in one step, Nginx tests its configuration, reloads without interrupting connections, and has to answer. **Otherwise the previous certificate comes back.**
6. **A failure changes nothing** about the certificate in use. It is tried again after an hour, and administrators see it. Renewal starts when a third of the lifetime is left, so there are weeks to react.
7. **Until the first certificate exists, only the proof is served.** Everything else answers 503 instead of showing the vault without encryption.
8. **`X-Forwarded-For` counts only from proxies that the administrator named** in `CYPHRNEX_TRUSTED_PROXIES`. By default nobody is trusted, because anyone could otherwise invent addresses and avoid the limits.

## Amendment: certificates in the administration

At first the administration only showed the state, because uploading lets the web application write the key that protects it. The owner ordered it, and the reason against it was weaker than it looked: all processes of the container run as the same user, so whoever takes over the API server could replace the key before as well.

1. **Only in the mode `manual`**, and only administrators who entered their master password within the last minutes can replace one or create a request. Checking a file needs no password, because it changes nothing. Each replacement is in the event log.
2. **The server checks before anything is stored**: PEM, an RSA or ECDSA key without a passphrase that belongs to the certificate, the name in `CYPHRNEX_ORIGIN`, the purpose, the dates, and that the certificates lead to each other. Files are written again from what was understood, so nothing else in them is kept.
3. **An unknown authority is reported, not refused.** Companies have their own, and the server cannot know what the devices trust. It compares with the public authorities of the system and `certs/ca.crt`.
4. **The way into use is the one from decision 5**: a link, a test of the configuration, a reload, an answer, otherwise back. The API server starts one fixed script with one argument that it made up itself, no shell and nothing from the request.
5. **A request for an authority** (PKCS #10) can be created. Its key is made on the server and never leaves it.
6. **No answer and no log contains a key.** There is no way to read it back.
7. **Without any certificate the server starts with a temporary one** that it signed itself, valid for 90 days. Otherwise nobody could reach the administration to add one. Browsers warn, the log of the container shows the fingerprint to compare, and the administration demands a real one.
8. **An uploaded certificate counts more than files in `certs`**, also after a restart. `certificates reset` returns to the files and deletes the uploaded one. If Nginx does not accept a stored certificate at the start, the server continues with the files or a temporary one.
9. **The previous certificate stays until the next start**, for going back. Whoever replaces a stolen key should restart the container afterwards.

Risks that remain: the key travels from the browser to the server, for checking and for using it, protected only by the certificate in use, which is why the request is the better way over an untrusted network. Whoever clicks away the warning of a temporary certificate without comparing the fingerprint can be deceived, and would hand over the setup code. An administrator can make the server unreachable for browsers with a certificate from an authority nobody knows. `certificates reset` on the server helps.

## Alternatives

- *Certbot or lego in the image.* Another runtime or binary to update, with far more functions than needed.
- *The ACME module of Nginx.* Young, needs its own build, and does not support proofs by DNS.
- *Caddy.* Ruled out by the owner.

## Consequences

- The Cloudflare token is in the environment of the container. It should only be able to edit the DNS of one zone. Whoever steals it can get certificates for all names in that zone.
- Keys are in the volume `data`, or in the folder `certs`, readable only by the user of the container. They are not part of the backups, because a new certificate can be obtained at any time.
- `rustls-native-certs` is a direct dependency now (Apache-2.0, ISC or MIT), and `rustls` reads and compares keys. Both were part of the server before.
- `instant-acme`, `rcgen` and `x509-parser` are new dependencies (MIT or Apache-2.0). They use `ring`, like the rest of the server.
