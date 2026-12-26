# Cyphrnex

Open-source, self-hosted password and access management for individuals and IT teams.

> [!WARNING]
> **Early development. Do not store real secrets.** There are no accounts and no storage yet, and the encryption library is neither connected to the interface nor externally reviewed. The web interface shows synthetic data.

## Goals

- Every feature free, including SSO, LDAP, TOTP and organizations
- Self-hosted in two containers, also in networks without internet access
- Web, desktop, browser extensions, and an installable mobile web app
- Migration from Psono that keeps two-factor enrolments and never widens access

## Try it

```sh
pnpm install
pnpm build:wasm
pnpm dev
```

See [development](docs/DEVELOPMENT.md) for requirements, the API server and all checks.

## Documentation

- [Roadmap and current state](docs/ROADMAP.md)
- [Product specification](docs/PRODUCT-SPEC.md)
- [Architecture decisions](docs/adr/README.md)
- [Threat model](docs/architecture/threat-model.md), [security architecture](docs/architecture/security-architecture.md), [cryptographic design](docs/architecture/cryptography.md), [authorization model](docs/architecture/authorization-model.md)
- [Psono migration](docs/migration/psono.md)
- [Contributing](CONTRIBUTING.md), [security policy](SECURITY.md)

## License

[AGPL-3.0-only](LICENSE). Anyone who offers a modified version over a network must provide its source code to the users.
