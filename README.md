# Cyphrnex

Open-source, self-hosted password and access management for individuals and IT teams.

> [!WARNING]
> **Early development. Do not store real secrets.** A personal vault works, but its encryption has not been reviewed externally, and important parts are missing.

## Goals

- Every feature free, including SSO, LDAP, TOTP and organizations
- Self-hosted in two containers, also in networks without internet access
- Web, desktop, browser extensions, and an installable mobile web app
- Migration from Psono that keeps two-factor enrolments and never widens access

## Try it

With Docker, from `deploy/docker`:

```sh
sh setup.sh                                 # Windows: powershell -ExecutionPolicy Bypass -File setup.ps1
docker compose up --detach --wait --build
```

Then open <http://localhost:8088> and create the administrator with the setup code that the first command printed. See [Docker](docs/operations/docker.md) for servers, [backups](docs/operations/backup.md), [browser extension](docs/operations/browser-extension.md), and [development](docs/DEVELOPMENT.md).

## Documentation

- [Roadmap and current state](docs/ROADMAP.md), [implementation status](docs/STATUS.md)
- [Product specification](docs/PRODUCT-SPEC.md)
- [Architecture](docs/ARCHITECTURE.md), [testing](docs/TESTING.md), [release readiness](docs/RELEASE-READINESS.md)
- [Architecture decisions](docs/adr/README.md)
- [Threat model](docs/THREAT-MODEL.md), [security architecture](docs/architecture/security-architecture.md), [cryptographic design](docs/architecture/cryptography.md), [authorization model](docs/architecture/authorization-model.md), [guide for reviewers](docs/architecture/review-guide.md)
- Running it: [server](docs/operations/production.md), [closed network](docs/operations/closed-network.md), [company sign-in](docs/operations/company-sign-in.md), [backup](docs/operations/backup.md)
- [Import and export](docs/migration/README.md), [Psono migration](docs/migration/psono.md)
- [Contributing](CONTRIBUTING.md), [security policy](SECURITY.md)

## License

[AGPL-3.0-only](LICENSE). Anyone who offers a modified version over a network must provide its source code to the users.
