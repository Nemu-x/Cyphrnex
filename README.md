# Cyphrnex

Open-source, self-hosted password and access management for individuals and IT teams.

> [!WARNING]
> **Experimental. Do not store real secrets.** Nobody outside the project has reviewed the encryption or audited the security, and no such review is planned at the moment. If you use Cyphrnex anyway, you do so at your own risk. [What works, and what was never tested](docs/STATUS.md).

## Demo

**[Click through the interface](https://nemu-x.github.io/Cyphrnex/)** with an invented company. It runs in your browser only, without a server and without encryption, and forgets everything when you reload the page. Do not enter real passwords there either.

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
