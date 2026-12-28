# Cyphrnex

[![CI](https://github.com/Nemu-x/Cyphrnex/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Nemu-x/Cyphrnex/actions/workflows/ci.yml)

Open-source, self-hosted password and access management for individuals and IT teams.

[![Download](docs/images/download.svg)](https://github.com/Nemu-x/Cyphrnex/releases)

**[Try the demo](https://nemu-x.github.io/Cyphrnex/)** · [Install](#install) · [What works](docs/STATUS.md) · [Security](#security)

> [!WARNING]
> **Experimental. Do not store real secrets.** Nobody outside the project has reviewed the encryption or audited the security, and no such review is planned at the moment. If you use Cyphrnex anyway, you do so at your own risk.

[![The web vault with a login, its one-time code and shared collections](docs/images/web-vault.png)](https://nemu-x.github.io/Cyphrnex/)

The demo is only the interface with an invented company. It runs in your browser without a server, and forgets everything when you reload the page.

## Download

Open the **[releases](https://github.com/Nemu-x/Cyphrnex/releases)** and take the newest version. Its table has a link for each of these:

| For | File |
| --- | --- |
| **Server** with Docker | `docker.zip`, see [Install](#install) |
| **Windows** | `setup.exe` |
| **Linux** | `.deb` or `.rpm` |
| **macOS** with Apple silicon | `.dmg`, never tried on a Mac |
| **Chrome, Edge, Firefox** | `chrome.zip`, `edge.zip`, `firefox.zip` |

Start with the server, the other programs connect to it. Phones need no download, only the address of your server.

## What it does

- **Records**: logins, one-time codes, notes, keys, cards, files and own fields, with earlier versions, trash, search and a security report
- **Teams**: organizations, groups and nested collections. You see who has access and why, and who would gain it before you change anything
- **Company accounts**: OpenID Connect such as Microsoft Entra ID, LDAP and Active Directory, and groups that follow those of the company
- **Ownership**: personal vaults that no administrator can open, and workspaces that belong to the company
- **Import**: Psono with folders and rights, Bitwarden, KeePass, CSV, Google Authenticator
- **Everywhere**: web, phones as an installable web app, extension for Chrome, Edge and Firefox, desktop application for Windows and Linux
- **Operation**: two containers, own or automatic certificates, encrypted backups, also without internet access

Every feature is free. There is no telemetry and no paid edition. Records are encrypted on your device, and the server never receives your master password. Whoever controls the server could still deliver a changed web vault, see the [threat model](docs/THREAT-MODEL.md).

Not everything was tried with real products: Microsoft 365, Active Directory, Let's Encrypt and phones were tested with stand-ins only. The [implementation status](docs/STATUS.md) says so for each feature.

## Install

### Server

You need Docker with Compose 2.24 or later.

1. Download `cyphrnex-<version>-docker.zip` from the [releases](https://github.com/Nemu-x/Cyphrnex/releases) and unpack it.
2. In its folder:

   ```sh
   sh setup.sh          # Windows: powershell -ExecutionPolicy Bypass -File setup.ps1
   docker compose up --detach --wait
   ```

3. Open <http://localhost:8088> and create the administrator with the setup code that the first command printed.

This is reachable from your computer only. Next: [run it on a server](docs/operations/production.md), [certificates and settings](docs/operations/docker.md), [backups](docs/operations/backup.md), [company sign-in](docs/operations/company-sign-in.md), [networks without internet](docs/operations/closed-network.md).

To build it yourself, run the same in `deploy/docker` of this repository, and add `--build` to the second command.

### Clients

| Client | How |
| --- | --- |
| Phone | Open the web vault of your server and add it to the home screen. This needs HTTPS |
| Browser extension | Not in the stores yet. [Load it from the archive](docs/operations/browser-extension.md#install) |
| Desktop application | [Windows and Linux](docs/operations/desktop.md#install), not signed. A package for macOS exists, but nobody has tried it |

## Security

- [Threat model](docs/THREAT-MODEL.md), [security architecture](docs/architecture/security-architecture.md), [cryptographic design](docs/architecture/cryptography.md), [authorization model](docs/architecture/authorization-model.md)
- [Guide for reviewers](docs/architecture/review-guide.md) with keys, flows and open questions. **Reviews are very welcome**
- [Report a vulnerability](SECURITY.md) privately, never in an issue

## Documentation

- [Roadmap](docs/ROADMAP.md), [implementation status](docs/STATUS.md), [changelog](CHANGELOG.md), [release readiness](docs/RELEASE-READINESS.md)
- [Product specification](docs/PRODUCT-SPEC.md), [architecture](docs/ARCHITECTURE.md), [decisions](docs/adr/README.md)
- [Import and export](docs/migration/README.md), [moving from Psono](docs/migration/psono.md)
- [Contributing](CONTRIBUTING.md), [development](docs/DEVELOPMENT.md), [testing](docs/TESTING.md)

## License

[AGPL-3.0-only](LICENSE). Anyone who offers a modified version over a network must provide its source code to the users.
