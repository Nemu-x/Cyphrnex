# Contributing

The project is in early development and its license is still open ([ADR 0002](docs/adr/0002-license.md)), so outside code contributions cannot be accepted yet. Reports and ideas are welcome.

## Before you start

- Report vulnerabilities privately, see [SECURITY.md](SECURITY.md).
- Never include real credentials, exports or personal data in issues, tests or screenshots.
- Changes to cryptography, authorization, key handling or dependencies with security impact need an [ADR](docs/adr/README.md) first.

## Changes

1. Set up and run all checks as described in [development](docs/DEVELOPMENT.md).
2. Keep each change focused, and test the invalid or denied case as well.
3. Use [conventional commits](https://www.conventionalcommits.org/), for example `fix(migration): report unknown fields`.
4. Add user-visible changes to `CHANGELOG.md`.
