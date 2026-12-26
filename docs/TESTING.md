# Testing

```sh
node scripts/check.mjs              # everything, about two minutes after the first build
node scripts/check.mjs --no-stack   # without Docker images and browsers
```

The script runs what CI runs and prints *passed*, *FAILED*, *could not run* or *skipped* for each check. Requirements are in [development](DEVELOPMENT.md). All data is synthetic. **Never use a real installation or a real export for tests.**

> GitHub Actions does not start at the moment: the account has a billing problem, and private repositories use paid minutes. Until that is solved or the repository is public, the local script decides.

## What is tested

| Area | How | Where |
| --- | --- | --- |
| Encryption formats | Fixed vectors from a second implementation, tampering | `crates/crypto` |
| TOTP, imports, generator | Official vectors, property tests with arbitrary input | `crates/vault`, `crates/migration` |
| Accounts, factors, sessions, history, trash | Real client core against the server and PostgreSQL, including denied and interrupted cases | `crates/e2e` |
| Teams | Roles and rights against every request, isolation of organizations, a server that lies about keys, access against an independent model | `authorization.rs`, `teams.rs`, `hostile_members.rs` in `crates/e2e/tests/e2e` |
| Upgrade | An older database with data is migrated | `crates/e2e/tests/e2e/upgrade.rs` |
| Interface | Components with a stand-in for the server, accessibility with axe | `apps/web/src/**/*.test.tsx` |
| Contrast, translations | Every theme and every key | `packages/themes`, `packages/i18n` |
| Whole system | Chromium against the Docker stack: web vault, passkeys, teams with two people, extension, offline start | `tests/browser` |
| Backup and restore | Damaged files, wrong keys, restore into a second installation, sign-in there | `tests/browser/backup.test.mjs` |
| Dependencies | Advisories, licences, sources, secrets in the history | `deny.toml`, `scripts` |

## Clients

| Client | State |
| --- | --- |
| Web vault in Chromium | Tested automatically on Windows. CI is meant for Linux |
| Extension in Chrome | Tested automatically, except for the permission dialog and the toolbar click |
| Extension in Firefox | Loads and unlocks, checked by hand in 0.1. Filling in: **not tested** |
| Extension in Edge | Built, **not tested** |
| Web vault in Firefox | Opened by hand in 0.1, no automatic tests |
| Safari, iOS, Android | **Not tested** |
| Passkeys | Virtual authenticator only. Real security keys and phones: **not tested** |

## Not tested yet

ARM64 image beyond starting it once, a real TLS certificate, publishing a release, load, long-running fuzzing, Argon2id on phones.
