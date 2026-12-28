# Testing

```sh
node scripts/check.mjs              # everything, about ten minutes after the first build
node scripts/check.mjs --no-stack   # without Docker images, browsers and desktop windows
```

The script runs what CI runs and prints *passed*, *FAILED*, *could not run* or *skipped* for each check. Requirements are in [development](DEVELOPMENT.md). All data is synthetic. **Never use a real installation or a real export for tests.**

GitHub Actions runs the same on Linux with every pull request, except the windows of the desktop application and Firefox. These run only locally. The first run there, on 2026-12-28, found a withdrawn library that the local script had missed, labels that broke with the wider fonts of Linux, and a test that only worked on Windows.

## What is tested

| Area | How | Where |
| --- | --- | --- |
| Import and export | Hostile and damaged files, every format, comparison, undo, batches that must fail as a whole, export into another account. A simulated camera | `crates/migration/tests`, `import.rs` in `crates/e2e/tests/e2e`, `tests/browser/transfer.test.mjs` |
| Encryption formats | Fixed vectors from a second implementation, tampering | `crates/crypto` |
| TOTP, imports, generator | Official vectors, property tests with arbitrary input | `crates/vault`, `crates/migration` |
| Accounts, factors, sessions, history, trash | Real client core against the server and PostgreSQL, including denied and interrupted cases | `crates/e2e` |
| Teams | Roles and rights against every request, isolation of organizations, a server that lies about keys, access against an independent model | `authorization.rs`, `teams.rs`, `hostile_members.rs` in `crates/e2e/tests/e2e` |
| Ownership and corporate recovery | Personal vaults out of reach, approvals, expiry, trustees who leave, lying servers, records that must not get lost, exposed secrets. Two people in a browser | `ownership.rs` and `corporate.rs` in `crates/e2e/tests/e2e`, `tests/browser/recovery.test.mjs` |
| Company accounts | An OpenID Connect provider that also lies: wrong signature, issuer, audience, nonce, address, reused and foreign answers, stolen password | `crates/e2e/tests/e2e/company.rs` |
| Directories | A real OpenLDAP with attributes of Active Directory: names, disabled and ambiguous people, people who leave, groups, a broken directory, wrong certificates | `crates/e2e/tests/e2e/directory.rs` |
| Groups of companies | Who joins, is only suggested or leaves, unclear statements, own links, links of demoted people, invitations with groups | `crates/e2e/tests/e2e/group_links.rs` |
| Addresses | Every address of the server, read from its source: without a session, without rights, without a required second factor | `crates/e2e/tests/e2e/routes.rs` |
| Monitoring | Closed without a setting, wrong tokens, nothing about people | `crates/e2e/tests/e2e/metrics.rs` |
| Several records at once | Completely or not at all, outdated ones, readers, the rule for exports | `crates/e2e/tests/e2e/bulk.rs` |
| Upgrade | An older database with data is migrated | `crates/e2e/tests/e2e/upgrade.rs` |
| Connection codes | Used twice, expired, foreign, without the password, after the end of the session, no endless chain | `crates/e2e/tests/e2e/connection.rs` |
| Interface | Components with a stand-in for the server, accessibility with axe | `apps/{web,browser-extension}/src/**/*.test.tsx` |
| Contrast, translations | Every theme and every key | `packages/themes`, `packages/i18n` |
| Whole system | Chromium against the Docker stack: web vault, passkeys, teams with two people, company account with groups, directory with an own certificate authority, extension, offline start | `tests/browser` |
| Demo | Works from a folder without a server, sends nothing to other addresses, stores preferences only, asks for no password. Access of groups | `apps/demo/src`, `tests/browser/demo.test.mjs` |
| Email | A mail server that also refuses, disappears and hides its encryption: settings, invitations, notices. A provider of tokens that refuses, redirects and answers nonsense | `crates/e2e/tests/e2e/mail.rs` |
| Certificates and proxies | Pebble, the test server of Let's Encrypt, with proofs over HTTP and a stand-in for Cloudflare: renewal without interruption, rollback, an unreachable authority. Invented addresses | `tests/browser/certificates.test.mjs` |
| Certificates in the administration | A network without any way out: temporary certificate, request signed by an authority, replacement during visits, mistakes, a certificate that Nginx refuses, return to files, no key in answers and logs | `tests/browser/manual-certificates.test.mjs` |
| Closed network | The bundle starts in a Docker of its own that has no network at all | `tests/browser/closed-network.test.mjs` |
| Desktop application | The real program on Windows and the installed package on Linux against the Docker stack: server, sign-in, codes, locking, tray, second start, refused commands and connections, what is stored. Unit tests for requests, proxies and addresses | `tests/desktop`, `apps/desktop` |
| Backup and restore | Damaged files, wrong keys, restore into a second installation, sign-in there | `tests/browser/backup.test.mjs` |
| Dependencies | Advisories, licences, sources, secrets in the history | `deny.toml`, `scripts` |

## Clients

| Client | State |
| --- | --- |
| Web vault in Chromium | Tested automatically on Windows. CI is meant for Linux |
| Extension in Chrome | Tested automatically: filling in, saving, updating, generator, unlocking, connection code. Not the permission dialog, the toolbar click and the click in the menu of an input: the tests start with what follows them |
| Extension in Firefox | Automatic, on 2026-12-27 with Firefox 162 on Windows: the build without changes, the question whether it may contact the server, the icon, filling in, saving, locking. Passes the linter of Mozilla without errors |
| Extension in Edge | The same automatic test as in Chrome, on 2026-12-27 |
| Web vault in Firefox | Automatic: registration, second factor, saving, reloading, opening a record. Everything else: **not tested** |
| Desktop on Windows 11 | Tested automatically. The installer was built, **not installed**. Copying, the menu of the tray, saving files and the camera: **not tested** |
| Desktop on Linux | The `.deb` tested automatically in a container with Ubuntu 22.04 and X11, with copying and clearing. The `.rpm`, Wayland, tray, saving files and camera: **not tested** |
| Desktop on macOS | Its code passes compiler and lints for macOS. GitHub builds the package. **Never started** |
| Web vault on phones | Automatic, emulated in Chromium with 360 × 740 and touch: every page in English and Russian and all themes, for width, size of buttons, broken words, contrast and accessibility, and that it can be installed. Not covered: dialogs and most error messages. Real phones: **not tested** |
| Safari, iOS, Android | **Not tested** |
| Identity providers | Synthetic OpenID Connect provider and OpenLDAP. Active Directory by hand: signing in and linking, not its groups. Entra ID, Keycloak, Google: **not tested** |
| Files of other programs | Psono (Community Edition): written by the real program. All others: synthetic ones after public descriptions, **not tested** with files of the real programs |
| Camera | Simulated one in Chromium. Real cameras, phones, Firefox: **not tested** |
| Mail servers | Synthetic one only. Microsoft 365, Exchange, Postfix: **not tested** |
| Passkeys, also for opening the vault | Virtual authenticator only. Windows Hello was tried on a separate page. Real security keys, phones and Touch ID: **not tested** |

## Done once by hand

- 2026-12-27: `node tests/browser/upgrade.mjs <old image> <new image>` rehearsed an update and the way back with images built from 0.8 and from 0.9. Records of before are there after the update, and new ones can be saved. The old version refuses to start on the new database and leaves it unharmed. With the backup from before the update, the old version works again, without what was saved later.
- 2026-12-27: the public description of a real Entra ID tenant was accepted, and the browser arrived at the sign-in page of Microsoft with the expected parameters. **Signing in there was not part of this**: it needs a registered application.
- 2026-12-27: the instructions [from a trial to a server](operations/production.md) were followed on an empty Linux with its own Docker, in a container: bundle, own certificate, backups, setting up in a browser, update over existing data, and restoring a backup into empty volumes. The person who followed them also wrote them. It found two mistakes, both fixed with tests: the first backup of a new installation failed, and a backup key saved with all notes was refused. The update was between two builds with the same database version. Not part of it: a real server, name, Let's Encrypt or Microsoft 365.
- 2026-12-27: files of records were exchanged with the program `age` 1.3.2 in both directions. One direction is an automatic test, the other is `OUTPUT=folder cargo test -p cyphrnex-client --lib attachment -- --ignored`, then `age --decrypt --identity key file.age`.
- 2026-12-27: an export with 231 synthetic records was decrypted with the program `age` 1.x and was complete.
- 2026-12-26, before 0.4: packaging steps of the release workflow on the development computer, without publishing. Archives for Chrome, Edge, Firefox and Docker were created, images built for AMD64 and ARM64. The workflow itself never ran.
- 2026-12-26: a copy of a 0.1 installation with 9 accounts and 9 records was migrated to 0.3. All records stayed identical and the server started. Such an installation has no administrator afterwards: use `grant-admin`. Signing in was not part of this.
- 2026-12-28, `0.10.0-alpha.1`: the published files. Checksums and proofs of origin of all packages and of the image were correct, the image could be loaded without an account, and the deployment archive started an empty server that offered to create the administrator. The published desktop packages were not installed.
- 2026-12-28, `0.10.0-alpha.2`: the same checks with the same result. The extension for Firefox, built on AMD64 from the published source, was identical to the published one except for the three added license files. Not tried on ARM64.

## Load

Measured once on 2026-12-27 on the development computer: Intel Core i7-14700K, 64 GB of memory, Windows 11, PostgreSQL 18 in Docker Desktop. **This says how the software scales, not what a server has to offer.** Real servers are slower, and networks add their own delay.

An organization grows step by step. Its accounts, keys, groups, rights and records are real and encrypted; only Nginx and the network are missing. Each member is in up to three groups, collections have three levels. Medians in milliseconds:

| | 10 people, 500 records | 100 people, 2,000 | 500 people, 5,000 | 1,000 people, 10,000 |
| --- | --- | --- | --- | --- |
| Collections | 15 | 60 | 150 | 300 |
| Server: vault of the owner, who reads everything | 80 | 60 | 110 | 205 |
| Server: vault of a member | 39 | 30 | 38 | 55 |
| Server: page of the organization | 20 | 24 | 39 | 72 |
| Server: checking and saving a group | 48 | 81 | 145 | 251 |
| Saving a record | 9 | 10 | 8 | 9 |
| Signing in and opening the vault | 129 | 122 | 136 | 187 |
| 50 people loading at once, each | – | 154 | 174 | 237 |
| 50 people saving at once, each | – | 31 | 30 | 30 |

In a real browser (Chromium) with a personal vault, through Nginx:

| | 1,000 records | 5,000 | 10,000 |
| --- | --- | --- | --- |
| Importing a file | 0.8 s | 3.4 s | 6.9 s |
| Signing in and opening the vault | 0.4 s | 0.8 s | 1.6 s |
| Search, until the list has changed | 21 ms | 90 ms | 132 ms |

Afterwards the application container used 29 MB of memory and PostgreSQL 194 MB.

What the measurements changed:

- The server asked the database twice for each collection. Now it asks once for all. The vault of the owner of 1,000 people took 547 ms before.
- Nginx allows 20 requests per second from one address, and 60 at once. Handing over the keys of more collections than that ended with an error and continued only at the next refresh. The web vault, the extension and the desktop application now wait and repeat.

Known limits:

- A client always loads the whole vault, also after each change. For the owner above these are 12 MB, for a member 4 MB. On slow connections this will be felt first.
- Whoever joins gets keys only when somebody who may share opens the vault.
- The security check of 10,000 records takes about a second in native code, and longer in a browser.
- Not measured: phones, slow connections, attachments under load, several organizations for one person, and days of continuous use.

To repeat it, with a test database as described in [development](DEVELOPMENT.md):

```sh
cargo test --release -p cyphrnex-e2e --test e2e -- --ignored --nocapture --test-threads=1 load::
node tests/browser/load.mjs 5000
```

## Not tested yet

ARM64 image beyond starting it once, a certificate from the real Let's Encrypt or through the real Cloudflare, long-running fuzzing, Argon2id on phones.
