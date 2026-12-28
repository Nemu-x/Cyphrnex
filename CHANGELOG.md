# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/). Versions will follow semantic versioning.

## 1.0.0-alpha.1 - 2026-12-29

**Do not store real secrets.** A passkey opens the vault instead of the master password, and the web vault got more comfortable. The number says where this leads, not that it is finished: there is no review from outside. **Make a backup before the update:** earlier versions cannot use the database afterwards.

The extension has the number 0.99.1, because stores accept each number only once and 1.0.0 is for the final version.

### Changed

- Locking the web vault or loading the page again keeps the session: the master password is enough to go on, without company account and second factor. The keys are still erased. **Sign out** ends the session, use it on shared computers ([decision](docs/adr/0023-sessions-of-the-web-vault.md))
- Wide screens are used: settings, administration and organizations stand in columns, and forms next to the lists they belong to

### Added

- **A passkey opens the vault** in the web vault, for example with Windows Hello: when it is locked, and after signing in with the company account. It also confirms sensitive changes. The master password and the recovery code stay as other ways in. Passkeys that exist already have to be removed and added again ([decision](docs/adr/0024-company-accounts-without-a-master-password.md))
- With the rule **Sign in only through the company account**, the page for signing in shows only the providers, and a separate way for administrators with their local account
- A new collection can be shared with a group while it is created. For a group of Active Directory or another provider, one step creates group, link and access
- Groups of a directory are found by typing a part of their name
- Extension: **Fill in with Cyphrnex** in the menu of an input. Needs the new permission for menus
- When a directory cannot be saved, the page says whether address, certificate, account or filter is wrong

### Fixed

- An organization is opened after it was created. With several, the first one stayed open
- After changing the master password, a vault that was locked in the same session did not open with the new one until signing out

### Security

- Restoring a backup ends all sessions. A session that was ended after the backup, for example because it was stolen, worked again for up to twelve hours after it began

## 0.10.0-alpha.2 - 2026-12-28

**Do not store real secrets.** This is the version for the store of Mozilla.

### Fixed

- After opening an invitation link, the web vault showed the form for signing in until the server answered, and then replaced it. What somebody typed at that moment got lost. Now it waits, and shows only the right form.
- Two builds of the browser extension from the same source were not identical, because a library stored the time its files were unpacked. Mozilla compares such builds.

## 0.10.0-alpha.1 - 2026-12-28

First public release. **Do not store real secrets.** Contains everything that was planned for 0.2 to 0.10. Extension and desktop application need a server of the same version.

### Fixed

- Exports written by Psono 4.9.9 itself are read completely. Two of its fields were reported as lost, and encrypted files were not recognized
- Handing over the keys of many collections at once no longer ends with an error about too many requests
- The vault of people who manage many collections loads faster
- The page of an organization shows people who were confirmed in the background while it was open
- On phones, labels at the bottom no longer break within a word, also with wide fonts. The page **Authenticator** is now called **Codes**

### Security

- The image takes the current packages of Alpine, with fixes in BusyBox and zlib, and no longer contains `curl`

### Added

- Packages of the desktop application contain the license texts of everything in them
- Signed proofs that files and image were built on GitHub from this source
- [Demo](docs/DEVELOPMENT.md#demo) of the interface with an invented company, for GitHub Pages
- Invitations can name groups. The person joins them at once and sees what these groups see
- Groups can follow a group of Active Directory, Entra ID or another provider. Whoever leaves there loses the access here. New people are suggested, or added without confirmation if you allow that for the group, with [instructions](docs/operations/company-sign-in.md#groups)
- [Guide for independent reviewers](docs/architecture/review-guide.md) with keys, flows and open questions
- One command builds a whole release on a computer, with a [list of all components and their known vulnerabilities](docs/operations/releases.md#build-without-publishing)
- The desktop application locks together with Windows
- Import from Psono with folders and rights: who had access is shown for each folder and compared with the chosen collection, and a new collection can get the same access, with a [guide](docs/migration/psono.md#moving-a-team)
- Email through Microsoft 365 as an application, because Microsoft is ending passwords for SMTP, with [instructions](docs/operations/microsoft-365-mail.md)
- Certificates can be checked and replaced in the administration, without interruption and with return to the previous one. Requests for an authority, whose key stays on the server
- [Instructions](docs/operations/closed-network.md) for networks without internet. The bundle for servers now contains PostgreSQL as well
- Without a certificate, a server starts with a temporary one instead of not at all
- Workspaces: a place for each member whose records belong to the organization, and which only that member normally opens
- Personal vaults can be prohibited for an organization or the whole server. Nothing that exists is moved or converted
- A profile for the server, for people or for a company, which sets the defaults of new organizations
- Corporate recovery: trustees open one collection of the organization, with reason, approvals and a time limit, and name a successor. It can never open a personal vault
- Before somebody is removed, the interface shows what depends on them
- An overview of secrets that people without access may still know, and a way to report them as changed or to accept the risk
- Tasks of security officers and auditors, given by owners in addition to a role
- Every place that saves a record says whom it belongs to and who can read it
- Every recovery of an account gives it new keys
- Replace the keys of the account when changing the master password, for when somebody may know the old one
- Administrators can delete disabled accounts with their personal vault. Shared records stay
- A button in every password field that fills in a generated password. The rules used last stay until the page closes
- Change, move, restore or erase several records at once
- Files in records, encrypted on the device, up to 25 MB each. Administrators set limits or switch them off
- A bundle for servers without a public release, and [instructions](docs/operations/production.md) from a trial to a server
- PostgreSQL 18.7
- The key for backups is accepted with the notes around it
- Search with words like `tag:work`, `has:code` or `-is:favorite`, filters and sorting
- Own templates: records with the tag `template`
- Rule of an organization about who may export its records
- Warning by email before a certificate expires
- Optional figures for monitoring in the format of Prometheus
- The extension fills in one-time codes that a page does not mark as such, also into single digits
- Desktop application for Windows and Linux, prepared for macOS: the web vault with its own code instead of code from the server, tray icon, shortcuts, clipboard kept out of the history of the system. The packages are not signed by a known publisher
- Browser extension: save logins, update passwords, generate passwords and fill them into a page, use a record for another website, refresh
- Connect the browser extension with a code from the web vault, also with passkeys and required company accounts
- Import from Psono, Bitwarden, KeePass (XML), CSV and QR codes, with preview, comparison with the vault, verification and undo
- Export encrypted with a passphrase. It opens on any Cyphrnex server and with the program `age`
- QR codes with the camera, several codes in one picture, and exports of Google Authenticator
- The QR code of a stored authenticator can be shown again after entering the master password
- Email through your own mail server: invitations, and notices when the password, recovery code or second factors of an account change
- Certificates from Let's Encrypt and other authorities, renewed automatically, with a proof on port 80 or through Cloudflare. The previous certificate returns if a new one does not work
- `CYPHRNEX_TRUSTED_PROXIES`, so that limits work for each person behind a reverse proxy
- Version and certificate of the server in the administration
- Sign-in with the password of a directory (LDAP, Active Directory), in addition to the master password. Accounts of people who left can be disabled automatically
- `certs/ca.crt` for an internal certificate authority
- Sign-in with company accounts through OpenID Connect, for example Microsoft Entra ID, in addition to the master password. Optionally required, optionally for creating accounts without an invitation
- Organizations: roles, groups, nested collections, invitations by link, moving records between collections
- Inspection of access with reasons, and a preview before anyone gains access
- Collection keys are handed over and replaced automatically. The security report lists records that former readers may know
- Event log for organizations and for the server, with filter and export as CSV or JSON. Events are deleted after a year unless the rules say otherwise
- Button to refresh the vault
- Second factors: authenticator apps, passkeys and backup codes. **Administrators have to set one up at the next sign-in**
- Rules for everyone: required second factor, shortest master password, time until locking, trash, earlier versions
- Settings for sessions, master password, recovery code, locking and clearing the clipboard
- Generator for passwords and passphrases
- Earlier versions of records, and a trash that is emptied automatically
- Security report, computed on the device
- Encrypted, scheduled backups with `backup verify` and `backup restore`
- Commands `cyphrnex-server reset-second-factor` and `node scripts/check.mjs`

### Changed

- **Administrators of an organization** manage people. The event log and the rules need an additional task, which administrators of existing organizations keep until an owner takes it away
- The warning about secrets known to former readers stays after harmless changes like a new tag. It ends with new secrets or a decision
- Leaving an organization, or deleting an account, is refused if records of the organization would be lost
- A record that changed while its form was open is no longer overwritten. The form reports it
- Using a connection code is logged and announced by email
- Locking the browser extension keeps the session. The master password is enough to continue
- Deleting a record moves it to the trash
- New master passwords must not be easy to guess

### Security

- The desktop application no longer contains `zbus`, which has a known vulnerability on Linux (RUSTSEC-2026-0724)
- Changes of access are carried out only as far as the preview showed them
- Strangers can no longer use up the attempts for registering of invited people
- New and used backup codes are logged and reported by email. So is a correct master password without the required company account
- A recovery or sign-in that was started before a change of password or recovery code can no longer be completed afterwards. Before, an old recovery code could be enough to take over an account
- Second factors can no longer be guessed faster from several addresses
- Confirming the password or changing credentials replaces the session token, so a stolen copy stops working
- A tab can no longer change an account that signed in later in another tab
- Administrators confirm their password again before changing people or rules
- A warning appears if backups are overdue, not only if one failed

## 0.1.0-alpha.1

First version that can be tried as a whole. **Do not store real secrets.**

### Added

- First administrator at the first start, personal invitations, management of accounts
- Accounts with OPAQUE sign-in, recovery codes and sessions. The server never receives the master password
- Personal vault: records are encrypted in the browser and stored in PostgreSQL
- Docker image with Nginx for AMD64 and ARM64, Compose files, backup and restore instructions
- Installable web app
- Browser extension for Chrome, Edge and Firefox: search, copy, one-time codes, filling in on request
- Reading authenticator QR codes from a pasted screenshot, a dropped or a chosen picture, on the device
- Release workflow and branch rules
- Client-side encryption library: key wrapping, signed records, shared collection keys and recovery codes. Not externally reviewed
- Authenticator view with live codes, search and manual entry
- WebAssembly build of the Rust client core
- AGPL-3.0-only license
- Rust libraries for TOTP configurations and for planning Psono imports, including effective rights
- API server
- Web interface with four themes, English and Russian
- Architecture decisions, threat model, security and migration documentation
- Continuous integration with dependency, license and secret checks
