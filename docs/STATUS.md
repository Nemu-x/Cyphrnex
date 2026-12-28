# Implementation status

Checked against source, database schema, requests and tests on 2026-12-27, for the branch of 0.8, updated the same day with ownership, corporate recovery and the deletion of accounts. The [roadmap](ROADMAP.md) says what comes next, [testing](TESTING.md) how things are tested.

**Nothing here was reviewed or tested by anyone outside the project.** The column *Outside* names systems of others that a feature was tried with.

- **Automatic**: tests that run with `node scripts/check.mjs`
- **By hand**: tried once by a person or in a single run, not repeated
- **Outside**: a real product or service of somebody else

## Works and is tested

| Feature | Automatic | By hand | Outside |
| --- | --- | --- | --- |
| Sign-in with master password (OPAQUE), sessions, limits for guessing | yes | yes | |
| Recovery code, change of password, replacing the account key | yes | | |
| Personal vaults, workspaces and shared collections, with rules for personal vaults | yes | | |
| Corporate recovery with trustees, approvals, time limit and successor | yes | | |
| Offboarding with a view of what depends on a person | yes | | |
| Secrets that former readers may know, until they change or a person decides | yes | | |
| Duties of security officers and auditors | yes | | |
| Deleting accounts by administrators | yes | | |
| Authenticator apps, backup codes | yes | | No real app |
| Passkeys | Virtual ones in Chromium | | No real key or phone. The extension that opens vaults was tried with Windows Hello in Chromium and Firefox, on a separate page |
| Records, earlier versions, trash, security report, generator | yes | yes | |
| Changing, moving, erasing several records at once | yes | | |
| Search language, filters, own templates | yes | | |
| Files of records: encrypted, up to 25 MiB, with quotas. **Not part of exports** | yes | | Exchanged with the program `age` |
| Organizations, groups, nested collections, replacement of keys | yes | | |
| Rule for exports of an organization | yes. Clients follow it, the server cannot enforce it | | |
| Event logs with filter and export | yes | | |
| OpenID Connect | Synthetic provider, also a lying one | Settings and the way to the sign-in page of Microsoft | Public description of Entra ID. **No real sign-in** |
| LDAP and Active Directory | OpenLDAP with attributes of Active Directory | Signing in and linking an account with a real Active Directory, by the owner on 2026-12-28 | Groups of a real one |
| Encrypted export | yes | yes | Opened with the program `age` |
| Import from Psono, also with folders and who has access | An export and rights of a real server (Community Edition), compared with what it allows | | **No Enterprise Edition** |
| Import from Bitwarden, KeePass, CSV, Google Authenticator | Synthetic files | | **No file written by the real programs** |
| Certificates: own ones as files or in the administration, requests for an authority, ACME over HTTP or Cloudflare | An authority made with OpenSSL, Pebble and a stand-in for Cloudflare | | **Neither Let's Encrypt nor Cloudflare** |
| Email, also a warning before a certificate expires, also as an application for Microsoft 365 | Synthetic server and provider | | **No real mail server, no Microsoft 365** |
| Health, readiness, figures for monitoring | yes | | Format accepted by `promtool` of Prometheus 3.8 |
| Backup and restore | yes | | |
| Web vault, installable, opens offline | Chromium. Firefox: signing in and records | | No phones, no Safari |
| Extension in Chrome, Edge and Firefox | yes. The permission dialog only in Firefox | Signed by Mozilla, version 0.10.0 | Clicking the entry in the menu of an input: tests start behind the click |
| Desktop on Windows and Linux | yes, with [gaps](operations/desktop.md) | | |
| Images for AMD64 | yes | | ARM64 only started once |

## Written, but not verified

| Feature | What is missing |
| --- | --- |
| Desktop on macOS | Built by GitHub, never started |
| Installer for Windows, `.rpm` | Built, never installed |

## Incomplete or missing

| Feature | State |
| --- | --- |
| Groups of Psono, files, links for people without an account | Groups are listed, not created. People get their rights directly. The others stay behind, see [migration](migration/psono.md#reading-the-rights) |
| Groups of Active Directory and Entra ID | A group here can follow one there, see [ADR 0022](adr/0022-groups-of-directories.md). Tested with OpenLDAP and a synthetic provider only. Roles never follow, and there is no SCIM. Nothing stops and asks if very many people leave at once |
| Company accounts without a master password | A passkey [replaces it every day](adr/0024-company-accounts-without-a-master-password.md) in the web vault. It still has to be chosen at the beginning, and cannot be removed |
| Profile of the server during the first setup | It is chosen under **Admin → Rules**, not on the first page |
| Recovery of a personal vault by a person of trust | Missing on purpose until it has a design. Only the recovery code helps |
| Deleting the own account | Missing. An administrator does it |
| Forms with several steps in the extension | Username, password and code are each filled after a click. The extension does not continue by itself, because it only gets access to a page after a click |
| Locking the desktop application together with Linux or macOS | Missing. Windows: done |
| SAML, Safari, native mobile applications | After the first beta |

## Against the development plan

The plan of 2026-12-27 names four priorities. *Done* means written, tested automatically and reviewed internally, nothing more.

| Priority | Item | State |
| --- | --- | --- |
| 0 | Profiles, three kinds of ownership, separate recoveries, threat model, duties, exposure, offboarding, rules, tests of the encryption | Done, [decision](adr/0021-ownership-and-corporate-recovery.md), [review](architecture/audit-0.9.md#second-part-ownership-and-corporate-recovery) |
| 1 | Certificates in the administration | Done, [decision](adr/0012-certificates.md#amendment-certificates-in-the-administration) |
| 1 | Networks without internet | Done, [guide](operations/closed-network.md). The bundle starts on a server without any network |
| 1 | Backup and restore, event logs, monitoring | Done |
| 1 | Psono with folders and rights | Done for the Community Edition, [guide](migration/psono.md#moving-a-team). Enterprise Edition: never tried, needs a licence |
| 1 | Microsoft 365 | Instructions for [signing in](operations/company-sign-in.md#microsoft-365-entra-id) and [email](operations/microsoft-365-mail.md) done. Trying them for real: needs the owner |
| 2 | Chrome | Done, except the permission dialog |
| 2 | Firefox and Edge | Done, on Windows |
| 2 | Desktop: locking together with Windows | Done. Tested with the message that Windows sends, not by locking a computer |
| 2 | Vulnerability in `zbus` | Done: the program does not use it any more |
| 2 | Installable web app | Every page tested on an emulated phone, in both languages and all themes, and that it can be installed. **Real phones: not tested** |
| 3 | Fresh installation, update, return to an older version | Done once each, [see](TESTING.md#done-once-by-hand). From 0.8 and 0.9 to the current state |
| 3 | Load with up to 1,000 people | Done on the development computer, [results and limits](TESTING.md#load) |
| 3 | Preparation of an independent audit | [Guide for reviewers](architecture/review-guide.md) with keys, flows and open questions. **The audit itself: not planned at the moment** |
| 3 | List of components (SBOM), releases built locally, archives for the stores | Built locally with [one command](operations/releases.md#build-without-publishing), and on GitHub |

## Checks of this review

- No placeholders, unfinished functions or stand-ins in shipped code. Stand-ins for the server exist only in tests and in the [demo](DEVELOPMENT.md#demo), which is no part of an installation.
- Every address of the server asks for a session except 16 that work before signing in, and the figures for monitoring, which have a token of their own. A test reads the list from the source, so a new address cannot be forgotten (`routes.rs` in `crates/e2e/tests/e2e`). It also covers people who are no administrators and those who still lack a required second factor.
- Every request for organizations and collections is tried with every role, see the [matrix](architecture/authorization-model.md#who-may-do-what).
- The security architecture said that OpenID Connect and LDAP did not exist. Corrected. That organization recovery is missing stood in one sentence of the cryptographic design only, and is now said wherever it matters.
