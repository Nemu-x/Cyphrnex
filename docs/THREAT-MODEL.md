# Threat model

Status: 2026-12-27, for the planned system. Controls for SAML and signed releases are requirements, not existing features. What was found: [review of 0.2](architecture/audit-0.2.md), [review of 0.3](architecture/audit-0.3.md), [review of 0.4](architecture/audit-0.4.md), [review of 0.5](architecture/audit-0.5.md), [review of 0.6](architecture/audit-0.6.md), [review of 0.7](architecture/audit-0.7.md). Review it whenever a trust boundary changes.

## What we protect

1. Record contents, TOTP secrets, recovery codes and attachments
2. Keys: master password, output of passkeys, account keys, collection keys
3. Access rights: who can read, change and share what
4. Metadata: titles, URLs, who shares with whom
5. Server secrets: TLS keys, DNS tokens, SMTP and identity provider credentials
6. Integrity of the software users run
7. Availability, including working backups

## Trust boundaries

```
 user device                       | server host                       | outside
 web / PWA / desktop / extension --|--> Nginx --> API --> PostgreSQL --|--> OIDC, LDAP, SMTP
   plaintext and keys live here    |      ciphertext and metadata      |    ACME, DNS provider
```

Within the device, there are two further boundaries. The extension: web pages and content scripts are untrusted. The desktop application: its window may only use ten commands of the program around it, see [ADR 0017](adr/0017-desktop.md).

## Attackers and required controls

| Attacker | Goal | Required controls | What remains possible |
| --- | --- | --- | --- |
| Anonymous network user | Guess passwords, enumerate accounts, exhaust resources | Rate limits per account and address, uniform responses, size and time limits, MFA | Slow distributed guessing of weak passwords |
| Thief of a password, session or recovery code | Take over an account | Second factor, master password again for sensitive changes, versioned credentials, list of sessions | A stolen session can read ciphertext until it ends. A locked web vault keeps its session, see [ADR 0023](adr/0023-sessions-of-the-web-vault.md); an old recovery code works until it is renewed |
| Database or backup thief | Decrypt vaults offline | Client-side encryption, memory-hard key derivation, encrypted backups | Offline guessing of weak master passwords; readable metadata |
| Member of another organization | Cross-tenant access | Tenant id in every query, central authorization, denial tests | Unknown bugs |
| Member of the same organization | Exceed their rights | Per-collection keys, server-enforced writes and sharing | Copying anything they may read |
| Removed member | Keep access | Session revocation, key rotation for future data | Data already decrypted or copied |
| Organization administrator | Read personal vaults or workspaces | Separate personal keys, which no recovery key fits. Roles and duties contain no key | Actions within their documented rights, which are audited |
| Trustee of an organization | Read records of others, take them away | Approvals of other trustees, one collection, limited time, second factor, notice to the person, event log. No personal vault, no export, no erasing, no workspace of their own as target | **One who also controls the server**, for records of the organization. Copying what they read |
| Holder of an invitation link | Join in place of the invited person | Works once, for seven days, only for the invited address, shown only once | Whoever has both the link and the server can join under a false key |
| Compromised server or administrator | Read vaults | Ciphertext-only storage, authenticated public keys, signed desktop and extension releases | **Serving malicious web code that captures the master password** |
| Identity provider, or someone who controls it | Take over accounts | Proves identity only, the master password or a passkey stays necessary, links by subject instead of address, listed domains | Creating new accounts if allowed, locking out everyone except administrators. Taking people out of linked groups. **Reading what a group reads whose link adds people without confirmation**, with the account of any member of the organization, see [ADR 0022](adr/0022-groups-of-directories.md) |
| Compromised server with a connected directory | Collect company passwords | Encrypted connections, nothing stored or logged, OpenID Connect recommended instead | **Reading the directory passwords that people type while it is compromised** |
| Colleague with a stolen master password | Sign in as somebody else | With a required company account: the identity must belong to the account | Without that rule, only the second factor helps |
| Thief of a device with a passkey | Open the vault | Fingerprint, face or PIN for each use, company account or running session in addition, limited attempts, passkeys can be removed one by one | Whoever knows the PIN and the company password. Another application under the same host name or a subdomain, together with a stolen database. **Synchronized passkeys are as safe as the account they are synchronized with** |
| Script injection (XSS) | Steal an unlocked vault | Strict CSP with Trusted Types, no raw HTML, no third-party scripts, isolated page, short unlock time | Full access to an unlocked vault if it succeeds |
| Script injection into the desktop application | Control the computer, send away an open vault | The same policy, no code from the server, no network, no files, no other pages, ten narrow commands | Reading an open vault, and sending it away by choosing another server |
| Malicious website | Trigger autofill, forge requests, get itself added to a record | Exact origin matching, user action before filling, a question with both addresses before a website is added, no permanent script in pages, SameSite cookies and CSRF checks, no framing | User deceived into copying manually or into confirming a wrong address |
| Somebody who asks for a connection code | Sign in without the second factor or company account | The master password stays necessary, one use, five minutes, warning next to the code, event log, notice by email | People who give away both, for up to twelve hours |
| Malicious import file | Crash or exploit the parser | Size and depth limits, memory-safe parser, property tests, dry run before import | Plausible but false records |
| Finder of an export file | Guess its passphrase offline | Standard format with memory-hard key derivation, weak passphrases refused | Offline guessing, without any limit and for as long as the file exists |
| Finder of a file of another program | Read every password | Reminder to delete it after the import | The file itself, which is outside our control |
| Somebody at an unlocked device | Take the whole vault or an authenticator away | Master password before an export or a QR code, short unlock time | Copying records one by one; malicious software is not stopped by the question |
| Malicious configured endpoint | Reach internal services (SSRF) | Administrator-only settings, HTTPS, no redirects, no contents in errors, no server-side favicon or URL fetching | Administrators reaching hosts they configure |
| Reader of a mailbox | Use an invitation, learn about accounts | Codes work once, for seven days and one address, no recovery by email, notices without links | Creating the invited account first, which is empty |
| Thief of the DNS token | Get certificates for the name | Token for one zone only, never logged, optional | Certificates for every name in the zone, until the token is revoked |
| Someone behind or beside a reverse proxy | Avoid limits by inventing addresses | Forwarded addresses count only from named proxies, nobody by default | A trusted proxy can claim any address |
| Supply chain | Ship malicious code | Lockfiles, install scripts disabled, release delay, audits, pinned actions, later signing and SBOM | A trusted maintainer turning malicious |
| Device thief or local malware | Read an unlocked vault | Automatic locking, no plaintext at rest, clipboard clearing where supported | Malware on an unlocked device wins |

## Personal and corporate recovery

| Attacker | Personal vault | Records of the organization |
| --- | --- | --- |
| One trustee, honest server | impossible, no key for it exists | only after the approvals, one collection, for some hours, with a notice and in the log |
| As many trustees together as the policy asks for | impossible | every collection, one after the other, visibly |
| Owner or administrator who is no trustee | impossible | an owner can name accomplices, visibly. That opens what is sealed from then on, not older closed workspaces |
| Server or database alone | impossible, except with malicious web code | impossible, except with malicious web code |
| **One trustee who also controls the server** | impossible, except with malicious web code | **every collection that is sealed, without approval or trace** |
| Officer of the recovery of 0.9 with a copy of the old database | possible for members who agreed, until they replace their account key | not affected |

## Accepted limits

These must stay visible in user documentation:

- **We do not claim zero knowledge.** The web client is delivered by the server, so a compromised server can defeat end-to-end encryption for web and PWA users. The extension and the desktop application bring their own code, but updates of them have to be trusted as well.
- Revoking access cannot recall data someone has already seen.
- Losing the master password and the recovery code means losing the personal vault. No administrator, organization or trustee can help.
- The number of approvals, the reason and the time limit of a corporate recovery are rules of the server, not encryption.
- The browser cannot guarantee that decrypted values are erased from memory.
- Clipboard contents are visible to other software and may be synchronized by the operating system.

## Rules for development

- No plaintext secret in logs, errors, URLs, browser storage, caches or telemetry.
- Every endpoint denies by default and has a test for the denied case.
- Only synthetic data in tests, fixtures and screenshots.
