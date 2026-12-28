# Architecture decision records

An ADR records one decision, the evidence behind it and its consequences. *Proposed* means the project owner has not approved it yet; irreversible work must not depend on it.

| ADR | Decision | Status |
| --- | --- | --- |
| [0001](0001-backend-approach.md) | Independent Rust backend instead of a Vaultwarden fork | Accepted |
| [0002](0002-license.md) | License Cyphrnex under AGPL-3.0-only | Accepted |
| [0003](0003-client-core-and-encryption-boundary.md) | One Rust client core; the server never handles plaintext | Accepted |
| [0004](0004-toolchain-and-dependencies.md) | Toolchain, dependency and version policy | Accepted |
| [0005](0005-cryptographic-design.md) | OPAQUE, per-collection keys, recovery and sharing | Accepted, external review pending |
| [0006](0006-administrators.md) | First administrator at setup, invitations, identity providers | Accepted |
| [0007](0007-second-factors-and-sessions.md) | Second factors, sessions, sensitive changes | Accepted within the roadmap |
| [0008](0008-backups.md) | Encrypted backups to a public key | Accepted within the roadmap |
| [0009](0009-teams.md) | Organizations, invitations and access | Accepted within the roadmap, external review pending |
| [0010](0010-company-sign-in.md) | OpenID Connect proves an identity, the master password stays | Accepted within the roadmap, external review pending |
| [0011](0011-directories.md) | LDAP and Active Directory as identity providers | Accepted within the roadmap, external review pending |
| [0012](0012-certificates.md) | Manual and automatic certificates, trusted proxies | Accepted within the roadmap |
| [0013](0013-email.md) | Email for invitations and notices, never for recovery | Accepted within the roadmap |
| [0014](0014-saml.md) | Leave SAML out of the first beta | Accepted |
| [0015](0015-import-and-export.md) | Import on the device, export in the format of age | Accepted |
| [0016](0016-extension-sessions.md) | Connection codes for the extension, locking keeps the session | Accepted within the roadmap, external review pending |
| [0017](0017-desktop.md) | Desktop application without network or system access for its window | Accepted within the roadmap, external review pending |
| [0018](0018-attachments.md) | Attachments encrypted with age, one key for each file | Accepted |
| [0019](0019-organization-recovery.md) | Account keys can be replaced. Its recovery by officers is switched off | Recovery replaced by 0021, the rest accepted within the roadmap |
| [0020](0020-account-deletion.md) | Accounts are really deleted, certificates stay | Accepted within the roadmap |
| [0021](0021-ownership-and-corporate-recovery.md) | Three kinds of ownership, trustees open collections and never personal vaults | Ordered by the owner, external review pending |
| [0022](0022-groups-of-directories.md) | Groups follow those of a provider: leaving is automatic, joining only where allowed | Accepted, external review pending |
| [0023](0023-sessions-of-the-web-vault.md) | Locking and loading the page again keep the session, not the keys | Accepted |
| [0024](0024-company-accounts-without-a-master-password.md) | Opening the vault with a passkey instead of the master password | Accepted, step 1 implemented |
