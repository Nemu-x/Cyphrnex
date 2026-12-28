# ADR 0024: Company accounts without a separate master password

Status: **proposed**, 2026-12-28. The owner asked for the goal. The way needs a decision, because it changes [ADR 0005](0005-cryptographic-design.md). **Nothing of it is implemented.**

## Context

People who sign in with Active Directory or Microsoft 365 want no second password. But a company account only proves who somebody is. It delivers no key, so the key that opens the vault has to come from somewhere else. Today it comes from the master password, which the server never learns.

## Options

| | What people do each day | Who else could read the vaults | Works with |
| --- | --- | --- | --- |
| **A. Known devices** | Sign in with the company account. The device keeps a key. A new device is approved once from a known one, or by an administrator | Whoever controls the device while the person is signed in to it. An administrator who approves a wrong device | LDAP and Microsoft 365 |
| **B. Windows Hello, Touch ID or a security key** | Fingerprint, face or PIN instead of the master password | Nobody without the device and its PIN or finger | LDAP and Microsoft 365, on devices that support it |
| **C. The server keeps the keys** | Only the company account | **Whoever controls the server or its backups and secrets, and whoever controls the directory: everything, unnoticed** | LDAP and Microsoft 365 |
| **D. Derive the key from the LDAP password** | Only the LDAP password | **Whoever controls the server: it sees this password at each sign-in** | LDAP only. After each change or reset of the password in the directory, the old one is needed or the vault is lost |

Other products chose A and C. Bitwarden calls them [trusted devices and Key Connector](https://bitwarden.com/help/sso-decryption-options/).

## Proposal

**B first, then A. Not C and not D.**

1. **B: unlock with a passkey.** The WebAuthn extension `prf` lets an authenticator compute a secret for this site after a fingerprint, face or PIN. The key of the account is encrypted a second time with a key derived from it, with the methods already approved in ADR 0005. The server stores the result and learns nothing new. The master password stays as the way in when the device is lost, and is needed only then and for sensitive changes.
2. **A: new people of the company never choose a master password.** At the first sign-in, the client creates the keys and a recovery code, and the device becomes a known one. Other devices are approved from a known one, with a comparison of characters on both screens. Approval by administrators needs a decision of its own, because it touches [ADR 0021](0021-ownership-and-corporate-recovery.md): it would let them open personal vaults.

B alone removes most of the typing. A removes the second password completely, and is the larger change: sign-in proves the master password today, so another proof is needed.

## Open questions

- A in a browser needs a stored key that scripts can use but not export. The rule that browsers store only preferences would need this one exception. Clearing the data of the browser makes the device unknown.
- `prf` with Windows Hello needs a current Windows 11 and a current browser. Published lists contradict each other, so it has to be tried with real devices before it is promised. Without it, the master password stays necessary, or a security key is used.
- The desktop application and the extension have other origins and need an own solution. Until then, they ask for the master password or a connection code.

## Related: people of a linked group join the organization by themselves

Today somebody has to be invited to the organization before a [linked group](0022-groups-of-directories.md) gives access. Joining automatically would give the directory control over who becomes a member. Proposed as a switch for each organization, off at first, only for accounts linked to the same provider, and always with the role of a plain member.
