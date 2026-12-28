# ADR 0024: Opening the vault with a passkey instead of the master password

Status: **Accepted** by the project owner on 2026-12-29: option B with the fallbacks below. Step 1 is implemented, steps 2 and 3 are not. The [joining of linked groups](#still-proposed-people-of-a-linked-group-join-the-organization-by-themselves) is still only proposed. Not externally reviewed.

## Context

People who sign in with Active Directory or Microsoft 365 want no second password. But a company account only proves who somebody is. It delivers no key, so the key that opens the vault has to come from somewhere else. Until now it came only from the master password, which the server never learns.

## Options

| | What people do each day | Who else could read the vaults | Works with |
| --- | --- | --- | --- |
| **A. Known devices** | Sign in with the company account. The device keeps a key. A new device is approved once from a known one, or by an administrator | Whoever controls the device while the person is signed in to it. An administrator who approves a wrong device | LDAP and Microsoft 365 |
| **B. Passkeys: Windows Hello, Touch ID, a phone or a security key** | Fingerprint, face or PIN instead of the master password | Nobody without the device and its PIN or finger. For synchronized passkeys also whoever controls the account they are synchronized with | LDAP and Microsoft 365, on devices that support it |
| **C. The server keeps the keys** | Only the company account | **Whoever controls the server or its backups and secrets, and whoever controls the directory: everything, unnoticed** | LDAP and Microsoft 365 |
| **D. Derive the key from the LDAP password** | Only the LDAP password | **Whoever controls the server: it sees this password at each sign-in** | LDAP only. After each change or reset of the password in the directory, the old one is needed or the vault is lost |

Other products chose A and C. Bitwarden calls them [trusted devices and Key Connector](https://bitwarden.com/help/sso-decryption-options/).

## Decision

**B now, A later. Not C and not D.** Each day, people use their company account and a passkey. A second passkey, the master password and the recovery code are the other ways in, because a passkey can stop working, for example after an update of Windows.

| Step | Content | State |
| --- | --- | --- |
| 1 | A passkey opens a locked vault, replaces the master password after the company account was proven, and confirms sensitive changes | Implemented |
| 2 | People of a company never choose a master password, or remove it. Only with **two** passkeys that open the vault, or one and something equal, and a saved recovery code | Missing |
| 3 | Known devices, for computers whose passkeys cannot open a vault | Missing, needs its own design |

### How a passkey opens the vault

1. The WebAuthn extension `prf` lets the passkey compute 32 bytes for this host name, after a fingerprint, face or PIN. The input is the same for everybody, and the result is different for each passkey.
2. HKDF derives a key from the result, with a purpose of its own and the account. This key wraps the account key, exactly like the key from the master password does. No new algorithm is involved.
3. The server stores the wrapped account key next to the passkey. It never gets what the passkey computed: the client removes all results of extensions before it sends an answer.
4. Whoever opens the vault proves the passkey to the server first, with user verification. Only then does the server hand out the wrapped key.

### Rules

- **Without the company account, a passkey is only a second factor.** Signing in with a passkey alone is not possible. The identity must already be linked to the account, so the first sign-in after linking needs the master password.
- Opening a locked vault needs the session and the passkey.
- A passkey counts like the master password as a confirmation for sensitive changes, for ten minutes.
- An answer is accepted once, only for the attempt, account and session it was asked for. Ten wrong ones in 15 minutes are allowed for each account after the company was proven, and for each session. They are counted separately from second factors, so nobody with only the company account can stop the master password. They are logged, and the person gets an email.
- A new account key removes the wrapped keys. The passkeys stay second factors and have to be added again to open the vault. Changing only the master password changes nothing for them.
- Administrators keep their local sign-in with master password and second factor.
- Passkeys added before this version are second factors only, until they are removed and added again.

## Consequences

- Nobody can guess what a passkey computes, unlike a master password. A stolen database alone does not help here, even together with the secrets of the server.
- **The host name should serve nothing else.** Passkeys ignore the port and include subdomains. Another application on the same host or on a subdomain of it could ask for the same secret, if the person agrees. The server refuses its answers, but together with a stolen database it could open the vault.
- The secret is erased from memory after use. In browsers that put it into the JSON of the credential, a copy stays until the browser cleans up.
- Removing a lost passkey makes the server forget its key. Somebody who copied the wrapped key earlier and also has the device can still open what they copied. Replacing the account key helps against that for the future.
- **A passkey that is synchronized** by Apple, Google or a password manager is as safe as that account.
- A server that delivers changed web code can capture the account key, as before.
- Passkeys belong to the domain name. After a move to another one, the master password is needed.
- The desktop application and the extension have other origins and still ask for the master password, or a connection code. The demo has no passkeys.

## Tried with

Windows Hello on Windows 11 (build 26300), on 2026-12-29 with a separate page that only checked the extension: it works in Chromium 150 and Firefox 162. The whole function runs in the tests with a virtual authenticator in Chromium. Touch ID, phones, security keys and Safari: **not tried**. Where the extension is missing, the page says that the passkey is only a second factor.

## Open for later steps

- Known devices in a browser need a stored key that scripts can use but not export. The rule that browsers store only preferences would need this one exception.
- Approval of devices by administrators needs a decision of its own, because it touches [ADR 0021](0021-ownership-and-corporate-recovery.md): it would let them open personal vaults.

## Still proposed: people of a linked group join the organization by themselves

Today somebody has to be invited to the organization before a [linked group](0022-groups-of-directories.md) gives access. Joining automatically would give the directory control over who becomes a member. Proposed as a switch for each organization, off at first, only for accounts linked to the same provider, and always with the role of a plain member.
