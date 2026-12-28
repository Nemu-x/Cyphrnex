# ADR 0010: Sign-in with a company account

Status: **accepted** within the approved roadmap, 2026-12-26. Not externally reviewed. Reversible: removing a provider leaves all accounts and vaults intact.

## Context

Companies want to use the accounts they have, for example in Microsoft Entra ID, and to end access in one place. [ADR 0005](0005-cryptographic-design.md) decided that no provider may hold a key, so the master password stays.

## Decision

Amended on 2026-12-29 by [ADR 0024](0024-company-accounts-without-a-master-password.md): after a linked identity was proven, a passkey can replace the master password.

1. **A provider proves an identity and nothing else.** It opens no vault and creates no session. With the rule "company account required", a sign-in needs the provider *and* the master password, and the second factor if there is one.
2. **OpenID Connect with the authorization code flow**, PKCE, state and nonce, through the library `openidconnect`. Only asymmetric signatures are accepted. Providers need HTTPS, except on the same machine. The server follows no redirects, checks every address before a request, and gives each provider a redirect address of its own, so that none can use the answers of another one.
3. **An identity is the pair of provider and subject**, never an email address. The address is used once, to find the account that belongs to a new identity.
4. **Linking needs proof from both sides:** the master password of the account, with its second factor, and an identity whose address equals that of the account. An address alone never leads to an account. Somebody with a stolen password and an own company account is refused.
5. **Addresses must be verified and belong to a listed domain.** Some providers, among them Entra ID, do not say whether an address is verified. An administrator can choose to believe them. An address that the provider marks as *not* verified is always refused.
6. **Creating accounts without an invitation is a separate choice** for each provider, and only possible for the address the provider confirmed. Such accounts are never administrators.
7. **Administrators of the server can always sign in without the provider.** Otherwise a broken or hijacked provider would lock out those who have to repair it. They need a second factor in any case.
8. **The client secret** is encrypted with a key derived from the server secret, with the method of [ADR 0007](0007-second-factors-and-sessions.md), and never returned. Changing the issuer needs a new secret, so that a stored one is never sent elsewhere. Changing issuer or client removes all links, because the same subject may be somebody else there. The same applies to identities that were proven, but not used yet.
9. **The result stays on the server.** The browser gets an identifier in a cookie for ten minutes, replaced after the visit at the provider. No address contains an identity or a token.

## Alternatives

- *Unlocking the vault through the provider.* Needs a key held by the provider or the server, or approval by another device. Contradicts ADR 0005.
- *Linking by email address.* Common, and the cause of account takeovers where providers let people choose their address.
- *An implementation of our own.* Validating tokens has many pitfalls that a used library already handles.

## Consequences

- Disabling somebody at the provider prevents new sign-ins, but does not end a session that is open. Sessions last twelve hours at most. Disable the account under **Admin** to end access at once.
- Whoever controls the provider can create accounts if that is allowed, but cannot open existing vaults.
- Links are not shared between providers. Each account has at most one identity for each provider.
- The browser extension cannot visit a provider. People connect it with a code from the web vault instead, see [ADR 0016](0016-extension-sessions.md).
- Attempts are kept in memory. After a restart of the server, people start again.
- `openidconnect` brings the crate `rsa`, which has an open advisory about timing when using *private* keys (RUSTSEC-2023-0071). The server only verifies signatures with public keys.
- TLS towards providers uses `rustls` with `ring`. It is the first dependency of the server with C and assembly code, compiled with Clang in the image build.
- Directories follow in [ADR 0011](0011-directories.md). SAML is not decided yet.
