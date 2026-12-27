# ADR 0013: Email

Status: **accepted** within the approved roadmap, 2026-12-26. Reversible.

## Context

Administrators hand over invitation codes by themselves, and people do not notice when somebody changes their account.

## Decision

1. **Email is optional.** Without a mail server everything works as before. There is no default service.
2. **Always encrypted, always with a checked certificate**, from the start or after STARTTLS. A server that does not offer encryption gets neither a password nor a message.
3. **Settings are saved only after a test message was accepted.** The password is encrypted with a key derived from the server secret, never returned, and never sent to another server than the one it was entered for.
4. **Invitations to the server** contain the address of the vault and the code. The code is not part of the link, so it does not end up in histories and logs. Whoever reads the mailbox of the invited person can create the account, but it is still empty, and the code works once.
5. **Links to organizations are not sent.** They contain a secret that protects against a server that lies about keys, so the server must not know it. People send them themselves.
6. **People hear about changes to their account**: master password, recovery code, recovery, second factors, a used backup code, and a correct master password with a wrong second factor or without the required company account. Notices contain no links, because messages that ask people to sign in are what phishing looks like.
7. **Notices follow the event log.** They exist only for changes that happened, survive a restart, and are tried for up to a day. Each one waits for itself, so a full mailbox delays nobody else. One person gets twenty in an hour at most, and one an hour about repeated failures.

8. **Signing in as an application** (OAuth 2.0 client credentials, `XOAUTH2`), added on 2026-12-27, because Microsoft 365 is ending passwords for SMTP. The secret goes only to the encrypted address of the provider, without following redirects, and the token only to the mail server. The token is fetched for each round and never stored. A stored secret is not used after the provider, application or mail server changed. The log names numbers of errors and never their text.

## Alternatives

- *Microsoft Graph for sending.* No SMTP, but works with one company only, and its permission covers all mailboxes unless restricted.

- *Calling the mail server from each function.* Easy to forget, and a message could be sent for a change that was rolled back.
- *Recovery by email.* Would let whoever controls the mailbox or the server open a vault. Ruled out by the encryption.

## Consequences

- The mail server learns who has an account and when it changed. Nothing from a vault is sent.
- A compromised server can suppress notices. They help against stolen passwords, not against the server.
- The texts are in `crates/server/src/mail.rs`, in English and Russian. One language applies to all messages, because the server does not know the language of a person.
- `lettre` (MIT) is a new dependency.
