# ADR 0023: Sessions of the web vault survive locking and loading the page again

Status: **accepted** by the owner on 2026-12-28, who asked for it after using the first real installation. Not externally reviewed. Reversible: nothing stored depends on it.

## Context

Locking the web vault ended the session, and so did loading the page again, because the keys exist in memory only. Everybody then entered company account, email, master password and second factor from the beginning. People avoid that by locking late, by choosing short passwords and by switching second factors off, which costs more security than it gives.

The extension and the desktop application already keep the session of a locked vault, see [ADR 0016](0016-extension-sessions.md) and [ADR 0017](0017-desktop.md).

## Decision

1. **Locking and loading the page again keep the session.** The master password is enough to go on. Company account and second factor are asked for once in each session.
2. **The keys do not survive.** They are erased when the vault locks and lost when the page is left. Nothing about them is stored: the only thing that stays in the browser is the session cookie, which existed before and which scripts cannot read.
3. **A page that was loaded again learns the email address of the session**, nothing else. The encrypted keys of the account are only returned after the master password was proven to the server, with the same limits for wrong attempts as a sign-in.
4. **Locking and loading again withdraw the confirmation of the master password.** The cookie alone therefore cannot change how the account is opened, see point 7 of [ADR 0007](0007-second-factors-and-sessions.md).
5. **The limits of sessions stay:** an hour without use, twelve hours at most. Unlocking does not extend the twelve hours.
6. **Sign out** ends the session on the server. The page for unlocking offers it, and explains the difference to locking. Changing the keys of the account still ends every session.

## Alternatives

- *Keeping the keys in the browser until the tab closes.* Loading again would need no password at all. But decrypted keys would be in storage that the browser may write to the disk, and any script on the page could read them.
- *Unlocking without a master password.* Needs a key somewhere else, see [ADR 0024](0024-company-accounts-without-a-master-password.md).

## Consequences

- Whoever takes over an unlocked computer after the vault was locked finds a session. Without the master password or a passkey, it shows the email address and encrypted data, and allows what the server accepts without a new confirmation, like moving records to the trash. It decrypts nothing. Before, this was only so while the vault was open.
- On a shared computer, people have to choose **Sign out**. Locking is not enough.
- Somebody whose company account was disabled can unlock until the session ends, as with an open vault. Disabling the account under **Admin** ends it at once.
