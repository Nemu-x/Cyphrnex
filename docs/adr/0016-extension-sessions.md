# ADR 0016: Signing in and unlocking in the browser extension

Status: **accepted** within the approved roadmap, 2026-12-27. Not externally reviewed. Reversible: nothing in the stored vault depends on it.

## Context

The extension cannot use passkeys of the web vault, because they belong to its address, and it cannot visit an identity provider and return. People whose server requires a company account could therefore not use it at all. In addition, every lock ended the session, so that people with a second factor had to enter a code many times a day. That invites them to switch protection off.

## Decision

1. **Connection codes.** The web vault creates a code of 80 random bits after asking for the master password again. Entered in the extension together with the master password, it replaces the second factor and the company account, because the session in the web vault has proven both.
2. **A code is narrow.** It works once, for five minutes, and only while the session exists that created it. A new code replaces the previous one. The server stores a hash. Creating one is logged, wrong ones count as wrong second factors with the same limits.
3. **A code does not extend anything.** The new session inherits the time when the first one began, so both end after twelve hours at most. Otherwise somebody whose company account was disabled could pass sessions on for ever.
4. **A code never replaces the master password.** Without it, it opens nothing.
5. **Locking keeps the session** in the extension. The keys are erased; what stays, in the memory of the open panel only, is the token and the keys encrypted with the master password. Unlocking proves the master password to the server like any sensitive change does, and the server replaces the token. The session still ends after an hour without use, when the panel closes, or with **Sign out**.
6. **Pages are read and filled only after a click** in the panel. No script stays in a page. Reading returns the username and password that were typed, nothing else.
7. **New websites need a decision.** A record is offered only on its saved origin. Adding another one shows both addresses and asks. What is added is the address that was shown, even if the tab has moved on.
8. **Nothing is saved in a shared collection by default.** The personal one is selected, a shared one has to be chosen.

## Alternatives

- *Opening the provider in a tab and handing the result to the extension.* Needs permission to observe that tab or a page that talks to extensions. More surface for a rare step.
- *Approval of the extension in the web vault, without typing.* More comfortable, but people can be talked into approving the device of somebody else. A code has the same weakness in a weaker form, see below.
- *Asking on every page whether to save a login.* Common in other products. Needs access to all pages at all times. Rejected for now: the extension asks for no such permission.
- *Keeping the session in the storage of the browser.* Would survive closing the panel, but puts a usable token on the disk.

## Consequences

- Somebody who is tricked into reading out both the master password and a code loses the account to the attacker for up to twelve hours. The web vault warns next to the code. The same is true for codes of authenticator apps.
- A thief of the memory of a locked panel gets a token. It reads encrypted data only.
- Closing the panel means signing in completely again.
- People must remember to save logins, because nothing asks them.
