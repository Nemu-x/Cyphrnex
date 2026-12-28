# ADR 0017: Desktop application

Status: **accepted** within the approved roadmap, 2026-12-27. Not externally reviewed. Reversible: the server does not depend on it, and it stores nothing about accounts.

## Context

A web vault comes from the server each time, so a compromised server can replace it and capture the master password. A program that is installed once does not have this weakness. It must not open others instead: a window with access to the system turns every script injection into control of the computer.

## Decision

1. **The interface of the web vault, delivered with the program**, in a window of Tauri 2. The same client core, the same tests. No code is ever loaded from the server.
2. **The window has no access to the network.** It hands requests to the program, which sends them to the interface (`/api/`) of the chosen server and nowhere else: no other host, no redirects, no headers of its own choice. Plain HTTP is accepted for this computer only and never passes a proxy. The content security policy does not cover WebRTC, so it is removed from the page, and on Windows and Linux the browser gets a proxy that does not exist.
3. **Ten commands and nothing else.** No command takes the path of a file or an address to open. Files are written only where the person chooses in the dialog of the system, one at a time. All commands and plugins that Tauri offers to windows are refused and removed from the program.
4. **Keys stay in the window**, in the memory of the client core, like in the browser. The program around it never sees the master password or keys. It does see what it transports: ciphertext and the token of the session, and values that are copied or exported.
5. **Certificates are judged by the system**, so that an authority of a company works. There is no way to continue with an invalid certificate.
6. **Nothing is kept in the credential store of the system.** Windows Credential Manager and the keyrings of Linux hand their contents to every program of the same person. Storing the token or keys there would weaken the vault for the comfort of typing the master password less often. Unlocking with a fingerprint or face needs keys bound to the hardware and is a change of the cryptographic design: it needs a decision of the owner.
7. **Locking keeps the session** in memory, as in [ADR 0016](0016-extension-sessions.md). Quitting ends it. The program locks after the chosen time, optionally when the window is closed or minimized.
8. **Company accounts and passkeys go through a code** from the web vault, also as in ADR 0016. Passkeys belong to the address of the web vault, and a window that may visit identity providers could be sent anywhere.
9. **No automatic updates.** An updater can install programs, so whoever controls its key controls every computer. Until there are signed releases and a protected key, people install new versions themselves. The program does not ask anybody whether one exists.
10. **The client is a project of its own** with its own lock file, so that none of its many dependencies can reach the server.

## Alternatives

- *A window that shows the web vault of the server.* Little work, but keeps the weakness that this program is meant to remove, and gives a remote page a window of a program.
- *Electron.* One browser for all systems, more than 100 MB, and security updates only with new versions of the program. Tauri uses the browser of the system, which the system updates. That is also why there is no AppImage: it would contain a browser of its own.
- *Requests directly from the window.* The server would have to allow foreign origins, and the content security policy the whole network, because the address of the server is not known in advance.
- *The client core as native code.* Keys would be outside of the reach of scripts, but the window would still show the values, and there would be two ways to use the core. Worth another look later.

## Consequences

- A script injection into the interface could still read an open vault. It could not send anything to a stranger directly, but it could **choose another server with `connect`**. The strict content security policy with Trusted Types stands in between.
- Three different browsers show the interface. What works in one may fail in another, see [testing](../TESTING.md#clients).
- Another program of the same person can read the memory of this one, start it under remote control or replace its files. That is true for every password manager without help of the system.
- The program locks after its own time, by the clock, so also after the computer slept. On Windows it also locks together with the system. That needs calls that Rust cannot check, all of them in `session.rs`. Everywhere else in the program such code is refused. Linux tells it over D-Bus, and macOS in a way that needs a Mac to try, so both are missing.
- The plugins for links and for a second start were replaced by a few lines of code, because they used a version of `zbus` with a known vulnerability on Linux and nothing newer accepted a fixed one.
- An injected script could still ask names of the system or use ways out that nobody thought of. On macOS, only the removal of WebRTC protects.
- Without a paid certificate, Windows and macOS warn before the first start. Do not tell people to simply ignore such warnings. *Amended on 2026-12-28:* the owner publishes the packages of alpha versions without such certificates. Instead, every file has a proof of its origin, and the instructions ask to check it before going past a warning. Certificates remain a condition for a stable version.
