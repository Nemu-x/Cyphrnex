# Internal security review, milestone 0.7

2026-12-27. Scope: the desktop application, the changes of the shared interface for it, its build. A second reviewer who had not written the code did it, reading also the source of Tauri, wry and arboard. That was another automated review. **It does not replace an independent audit.**

The reviewer found nothing of high severity: no way for a website or the server to reach the commands of the program.

## Fixed

Tests: `apps/web/src/platform.test.tsx`, `apps/desktop/src/DesktopApp.test.tsx`, unit tests in `apps/desktop/src-tauri/src`, `tests/desktop`.

| Severity | Finding | Fix |
| --- | --- | --- |
| **Medium** | Locking while the vault was being opened did nothing. Somebody who entered the password and closed the window to the tray left an open vault behind it | The request is remembered until the window is used again. Signals can no longer get lost between two states of the interface |
| **Medium** | WebRTC is not covered by the content security policy, so an injected script could have sent an open vault to anybody. The documents said it had no network | WebRTC is removed from every page and frame. On Windows and Linux, everything that still tries is sent to a proxy that does not exist. Tested with a real listener on Windows |
| **Medium** | Requests to `http://localhost` went through a configured proxy, without encryption and with the token | Never through a proxy |
| **Medium** | macOS: *Quit* in the menu ended the application without ending the session or clearing the clipboard | A menu of our own. The clipboard is cleared on every orderly end |
| **Medium** | macOS: locking when minimized did not work, and hidden windows may be paused, which would delay the automatic lock | Reacts to losing the focus as well, pausing is switched off. **Not tested on a Mac** |
| **Medium** | The AppImage would have contained a browser engine that nobody updates | No AppImage |
| Low | If another program held the clipboard at the wrong moment, a copied password stayed there for good | Repeated for half a minute, and when quitting |
| Low | The context menu offered to reload, print and save the page | Only available in input fields |
| Low | A request that was meant for one server could have been sent to another one after a change, with the token | Each request names its server. The program refuses others |
| Low | The check for own pages ignored the port | Considered. Only the scheme that the system uses is accepted |
| Low | Every website that answers was accepted as a Cyphrnex server | The answer is checked |
| Low | Tests for refused commands could have passed for other reasons. Closing to the tray was not tested | They check the reason. Added |
| Low | The documentation did not name all stored files | Corrected |

## Accepted

| Severity | Finding | Decision |
| --- | --- | --- |
| Low | Quitting in the second in which the server completes a sign-in leaves a session that nobody uses. The same is true when Windows shuts down | It ends by itself after an hour without use, and nobody has its token |
| Info | An injected script can still choose another server and send data there | Known, see [ADR 0017](../adr/0017-desktop.md) |
| Info | If people allowed Windows to send diagnostic data, WebView2 may send reports of crashes to Microsoft. They could contain parts of an open vault | Described in the [instructions](../operations/desktop.md#security) |
| Info | Text that people select and copy by themselves is not cleared. Linux copies every selection to a second clipboard | Described in the instructions |

## Checked without findings

The list of commands and who may call them; navigation and new windows; paths of requests, redirects, methods and headers; the token in messages; certificates; damaged or edited settings; names of saved files; change of server; a second start; the web vault and the extension after the change of shared code; the workflows.
