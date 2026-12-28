# Desktop application

For Windows 10 and 11, Linux with WebKitGTK 4.1 (for example Ubuntu 22.04, Debian 12 or newer), and macOS. **Experimental, do not store real secrets.** The packages are not signed by a known publisher. What was tested: [clients](../TESTING.md#clients).

## Install

Download the package for your system from the [releases](https://github.com/Nemu-x/Cyphrnex/releases). Check first that it was built from this source, with the [program of GitHub](https://cli.github.com):

```sh
gh attestation verify <file> --repo Nemu-x/Cyphrnex
```

| System | Package | |
| --- | --- | --- |
| Windows | `Cyphrnex_<version>_x64-setup.exe` | Installs for the current user. Windows warns about an unknown publisher. Only if the check above succeeded, choose **More info** and **Run anyway** |
| Debian, Ubuntu | `Cyphrnex_<version>_amd64.deb` | `sudo apt install ./Cyphrnex_<version>_amd64.deb` |
| Fedora and others | `Cyphrnex-<version>-1.x86_64.rpm` | `sudo dnf install ./Cyphrnex-<version>-1.x86_64.rpm`. **Never tried** |
| macOS, Apple silicon | `Cyphrnex_<version>_aarch64.dmg` | **Never tried on a Mac.** macOS refuses the first start. Only if the check above succeeded, allow it under **System Settings → Privacy & Security** |

If the check fails, or you did not download the file from there, do not go around these warnings.

## Build

The [requirements for development](../DEVELOPMENT.md#requirements) are necessary, and `pnpm build:wasm` once.

| System | Command | Result |
| --- | --- | --- |
| Windows | `pnpm --filter @cyphrnex/desktop tauri build` | Installer for the current user in `apps/desktop/src-tauri/target/release/bundle/nsis`. Needs the C++ build tools of Visual Studio |
| Linux, from any system with Docker | `node scripts/build-desktop-linux.mjs` | `.deb` and `.rpm` in `apps/desktop/linux/packages` |
| macOS | `pnpm --filter @cyphrnex/desktop tauri build` on a Mac with Xcode | `.dmg` |

Before you give a package to anyone, run `node scripts/desktop-licenses.mjs` and add `--config src-tauri/bundle.conf.json` to the command of Tauri. The package then contains the license texts, which the licenses ask for. The command for Linux does so by itself.

The workflow *Desktop* on GitHub builds all of them after a manual start, and every release uses it.

## Use

1. Enter the address of your server. It must use `https://` with a certificate that your computer trusts. Only `http://localhost` works without.
2. Sign in with email and master password, and a code if your account has a second factor. If you only have passkeys, or your server requires a company account, choose **Use a code from the web vault** and follow [these steps](browser-extension.md#sign-in).

Everything in the web vault is available, except signing in at a company and managing passkeys. Invitation links open in the browser.

| Shortcut (⌘ on macOS) | |
| --- | --- |
| Ctrl+K | Search |
| Ctrl+N | New login |
| Ctrl+L | Lock |
| Ctrl+, | Settings |

In the settings you choose when the vault locks, when the clipboard is cleared, and whether the window stays in the notification area after closing. After locking, the master password is enough. **Quitting ends the session.**

## Security

- The interface is part of the program and never comes from the server. The program contacts only the server that you entered.
- `https://` connections use the proxy of the system, if one is set. Connections to this computer never do.
- Stored are the address of the server and the settings, nothing about accounts. The file is in `%APPDATA%\io.github.nemu-x.cyphrnex`, `~/.config/io.github.nemu-x.cyphrnex` or `~/Library/Application Support/io.github.nemu-x.cyphrnex`. The browser of the system keeps its own files, with preferences such as the theme, in `%LOCALAPPDATA%\io.github.nemu-x.cyphrnex` or `~/.local/share/io.github.nemu-x.cyphrnex`. The environment variable `CYPHRNEX_DESKTOP_DATA` moves both to a folder of your choice.
- If you allowed Windows to send optional diagnostic data, it may send reports to Microsoft when the browser component crashes. They could contain parts of an open vault.
- Copied values are kept out of the clipboard history of the system where it allows that, and cleared after the chosen time if nothing else was copied. Other programs can still read them. This is true for the copy buttons only: text that you select and copy yourself stays, and Linux also copies each selection to a second clipboard.
- On Windows, the vault locks together with the computer, when another person signs in, and when a remote connection ends. You can switch that off. On Linux and macOS it does not: choose a short time there.
- A second start shows the window of the first one.
- There are no automatic updates. Install a new version over the old one.

Decisions behind it: [ADR 0017](../adr/0017-desktop.md).
