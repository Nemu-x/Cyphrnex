# Publishing the extension in stores

**Nothing has been submitted.** Publishing needs the approval and the accounts of the owner. This page contains what the forms ask for.

## Before the first submission

- [x] Public repository
- [ ] Approval of the owner, contact address for the entries
- [ ] Developer accounts: Chrome Web Store (paid once), Microsoft Partner Center, addons.mozilla.org
- [x] Privacy policy [at a public address](https://github.com/Nemu-x/Cyphrnex/blob/main/docs/privacy/browser-extension.md)
- [ ] Remove "not for real secrets" from the description only after the external review
- [ ] A server with synthetic data and an account for the reviewers. They cannot test the extension without one
- [ ] Screenshots with synthetic data, 1280 × 800. `SCREENSHOTS=<directory> node --test tests/browser/extension.test.mjs` creates one of the panel
- [ ] Check the [untested platforms](../TESTING.md#clients) by hand: the permission dialog in Chrome and Edge, and Firefox on Linux and macOS
- [ ] Raise `version` in `apps/browser-extension/package.json`. Stores refuse a number that was used

## Texts

**Name:** Cyphrnex

**Short description:** Client for a self-hosted Cyphrnex vault. Experimental, not for real secrets.

**Description:**

> Use the logins from your own Cyphrnex server where you need them. You need access to such a server. There is no cloud service behind this extension.
>
> - Fill in usernames, passwords and one-time codes, only on the exact website they were saved for
> - Save new logins and update passwords
> - Generate passwords and passphrases
> - Search and copy
>
> Records are encrypted on your device. The extension sees a page only after you click its icon, contacts only your server, and collects nothing.
>
> This is an experimental version without an external security review. Do not store real secrets in it.
>
> Open source under AGPL-3.0.

**Category:** Productivity / Privacy & Security. **Single purpose:** access to the logins of a self-hosted Cyphrnex vault.

## Why each permission is needed

| Permission | Reason |
| --- | --- |
| `activeTab` | Address of the current page after a click on the icon or the menu entry, to find its records |
| `contextMenus` | The entry **Fill in with Cyphrnex** in the menu of an input. It gives no access to pages |
| `scripting` | Filling in and reading the login form after a click in the panel. The function is part of the package |
| `sidePanel` (Chromium) | The interface |
| Optional access to websites | Asked for one address only: the server that the person enters. It is unknown in advance |

No remote code: scripts and WebAssembly are part of the package. The policy `wasm-unsafe-eval` is needed for this WebAssembly, which does the encryption.

**Data use:** authentication information, personal identification (email address) and the addresses of websites that people save. Sent only to the server of the person. Firefox shows this at the installation, from the manifest.

## Source code for Mozilla

The package is bundled, so Mozilla wants the source and a build with the same result. Submit `git archive --format=zip --output=source.zip <tag>` and these instructions:

> Linux with Docker (Buildx), Node.js 24 and pnpm 10.34.6. In the unpacked source:
>
> ```sh
> docker buildx build --file deploy/docker/Dockerfile --target client-core \
>   --output packages/client-core/generated .
> pnpm install --frozen-lockfile
> pnpm --filter @cyphrnex/browser-extension build
> ```
>
> The result is in `apps/browser-extension/dist/firefox`. The release adds only the licence files.

Two builds from scratch in Docker gave identical WebAssembly on 2026-12-28, on one computer with AMD64. ARM64, which Mozilla uses, has **not been checked**. A build of the WebAssembly without Docker differs, because it contains paths of the computer.

**Do not submit `0.10.0-alpha.1`:** its WebAssembly contains the time of the build, so nobody can build the same file again.

## Check of the package

On 2026-12-27, `addons-linter` 10.18.0 reported no errors and four warnings for the Firefox build:

- `innerHTML` twice: inside React. The extension never uses it, and Chromium forbids it through Trusted Types.
- `sidePanel.open`: used only where it exists. Firefox uses `sidebarAction`.
- Firefox for Android: not supported.
