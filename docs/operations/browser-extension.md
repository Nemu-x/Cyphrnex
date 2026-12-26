# Browser extension

For Chrome, Edge and other Chromium browsers from version 120, and Firefox from version 140. It is not in any store yet.

## Install

Build it with `pnpm --filter @cyphrnex/browser-extension build`, or unpack the archive for your browser from a release.

- **Chrome, Edge:** open `chrome://extensions` or `edge://extensions`, turn on developer mode, choose **Load unpacked** and select `apps/browser-extension/dist/chrome` or `dist/edge`.
- **Firefox:** open `about:debugging#/runtime/this-firefox`, choose **Load Temporary Add-on** and select `manifest.json` in `dist/firefox`. Firefox removes it when it closes. Permanent installation needs a signature from Mozilla.

Click the Cyphrnex icon in the toolbar and enter the address of your server, for example `http://localhost:8088`.

## Use

- Search records, copy fields and read one-time codes in the side panel.
- To fill in a login, open its page, click the icon in the toolbar, then **Fill in**. The extension never fills in or submits anything by itself.
- If your account has a second factor, enter a code from your authenticator app or a backup code. Passkeys do not work in the extension yet.
- Creating accounts and editing records happens in the web vault.

## Security

- A record is offered only on exactly the saved origin: scheme, host and port. Subdomains and similar names do not match.
- Only visible inputs of the main page are filled, never embedded frames.
- Keys exist only in the memory of the open panel. Closing it, or ten minutes without input in it, locks the vault. Only the server address is stored.
- The extension can read a page only after a click on its icon, and contact only the server that you allowed.
- Closing the panel does not end the session on the server. It expires after one hour without use.
