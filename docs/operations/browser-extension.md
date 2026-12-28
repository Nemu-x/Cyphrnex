# Browser extension

For Chrome, Edge and other Chromium browsers from version 121, and Firefox from version 140. It is in no store yet. For Firefox, there is a file signed by Mozilla.

## Install

Download the archive for your browser from the [releases](https://github.com/Nemu-x/Cyphrnex/releases) and unpack it into a folder that stays. Or build it with `pnpm --filter @cyphrnex/browser-extension build`, then it is in `apps/browser-extension/dist`. It does not update itself.

- **Chrome, Edge:** open `chrome://extensions` or `edge://extensions`, turn on developer mode, choose **Load unpacked** and select the folder.
- **Firefox:** open `about:debugging#/runtime/this-firefox`, choose **Load Temporary Add-on** and select `manifest.json` in the folder. Firefox removes it when it closes. Permanent installation needs a signature from Mozilla.

Click the Cyphrnex icon in the toolbar and enter the address of your server, for example `http://localhost:8088`.

## Sign in

Enter your email and master password. If your account has a second factor, enter a code of your authenticator app or a backup code.

If you only have passkeys, or your server requires a company account:

1. Sign in to the web vault and open **Settings**.
2. Under **Connect the browser extension**, choose **Create code**.
3. In the extension, choose **Use a code from the web vault** and enter it with your email and master password within five minutes.

Never give such a code to anybody. A session lasts twelve hours at most, counted from the sign-in to the web vault, and ends after an hour without use, or later if the rules of the server let clients stay unlocked for longer. You get an email when a code was used, if the server sends email.

After **Lock**, or ten minutes without input, the master password is enough to continue. Closing the panel means signing in again.

## Use

Click the icon in the toolbar on each page first, or use the menu of the right mouse button on an input. This gives the extension access to that page.

- **Fill in with Cyphrnex** in the menu of the right mouse button, on an input of the page. If one record belongs to this website, it is filled in at once. If there are several, choose one in the panel. If the panel is locked or closed, it asks you to sign in or unlock first.
- **Fill in** a login from the panel. You submit the page yourself. If a website asks for username, password and one-time code on separate pages, choose it again on each.
- **Save login of this page** takes over what you typed there. If a record of this website has the same username, the extension suggests to update its password. It never suggests records that others can read: choose those yourself. The old password stays among the earlier versions in the web vault.
- **Change password** in a record, or while saving: generate one, choose **Fill into …**, then save it here and submit the page. Filling in is offered only on the website of the record. A generated password that you did not save is lost when the panel locks or closes.
- **Also use for …** in a record, if a website has a second address. Compare both addresses before you confirm.
- Search records, copy fields and read one-time codes.

Everything else, such as notes, one-time codes and moving records, is edited in the web vault. The extension does not ask by itself whether to save a login: that would need access to every page you visit.

## Security

- A record is offered only on exactly the saved origin: scheme, host and port. Subdomains and similar names do not match.
- Only visible inputs of one form in the main page are read and filled, never embedded frames or fields for payment cards. A page can still hide inputs in ways that the extension does not notice.
- Keys exist only in the memory of the open, unlocked panel. Only the server address is stored.
- The extension can access a page only after a click on its icon or its entry in the menu, and contact only the server that you allowed. This permission lasts until you connect another server or remove the extension.
- Closing the panel does not end the session on the server at once. **Sign out** does.

What is processed and where it goes: [privacy](../privacy/browser-extension.md). Decisions behind it: [ADR 0016](../adr/0016-extension-sessions.md).
