# Privacy policy of the Cyphrnex browser extension

Draft for the first publication in a store. Version of 2026-12-27.

The extension is a client for a Cyphrnex server that you, your company or somebody you trust operates. The developers of Cyphrnex operate no server for it and receive **no data** from the extension: no telemetry, no error reports, no advertising, no sale of data.

## What is sent, and where

Everything goes to the one server whose address you enter, and to no one else.

| Data | When | Form |
| --- | --- | --- |
| Email address | Signing in | Readable for the server |
| Proof of the master password | Signing in, unlocking | The password itself never leaves the device |
| Code of an authenticator app, backup code or connection code | Signing in, if needed | Readable for the server, works once |
| Records that you save, with title, website, username and password | When you choose to save | Encrypted on your device before sending |
| Keys of shared collections, for people who gained access | After opening the vault, if somebody waits for them | Encrypted for these people on your device |
| Technical data: network address, name of the browser, time | With every request | Readable for the server |

The operator of the server decides how long it keeps this data and is responsible for it.

## Access to web pages

The extension can access the page in the current tab only after you click its icon or its entry in the menu of an input. Then it reads the address of the page, to find matching records. It reads or changes the login form only when you choose to save, to fill in, also from this menu, or to insert a new password. It does not record which pages you visit.

The permission to contact your server lasts until you connect another server or remove the extension.

## What is stored on your device

The address of your server. Keys, passwords and the session exist only in memory while the panel is open. Copied values go to the clipboard of your system, where other programs can read them. The extension empties the clipboard after the chosen time only while its panel is open. After closing the panel, a copied value stays there until you copy something else.

## Deleting data

Removing the extension deletes the address of the server. Records and accounts are deleted on the server, in the web vault or by its operator.

## Limited use

Data that the extension gets from a browser is used only for the functions described here. This follows the Limited Use requirements of the Chrome Web Store.
