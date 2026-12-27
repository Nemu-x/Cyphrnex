# Import and export

Open **Import and export** in the web vault. Everything is read and encrypted on your device. Decisions: [ADR 0015](../adr/0015-import-and-export.md). Psono in detail: [Psono migration](psono.md).

> All importers follow public descriptions of the formats and were tested with **synthetic files only**. Compare the preview with the other program, and keep that program until you have checked the result.

## Files

| Source | File | Not included |
| --- | --- | --- |
| Psono | JSON export, and optionally [the rights](psono.md#reading-the-rights) | Groups, files, passkeys |
| Bitwarden, Vaultwarden | **Unencrypted** JSON, of a person or an organization | Attachments, passkeys, earlier passwords, rules for matching addresses |
| KeePass, KeePassXC | XML (KeePass 2). A `.kdbx` file cannot be read directly | Attachments, earlier versions, the recycle bin |
| Browsers, other programs | CSV with names of columns in the first line, such as `name,url,username,password,totp,notes` | Depends on the program |
| Google Authenticator and others | Pictures of QR codes, or the camera. Exports of several accounts work, also split over several codes | Counter-based codes (HOTP) |
| Cyphrnex | Encrypted `.age` file | Trash, earlier versions, rights |

Dates of creation and change are not carried over. Whatever else is left out appears in the preview.

A file may have up to 32 MiB, 20,000 records, and folders of 100 levels. Split larger exports in the other program.

## Steps

1. Create the file on a trusted device.
2. Choose it. The preview shows records that cannot be imported, notes, and a comparison with your vault.
3. Choose a collection for each folder, or leave folders out. Without a choice, everything goes to your personal vault. Everyone with access to a shared collection can read what you import there.
4. Import. Cyphrnex then loads the vault again and compares it with the file.
5. If something is wrong, move the imported records to the trash with one click.
6. **Delete the file of the other program**, also from the recycle bin and synchronized folders. It contains all passwords in plain text.

Importing the same file again is safe: records that are already there are skipped. Folders become tags such as `Work/Servers`.

| Comparison | Meaning |
| --- | --- |
| New | Will be added |
| Similar | Same title and user name, or the same authenticator, but other content. Added unless you decide otherwise. Existing records never change |
| Already there | Exactly the same record is in the chosen collection |
| Repeated | The same record occurs earlier in the file |

## Encrypted export

The export contains the records of the chosen collections, encrypted with a passphrase. **Files of records are not included**, and the page says how many. Save them one by one. Without the passphrase nobody can open it.

Import it on any Cyphrnex server, or decrypt it with [age](https://age-encryption.org):

```sh
age --decrypt --output export.json cyphrnex-2026-12-27.age
```

The result is JSON in **plain text**. An export is no replacement for a [backup](../operations/backup.md) of the server, which also contains accounts, organizations and rights.

## Moving an authenticator

*Show QR code for another device* in a record displays its code again after you enter your master password. Whoever scans it can create the same codes.
