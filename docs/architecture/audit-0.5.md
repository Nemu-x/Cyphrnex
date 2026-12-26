# Internal security review, milestone 0.5

2026-12-27. Scope: readers for files of other programs, import, undo, encrypted export, QR codes and camera, requests for several records, and their pages in the web vault. A second reviewer who had not written the code did it. That was another automated review. **It does not replace an independent audit.**

The reviewer found nothing of high severity: no way for plaintext to reach the server, no missing check of rights, and no import into a shared collection that nobody chose.

## Fixed

The reviewer reproduced each finding. The tests now demand the correct behaviour: `crates/migration/tests/formats.rs`, `crates/e2e/tests/e2e/import.rs`, `packages/api-client/src/transfer.test.ts`, `apps/web/src/transfer/Transfer.test.tsx`.

| Severity | Finding | Fix |
| --- | --- | --- |
| **Medium** | Names of folders and titles are repeated for every record. A file of 700 KB could fill the memory, which broke the unlocked session | Limits: 20,000 records, notes and authenticators each, 1000 bytes and 100 levels for a folder, 32 MiB for a file. Titles are shortened in notes |
| **Medium** | Authenticators, folders and records were compared each with each. 80,000 rows blocked the page for more than a minute | Lookups in tables |
| **Medium** | A quotation mark that is never closed made a CSV file swallow all following records, passwords included, into one field without a word | Such a file is refused. If a later mark closes it, the record is reported |
| **Medium** | Parts of different exports of Google Authenticator, or an ordinary code beside them, could make an incomplete export look complete | Parts are counted for each export |
| **Medium** | One record above 256 KB stopped the import, and every further attempt too | Announced in the preview and left out. One record that fails no longer stops the others |
| **Medium** | Some values disappeared without the promised note: references, notes of groups and settings of KeePass, several values of Bitwarden, second title or folder columns of tables. A record from the trash of Bitwarden could be imported as active | Reported. Records with references are not imported, because the reference would look like a password |
| Low | A concealed field named `username` was shown in the preview | Only visible fields count |
| Low | In a row with too many cells, a password could be taken for the title and shown in a note | The number of the line is shown instead |
| Low | Links for codes of Steam were accepted and would have shown wrong codes | Refused |
| Low | If a QR code contained several entries and only one was usable, it was taken without asking, although it may be the wrong one | People choose, and see how many cannot be used |
| Low | Undo could not be continued after a failure | Records in the trash are skipped |
| Low | Leaving the page stopped a running import without a report | It finishes. The content is erased afterwards |
| Low | Opened content could stay in memory until locking, or open after locking | Closed at once, refused after locking |
| Low | Of several chosen files, only the first was read, without a note | Refused with an explanation |
| Low | Records skipped as already there were not checked again after the import | Checked |
| Low | The export did not say that records had failed verification and are missing. A dishonest server could cause that unnoticed | Shows the number of records in the file and of those missing |
| Low | A huge file was read completely before it was refused | Refused by its size |
| Low | Two requests with the same new records in opposite order blocked each other and ended with an error of the server | Always the same order |
| Info | The same authenticator in two notations of KeePass was stored twice and made the record impossible to edit | Stored once |
| Info | Records of a refused request stayed in memory until locking. Found by reading | Erased |

## Accepted

| Severity | Finding | Decision |
| --- | --- | --- |
| Low | A picture made to look like many QR codes can block the page for many seconds. Ordinary pictures full of noise take up to half as long as before, because the second pass is skipped once something was found | Only the person who opens such a picture is affected. Reading in a separate worker would solve it, and protect the session from crashes in general. Considered again in 0.9 |
| Info | A file of 32 MiB made of tiny values still needs several hundred megabytes while it is read. Not measured | As above |

## Checked without findings

Thousands of damaged and distorted QR pictures; depth of JSON and XML; entities of XML; the reader for protocol buffers; rights, limits and atomicity of the new requests; defaults and warnings for shared collections; the check after an import; cost of guessing the passphrase of an export; the camera and its permission; storage and logs.

Not covered: files written by real programs, real cameras, the internals of `age`.
