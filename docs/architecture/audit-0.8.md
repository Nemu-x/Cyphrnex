# Internal security review, milestone 0.8

2026-12-27. Scope: files of records, changes of several records at once, the rule for exports, search and templates, figures for monitoring, warnings about certificates, the bundle for servers and its instructions. A second reviewer who had not written the code read it, without running anything. That was another automated review. **It does not replace an independent audit.**

The reviewer found nothing of high severity: no way to a file without the right to its record, no exchanged files, no path that erases files in use.

## Fixed

| Severity | Finding | Fix |
| --- | --- | --- |
| **Medium** | The limit for files in memory ended before the answer was sent. Anybody with an account could open hundreds of downloads, read them slowly and exhaust the memory of the server | An answer keeps its place until it is read, for ten minutes at most. Test in `crates/server/src/attachments.rs` |
| **Medium** | Eight slow uploads to invented collections kept everybody else from using files | Three transfers for each person, sixteen for all. The right to write is checked before a file is read. Nobody waits in line, clients try again |
| Low | Moving many records with files could fail at the limit of requests every time and leave copies behind | Clients wait and repeat, and take copies back one after another. Test in `packages/api-client/src/files.test.ts` |
| Low | Uploads that no record uses could block the space of a shared collection for a day | Three hours. Until then, only the person who uploaded them can remove them |
| Low | The instructions for an update could copy the key of the certificate with the wrong owner, and the new version would not start | Exact command |
| Low | The instructions for going back did not work with existing data, and the obvious way out could delete the backups | Written out step by step |

Before the review, the test in a real browser found that **files above 8 MiB failed**: a library refuses to encode more at once where addresses have 32 bits, as in WebAssembly. Tests of the same code on the computer could not notice it. Now it is encoded in parts, and `tests/browser/teams.test.mjs` moves a file of the largest size.

## Accepted

| Severity | Finding | Decision |
| --- | --- | --- |
| Low | The security report lists records that former readers know, until they change. Every change counts, also a new tag or star, although the password stayed the same. Changes of several records make that easy to do by accident | True since 0.3. A correct solution stores since when a secret is unchanged, which extends the encrypted format. Planned for 0.9. Until then, work through the report before changing tags |

## Checked without findings

Rights for uploading, reading and removing files, also after access was withdrawn; files of other collections; cleaning at the same moment as saving; earlier versions, trash and restoring; moves that stop halfway; parallel uploads and the space limit; older clients; names of files; keys in messages; the rule for exports; the token for monitoring; search and templates.

## Not covered

Load, the inner parts of the libraries, and everything that [testing](../TESTING.md) names as not tested.
