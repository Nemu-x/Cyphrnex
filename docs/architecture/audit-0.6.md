# Internal security review, milestone 0.6

2026-12-27. Scope: connection codes, locking with a session that stays, saving and updating logins, the generator and filling in, permissions of the extension, Trusted Types, isolation and updates of the web app. A second reviewer who had not written the code did it. That was another automated review. **It does not replace an independent audit.**

The reviewer found nothing of high severity: no way to sign in without the master password, to use a code twice or for longer than its session, and no way for a page to reach the extension.

## Fixed

Tests: `crates/e2e/tests/e2e/{connection,basics,mail}.rs`, `apps/browser-extension/src/{App.test.tsx,fill.test.ts}`, `packages/api-client/src/vault.test.ts`, `tests/browser/extension.test.mjs`. The new checks for forms and for withdrawing a code were also run against the former code and failed there.

| Severity | Finding | Fix |
| --- | --- | --- |
| **Medium** | Saving a login suggested to update a **shared** record with the same username. A private password would have reached everyone with access, and nothing said so | Only personal records are suggested. Shared ones must be chosen, and the collection is named in the list and before saving |
| **Medium** | *Change password* offered to fill the new password into whatever page was open | Only on the website of the record. The page is fixed when the form opens, its address is on the button |
| **Medium** | If the vault loaded a newer state while a form was open, saving mixed both: values kept "by position" could belong to other fields, and the change of somebody else was lost. The web vault was affected too | A draft names its revision. Another one is refused by the client core |
| Low | A sandboxed document has the address of the website, but is not trusted by it. The extension did fill it in | Refused |
| Low | Inputs outside of the page, almost transparent or cut off were taken for visible | Recognized. The documentation no longer promises that every trick is found |
| Low | On pages with several forms, the wrong inputs could be used: the current password replaced by the new one, a login filled into a newsletter or into the check number of a card, the old password saved as the new one | One form at a time, preferably the one in use. Names and labels are considered, cards excluded |
| Low | The token of a locked panel could still change the account for up to ten minutes after the master password was confirmed. The decision record described its abilities as too small | Locking ends the confirmation. The [decision](../adr/0016-extension-sessions.md) lists what remains |
| Low | A code survived **End other sessions** and changes of password or second factors | Withdrawn |
| Low | The use of a code looked like any other sign-in | An event of its own, and a notice by email |
| Low | An error while registering the service worker could have kept the web vault from opening | Registered last, errors are ignored |
| Low | The extension kept the permission for a former server | Given back when another server is connected |
| Low | Several statements in the documentation were wrong: how long sessions last, what closing the panel does, what is sent | Corrected |
| Info | An attempt to unlock that took too long was reported as the end of the session | The person can try again |
| Info | The vault stayed open without a time limit while the extension asked to set up a second factor | Locks like everywhere else |
| Info | Chrome 120 ignores parts of the check for hidden inputs | Version 121 is needed |

## Accepted

| Severity | Finding | Decision |
| --- | --- | --- |
| Low | A page with two password inputs that are empty and have unusual names is taken for a new password and its repetition. If the first one asks for the current password, the new one is entered there | The person sees the page before submitting it |
| Low | A generated password is lost if the panel locks before it is saved | Described in the instructions. Keeping it would mean storing a secret of a locked vault |
| Info | If the answer to unlocking is lost, the server has replaced the token already. The person has to sign in again | Rare, and safe |
| Info | Records saved for a website without encryption can be filled in there | The person saved this address. The security report points it out |

## Checked without findings

Limits against guessing codes; use of one code by two clients at once; codes of other accounts; disabled accounts; content of messages between the parts of the extension; what stays in the storage of the browser; the content security policy; updates of the web app while it is open.

Not covered: the dialog for permissions, filling in and saving in Firefox, Edge.
