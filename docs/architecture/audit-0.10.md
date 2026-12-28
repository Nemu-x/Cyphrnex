# Internal security review, milestone 0.10

2026-12-27. Scope: certificates in the administration, the scripts of the container, the temporary certificate. A second reviewer who had not written the code read it, without running it. That was another automated review. **It does not replace an independent audit.**

The reviewer found no way around the rights and no key in any answer, log or error.

## Fixed

| Severity | Finding | Fix |
| --- | --- | --- |
| **Medium** | If an old certificate could not be deleted, the new one was reported as refused and then deleted although it was in use. The next restart would have lost it | Cleaning up cannot fail the change, and the certificate in use is never deleted. Tested with a folder that cannot be deleted |
| **Medium** | A folder `certs` that the container may not read, or a link leading nowhere, counted as "no certificate". An existing server would have started with a temporary one | The start stops with an error, as before. Tested |
| **Medium** | A stored certificate that Nginx refuses at the start stopped the whole server, and with it the place to replace it | The server continues with the files or a temporary one, and says so. Tested with a damaged key |
| **Medium** | While the page asked for the master password, another file could be chosen and checked. The earlier one was then put to use | The form is locked meanwhile. Tested |
| Low | The fingerprint of the temporary certificate was in the log only once, and the log ends with its container | Shown at every start, whatever the log filter says. Tested |
| Low | Chains with rare signatures were refused as broken, a wrong order was reported as a wrong key, and certificates for clients passed | Own messages, and rare signatures pass. Tested, except the rare signatures |
| Low | Files that contain certificate and key were not treated as secret, and Nginx could write large ones to its temporary folder in memory | Treated as secret everywhere, no temporary file |
| Low | Returning to the files left the uploaded key on the disk | Deleted. Older ones are deleted at the next start. Tested |
| Low | Two requests at the same moment could create two keys. The script looked at the files before it had the lock. The temporary certificate ignored a new address | One at a time, check after the lock, new certificate for a new address. Only the last one is tested |

## Accepted

- All processes of the container run as the same user, see [ADR 0012](../adr/0012-certificates.md).
- If the database fails at the moment of a replacement, the event is missing. The log of the container has it.
- The previous key stays until the next start.

## First administrator

Reviewed at the same time, without findings: `setup.sh` creates a code with 96 random bits. It works only while no administrator exists, disabled ones included. Two people at the same moment: only the first one wins (`only_the_first_account_can_use_the_setup_code`). Wrong codes are limited for all addresses together (`the_setup_code_cannot_be_guessed_with_many_addresses`). The code has no expiry of its own: it ends with the first administrator, and [the instructions](../operations/production.md#5-set-it-up) say to remove it. Over the network it needs HTTPS, because plain HTTP is accepted for localhost only.

## Rights of Psono, locking with Windows, browser extension

A further automated review on the same day read the comparison with the rights in Psono, the new parts of the desktop application and the whole browser extension. It ran nothing. It found no way for a website to reach the vault, and no request that contains the file with the rights.

| Severity | Finding | Fix |
| --- | --- | --- |
| **High** | "Create a collection with this access" took the first collection that was new in the list. If another one appeared at the same moment, the people from Psono got access to *that* one | The new collection is known by its identifier. Tested with a second one that appears meanwhile |
| **Medium** | Rights that end at some date became rights without an end, and nobody was told | Only rights that stay count. The page names the people who have more for a limited time. Tested |
| Low | The access was compared when the file was opened, not when the import started | Compared again at the start. Any change needs a new answer. Tested |
| Low | For the own workspace, an unknown access was not reported, although a trustee may be recovering it | Reported like every other. Tested |
| Low | A file with old rights looked like a current one | It has its date, which the page shows. After a week it warns. Tested |
| Low | The instructions made an unreadable file in older versions of PowerShell | Commands that work the same in every shell |
| Low | If Windows does not report that it is locked, the setting for it was offered nevertheless | Offered only if it works |
| Low | Another program of the same person could close the invisible window that notices the locked computer | The window stays. If it ends anyway, the vault locks. Closing is tested |
| Low | A password typed on a page could replace the one in a template | Templates are left out. Tested |
| Low | "Also use for this site" did not say that it applies to everyone with access to the record | Says so. Tested |

Accepted and now [documented](../privacy/browser-extension.md): the extension cannot empty the clipboard after its panel was closed.

## Groups that follow a company

An automated review on 2026-12-27 read the [groups that follow a provider](../adr/0022-groups-of-directories.md) and the invitations with groups before the merge. It ran nothing. It found no way to gain access for oneself or to reach another organization.

| Severity | Finding | Fix |
| --- | --- | --- |
| **Medium** | An answer that was older than another one replaced it. Whoever had just left the group in the directory could finish an earlier sign-in and got the access back, until the next comparison | Every answer has the time of its question, and an older one is ignored. Tested |
| **Medium** | A group whose members the directory does not show, such as *Domain Users*, looked empty. Linking it took everybody out | Such a group cannot be linked. Tested. Rights that are taken from the searching account later still look like an empty group, which the instructions say |
| **Medium** | After a group was renamed in the directory, changing only the switch could link another group that had got the old name | The name that is shown always means the linked group, and it follows a rename. Tested |
| **Medium** | Many linked groups or a slow directory could make the sign-in with the directory fail | Waits at most four seconds for the groups, then goes on without them. Not tested |
| **Medium** | Found while testing: administrators of an organization saw the addresses of people in the company who do not belong to the organization | Only who belongs to the same company or manages the server sees them. Tested |
| Low | An error while groups were stored made the sign-in fail | Stored separately after the sign-in, and errors are only logged |
| Low | Saving a link compared all groups of the company | Only the new one, for at most 15 seconds |
| Low | Whoever made a link could not be taken out of the group by hand | Never joins through the own link. Tested |
| Low | Who could not leave, because a collection would have nobody to manage it, stayed without a notice | The page says so. Tested |
| Low | Two texts promised too much about nested groups and about leaving. The log did not name the group there. A provider that was switched off stayed chosen in the form | Corrected |

Accepted:

- Administrators of an organization can find out whether a group with a certain name exists in a connected directory. Only administrators of the server create organizations, and the master password is needed.
- If two people cannot be told apart in the directory, or a group is gone, nothing changes, and the log of the server says so.
- If a provider stops naming groups, people leave linked groups when they sign in.

## Sessions that survive locking

Found on 2026-12-28 by the test of backups, after [locking no longer ended the session](../adr/0023-sessions-of-the-web-vault.md).

| Severity | Finding | Fix |
| --- | --- | --- |
| **Medium** | Backups contain the sessions of the moment. After restoring one, sessions worked again that had been ended meanwhile, for example because they were stolen, for up to twelve hours after they began and an hour after their last use before the backup. They could read encrypted data, not decrypt it | Restoring ends all sessions. Tested, the test failed before |

## Passkeys that open the vault

An automated review on 2026-12-29 read [the change](../adr/0024-company-accounts-without-a-master-password.md) before the merge. It ran nothing. It found no way to open a vault or to get a session without the passkey and the linked company account, or an existing session.

| Severity | Finding | Fix |
| --- | --- | --- |
| **Medium** | Wrong passkeys counted together with wrong second factors. Whoever controlled only the company account could stop the owner from signing in with the master password, administrators too | Counted separately. Tested |
| Low | The email about a wrong passkey said that somebody knows the master password, gave the wrong advice, and could take the place of a true warning for an hour | An event and a text of its own. Tested |
| Low | After an error, the secret of the passkey stayed in memory until the browser cleaned up | Erased in every case, except for a copy that some browsers make, see the decision |
| Low | Other applications under the same host name or its subdomains can ask for the same secret | Cannot be changed. Documented for operators and in the threat model |
| Low | Several texts still said that only the master password opens a vault | Corrected |
| Low, not security | Found by the browser tests: after changing the master password, or opening the vault with a passkey, a locked vault did not open with the master password until signing out | The keys are asked for again each time. Tested, the test failed before |
