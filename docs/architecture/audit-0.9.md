# Internal security review, milestone 0.9

## First part: recovery through officers, new account keys, deletion

> The recovery reviewed here was replaced and switched off, see the [second part](#second-part-ownership-and-corporate-recovery).

2026-12-27. Scope: recovery through an organization, replacing the account key, deleting accounts, the button for generated passwords. A second reviewer who had not written the code read it, without running anything. That was another automated review. **It does not replace an independent audit.**

The reviewer found nothing of high severity: no way for one officer alone, no way for the server to plant keys or hide officers, no loss of records when keys are replaced.

### Fixed

| Severity | Finding | Fix |
| --- | --- | --- |
| **Medium** | A change of the password or recovery code that had to wait while the account key was being replaced was still stored afterwards, with the old key in it. The person could lose access, or somebody with a stolen session could get their own code in | A change fails if its session ended in the meantime. Creating an organization names the version of the account key. Test: `changes_of_credentials_fail_if_their_session_ended_meanwhile` |
| **Medium** | The code of an officer still worked for up to a day after the officer was removed, suspended or disabled. An approval outlived the officer who gave it, and a request the suspension of the member | One view in the database defines which requests count. Every step uses it, also entering the code. Tests: `codes_of_dismissed_officers_stop_working`, `an_approval_ends_with_the_officer_who_gave_it` |
| Low | The attempt to replace the keys ended after five minutes, which can be too short for writing down the new recovery code | Thirty minutes, as everywhere else |
| Low | Completing a recovery and removing a member at the same moment could block each other, and the database would stop one of them | Organizations are always locked before accounts |
| Low | A server working with an officer could hide from the member that officers had made the code. The account key then stayed the same | **Every** recovery replaces the account key, also with the own code. The client refuses without it |
| Low | An unused invitation to an organization survived the deletion of the account and allowed the person to register again | Deleted together with the account. Test: `a_deleted_account_is_gone_but_its_shared_records_stay` |
| Low | The time of an answer could tell whether an account exists | The same requests to the database in both cases. Not measured |

The first two were shown by tests that failed before the fix. The simultaneous removal and the difference in time have no test.

### Accepted

The limits named in [ADR 0019](../adr/0019-organization-recovery.md#limits): the second officer is demanded by the server and not by the encryption, the officer who asked can use the code, key pairs stay the same.

### Checked without findings

Purposes and contents of all new signatures, the consent and its version, completeness of new keys, older records, history and trash after new keys, second factor and company account after a recovery, the last owner and the last manager when deleting, remains after a deletion, contents of logs and emails, the generator.

## Second part: ownership and corporate recovery

2026-12-27. Scope: [ADR 0021](../adr/0021-ownership-and-corporate-recovery.md) with migration, server, client core and interface. Again a separate automated reviewer read the code without running it. **It does not replace an independent audit.**

The reviewer found no way to open or seal a personal vault, and with an honest server no way around approvals or the time limit. One finding was of high severity: records of an organization could be lost.

### Fixed in the second part

| Severity | Finding | Fix |
| --- | --- | --- |
| **High** | A closed workspace was protected only while the trustees could open it at that moment. Pausing the last trustees, which the interface recommends, disabling their accounts or naming new ones switched the protection off. Removing them then lost the records for ever | What counts is who holds a key that leads there, not who can act. The page about leaving people says so. Tests: `paused_trustees_are_not_removed_with_the_last_key`, `earlier_trustees_stay_until_they_passed_their_key_on` |
| **Medium** | A trustee could move records into their own workspace, and so keep them without anybody else | Refused by server and client. Test: `trustees_neither_keep_nor_destroy_records` |
| **Medium** | A trustee could erase records for good, or replace the key without sealing the new one | Both refused during a recovery. Same test |
| **Medium** | A trustee could name a permanent successor for a shared collection that had managers. The question to the approvers did not mention successors | Only where nobody is responsible any more. The question says it. Test: `collections_with_a_manager_get_no_successor` |
| **Medium** | Somebody who may write but not share did not learn that a key was outdated. Moving a record at that moment removed the warning about its secrets | Every reader learns it. Test: `moves_of_writers_hide_nothing` |
| **Medium** | The warning also disappeared when a secret moved between notes and fields, became visible, got something new beside it, or when the same authenticator got other settings | All of these keep it. Test: `secrets_keep_their_age_wherever_they_go` |
| **Medium** | A malicious server could name additional readers of a workspace, and the client of the employee sealed the key for them | Keys of a workspace go only to its person and to confirmed trustees, and a collection with other readers is not shown as a workspace. Test: `keys_of_a_workspace_go_to_nobody_else` |
| Low | Duties of an administrator survived a lower role | They end with it. Test: `duties_end_with_a_lower_role` |
| Low | People who still had access were listed as having lost it | Left out. Test: `the_exposure_names_only_people_without_access` |
| Low | A vault was called private while a sealed account key of the earlier recovery was still stored | The text says it and where to erase the key |
| Low | A trustee lost access after naming a successor, even if the successor had no key yet | The access stays, with an explanation |
| Low | The number of records in personal vaults was visible to security officers, which reveals too much in small organizations | Only the number of people |

The tests of the server and the client core failed before the fix.

### Accepted in the second part

- An earlier trustee can pass on a worthless key, and only a new attempt to open something shows it.
- Records from before this version count as exposed until they are saved again, even without secrets.
- Administrators see how many secrets are exposed and who lost access, because they deal with people who leave.
- A server that calls a shared collection a workspace and hides the readers. These and other limits: [ADR 0021](../adr/0021-ownership-and-corporate-recovery.md#limits).

### Checked without findings in the second part

Approvals by the wrong people, twice or at the same moment, and after a pause or departure. The end of the limited time on every way to read or write. Workspaces reached through lists, groups or inheritance. The rule for personal vaults on every way to save. Separation of the new purposes, contents of the signed statement, older clients.
