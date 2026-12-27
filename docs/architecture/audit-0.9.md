# Internal security review, milestone 0.9, first part

2026-12-27. Scope: recovery through an organization, replacing the account key, deleting accounts, the button for generated passwords. A second reviewer who had not written the code read it, without running anything. That was another automated review. **It does not replace an independent audit.**

The reviewer found nothing of high severity: no way for one officer alone, no way for the server to plant keys or hide officers, no loss of records when keys are replaced.

## Fixed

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

## Accepted

The limits named in [ADR 0019](../adr/0019-organization-recovery.md#limits): the second officer is demanded by the server and not by the encryption, the officer who asked can use the code, key pairs stay the same.

## Checked without findings

Purposes and contents of all new signatures, the consent and its version, completeness of new keys, older records, history and trash after new keys, second factor and company account after a recovery, the last owner and the last manager when deleting, remains after a deletion, contents of logs and emails, the generator.
