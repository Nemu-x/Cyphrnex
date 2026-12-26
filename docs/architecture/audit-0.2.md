# Internal security review, milestone 0.2

2026-12-26. Done by the same people who wrote the code. **It does not replace an independent audit.** Scope: server, client core, web vault, extension and deployment as of milestone 0.1, then the changes of 0.2.

## Fixed

| Severity | Finding | Fix and proof |
| --- | --- | --- |
| **High** | Someone with an old recovery code could start a recovery, wait until the owner had changed password and code because of the suspected leak, and still finish. The result was a complete takeover | Attempts carry the version of the credentials and fail if it has changed, checked in the same transaction. `attempts.rs` failed before the fix and passes now |
| **Medium** | A sign-in started with an old password could be finished after the password was changed, which created a session for the attacker | Same fix, `attempts.rs` |
| Low | Only the length of master passwords was checked, so `password1234` was accepted | Estimate of the strength on the device |
| Low | Sessions could not be seen or ended by their owner | List and sign-out in the settings |

## Fixed after a second review

A second reviewer who had not written the code read the changes of 0.2. That was another automated review, not an independent audit. It found nothing of high severity. All findings were reproduced by tests before the fix, in `review.rs`, `limits.rs`, `backups.rs` and the browser tests, unless noted.

| Severity | Finding | Fix |
| --- | --- | --- |
| **Medium** | Someone who knew a password could guess 50 codes instead of 10 in 15 minutes from several addresses, and reset the counter by flooding the server with invented names | Own counter with ten attempts for each account. A flood no longer displaces high counters |
| **Medium** | A stolen copy of a session gained the rights that the owner got by confirming the password | The token is replaced on every confirmation and change of credentials |
| **Medium** | With two accounts in two tabs, renewing the recovery code in one tab replaced the code of the other account | Clients name the account they have unlocked, and the server refuses others |
| **Medium** | Backups could stop without a warning, for example because of an invalid setting | The server also reports overdue backups |
| Low | The database password was visible in the arguments of processes on the host | Passed in the environment. Checked by hand |
| Low | Two simultaneous requests left two valid sets of backup codes | The account is locked during the change |
| Low | A malicious server could show two versions of the same revision and restore the wrong one | Only strictly descending revisions are accepted |
| Low | A stolen session of an administrator could invite another administrator | The master password is needed again |

## Accepted or open

| Severity | Finding | Decision |
| --- | --- | --- |
| Medium | A compromised server can deliver manipulated web code | Inherent to web clients. Documented, reduced later by signed desktop and extension releases |
| Low | Backups are encrypted, not signed: whoever can write to their storage can plant a forged one | Explained in the [instructions](../operations/backup.md). A signature needs a decision about where its key lives |
| Low | The server can hide new records, restore deleted ones, or claim false times. It cannot invent or change content | Detected within a session only. Documented |
| Low | All registrations share a limit of 50 attempts in 15 minutes. Strangers can use it up and block new people for that time | Fixed in 0.4: invitations are limited for each address. Only the first setup still has a common limit |
| Low | Someone who knows a password can block the second factor of that account for 15 minutes | Preferred to unlimited guessing, [ADR 0007](../adr/0007-second-factors-and-sessions.md) |
| Low | No limit for the number of records of an account. A member could fill the disk | Members are invited people. Quotas with 0.8 |
| Low | Behind another reverse proxy all people share the limits per address | Fixed in 0.4: `CYPHRNEX_TRUSTED_PROXIES` |
| Low | Clearing the clipboard is not reliable in browsers | Explained in the settings |
| Info | `opaque-ke` 4 depends on versions with two advisories that do not affect our use | Reasons in `deny.toml`, removed with the next stable release |
| Info | Argon2id has not been measured on phones | Needs devices |

## Checked without findings

Session cookies, origin checks and headers; access of accounts to the records, history and trash of others; what the database contains; secrets in logs, storage and caches of the browser; replayed and guessed codes; passkeys without user verification; damaged, truncated and foreign backups; secrets in the Git history.

Not covered: timing measurements, load, fuzzing beyond the property tests, real devices.
