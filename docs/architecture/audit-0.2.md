# Internal security review, milestone 0.2

2026-12-26. Done by the same people who wrote the code. **It does not replace an independent audit.** Scope: server, client core, web vault, extension and deployment as of milestone 0.1, then the changes of 0.2.

## Fixed

| Severity | Finding | Fix and proof |
| --- | --- | --- |
| **High** | Someone with an old recovery code could start a recovery, wait until the owner had changed password and code because of the suspected leak, and still finish. The result was a complete takeover | Attempts carry the version of the credentials and fail if it has changed, checked in the same transaction. `attempts.rs` failed before the fix and passes now |
| **Medium** | A sign-in started with an old password could be finished after the password was changed, which created a session for the attacker | Same fix, `attempts.rs` |
| Low | Only the length of master passwords was checked, so `password1234` was accepted | Estimate of the strength on the device |
| Low | Sessions could not be seen or ended by their owner | List and sign-out in the settings |

## Accepted or open

| Severity | Finding | Decision |
| --- | --- | --- |
| Medium | A compromised server can deliver manipulated web code | Inherent to web clients. Documented, reduced later by signed desktop and extension releases |
| Low | The server can hide new records, restore deleted ones, or claim false times. It cannot invent or change content | Detected within a session only. Documented |
| Low | All registrations share a limit of 50 attempts in 15 minutes. Strangers can use it up and block new people for that time | Existing accounts are not affected. Review with 0.4 |
| Low | Someone who knows a password can block the second factor of that account for 15 minutes | Preferred to unlimited guessing, [ADR 0007](../adr/0007-second-factors-and-sessions.md) |
| Low | No limit for the number of records of an account. A member could fill the disk | Members are invited people. Quotas with 0.8 |
| Low | Behind another reverse proxy all people share the limits per address | Documented. A setting for trusted proxies follows in 0.4 |
| Low | Clearing the clipboard is not reliable in browsers | Explained in the settings |
| Info | `opaque-ke` 4 depends on versions with two advisories that do not affect our use | Reasons in `deny.toml`, removed with the next stable release |
| Info | Argon2id has not been measured on phones | Needs devices |

## Checked without findings

Session cookies, origin checks and headers; access of accounts to the records, history and trash of others; what the database contains; secrets in logs, storage and caches of the browser; replayed and guessed codes; passkeys without user verification; damaged, truncated and foreign backups; secrets in the Git history.

Not covered: timing measurements, load, fuzzing beyond the property tests, real devices.
