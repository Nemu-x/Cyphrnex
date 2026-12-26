# Internal security review, milestone 0.4

2026-12-26. Scope: company sign-in with OpenID Connect and directories, email, certificates and trusted proxies, the scripts of the container, and their pages in the web vault. A second reviewer who had not written the code did it. That was another automated review. **It does not replace an independent audit.**

The reviewer found no way to open a vault, sign in or take over an account without the master password.

## Fixed

The reviewer reproduced each finding with a test that passed while the defect existed, except where noted. The same tests now demand the correct behaviour: `crates/e2e/tests/e2e/audit_04.rs`, and `tests/browser/certificates.test.mjs` for the certificates.

| Severity | Finding | Fix |
| --- | --- | --- |
| **Medium** | The limit for wrong passwords of a directory counted what was typed. One person has several names, and directories accept many spellings of each, so anonymous visitors could try more than five times and lock people out of the directory | The person found counts as well, before the directory is asked about the password |
| **Medium** | Thirty company sign-ins from one address in 15 minutes, successful ones included. An office could block itself, and one person could do it on purpose | Successful ones are given back, the limit is 300, directories have their own. Descriptions of providers are used again for a minute, so that visits are cheap |
| **Medium** | If the mail server rejected its login, for example after a change of its password, notices were dropped instead of waiting | Every notice is tried for a day |
| **Medium** | One full mailbox held up the notices of everybody else | Every notice waits for itself. Twenty per person and hour at most |
| **Medium** | New backup codes were neither logged nor reported, although they are a lasting way in | Both. The use of a backup code as well |
| Low | An identity proven at a provider still counted after an administrator had replaced this provider | Proofs belong to the issuer and client ID |
| Low | Withdrawing the right to create accounts did not stop registrations under way | Checked again when the account is created |
| Low | With two providers, a dishonest one could obtain an identity of the other one. The master password was still necessary | Every provider has its own redirect address. If a provider names itself in the answer, that is checked too |
| Low | A provider could name an unencrypted address for its signing keys, or make the server send requests there | Every address is checked before a request, and answers have a limit |
| Low | One attempt every 59 minutes kept the notice about a wrong second factor from ever being sent again | Counts from the last message that was really sent |
| Low | A correct master password without the required company account left no trace | Event and notice, once an hour |
| Low | Saving a provider that does not answer made sign-ins wait | The provider is asked before anything is locked |
| Low | If a new certificate could not be put in place, the script tested the old one and reported success | Checked |
| Info | A company account could hide an open invitation and its role | The invitation comes first |
| Info | A valid new certificate was thrown away if the database was away at that moment | Only Nginx decides |
| Info | The directory sign-in could reveal by its answer or duration who exists. Found by reading, not reproduced | Every refusal gives the same answer. For unknown people, one more request is sent as well. The duration was not measured |

Two findings of earlier reviews were fixed as well: changes of access are carried out only as far as the [preview showed them](audit-0.3.md), and strangers can no longer use up the attempts for registering of [invited people](audit-0.2.md).

## Accepted

| Severity | Finding | Decision |
| --- | --- | --- |
| Low | Anonymous visitors can use up the five attempts of a person whose name they know. This person can then not sign in with the directory for 15 minutes | Better than being locked out of the whole directory. Administrators can sign in without it |
| Low | Behind a proxy that is not named in `CYPHRNEX_TRUSTED_PROXIES`, everybody shares the limits of one address | Documented in the [instructions](../operations/docker.md) |
| Low | HTTPS addresses named by a configured provider may lead into the internal network. The answer is not shown to anybody | Administrators choose the providers |

## Checked without findings

State, nonce, PKCE, cookies and algorithms of OpenID Connect; ways around the required company account; disabled accounts; filters, empty passwords, ambiguous names and encryption of LDAP; secrets in answers and logs; rights for all new functions; header injection in email; limits for memory; private files and headers of Nginx.

Not covered: real Entra ID, Active Directory, Let's Encrypt, Cloudflare or Microsoft 365; load; measured durations; dependencies in depth.
