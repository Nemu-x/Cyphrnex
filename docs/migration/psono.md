# Psono migration

Based on psono-client `631d36e` and psono-server `72cb250` (November and December 2026). Older deployments may differ. Psono stays untouched and in operation until the result has been verified.

On 2026-12-27, an own test installation of the Community Edition (server 7.6.0, client 4.9.9, the revision above) wrote [an export](../../crates/migration/tests/fixtures/psono-real-4.9.9.json) with synthetic records of eight kinds. All arrive completely. The calculation of rights below gave the same result as the real server in 25,000 random cases, except 156 where several groups contradict each other: there it never gives more. 600 of them are part of the automatic tests. The query for the rights was then run on an installation with random people, groups, nested shares and records: for all 480 pairs of a person and a record, the result is what the server itself allows.

Only the Community Edition was reviewed and tried. The Enterprise server is not public, so its rights calculation and its LDAP- or SSO-managed groups must be verified against a test installation with synthetic data before any migration.

## What a Psono export contains

| Data | In the JSON export? |
| --- | --- |
| Records, folders, custom fields, tags | Yes |
| TOTP secret, period, digits, algorithm | Yes |
| **TOTP issuer and account** | **No.** Psono does not store them; only the title survives |
| Shared records | Optional, chosen by the user |
| **Share ids, rights, users, groups** | **No.** The exporter deletes them deliberately. They come from [the database](#reading-the-rights) |
| Files and attachments | Only in the ZIP variant, otherwise as references |
| Records in the trash | Optional |
| Id of each record (`secret_id`) | Yes |

With a password entered for the export, Psono encrypts the file. Cyphrnex recognizes it and asks for one without.

Consequences:

1. **An export alone cannot reproduce sharing.** Records go where the person who imports them decides, by default to their own vault.
2. **Exports are per user.** A shared record appears in the export of everyone who can see it, so combining exports creates duplicates.
3. **The `secret_id` connects both.** The database of Psono knows in which share each record is and who has rights on it, in plain text and without any key. The titles of shares are encrypted there, but the export has the names of the folders.
4. Older exports store TOTP numbers as strings. The parser accepts both forms.

## How Psono computes access

Implemented in `crates/migration/src/psono/rights.rs`:

1. If a user has any active direct right on a share, personally or through a group, the union of those rights applies and **inheritance is ignored**. A direct right can therefore reduce access.
2. Otherwise, for each place the share appears, the **nearest** ancestor with a personal right and the nearest with a group right are combined.
3. Rights that are expired or not accepted, and pending group memberships, count as absent.
4. If several groups differ at the same distance, Psono's query picks one arbitrarily. We take the intersection and flag the case for a decision.

Simply adding up all rights along the tree would silently widen access.

## Record types

| Psono | Cyphrnex |
| --- | --- |
| `website_password` | Website login |
| `application_password` | Application login |
| `totp` | Authenticator |
| `note` | Secure note |
| `ssh_own_key` | SSH key |
| `ssh_connection`, `rdp_connection`, `vnc_connection` | Server credential |
| `credit_card` | Payment card |
| `identity` | Identity |
| `environment_variables`, `mail_gpg_own_key`, `bookmark` | Custom |
| `passkey`, `elster_certificate`, `file` | Not supported yet; reported as blocking |

Unknown types block the record, and unknown fields produce a warning. Autofill flags (`auto_submit`, `allow_http`) are deliberately not carried over. Invalid TOTP parameters block the record instead of being replaced by defaults, because wrong codes would look like a successful migration.

TOTP secrets shorter than 128 bits are accepted with a warning. Many services issue them, and rejecting them would lose working enrolments.

## Wizard steps

| Step | State |
| --- | --- |
| Format detection, local parsing, validation | Implemented (JSON), in the web vault |
| Conversion preview, unsupported records, duplicate TOTP | Implemented |
| Effective rights of each folder, from [a file](#reading-the-rights) | Implemented |
| Duplicate records other than TOTP | Implemented: identical records are skipped, similar ones are shown |
| Choosing a collection for each folder | Implemented |
| Assigning people of Psono to accounts | Implemented. The same address is suggested, never decided silently |
| Comparing the access before and after | Implemented. Whoever would gain access is named and has to be accepted |
| Creating a collection with the same access | Implemented, for each folder |
| Creating the groups of Psono | Not implemented. They are listed with their members |
| Confirmation, encrypted import, verification, rollback | Implemented |
| Attachments | Not started |

## Reading the rights

[`scripts/psono-access.sql`](../../scripts/psono-access.sql) reads who has access to what. It opens a transaction that cannot write, and returns one line of JSON: names of people and groups, rights, and random identifiers. There are no passwords, keys or titles in it, not even encrypted ones. The file still shows who works on what, so treat it as confidential.

On the server of Psono, with the names of your container, user and database:

```sh
docker cp psono-access.sql <postgres container>:/tmp/psono-access.sql
docker exec <postgres container> psql --username <user> --dbname <database> --no-psqlrc --quiet --tuples-only --no-align --set ON_ERROR_STOP=1 --file /tmp/psono-access.sql --output /tmp/psono-access.json
docker cp <postgres container>:/tmp/psono-access.json psono-access.json
docker exec <postgres container> rm /tmp/psono-access.sql /tmp/psono-access.json
```

These commands work the same in every shell. Do not redirect the output with `>` in PowerShell: older versions change the encoding.

After choosing the export in Cyphrnex, **Compare with the rights in Psono** takes this file. It is read on the device and never sent. Then, for each folder:

- **Access in Psono** names everyone with rights on *all* of its records. If the records differ, the page says so. Disabled accounts, rights that expired or were not accepted, and records that the file does not know count as no access.
- **Would have more access than before** compares with the chosen collection. The import waits until somebody accepts these names.
- **Create a collection with this access** creates one with the name of the folder, for the people who have an account and are members of the organization. Its creator can always read it.

Differences that stay:

- Psono allows sharing without changing. Here, whoever shares can also change, so such people only read, or change without sharing.
- Rights with an expiry date are not carried over, because the rights here have none. The page names the people who have such rights. Give them access by hand, and remember to withdraw it.
- Rights of groups become rights of the people in them. Later changes of a group in Psono have no effect here.
- Links that Psono created for people without an account, and emergency codes, are not carried over and not reported.

## Moving a team

Try it with synthetic data first, then with one unimportant folder. Psono stays in operation and unchanged all the time.

1. Note the versions of the Psono server and client. If they are not those above, or if it is the Enterprise Edition, compare the access of two or three people and folders by hand in step 6. The Enterprise Edition was never tried.
2. Make a backup of Cyphrnex, see [backup](../operations/backup.md). In Psono, nothing is changed.
3. Create the organization and invite everyone. Whoever has no account yet cannot receive anything.
4. One person who can read all shares exports them in Psono, as JSON without a password, on a device you trust. An administrator creates the file with the rights right afterwards.
5. Import the export, add the file with the rights, and check who is who. Create a collection for each shared folder, and leave out personal ones.
6. Compare the page **Organizations → Collections** with Psono. Sign in as somebody with few rights and look at what is there.
7. Everyone exports and imports their personal records themselves, without shared ones.
8. Delete all exports, also from the recycle bin, from synchronized folders and from backups of that device.
9. Keep Psono, without new entries, until everyone worked with Cyphrnex for some weeks. Then change the most important passwords, because they were in a file without encryption.

**Undo** after an import moves its records to the trash. The way back is always Psono, which still has everything.

## Acceptance criteria

- Every source record is either imported or listed with a reason. The counts match.
- Each migrated TOTP produces the same code as Psono at the same moment.
- For every user and record, access afterwards is no wider than before. Unknown users and groups receive nothing.
- Repeating an import creates no duplicates.
- Psono is never modified, so returning to it is always possible until it is retired.

## Known limitation

The JSON parser holds plaintext in ordinary memory while it works, and that memory is not erased explicitly. Exports are plaintext files: create them on a trusted device and delete them afterwards.

## Needed from the project owner

No secrets and no real exports. Only: the Psono server and client versions, whether files are stored, and whether links for people without an account are used. For the Enterprise Edition, somebody with a licence has to try the query on a test installation.
