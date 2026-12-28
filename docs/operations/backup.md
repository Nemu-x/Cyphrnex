# Backups

A backup contains the database **and** the server secret, encrypted to a key that only you have. Without the server secret no master password works, so a copy of the database alone is not enough.

Run all commands from the directory with `compose.yaml`. On Windows, use Git Bash: PowerShell changes files that are passed with `<`.

## Set up

1. Create a key pair **on another computer** that has Docker:

   ```sh
   docker run --rm --entrypoint age-keygen <image of your installation>
   ```

   Keep the whole output offline, for example printed in a safe. **Without the line `AGE-SECRET-KEY-…` nobody can restore anything.** Do not store it only in Cyphrnex.

2. Add the public key to `.env` on the server:

   ```sh
   CYPHRNEX_BACKUP_RECIPIENT=age1…
   ```

3. Apply it with `docker compose up --detach --wait`. The first backup follows at once.

| Variable in `.env` | Meaning | Default |
| --- | --- | --- |
| `CYPHRNEX_BACKUP_RECIPIENT` | Public key. Backups are off without it | none |
| `CYPHRNEX_BACKUP_HOURS` | Hours between backups | `24` |
| `CYPHRNEX_BACKUP_KEEP` | Number of backups to keep | `14` |
| `CYPHRNEX_BACKUP_DIRECTORY` | Directory on the host, which user 101 must be able to write. Use another disk | the volume `backups` |

> [!WARNING]
> By default, backups are in a Docker volume on the same disk, and `docker compose down --volumes` deletes them with everything else. Copy them to another place regularly.

Administrators see the time of the last backup, and a warning if one failed or is overdue, in the web vault under **Admin**.

## Commands

```sh
docker compose exec cyphrnex backup create                                # now
docker compose exec cyphrnex backup list
docker compose cp cyphrnex:/backups ./copies                              # copy them elsewhere
docker compose exec -T cyphrnex backup verify cyphrnex-….age < key.txt    # needs the private key
```

`verify` decrypts and reads the whole backup without changing anything. It sends the private key to the server, so use it on a separate test installation if you can. Each backup has a `.sha256` file that finds damaged copies without the key: `sha256sum -c cyphrnex-….age.sha256`.

> [!IMPORTANT]
> A backup is encrypted, but not signed. Whoever can write to the place where you keep backups and knows the public key can put a forged one there, and `verify` and the checksum next to it would accept it. Restoring runs the contents as the owner of the database. Restore only files from a place that others cannot change, or compare them with a checksum you noted elsewhere.

## Restore

Into a **new, empty** installation with its own `.env`. Existing data is never overwritten: the command stops if there is any. Use the same or a newer version of Cyphrnex.

```sh
docker compose up --detach --wait postgres
docker compose run --rm -T --no-deps --entrypoint sh cyphrnex -c 'cat > /backups/cyphrnex-….age' < cyphrnex-….age
docker compose run --rm -T --no-deps --entrypoint backup cyphrnex restore cyphrnex-….age < key.txt
docker compose up --detach --wait
```

Then sign in and open a record. Practise this once before you rely on it, and again after larger updates.

Keep `CYPHRNEX_ORIGIN` the same. Passkeys work only under the domain name they were created for. Under another one, people need a backup code, or `cyphrnex-server reset-second-factor <email>`.

A backup also brings back what was changed later: removed second factors, old passwords and disabled accounts. Check these after restoring an old one. All sessions end, so everybody signs in again.

The repository tests all of this automatically with two installations, see [tests/browser/backup.test.mjs](../../tests/browser/backup.test.mjs).
