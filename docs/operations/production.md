# From a trial to a server

> [!WARNING]
> Experimental and not reviewed by anyone outside the project. If you store real secrets anyway, **keep your current password manager running and up to date** until you trust this one, and start with a few records that you can change easily.

For a network without internet, read [this](closed-network.md) as well.

A path from nothing to a server with a name of its own, in the order that avoids surprises. Every step says how to check it. Details stand in [Run with Docker](docker.md), in a bundle `README.md`.

## What you need

- A Linux server (AMD64) with Docker and Compose 2.24 or later, and a disk with space for backups. The first start of a small team needs less than 1 GB of memory.
- A name such as `vault.example.com` that leads to the server, also from inside of the company network. **Choose it for good:** passkeys work only under this name. Do not run other applications under the same name on another port, or under subdomains of it, because they could ask for the same passkeys.
- A certificate for it, or port 80 open to the internet for Let's Encrypt.
- The correct time on the server. One-time codes and certificates depend on it.

## 1. Bring the files to the server

There is no public release yet. On the computer with the repository:

```sh
node scripts/bundle.mjs ../cyphrnex-bundle
```

The folder contains the images of Cyphrnex and PostgreSQL and all files. Copy it, then on the server:

```sh
cd cyphrnex-bundle
sha256sum -c SHA256SUMS
docker load --input image.tar.gz
sh setup.sh
```

The script creates `.env` and prints the setup code. Only you should be able to read `.env`.

## 2. Set the address and the certificate

Add to `.env`:

```sh
# Both files belong together on a server, so no command can forget the second one.
COMPOSE_FILE=compose.yaml:compose.server.yaml
CYPHRNEX_ORIGIN=https://vault.example.com
```

Then choose one of three ways. Put your own certificate into `certs`:

```sh
mkdir -p certs                          # tls.crt with the whole chain, tls.key
sudo chown 101 certs/tls.key && sudo chmod 400 certs/tls.key
```

or add it [in the browser](docker.md#certificates-in-the-administration) after the first start, also with a request for the authority of your company. Or use [automatic certificates](docker.md#automatic-certificates), first with the authority for tests.

## 3. Switch on backups before the first record

1. Create the key pair on **another** computer, see [backups](backup.md#set-up), and keep the private key offline, twice.
2. Create a directory on another disk and add both to `.env`:

   ```sh
   sudo install -d -o 101 -g 101 -m 700 /srv/cyphrnex-backups
   ```

   ```sh
   CYPHRNEX_BACKUP_RECIPIENT=age1…
   CYPHRNEX_BACKUP_DIRECTORY=/srv/cyphrnex-backups
   ```

3. Copy this directory to another place every day, with whatever you already use for backups.

## 4. Start

```sh
docker compose up --detach --wait
docker compose ps
curl https://vault.example.com/api/health/ready
```

Only the ports 80 and 443 have to be reachable. Docker opens them past `ufw` and similar firewalls: to limit access to the company network or a VPN, use the firewall in front of the server. **For a first test, let nobody reach it from the internet.**

## 5. Set it up

1. Open the address and create the administrator with the setup code. **Write down the recovery code**: nobody can help without it, also no administrator.
2. Set up the second factor, better two of them, and save the backup codes.
3. Remove `CYPHRNEX_SETUP_CODE` from `.env`.
4. Create a second administrator, so that one lost account does not lock everybody out.
5. For a company, choose the profile under **Admin → Rules** and [prepare the recovery](docker.md#before-somebody-forgets-the-master-password-or-leaves) before people save records.
6. Under **Admin**, check the certificate, the last backup and the rules, then add [email](docker.md#email), also [through Microsoft 365](microsoft-365-mail.md), and [Microsoft 365](company-sign-in.md#microsoft-365-entra-id) if you use them. The redirect address of your trial does not work here: add the new one to the app registration.

## 6. Prove that a backup can be restored

Do this **before** real records, on another computer: [restore](backup.md#restore) the last backup, sign in and open a record. A backup that nobody has restored is only a hope.

## 7. Move in slowly

1. A few records of your own for some days, with the extension and a phone.
2. One team with a few shared records. Withdraw access once and look at the security report.
3. An [import](../migration/README.md) of an export from your old program. Compare the result, then **delete the exported file**: it is not encrypted.
4. Everybody else. Do not switch off the old system before some weeks have passed.

## Update

1. `docker compose exec cyphrnex backup create`, and copy the new file away.
2. Unpack the new bundle **into a folder of its own**, check it and load its image as in step 1, without `setup.sh`.
3. In the new folder, copy the settings **with their owners**, then start:

   ```sh
   sudo cp -a ../old-folder/.env ../old-folder/certs .
   docker compose up --detach --wait
   ```

   The key of the certificate must still belong to user 101. The data stays: it is in volumes that belong to the name `cyphrnex`, not to the folder.

Keep the old folder until you are satisfied. **Going back** means restoring the backup from before, because the database has changed. Everything saved since then is lost:

1. Make sure that the backup from step 1 lies outside of Docker, and that you have the private key.
2. In the old folder, run `docker compose down`, without `--volumes`, which would also delete backups that are in a volume.
3. Remove only the data: `docker volume rm cyphrnex_data cyphrnex_postgres`
4. [Restore](backup.md#restore) in the old folder.

## If something is wrong

| You see | Look at |
| --- | --- |
| The container does not become healthy | `docker compose logs cyphrnex`. It names the setting or the file that is wrong |
| Nobody can sign in, although the page opens | `CYPHRNEX_ORIGIN` must be exactly the address in the browser |
| Codes of the authenticator app are refused | The time on the server and the phone |
| A person cannot sign in with Microsoft | [Company accounts](company-sign-in.md). Administrators can always sign in without it |
| No administrator can sign in | [These commands](docker.md#when-no-administrator-can-sign-in) on the server |
