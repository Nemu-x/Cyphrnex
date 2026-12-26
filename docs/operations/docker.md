# Run with Docker

> [!WARNING]
> Experimental and not reviewed externally. Do not store real secrets.

Two containers: `cyphrnex` (API server, web vault and Nginx) and `postgres`. You need Docker with Compose 2.24 or later. The files are in `deploy/docker`, and in the `docker` archive of each release. Run all commands from that directory.

## Try it on this computer

1. Create `.env` with random secrets. The script prints the **setup code**.

   ```sh
   sh setup.sh                                      # Linux, macOS
   powershell -ExecutionPolicy Bypass -File setup.ps1   # Windows
   ```

2. Start. From the repository, `--build` builds the image first, which takes a few minutes. Leave it out when you use a release archive.

   ```sh
   docker compose up --detach --wait --build
   ```

3. Open <http://localhost:8088>, and create the administrator with the setup code. Administrators need a second factor, so the first sign-in asks for an authenticator app or a passkey. Then invite everyone else under **Admin**. Everybody needs an own invitation, there is no open registration.

The vault is reachable from this computer only. Use Chrome, Edge or Firefox: Safari rejects secure cookies without HTTPS, even on localhost.

Stop with `docker compose down`. Adding `--volumes` also **deletes all data**.

## Run on a server

1. Put the certificate chain into `certs/tls.crt` and the key into `certs/tls.key`. The container runs as user 101, which must be able to read both.
2. Add the public address to `.env`: `CYPHRNEX_ORIGIN=https://vault.example.com`
3. Start with both files:

   ```sh
   docker compose -f compose.yaml -f compose.server.yaml up --detach --wait
   ```

After renewing the certificate, run `docker compose restart cyphrnex`. Automatic certificates are planned.

Behind your own reverse proxy, keep `CYPHRNEX_TLS=off` and use `compose.yaml` only. Limits per address then see the address of the proxy, so all people share them.

## Settings

| Variable in `.env` | Meaning | Default |
| --- | --- | --- |
| `POSTGRES_PASSWORD` | Database password, set by the setup script | required |
| `CYPHRNEX_SETUP_CODE` | Needed once, to create the first administrator. At least 16 characters | none, setup is closed |
| `CYPHRNEX_ORIGIN` | Exact address in the browser. Changes from other addresses are rejected | `http://localhost:8088` |
| `CYPHRNEX_PORT` | Local port. Change `CYPHRNEX_ORIGIN` as well | `8088` |
| `CYPHRNEX_LOG` | Log filter, for example `debug` | `info` |
| `CYPHRNEX_BACKUP_…` | See [backups](backup.md) | backups are off |

## Company accounts

See [sign in with company accounts](company-sign-in.md) for Microsoft Entra ID and other providers.

## When no administrator can sign in

Make an existing account an active administrator. This needs access to the server:

```sh
docker compose exec cyphrnex cyphrnex-server grant-admin you@example.com
```

It changes rights only. A forgotten master password still needs the recovery code.

## When someone lost their second factor

Another administrator can reset it under **Admin**. If nobody can sign in:

```sh
docker compose exec cyphrnex cyphrnex-server reset-second-factor you@example.com
```

The master password stays necessary. Administrators have to set up a new factor at the next sign-in.

## Back up and restore

See [backups](backup.md). They are off until you add a public key to `.env`. **Set them up before you depend on the vault.**

## Update

Back up first. Then replace the files with those of the new release, keep `.env`, and run `docker compose up --detach --wait`. The database is migrated at the start. Going back requires the backup.
