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

3. Open <http://localhost:8088>, and create the administrator with the setup code. Then invite everyone else under **Admin**. Everybody needs an own invitation, there is no open registration.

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

## When no administrator can sign in

Make an existing account an active administrator. This needs access to the server:

```sh
docker compose exec cyphrnex cyphrnex-server grant-admin you@example.com
```

It changes rights only. A forgotten master password still needs the recovery code.

## Back up

A backup needs **both** files. Without `server.secret`, no master password and no recovery code works any more. Whoever has both can try to guess master passwords, so encrypt the backup and protect it.

```sh
mkdir backup
docker compose exec postgres pg_dump --username=cyphrnex --format=custom --file=/tmp/cyphrnex.dump cyphrnex
docker compose cp postgres:/tmp/cyphrnex.dump backup/
docker compose cp cyphrnex:/data/server.secret backup/
```

## Restore

Into a new, empty installation with its own `.env`, before its first full start:

```sh
docker compose up --detach --wait postgres
docker compose cp backup/cyphrnex.dump postgres:/tmp/
docker compose exec postgres pg_restore --username=cyphrnex --dbname=cyphrnex --exit-on-error /tmp/cyphrnex.dump
cat backup/server.secret | docker compose run --rm -T --no-deps --entrypoint sh cyphrnex -c 'umask 077; cat > /data/server.secret'
docker compose up --detach --wait
```

Sign in and open a record to confirm the result. The server refuses to start when the secret does not belong to the database.

## Update

Back up first. Then replace the files with those of the new release, keep `.env`, and run `docker compose up --detach --wait`. The database is migrated at the start. Going back requires the backup.
