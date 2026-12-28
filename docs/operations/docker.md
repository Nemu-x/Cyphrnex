# Run with Docker

> [!WARNING]
> Experimental and not reviewed externally. Do not store real secrets.

Two containers: `cyphrnex` (API server, web vault and Nginx) and `postgres`. You need Docker with Compose 2.24 or later. The files are in `deploy/docker`, and in the `docker` archive of each release. For a server with real use, follow [from a trial to a server](production.md). Run all commands from that directory.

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

1. If you have a certificate, put the chain into `certs/tls.crt` and the key into `certs/tls.key`. The container runs as user 101, which must be able to read both. You can also leave this out and [add it later in the browser](#certificates-in-the-administration).
2. Add the public address to `.env`: `CYPHRNEX_ORIGIN=https://vault.example.com`
3. Start with both files. To keep commands short and never forget the second one, add `COMPOSE_FILE=compose.yaml:compose.server.yaml` to `.env` instead:

   ```sh
   docker compose -f compose.yaml -f compose.server.yaml up --detach --wait
   ```

This mode makes no request to the internet. **Admin** shows until when the certificate is valid, and warns two weeks before. With [email](#email), administrators also get a message two weeks before, two days before, and when it expired.

### Certificates in the administration

Under **Admin → Server**, choose the file with the certificate and those of the authority, and the file with the key. **Check** shows what is inside and changes nothing. **Use this certificate** puts it to use without disconnecting anybody. If something is wrong, the previous one stays.

- Both files are text in the PEM format, and the key has no passphrase. From a `.pfx` or `.p12` file: `openssl pkcs12 -in file.pfx -nodes -out all.pem`. Choose `all.pem` twice, then delete it.
- **Better, nobody has to carry a key around:** *Create a request for an authority* saves a file for the authority of your company or a commercial one. Its key stays on the server. Add the certificate you receive, without a key.
- An authority that the server does not know is only a notice. All devices have to know it. To make the server know it as well, put its certificate into `certs/ca.crt` and restart.

**Without any certificate**, the server starts with a temporary one, and browsers warn about it. Compare the fingerprint in the details of the warning with the one in the log before you enter the setup code. Anybody in between could read it otherwise:

```sh
docker compose logs cyphrnex | grep fingerprint
```

What was added in the browser counts more than the files in `certs`, also after a restart. If you prefer files, replace them and restart the container. To return to them, or if a certificate locked everybody out:

```sh
docker compose exec cyphrnex certificates reset
```

### Automatic certificates

Instead of an own certificate, let Cyphrnex get certificates from Let's Encrypt and renew them. Read the [terms](https://letsencrypt.org/repository/) first, then add to `.env`:

```sh
CYPHRNEX_ORIGIN=https://vault.example.com
CYPHRNEX_TLS=acme
CYPHRNEX_ACME_TERMS=agreed
# For the first try. Browsers reject these certificates, but failures do not block you for days.
CYPHRNEX_ACME_AUTHORITY=letsencrypt-staging
```

The name must lead to this server, and port 80 must be reachable from the internet. Once **Admin** shows a certificate, remove the last line and start again: the certificate is replaced by a real one.

If the server is not reachable from the internet and the domain is at Cloudflare, use a record in the DNS instead:

```sh
CYPHRNEX_ACME_CHALLENGE=cloudflare
CYPHRNEX_CLOUDFLARE_TOKEN=...
```

Create a token for only this zone, with the permissions *Zone: Read* and *DNS: Edit*. Never use the global API key.

The certificate is checked before it is used, and the previous one returns if anything is wrong. After a failure it is tried again every hour. `docker compose logs cyphrnex` shows the reason. To renew at once:

```sh
docker compose -f compose.yaml -f compose.server.yaml exec cyphrnex certificates renew --force
```

### Behind your own reverse proxy

Keep `CYPHRNEX_TLS=off` and use `compose.yaml` only. The proxy must pass on the `Host` header and append to `X-Forwarded-For`. Tell Cyphrnex which proxy to believe, otherwise all people share the limits for one address, and **a stranger can keep everybody from signing in**:

```sh
CYPHRNEX_TRUSTED_PROXIES=172.18.0.1
```

This is the address that Cyphrnex sees, the first value of the lines in `docker compose logs cyphrnex`. For a proxy on the same computer it is usually the gateway of the Docker network. **Name only proxies that you control**: whoever is trusted can claim any address.

## Settings

| Variable in `.env` | Meaning | Default |
| --- | --- | --- |
| `POSTGRES_PASSWORD` | Database password, set by the setup script | required |
| `CYPHRNEX_SETUP_CODE` | Needed once, to create the first administrator. At least 16 characters | none, setup is closed |
| `CYPHRNEX_ORIGIN` | Exact address in the browser. Changes from other addresses are rejected | `http://localhost:8088` |
| `CYPHRNEX_PORT` | Local port. Change `CYPHRNEX_ORIGIN` as well | `8088` |
| `CYPHRNEX_TLS` | `manual`, `acme` or `off`, see above | `off`, with `compose.server.yaml` `manual` |
| `CYPHRNEX_TRUSTED_PROXIES` | Addresses or networks of reverse proxies, separated by commas | none |
| `CYPHRNEX_ACME_TERMS` | `agreed`, after you read the terms of the authority | required for `acme` |
| `CYPHRNEX_ACME_AUTHORITY` | `letsencrypt`, `letsencrypt-staging` or the `https://` address of another one | `letsencrypt` |
| `CYPHRNEX_ACME_EMAIL` | Contact for the authority, which may write to it | none |
| `CYPHRNEX_ACME_CHALLENGE` | `http` or `cloudflare` | `http` |
| `CYPHRNEX_CLOUDFLARE_TOKEN` | Only for `cloudflare` | none |
| `CYPHRNEX_LOG` | Log filter, for example `debug` | `info` |
| `CYPHRNEX_METRICS_TOKEN` | Lets a [monitoring system](#monitoring) read figures. At least 32 characters | none, monitoring is closed |
| `CYPHRNEX_BACKUP_…` | See [backups](backup.md) | backups are off |

## Company accounts

See [sign in with company accounts](company-sign-in.md) for Microsoft Entra ID and other providers.

## Email

Optional, under **Admin → Email**. With a mail server, Cyphrnex sends invitations and tells people when their password, recovery code or second factors change. It connects with encryption only and saves the settings after a test message to you was accepted. A mail server with an internal certificate authority needs `certs/ca.crt`, see [company accounts](company-sign-in.md). For Microsoft 365, follow [these steps](microsoft-365-mail.md): passwords do not work there much longer.

Links to organizations are never sent by the server, because they contain a secret that it must not know.

## Monitoring

`/api/health/live` says whether the server runs, `/api/health/ready` whether it reaches the database. Both work without a session.

For figures in the format of Prometheus, set `CYPHRNEX_METRICS_TOKEN` in `.env`, for example to the output of `openssl rand -hex 32`, and start again:

```yaml
scrape_configs:
  - job_name: cyphrnex
    scheme: https
    metrics_path: /api/metrics
    authorization:
      credentials_file: /etc/prometheus/cyphrnex-token
    static_configs:
      - targets: [vault.example.com]
```

| Figure | Worth an alarm |
| --- | --- |
| `cyphrnex_backup_failed`, `cyphrnex_certificate_failed`, `cyphrnex_mail_failed` | when `1` |
| `cyphrnex_backup_latest_timestamp_seconds` | when older than expected |
| `cyphrnex_certificate_expires_timestamp_seconds` | when less than two weeks away |
| `cyphrnex_database_bytes`, `cyphrnex_accounts`, `cyphrnex_accounts_disabled`, `cyphrnex_sessions`, `cyphrnex_info` | |

Figures about backups, certificates and email exist only if you use these functions. They name nobody and contain nothing from a vault. Nothing is ever sent anywhere: monitoring has to ask.

## When no administrator can sign in

Make an existing account an active administrator. This needs access to the server:

```sh
docker compose exec cyphrnex cyphrnex-server grant-admin you@example.com
```

It changes rights only. A forgotten master password still needs the recovery code.

## Before somebody forgets the master password or leaves

**Personal vaults** open only with the master password, a passkey that was added for it, or the recovery code. Without them they are lost, and no administrator can help. Everybody should write the code down.

**Records of a company** should not depend on one person. Prepare this before people start:

1. As administrator of the server, choose under **Admin → Rules** whether the installation is for people or for a company. A company starts new organizations with workspaces and without personal vaults.
2. For existing organizations, use **Organizations → General**: every member gets a workspace that belongs to the organization. The page says how many people have records in a personal vault. Nothing is moved: they decide about each record.
3. Under **Organizations → Recovery**, an owner names the trustees. Name **at least two more than the number of approvals**, so that also the workspaces of the trustees themselves are covered. Every trustee needs a second factor.
4. Check on the same page that no collection is listed as not covered. Keys are sealed when somebody who can open the collection is next online.

If somebody leaves or cannot sign in any more, a trustee asks for the workspace with a reason, the others approve, and the trustee opens it for some hours and names a successor.

Trustees can never open a personal vault. Rules, limits and what a dishonest trustee could do: [ADR 0021](../adr/0021-ownership-and-corporate-recovery.md).

## When somebody leaves

**Organizations → People → Remove** first shows what depends on the person: workspace, collections that only they manage, sessions, and whether they are needed as a trustee. Pausing is the safe first step and can be undone. Removing keeps the workspace, closed, until trustees hand it over.

Afterwards, **Exposure** shows how many secrets the person may still know. New keys do not help there: change these passwords at the services.

## Deleting an account

Disable it first under **Admin**, then delete it. The personal vault is erased, shared records stay. If the person is the last owner of an organization, somebody else has to become owner first. Backups contain the account until they are deleted, see [ADR 0020](../adr/0020-account-deletion.md).

## When someone lost their second factor

Another administrator can reset it under **Admin**. If nobody can sign in:

```sh
docker compose exec cyphrnex cyphrnex-server reset-second-factor you@example.com
```

The master password stays necessary. Administrators have to set up a new factor at the next sign-in.

## Back up and restore

See [backups](backup.md). They are off until you add a public key to `.env`. They contain the files of records, so every backup grows with them. **Set them up before you depend on the vault.**

## Update

Back up first. Then replace the files with those of the new release, keep `.env`, and run `docker compose up --detach --wait`. The database is migrated at the start. Going back requires the backup.
