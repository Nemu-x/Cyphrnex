# A network without internet

> [!WARNING]
> Experimental and not reviewed by anyone outside the project.

Cyphrnex needs no connection to the internet, neither for starting nor later. No telemetry, no search for updates, no license server, and web pages load nothing from elsewhere. An automatic test starts the bundle on a server that has no network at all.

## Who the server talks to

| What | When | Address |
| --- | --- | --- |
| Its database | Always | A network inside of Docker without a way out |
| Mail server | Only if set up under **Admin** | Yours |
| Directory (LDAP) | Only if set up under **Admin** | Yours |
| OpenID Connect | Only if set up under **Admin** | The provider. **Microsoft Entra ID is on the internet**, Active Directory is not |
| An authority for certificates | Only with `CYPHRNEX_TLS=acme` | Let's Encrypt or the one you set |
| Cloudflare | Only with `CYPHRNEX_ACME_CHALLENGE=cloudflare` | `api.cloudflare.com` |

To make sure, block every way out for the server except to your mail server and directory.

## Set up

1. On a computer with internet, [create the bundle](production.md#1-bring-the-files-to-the-server). It contains the images of Cyphrnex and PostgreSQL. Bring it over on whatever your rules allow, and check it there with `sha256sum -c SHA256SUMS`. The sums detect damage. Against exchange on the way, compare the sum of `SHA256SUMS` itself over another way, for example by telephone.
2. Docker and Compose have to be on the server already. Install them from the packages of your distribution.
3. In your own name server, let the name of the vault lead to the server. No public name is needed, `vault.corp.example` works as well. **Choose it for good:** passkeys work only under this name.
4. Set the clock of the server through a time server of your own. One-time codes tolerate about half a minute.
5. Continue [from step 2](production.md#2-set-the-address-and-the-certificate), and start without a certificate.

## Certificate of your own authority

1. In the log, look up the fingerprint of the temporary certificate, and compare it when the browser warns: `docker compose logs cyphrnex | grep fingerprint`
2. Create the administrator, then choose **Admin → Server → Create a request for an authority**.
3. Let your authority sign the file, for a server and with the name in it. With Active Directory Certificate Services: `certreq -submit -attrib "CertificateTemplate:WebServer" cyphrnex.csr`. Ask for the format *Base-64* and for the chain.
4. Choose the certificate under **Admin → Server**, without a key.
5. All devices have to know the authority. Computers in a domain usually do. Firefox uses the authorities of Windows by default. Phones need it installed, otherwise the app cannot be installed there.

If the server itself has to trust the authority, for the mail server or directory, put its certificate into `certs/ca.crt` and restart.

## Clients

- **Web vault:** nothing to do. It also opens without the server after the first visit.
- **Extension:** it is not in any store yet. Computers get it [from a folder](browser-extension.md). Later, companies can distribute it through the policies of the browsers from an address of their own.
- **Second factors:** authenticator apps and passkeys work without internet.

## Updates

Nobody tells the server about new versions, so follow the project on another computer. Then [update](production.md#update) with a new bundle, which contains PostgreSQL again.

## Not tested

A real certificate authority of Windows, a real name server, and phones in such a network. What the automatic tests cover: [closed networks and certificates](../TESTING.md).
