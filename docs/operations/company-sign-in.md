# Sign in with company accounts

> [!WARNING]
> Tested with a synthetic provider only, not with a real Microsoft Entra ID, Keycloak or Google.

People prove who they are at an OpenID Connect provider of the company. **The master password stays necessary**, because nobody but its owner can open a vault. Why: [ADR 0010](../adr/0010-company-sign-in.md).

## Connect a provider

1. In Cyphrnex, open **Admin**, **Company accounts**, **Add provider**. It shows the redirect address, `https://<your address>/api/auth/company/callback`.
2. Register an application at the provider with this redirect address, see below for Entra ID.
3. Enter issuer, client ID, client secret and the email domains of your company. Saving checks that the provider answers.
4. Sign out, choose **Continue with …** and then enter your master password. This links both accounts.
5. When it works, you can require the company account under **Rules for everyone**. Tell people first: they have to use the web vault, as the browser extension cannot do this yet.

Administrators can always sign in without the provider, with their second factor.

### Microsoft Entra ID

1. In the Entra admin center, create an **app registration** for *accounts in this organizational directory only*, with a redirect address of the platform **Web**.
2. Create a client secret under **Certificates & secrets**. Copy its *value*, not its ID. Note when it expires: after that, nobody can sign in through Entra ID until you enter a new one.
3. Use these settings in Cyphrnex:

   | Field | Value |
   | --- | --- |
   | Issuer address | `https://login.microsoftonline.com/<tenant ID>/v2.0` |
   | Client ID | Application (client) ID |
   | Accept addresses that are not marked as verified | On. Entra ID does not make a statement about that |

   The tenant ID in the issuer matters: it excludes people of other companies. The addresses `common` and `organizations` do not work.
4. To allow only some people, set **Assignment required** on the enterprise application and assign them.

People need an email address in their Entra ID profile. Rules for conditional access apply as usual.

### Own provider with an internal certificate

The server trusts the certificates of its system. For an own certificate authority, mount a file with all trusted certificates and set `SSL_CERT_FILE` to its path in the container.

## When people leave

Disabling somebody at the provider prevents the next sign-in if the company account is required. An open session lasts up to twelve hours. **Disable the account under Admin as well** to end access at once.

## When something does not work

The page only says that it failed. The log of the server names the reason: `docker compose logs cyphrnex`.

| Reason in the log | What to check |
| --- | --- |
| `an identity provider could not be read` | Issuer address, access from the server to the internet, certificate |
| `the code was not accepted` | Client secret wrong or expired |
| `no email address` | The person has none at the provider |
| `the email address is not verified` | The provider says so, or says nothing: see the setting above |
| `the domain is not allowed` | Email domains in the settings |

If someone got a new account at the provider, choose **Unlink company account** for them under **Admin**. The next sign-in links the new one.
