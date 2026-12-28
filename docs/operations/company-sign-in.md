# Sign in with company accounts

> [!WARNING]
> Tested with a synthetic OpenID Connect provider and with OpenLDAP, not with a real Microsoft Entra ID, Active Directory, Keycloak or Google. This includes groups.

People prove who they are at an OpenID Connect provider of the company, or with the password of its directory. That does not open a vault: it needs the master password, or a [passkey](#every-day-without-the-master-password) that replaces it every day. Why: [ADR 0010](../adr/0010-company-sign-in.md).

## Connect a provider

1. In Cyphrnex, open **Admin**, **Company accounts**, **Add provider**. It shows the redirect address, `https://<your address>/api/auth/company/<number>/callback`. Every provider has its own, so none can pass on the answer of another one.
2. Register an application at the provider with this redirect address, see below for Entra ID.
3. Enter issuer, client ID, client secret and the email domains of your company. Saving checks that the provider answers.
4. Sign out, choose **Continue with …** and then enter your master password. This links both accounts. Only then can a passkey replace the master password.
5. When it works, you can switch on **Sign in only through the company account** under **Admin → Rules for everyone**. The page for signing in then shows only the buttons of your providers. Administrators of the server choose **Sign in as administrator** below them, with email, master password and second factor. The server refuses this way to everybody else. Tell people first: the browser extension then needs a [code from the web vault](browser-extension.md#sign-in).

Administrators can always sign in without the provider, with their second factor.

### Microsoft 365 (Entra ID)

Microsoft 365 keeps its accounts in Entra ID, which speaks OpenID Connect. Nothing else is needed in between.

1. In the [Entra admin center](https://entra.microsoft.com), create an **app registration** for *accounts in this organizational directory only*, with a redirect address of the platform **Web**. For a first test on your own computer, Microsoft also accepts `http://localhost:8088/…`, without certificate and domain. Every other address needs `https://`.
2. Create a client secret under **Certificates & secrets**. Copy its *value*, not its ID. Note when it expires: after that, nobody can sign in through Entra ID until you enter a new one.
3. Use these settings in Cyphrnex:

   | Field | Value |
   | --- | --- |
   | Issuer address | `https://login.microsoftonline.com/<tenant ID>/v2.0`, with the *Directory (tenant) ID* from the overview of the registration |
   | Client ID | Application (client) ID |
   | Accept addresses that are not marked as verified | On. Entra ID does not make a statement about that |

   The tenant ID in the issuer matters: it excludes people of other companies. The addresses `common` and `organizations` do not work.
4. To allow only some people, set **Assignment required** on the enterprise application and assign them. Assigning whole groups needs a paid edition of Entra ID, single people do not.

People need an email address in their Entra ID profile. Those with a mailbox in Microsoft 365 have one. Rules for conditional access and the second factor of Microsoft apply as usual. No permissions besides signing in are asked for: Cyphrnex cannot read mail, files or the directory.

### Active Directory and other directories

If you can, connect an OpenID Connect provider instead, such as Entra ID or AD FS. With a directory, people type their company password into Cyphrnex, and a compromised server could read it. Details: [ADR 0011](../adr/0011-directories.md).

1. Create an account in the directory that may only read. It needs no other rights.
2. Under **Add provider**, choose the kind **Directory** and fill in:

   | Field | Example |
   | --- | --- |
   | Address | `ldaps://dc1.example.com`, or `ldap://` for StartTLS. Unencrypted connections do not work |
   | Account for searching | `cn=vault,ou=services,dc=example,dc=com`. Active Directory also accepts `vault@example.com` |
   | Where to search | `dc=example,dc=com` |
   | Who may sign in | Active Directory: `(&(objectCategory=person)(objectClass=user))`. Others: `(objectClass=inetOrgPerson)` |

3. Only for members of a group, including nested ones, in Active Directory:

   ```
   (&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=cn=Vault,ou=groups,dc=example,dc=com))
   ```

Saving only works if the filter finds somebody. People need an email address (`mail`) in the directory.

**Disabling accounts** happens every hour, for linked people who are missing, disabled or no longer match the filter. **A filter that is too narrow therefore disables people.** Enable them again under **Admin**. Administrators are never disabled this way.

## Every day without the master password

Everybody can do this for themselves, in the web vault. It needs `https://` and a device with Windows Hello, Touch ID, a phone or a security key whose passkeys support the extension `prf`.

1. Open **Settings**, and add a passkey under **Second factor**. Behind its name stands **opens the vault**. If not, this browser or device cannot do it, and the passkey is only a second factor.
2. From now on, choose **Continue with …**, prove the company account, and then **Open the vault with a passkey**. A locked vault opens with **Unlock with a passkey**.
3. Add a second passkey, for example on a phone. Keep the master password and the recovery code: a passkey can stop working, for example after an update of Windows.

Passkeys that were added before this function existed have to be removed and added again. The extension and the desktop application still ask for the master password. Why and how: [ADR 0024](../adr/0024-company-accounts-without-a-master-password.md).

## Groups

A person sees no shared collections until somebody gives access, directly or through a group. There are three ways into a group:

| Way | How |
| --- | --- |
| By hand | **Organizations → Groups → Edit** |
| With the invitation | Tick the groups under **Invite someone**. The person joins them as soon as the invitation is confirmed |
| Like a group of the company | **Organizations → Groups → Link to a company group** |

**The quickest way to share with a department:** **Organizations → Collections → New collection**, choose **A group of the company**, type a part of its name, for example `helpdesk`, and choose it from the list. That creates the group here, the link, the collection and the access in one step. People have to be members of the organization, invite them once if they are not.

A linked group follows the group there. **Whoever leaves there loses the access here**, unless a collection would have nobody left to manage it. The page says so then. For new people, the switch **Add new people without confirmation** decides:

- Off, as at first: they appear as suggestions, and an administrator adds them.
- On: they join by themselves. **Whoever manages the group in the directory then decides who reads these passwords.** Leave it off for groups with the most sensitive ones.

Only people who signed in here with their company account are recognized, and only members of the organization join. Whoever is missing in the organization is listed with a button to invite them. More: [ADR 0022](../adr/0022-groups-of-directories.md).

### Groups in Entra ID

1. In the app registration, open **Token configuration → Add groups claim**, choose **Security groups** and, for the **ID** token, **Group ID**.
2. Copy the **Object ID** of the group from its overview in the Entra admin center, and enter it in Cyphrnex.
3. Sign out and in again with the company account. People appear after their next sign-in, not before.

- Changes in Entra ID count **from the next sign-in**. Require the company account under **Admin → Rules for everyone**, otherwise somebody who was removed can go on signing in without it.
- Microsoft leaves the groups out for people in more than 200 of them. Nothing changes for them then, and the group is managed by hand. **Groups assigned to the application** avoids that, but needs a paid edition of Entra ID and does not count groups within groups.
- Removing the groups claim in Entra ID later looks like "no groups": people leave linked groups when they sign in. Unlink the groups first.

### Groups in Active Directory

Type a part of the name and choose the group from the list. To search, your own account has to be linked with the directory, or you manage the server. Or enter the distinguished name yourself, for example `CN=Vault,OU=Groups,DC=example,DC=com`. `Get-ADGroup Vault` in PowerShell shows it. Groups within this group count as well.

- Compared every hour, and at every sign-in with the directory.
- Renaming or moving the group is no problem. If it is deleted, or the directory does not answer, everything stays as it is.
- The account for searching has to be able to read the members of the group. If it finds the group but not its members, everybody seems to have left.
- The primary group of a person, usually **Domain Users**, cannot be linked, because the directory does not list its members. The same applies to empty groups: add somebody first.

## Internal certificates

The server trusts the usual public authorities. If your provider or directory has a certificate of an internal authority, put the certificate of that authority into `certs/ca.crt` next to `compose.server.yaml` and restart. Certificates are always checked, there is no setting to skip that.

With `compose.yaml` alone, mount the directory yourself: `./certs:/certs:ro`.

## What happens when

| Situation | Effect |
| --- | --- |
| The provider or directory does not answer | Open sessions go on for up to twelve hours. New ones: people sign in without it unless the company account is required. Administrators always can. If it takes long, an administrator can switch the rule off for the time |
| Somebody loses the company account | As above. **Unlink company account** if they get a new one. The vault itself is not affected, because only the master password or a passkey opens it |
| The provider was taken over by an attacker | It can claim to be anybody, but cannot open a vault without the master password or a passkey, and an existing account is never linked without it. It can create new, empty accounts if you allow that for people of the company, and keep people out if the company account is required |
| The rule for company accounts changes | It applies to the next sign-in, not to open sessions |
| No administrator can sign in | [Commands on the server](docker.md#when-no-administrator-can-sign-in) |

Keep two administrators with own second factors who do not depend on the provider, and their recovery codes in a safe place.

## When people leave

Whoever leaves a linked [group](#groups) loses the access it gives. With a directory, accounts can be disabled automatically within an hour, see above. Otherwise: disabling somebody at the provider prevents the next sign-in if the company account is required. An open session lasts up to twelve hours. **Disable the account under Admin as well** to end access at once.

## When something does not work

When you save a directory, the page says whether the address, the certificate, the account for searching or the filter is wrong. At a sign-in, it only says that it failed. The log of the server names the reason: `docker compose logs cyphrnex`.

| Reason in the log | What to check |
| --- | --- |
| `an identity provider could not be read` | Issuer address, access from the server to the internet, certificate |
| `the code was not accepted` | Client secret wrong or expired |
| `no email address` | The person has none at the provider |
| `the email address is not verified` | The provider says so, or says nothing: see the setting above |
| `unknown, disabled or wrong password` | Directory: name, password, state, and whether the filter finds the person |
| `a directory could not be asked` | Address, certificate, account for searching |
| `the domain is not allowed` | Email domains in the settings |

If someone got a new account at the provider, choose **Unlink company account** for them under **Admin**. The next sign-in links the new one.
