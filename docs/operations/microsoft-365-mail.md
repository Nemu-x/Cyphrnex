# Email through Microsoft 365

> [!WARNING]
> Written after the documentation of Microsoft and tested with a stand-in. **Not tried with a real Microsoft 365 yet.**

This is about sending invitations and notices. For signing in with company accounts, see [Entra ID](company-sign-in.md#microsoft-365-entra-id). Use **two separate registrations**: the one for signing in needs no permission to send email.

## Which way

| Way | When |
| --- | --- |
| **As an application** (OAuth 2.0), described below | The usual one. Needs a mailbox and access from the server to the internet |
| Connector for a relay | The server has a fixed public address of its own, or a certificate for your domain. No mailbox, no secret |
| User name and password | **Being switched off.** Around the turn of the year 2026/2027, Microsoft disables it by default, see [its announcement](https://techcommunity.microsoft.com/blog/exchange/updated-exchange-online-smtp-auth-basic-authentication-deprecation-timeline/4489835). Do not start with it |

## As an application

1. In the [Entra admin center](https://entra.microsoft.com), create an **app registration** for *accounts in this organizational directory only*, without a redirect address. Note the *Application (client) ID* and the *Directory (tenant) ID*.
2. Under **API permissions → Add a permission → APIs my organization uses**, search for *Office 365 Exchange Online*. Choose **Application permissions**, **SMTP.SendAsApp**, and nothing else. Then **Grant admin consent**. Remove `User.Read`, which is there by default and not needed.
3. Under **Certificates & secrets**, create a client secret and copy its *value*. Note when it expires: after that, no email is sent until you enter a new one.
4. Choose or create the mailbox that sends, for example `vault@example.com`. A shared mailbox works according to Microsoft.
5. Exchange must know the application and which mailbox it may use. In PowerShell, with the module `ExchangeOnlineManagement`:

   ```powershell
   Connect-ExchangeOnline
   # The object ID is the one under "Enterprise applications", NOT the one under "App registrations".
   New-ServicePrincipal -AppId <application ID> -ObjectId <object ID> -DisplayName "Cyphrnex"
   Add-MailboxPermission -Identity vault@example.com -User <object ID> -AccessRights FullAccess
   ```

   This gives access to this mailbox only. Use one that contains nothing else.

6. In Cyphrnex, open **Admin → Email** and choose **Microsoft 365, as an application**. Enter both IDs, the secret, the mailbox, and the same address as the sender. Server and port are filled in: `smtp.office365.com`, 587 with STARTTLS. Saving sends you a test message.

The server needs access to `login.microsoftonline.com` on port 443 and `smtp.office365.com` on port 587.

## Connector for a relay

Create a connector *from your organization's email server to Microsoft 365* in the Exchange admin center, which recognizes the server by its fixed public address. In Cyphrnex, choose **User name and password, or none**, and enter the address from the MX record of your domain, such as `example-com.mail.protection.outlook.com`, port 25, STARTTLS and no user name. Many internet providers block port 25.

## When it does not work

The page only says which step failed. `docker compose logs cyphrnex` has the number.

| In the log | Meaning |
| --- | --- |
| `the provider gave no token`, code `7000215` | Wrong client secret. Often its ID was copied instead of its value |
| … code `7000222` | The client secret has expired |
| … code `700016` | The application ID does not exist in this tenant |
| … code `90002` | Wrong tenant ID |
| `the mail server did not accept a message`, code `535` | Exchange does not know the application or it has no right to the mailbox: step 2 and 5, above all the right object ID. New rights can take a while. Otherwise check whether *Authenticated SMTP* is switched off for the mailbox |
| … code `550` or `554` | The sender is not the address of the mailbox |

Sources: [OAuth for SMTP](https://learn.microsoft.com/en-us/exchange/client-developer/legacy-protocols/how-to-authenticate-an-imap-pop-smtp-application-by-using-oauth) and [ways to send email](https://learn.microsoft.com/en-us/exchange/mail-flow-best-practices/how-to-set-up-a-multifunction-device-or-application-to-send-email-using-microsoft-365-or-office-365), read on 2026-12-27.
