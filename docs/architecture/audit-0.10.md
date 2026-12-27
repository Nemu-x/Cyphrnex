# Internal security review, milestone 0.10

2026-12-27. Scope: certificates in the administration, the scripts of the container, the temporary certificate. A second reviewer who had not written the code read it, without running it. That was another automated review. **It does not replace an independent audit.**

The reviewer found no way around the rights and no key in any answer, log or error.

## Fixed

| Severity | Finding | Fix |
| --- | --- | --- |
| **Medium** | If an old certificate could not be deleted, the new one was reported as refused and then deleted although it was in use. The next restart would have lost it | Cleaning up cannot fail the change, and the certificate in use is never deleted. Tested with a folder that cannot be deleted |
| **Medium** | A folder `certs` that the container may not read, or a link leading nowhere, counted as "no certificate". An existing server would have started with a temporary one | The start stops with an error, as before. Tested |
| **Medium** | A stored certificate that Nginx refuses at the start stopped the whole server, and with it the place to replace it | The server continues with the files or a temporary one, and says so. Tested with a damaged key |
| **Medium** | While the page asked for the master password, another file could be chosen and checked. The earlier one was then put to use | The form is locked meanwhile. Tested |
| Low | The fingerprint of the temporary certificate was in the log only once, and the log ends with its container | Shown at every start, whatever the log filter says. Tested |
| Low | Chains with rare signatures were refused as broken, a wrong order was reported as a wrong key, and certificates for clients passed | Own messages, and rare signatures pass. Tested, except the rare signatures |
| Low | Files that contain certificate and key were not treated as secret, and Nginx could write large ones to its temporary folder in memory | Treated as secret everywhere, no temporary file |
| Low | Returning to the files left the uploaded key on the disk | Deleted. Older ones are deleted at the next start. Tested |
| Low | Two requests at the same moment could create two keys. The script looked at the files before it had the lock. The temporary certificate ignored a new address | One at a time, check after the lock, new certificate for a new address. Only the last one is tested |

## Accepted

- All processes of the container run as the same user, see [ADR 0012](../adr/0012-certificates.md).
- If the database fails at the moment of a replacement, the event is missing. The log of the container has it.
- The previous key stays until the next start.

## First administrator

Reviewed at the same time, without findings: `setup.sh` creates a code with 96 random bits. It works only while no administrator exists, disabled ones included. Two people at the same moment: only the first one wins (`only_the_first_account_can_use_the_setup_code`). Wrong codes are limited for all addresses together (`the_setup_code_cannot_be_guessed_with_many_addresses`). The code has no expiry of its own: it ends with the first administrator, and [the instructions](../operations/production.md#5-set-it-up) say to remove it. Over the network it needs HTTPS, because plain HTTP is accepted for localhost only.
