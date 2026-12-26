# ADR 0009: Organizations, invitations and access

Status: **accepted** within the approved roadmap, 2026-12-26. It carries out the sharing part of [ADR 0005](0005-cryptographic-design.md), not externally reviewed.

## Decision

1. **Every organization has a signing key.** It certifies whose public keys are whose. Each member's client remembers the public half when joining, encrypted with the account key, and accepts senders, recipients and authors only with a certificate from it.
2. **Administrators share a management key**, sealed to each of them. It encrypts the signing key and the secrets of open invitations, so that any administrator can confirm a person, not only the one who sent the invitation.
3. **An invitation is a link that people send themselves.** The part behind `#` never reaches the server. Its secret yields two independent values: one proves to the server that the person has the link, the other authenticates the person's public keys towards the administrators. The second one is bound to the organization, account, key version, email address, both public keys and the invitation.
4. **Joining needs three steps:** the person accepts, the client of an administrator checks the keys and certifies them, and the client of someone who manages a collection hands over its key. The last two happen automatically whenever such a client loads the vault. Access is therefore not instant. **The management key is the exception:** the server decides who is called an administrator, so a person is asked before it is handed over.
5. **One key for each collection.** When someone loses access, the next client allowed to share creates a new key and encrypts the old one with it. Readers without a valid certificate are left out and wait, so that they cannot stop the others. Earlier records stay readable for the remaining members and are not encrypted again. Records from before are listed in the security report, because the person who left may know them.
6. **One definition of access**, the database view `access_reasons`. Requests, key handover and the interface all use it. A collection either takes the list of its parent or has a complete one of its own.
7. **Whoever gives somebody more rights sees a list first.** The server compares access before and after each change of a list, group or position, and refuses to carry it out without confirmation if anyone gains.
8. **Managing access includes changing records.** Whoever replaces keys could destroy a collection anyway. A collection always keeps someone who manages it and has its key. Pausing people is possible at any time.
9. **Events are written in the same transaction as the change.** They contain identifiers instead of names of collections and records, because the server does not know those.
10. **Only server administrators create organizations.** It gives them no rights in the organizations of others.

## Limits

| Limit | Consequence |
| --- | --- |
| The signing and management keys stay the same when an administrator leaves | Together with a malicious server, a former administrator could certify false keys. Their rights on the server end at once |
| The server decides who has which role and right | A malicious server can name any *certified* person as a reader, also a former member, but nobody without a certificate. It can also call someone an administrator, which is why handing over the management key needs a decision |
| Whoever controls the link controls the membership | It must not be sent through the server's own email |
| Members see the email addresses of all members, also former ones | Certificates contain them |
| Whoever manages groups passes on the rights those groups have | Nobody can widen their own access that way |
| An older key version is noticed only if the client saw a newer one since unlocking | As for records, see [cryptographic design](../architecture/cryptography.md#known-limits) |
| Moving a record copies it | The original stays in the trash of its collection with its history, for people who may use that one |
| Someone who replaces their account key would have to join again | There is no such function yet |

## Alternatives

- **One key for the whole organization**, as in Bitwarden: simpler, but then only the server separates collections.
- **Keys for groups:** fewer keys to hand over, but nested groups and removals become complicated. Not worth it for the intended size.
- **Comparing fingerprints instead of links:** depends on people doing it.
