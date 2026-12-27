# ADR 0019: Organization recovery and new account keys

- Status: **The recovery is replaced by [ADR 0021](0021-ownership-and-corporate-recovery.md) and switched off.** The part about new account keys stays valid. The recovery was designed in [ADR 0005](0005-cryptographic-design.md), which the owner accepted. The owner ordered it built on 2026-12-27. The details below were decided while building it. Not externally reviewed
- Date: 2026-12-27

## Context

Whoever lost master password and recovery code lost the personal vault. The accepted design lets an organization help: officers hold a recovery key, members agree explicitly, two officers act together, and the account key is replaced afterwards. Replacing the account key was missing as well, also for people whose password leaked.

## Decision

**Setting up**

- An owner names at least two officers. Their client creates a key pair and seals the private key to each of them, in the same way as collection keys: HPKE, signed by the sender.
- The key of the organization signs the public key together with the list of officers. Members verify it, so the server can neither exchange the key nor hide an officer.
- Other officers mean a new key pair, and everyone has to agree again. Whoever leaves the organization stops being an officer and does not become one again by returning.

**Agreeing**

- Each member decides alone and sees who the officers are and what they could do. Members can withdraw. Nobody is enrolled automatically, and an organization cannot require it yet.
- The account key is sealed to the recovery key and signed by the member. The server cannot plant one.

**Restoring access**

1. An officer asks. The member hears about it by email, if the server can send any, and can stop it as long as they can sign in.
2. A second officer agrees. Neither of them can be the member. The member hears about it again.
3. The first officer receives the sealed key and makes a code. It is a recovery code of the known kind, which works once and for one day. They hand it over personally.
4. The member enters it like their own recovery code, chooses a master password and gets a new code of their own. The account key and the keys of the personal vault are replaced in the same step, all agreements of the account end, and so do all sessions.

Every step is in the event log of the organization and expires after a day. A new master password, a new recovery code or changed factors end open requests: the person evidently has access. Second factor and company account stay necessary.

A request ends at once when one of its officers or the member is removed, suspended or disabled, also if there is a code already.

**Replacing the account key** happens with every recovery, also with the own code. Otherwise a server working with an officer could hide where the code came from. It is offered when changing the master password too, for when somebody may know the old one.

- The client encrypts both private keys and the remembered keys of organizations with the new account key, and gives every personal collection a new key. The old one is encrypted with the new one, so earlier records and versions stay readable for the person.
- The server accepts all of it or nothing, and only if nothing is missing.

## Limits

- **The two-person rule is a rule of the server, not of the encryption.** An officer who controls the server as well can act alone. [ADR 0005](0005-cryptographic-design.md) says so, and the interface as well.
- The officer who asked could use the code themselves and take the account over, unless a second factor stops them. The member and the log would show it.
- The officer can read all records that existed at that time. New keys protect only what is written afterwards.
- **The two key pairs of the account stay the same**, because certificates and signatures refer to them. Whoever knew the old account key can keep them, and could open collection keys that are sealed to the account later, if they also get the encrypted keys from the server. After a serious suspicion, a new account is the clean solution.
- A malicious server can show an earlier list of officers that was signed once. Its officers are displayed, not hidden.
- Everyone who holds the signing key of the organization, which are its administrators, could sign a list of officers. That only owners may do it is a rule of the server.
- There is no waiting period between approval and code. The second officer is the safeguard.

## Alternatives

- *Shamir's secret sharing among officers.* The encryption itself would demand two people. It needs a protocol of our own around it, and every change of officers would become harder. Worth a question to the external review.
- *Officers set a new master password.* They would know it.
- *New key pairs as well.* Every organization would have to certify them again, and older signatures would need the old ones still.

## Consequences

- Owners should name officers and ask members to agree before somebody forgets a password. Afterwards is too late.
- The external review has to cover the new formats: purposes 23 to 27 in `crates/crypto/src/context.rs`, with test vectors of the second implementation.
