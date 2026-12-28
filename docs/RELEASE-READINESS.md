# Release readiness

What has to be true before `1.0.0-beta.1`, the first public release. Updated with every milestone, last on 2026-12-28 during 0.10. **Nothing is published without the approval of the owner.**

| Requirement | State |
| --- | --- |
| Milestones 0.2 to 0.8 | Done, see the [roadmap](ROADMAP.md) |
| Findings of the internal reviews of high and medium severity fixed or accepted by the owner | Yes for [0.2](architecture/audit-0.2.md), [0.3](architecture/audit-0.3.md), [0.4](architecture/audit-0.4.md), [0.5](architecture/audit-0.5.md), [0.6](architecture/audit-0.6.md), [0.7](architecture/audit-0.7.md), [0.8](architecture/audit-0.8.md), [0.9](architecture/audit-0.9.md) and the finished parts of [0.10](architecture/audit-0.10.md) |
| All checks pass on a clean computer | Pass on the development computer. Clean one: open |
| CI runs | Starts to run with a public repository, where it costs nothing. Until then **blocked** by the billing of the GitHub account |
| Release workflow run once | **Never run**, for the same reason. Its packaging steps worked locally, see [testing](TESTING.md) |
| Install, update, back up and restore with the documentation only | Restore is tested automatically, an update from 0.1 worked on a copy, a run by an uninvolved person is open |
| Real devices: iPhone, Android, security keys | Open |
| Files exported by real programs: Psono, Bitwarden, KeePass, browsers, Google Authenticator | Psono Community Edition: done. Others open. Use new accounts with invented records, never real exports |
| Real identity provider, for example Entra ID | Open, needs an app registration of the owner |
| Extension signed by Mozilla, store entries | [Texts and reasons prepared](operations/extension-stores.md). Submitting needs approval and accounts of the owner |
| Desktop application: signed packages, license texts in them, one run on a Mac | Open. It is not part of the first public release, see [instructions](operations/desktop.md) |
| Independent cryptographic review and security audit | **Not planned at the moment**, decided by the owner on 2026-12-28. Therefore every release, the readme and the demo warn against real secrets. Internal reviews do not replace it |
| No personal data and no secrets in files, history, pull requests and logs of the repository | Checked on 2026-12-28 |
| Demo of the interface on GitHub Pages | Ready, [appears with the public repository](DEVELOPMENT.md#demo) |
| Decisions of the owner: release, name and domain | Open |
