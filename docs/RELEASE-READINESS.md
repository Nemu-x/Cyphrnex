# Release readiness

What has to be true before `1.0.0-beta.1`, the first public release. Updated with every milestone, last on 2026-12-26 after 0.2. **Nothing is published without the approval of the owner.**

| Requirement | State |
| --- | --- |
| Milestones 0.2 to 0.8 | 0.2 done, see the [roadmap](ROADMAP.md) |
| Findings of the internal reviews of high and medium severity fixed or accepted by the owner | Yes for 0.2, see the [review](architecture/audit-0.2.md) |
| All checks pass on a clean computer | Pass on the development computer. Clean one: open |
| CI runs | **Blocked** by the billing of the GitHub account |
| Release workflow run once | **Never run**, for the same reason |
| Install, update, back up and restore with the documentation only | Restore is tested automatically, a run by an uninvolved person is open |
| Real devices: iPhone, Android, security keys | Open |
| Extension signed by Mozilla, store entries prepared | Open, needs accounts of the owner |
| Independent cryptographic review and security audit | **Open.** Without them, every release must warn against real secrets |
| Personal data removed from history and archive | Yes. The private archive repository must never become public |
| Decisions of the owner: publication, name and domain, contact for vulnerabilities | Open |
