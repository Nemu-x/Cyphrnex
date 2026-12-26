//! Reproduces how a Psono server computes effective rights on a share.
//!
//! Two rules are easy to get wrong, and both would silently widen access:
//!
//! 1. A direct right replaces inherited ones instead of adding to them, so a
//!    direct read-only right narrows a writable parent.
//! 2. Along each path only the nearest ancestor counts, not the union of all.
//!
//! Source: `calculate_user_rights_on_share` and `get_all_inherited_rights` in
//! psono-server, revision 72cb250.

use std::ops::{BitAnd, BitOr};

/// Permissions Psono attaches to a share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rights {
    /// May read.
    pub read: bool,
    /// May modify.
    pub write: bool,
    /// May share with others.
    pub grant: bool,
}

impl Rights {
    /// Whether `self` allows anything that `source` does not.
    #[must_use]
    pub const fn widens(self, source: Self) -> bool {
        (self.read && !source.read)
            || (self.write && !source.write)
            || (self.grant && !source.grant)
    }
}

impl BitOr for Rights {
    type Output = Self;
    fn bitor(self, other: Self) -> Self {
        Self {
            read: self.read || other.read,
            write: self.write || other.write,
            grant: self.grant || other.grant,
        }
    }
}

impl BitAnd for Rights {
    type Output = Self;
    fn bitand(self, other: Self) -> Self {
        Self {
            read: self.read && other.read,
            write: self.write && other.write,
            grant: self.grant && other.grant,
        }
    }
}

/// Who a right was given to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Principal {
    /// A user id.
    User(String),
    /// A group id.
    Group(String),
}

/// A row of `user_share_right` or `group_share_right`.
#[derive(Debug, Clone)]
pub struct ShareRight {
    /// Share the right applies to.
    pub share: String,
    /// Recipient.
    pub principal: Principal,
    /// Granted permissions.
    pub rights: Rights,
    /// User rights only count once accepted. Group rights have no such state.
    pub accepted: bool,
    /// Expiry as Unix time, if any.
    pub expires_at: Option<i64>,
}

/// A row of `user_group_membership`.
#[derive(Debug, Clone)]
pub struct Membership {
    /// Member.
    pub user: String,
    /// Group.
    pub group: String,
    /// Pending memberships grant nothing.
    pub accepted: bool,
}

/// The parts of a Psono database that determine access.
#[derive(Debug, Clone, Default)]
pub struct RightsGraph {
    /// Direct rights.
    pub rights: Vec<ShareRight>,
    /// Group memberships.
    pub memberships: Vec<Membership>,
    /// Every location of every share, as ids from the root down to the share.
    /// A share may appear in several places.
    pub paths: Vec<Vec<String>>,
}

/// The outcome for one user and one share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EffectiveRights {
    /// Computed permissions.
    pub rights: Rights,
    /// Several groups grant different rights at the same distance. Psono picks an
    /// arbitrary one, so this holds their intersection and needs a human decision.
    pub ambiguous: bool,
}

impl RightsGraph {
    /// Computes what `user` can do with `share` at Unix time `now`.
    #[must_use]
    pub fn effective(&self, user: &str, share: &str, now: i64) -> EffectiveRights {
        let direct: Vec<Rights> = self
            .user_rights(user, share, now)
            .chain(self.group_rights(user, share, now))
            .collect();
        if !direct.is_empty() {
            return EffectiveRights {
                rights: direct.into_iter().fold(Rights::default(), BitOr::bitor),
                ambiguous: false,
            };
        }

        let mut result = EffectiveRights::default();
        for path in &self.paths {
            let Some((leaf, ancestors)) = path.split_last() else {
                continue;
            };
            if leaf != share {
                continue;
            }
            let nearest_user = ancestors
                .iter()
                .rev()
                .find_map(|ancestor| self.user_rights(user, ancestor, now).next());
            if let Some(rights) = nearest_user {
                result.rights = result.rights | rights;
            }
            let nearest_groups = ancestors
                .iter()
                .rev()
                .map(|ancestor| self.group_rights(user, ancestor, now).collect::<Vec<_>>())
                .find(|rights| !rights.is_empty());
            if let Some((first, rest)) = nearest_groups.as_deref().and_then(<[_]>::split_first) {
                result.ambiguous |= rest.iter().any(|rights| rights != first);
                result.rights = result.rights | rest.iter().copied().fold(*first, BitAnd::bitand);
            }
        }
        result
    }

    fn active_on(&self, share: &str, now: i64) -> impl Iterator<Item = &ShareRight> {
        self.rights.iter().filter(move |right| {
            right.share == share && right.expires_at.is_none_or(|expiry| expiry > now)
        })
    }

    fn user_rights(&self, user: &str, share: &str, now: i64) -> impl Iterator<Item = Rights> {
        self.active_on(share, now)
            .filter(move |right| {
                right.accepted && matches!(&right.principal, Principal::User(id) if id == user)
            })
            .map(|right| right.rights)
    }

    fn group_rights(&self, user: &str, share: &str, now: i64) -> impl Iterator<Item = Rights> {
        self.active_on(share, now)
            .filter(move |right| match &right.principal {
                Principal::Group(id) => self
                    .memberships
                    .iter()
                    .any(|m| m.accepted && m.user == user && m.group == *id),
                Principal::User(_) => false,
            })
            .map(|right| right.rights)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_000;
    const NONE: Rights = rights(false, false, false);
    const READ: Rights = rights(true, false, false);
    const WRITE: Rights = rights(true, true, false);
    const ALL: Rights = rights(true, true, true);

    const fn rights(read: bool, write: bool, grant: bool) -> Rights {
        Rights { read, write, grant }
    }

    fn user(share: &str, rights: Rights) -> ShareRight {
        ShareRight {
            share: share.into(),
            principal: Principal::User("alice".into()),
            rights,
            accepted: true,
            expires_at: None,
        }
    }

    fn group(share: &str, group: &str, rights: Rights) -> ShareRight {
        ShareRight {
            principal: Principal::Group(group.into()),
            ..user(share, rights)
        }
    }

    /// `alice` belongs to `ops` and `dev`; `child` sits below `parent` below `root`.
    fn graph(rights: Vec<ShareRight>) -> RightsGraph {
        RightsGraph {
            rights,
            memberships: ["ops", "dev"]
                .map(|group| Membership {
                    user: "alice".into(),
                    group: group.into(),
                    accepted: true,
                })
                .into(),
            paths: vec![vec!["root".into(), "parent".into(), "child".into()]],
        }
    }

    fn effective(rights: Vec<ShareRight>) -> Rights {
        let result = graph(rights).effective("alice", "child", NOW);
        assert!(!result.ambiguous);
        result.rights
    }

    #[test]
    fn a_direct_right_narrows_an_inherited_one() {
        assert_eq!(
            effective(vec![user("parent", ALL), user("child", READ)]),
            READ
        );
        assert_eq!(
            effective(vec![user("parent", ALL), group("child", "ops", READ)]),
            READ
        );
    }

    #[test]
    fn direct_user_and_group_rights_are_combined() {
        assert_eq!(
            effective(vec![user("child", READ), group("child", "ops", WRITE)]),
            WRITE
        );
    }

    #[test]
    fn the_nearest_ancestor_wins() {
        assert_eq!(
            effective(vec![user("root", ALL), user("parent", READ)]),
            READ
        );
        assert_eq!(effective(vec![user("root", WRITE)]), WRITE);
    }

    #[test]
    fn inactive_grants_are_ignored() {
        let pending = ShareRight {
            accepted: false,
            ..user("child", ALL)
        };
        let expired = ShareRight {
            expires_at: Some(NOW),
            ..user("child", ALL)
        };
        assert_eq!(
            effective(vec![pending, expired, user("parent", READ)]),
            READ
        );

        let mut graph = graph(vec![group("child", "ops", ALL)]);
        graph.memberships[0].accepted = false;
        assert_eq!(graph.effective("alice", "child", NOW).rights, NONE);
    }

    #[test]
    fn unknown_users_and_shares_get_nothing() {
        let graph = graph(vec![user("child", ALL), group("child", "ops", ALL)]);
        assert_eq!(graph.effective("mallory", "child", NOW).rights, NONE);
        assert_eq!(graph.effective("alice", "other", NOW).rights, NONE);
    }

    #[test]
    fn conflicting_groups_fail_closed_and_are_flagged() {
        let graph = graph(vec![
            group("parent", "ops", READ),
            group("parent", "dev", WRITE),
        ]);
        let result = graph.effective("alice", "child", NOW);
        assert_eq!(result.rights, READ);
        assert!(result.ambiguous);
    }

    #[test]
    fn rights_from_several_locations_are_combined() {
        let mut graph = graph(vec![user("parent", READ), user("elsewhere", WRITE)]);
        graph.paths.push(vec!["elsewhere".into(), "child".into()]);
        assert_eq!(graph.effective("alice", "child", NOW).rights, WRITE);
    }

    #[test]
    fn detects_widening() {
        assert!(WRITE.widens(READ));
        assert!(!READ.widens(WRITE));
        assert!(!READ.widens(READ));
    }
}
