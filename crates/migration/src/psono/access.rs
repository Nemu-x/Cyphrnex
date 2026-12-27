//! Reads who had access, as `scripts/psono-access.sql` writes it, and joins it with the
//! records of an export through their `secret_id`.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Deserialize;

use super::{EffectiveRights, Membership, Principal, Rights, RightsGraph, ShareRight};
use crate::{MAX_EXPORT_BYTES, ParseError};

const FORMAT: &str = "psono-access";
const VERSION: u32 = 1;

#[derive(Deserialize)]
struct Header {
    format: String,
    version: u32,
}

#[derive(Deserialize)]
struct File {
    people: Vec<PersonRow>,
    groups: Vec<GroupRow>,
    memberships: Vec<MembershipRow>,
    rights: Vec<RightRow>,
    paths: Vec<Vec<String>>,
    records: Vec<RecordRow>,
}

#[derive(Deserialize)]
struct PersonRow {
    id: String,
    name: String,
    active: bool,
}

#[derive(Deserialize)]
struct GroupRow {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct MembershipRow {
    user: String,
    group: String,
    accepted: bool,
}

#[derive(Deserialize)]
struct RightRow {
    share: String,
    user: Option<String>,
    group: Option<String>,
    read: bool,
    write: bool,
    grant: bool,
    accepted: bool,
    expires: Option<i64>,
}

#[derive(Deserialize)]
struct RecordRow {
    id: String,
    share: Option<String>,
    owner: Option<String>,
}

/// Who may do what in an installation of Psono.
#[derive(Debug, Clone, Default)]
pub struct Access {
    /// Names of the people who can sign in.
    people: HashMap<String, String>,
    groups: Vec<(String, String)>,
    graph: RightsGraph,
    /// Shares and owners of each record. It can be in several places.
    records: HashMap<String, Vec<Place>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Place {
    Share(String),
    Owner(String),
}

/// What one person may do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonAccess {
    /// The user name in Psono.
    pub name: String,
    /// The rights, and whether Psono itself is not clear about them.
    pub access: EffectiveRights,
}

/// Who had access to all records of a folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FolderAccess {
    /// What each person may do with every one of the records, sorted by name.
    pub people: Vec<PersonAccess>,
    /// Somebody has more rights for some of the records than for others.
    pub differs: bool,
    /// Records that the file with the rights does not know. Nobody has rights on them.
    pub unknown: usize,
}

/// A group with the names of its members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMembers {
    /// Its name.
    pub name: String,
    /// Members who accepted and can sign in, sorted.
    pub members: Vec<String>,
}

/// Rights by the identifier of the person.
type ByPerson = BTreeMap<String, EffectiveRights>;

impl Access {
    /// Reads the file. Anything unexpected is an error: a right that goes unnoticed could
    /// hide that somebody gains access.
    pub fn read(file: &[u8]) -> Result<Self, ParseError> {
        if file.len() > MAX_EXPORT_BYTES {
            return Err(ParseError::TooLarge);
        }
        let file = file.strip_prefix(b"\xef\xbb\xbf").unwrap_or(file);
        let header: Header = serde_json::from_slice(file).map_err(|_| ParseError::UnknownFormat)?;
        if header.format != FORMAT || header.version != VERSION {
            return Err(ParseError::UnknownFormat);
        }
        let file: File = serde_json::from_slice(file).map_err(|_| ParseError::Malformed)?;
        let rights = file.rights.into_iter().map(|row| {
            let principal = match (row.user, row.group) {
                (Some(user), None) => Principal::User(user),
                (None, Some(group)) => Principal::Group(group),
                _ => return Err(ParseError::Malformed),
            };
            Ok(ShareRight {
                share: row.share,
                principal,
                rights: Rights {
                    read: row.read,
                    write: row.write,
                    grant: row.grant,
                },
                accepted: row.accepted,
                expires_at: row.expires,
            })
        });
        let mut records: HashMap<String, Vec<Place>> = HashMap::new();
        for row in file.records {
            let place = match (row.share, row.owner) {
                (Some(share), None) => Place::Share(share),
                (None, Some(owner)) => Place::Owner(owner),
                _ => return Err(ParseError::Malformed),
            };
            records.entry(row.id).or_default().push(place);
        }
        let memberships = file.memberships.into_iter().map(|row| Membership {
            user: row.user,
            group: row.group,
            accepted: row.accepted,
        });
        Ok(Self {
            graph: RightsGraph {
                rights: rights.collect::<Result<_, _>>()?,
                memberships: memberships.collect(),
                paths: file.paths,
            },
            people: file
                .people
                .into_iter()
                .filter(|person| person.active)
                .map(|person| (person.id, person.name))
                .collect(),
            groups: file.groups.into_iter().map(|g| (g.id, g.name)).collect(),
            records,
        })
    }

    /// The groups of the installation.
    #[must_use]
    pub fn groups(&self) -> Vec<GroupMembers> {
        let mut groups: Vec<_> = self
            .groups
            .iter()
            .map(|(id, name)| {
                let mut members: Vec<_> = self
                    .graph
                    .memberships
                    .iter()
                    .filter(|one| one.accepted && one.group == *id)
                    .filter_map(|one| self.people.get(&one.user).cloned())
                    .collect();
                members.sort_unstable();
                GroupMembers {
                    name: name.clone(),
                    members,
                }
            })
            .collect();
        groups.sort_by(|a, b| a.name.cmp(&b.name));
        groups
    }

    /// Who can use the records of each folder at Unix time `now`. A record is given by the
    /// position of its folder and its `secret_id`.
    #[must_use]
    pub fn of_folders<'a>(
        &self,
        folders: usize,
        records: impl IntoIterator<Item = (usize, Option<&'a str>)>,
        now: i64,
    ) -> Vec<FolderAccess> {
        let mut found: Vec<(FolderAccess, Option<ByPerson>)> = vec![Default::default(); folders];
        let mut shares: HashMap<&str, ByPerson> = HashMap::new();
        for (folder, record) in records {
            let Some((folder, common)) = found.get_mut(folder) else {
                continue;
            };
            let places = record.and_then(|id| self.records.get(id));
            if places.is_none() {
                folder.unknown += 1;
            }
            let mut rights = ByPerson::new();
            for place in places.into_iter().flatten() {
                match place {
                    Place::Owner(owner) => add(&mut rights, owner, OWNER),
                    Place::Share(share) => {
                        let known = shares
                            .entry(share)
                            .or_insert_with(|| self.of_share(share, now));
                        for (person, access) in known {
                            add(&mut rights, person, *access);
                        }
                    }
                }
            }
            rights.retain(|person, access| {
                self.people.contains_key(person) && access.rights != Rights::default()
            });
            match common {
                None => *common = Some(rights),
                Some(common) if *common != rights => {
                    folder.differs = true;
                    // Only what applies to every record.
                    common.retain(|person, access| {
                        let Some(other) = rights.get(person) else {
                            return false;
                        };
                        access.rights = access.rights & other.rights;
                        access.ambiguous |= other.ambiguous;
                        access.rights != Rights::default()
                    });
                }
                Some(_) => {}
            }
        }
        let finished = found.into_iter().map(|(mut folder, common)| {
            for (person, access) in common.unwrap_or_default() {
                if let Some(name) = self.people.get(&person) {
                    folder.people.push(PersonAccess {
                        name: name.clone(),
                        access,
                    });
                }
            }
            folder.people.sort_by(|a, b| a.name.cmp(&b.name));
            folder
        });
        finished.collect()
    }

    fn of_share(&self, share: &str, now: i64) -> ByPerson {
        // Only what matters for this share, because every person is asked about it.
        let paths = self.graph.paths.iter();
        let paths: Vec<_> = paths
            .filter(|path| path.last().is_some_and(|last| last == share))
            .cloned()
            .collect();
        let mut near: HashSet<&str> = paths.iter().flatten().map(String::as_str).collect();
        near.insert(share);
        let rights: Vec<_> = self
            .graph
            .rights
            .iter()
            .filter(|right| near.contains(right.share.as_str()))
            .cloned()
            .collect();
        let mut groups = HashSet::new();
        let mut people = HashSet::new();
        for right in &rights {
            match &right.principal {
                Principal::User(id) => people.insert(id.as_str()),
                Principal::Group(id) => groups.insert(id.as_str()),
            };
        }
        let memberships: Vec<_> = self
            .graph
            .memberships
            .iter()
            .filter(|one| groups.contains(one.group.as_str()))
            .cloned()
            .collect();
        people.extend(memberships.iter().map(|one| one.user.as_str()));
        let people: Vec<String> = people.into_iter().map(str::to_owned).collect();
        let graph = RightsGraph {
            rights,
            memberships,
            paths,
        };
        people
            .into_iter()
            .map(|person| {
                let access = graph.effective(&person, share, now);
                (person, access)
            })
            .collect()
    }
}

const OWNER: EffectiveRights = EffectiveRights {
    rights: Rights {
        read: true,
        write: true,
        grant: true,
    },
    ambiguous: false,
};

/// A record in several places can be used through each of them.
fn add(rights: &mut ByPerson, person: &str, access: EffectiveRights) {
    let known = rights.entry(person.to_owned()).or_default();
    known.rights = known.rights | access.rights;
    known.ambiguous |= access.ambiguous;
}
