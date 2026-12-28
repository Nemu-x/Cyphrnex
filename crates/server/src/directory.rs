//! Looking up people in a directory: LDAP, and with it Active Directory.
//!
//! Connections are always encrypted, and certificates always verified.

use std::{collections::HashMap, time::Duration};

use cyphrnex_protocol::{Directory, DirectoryGroup};
use ldap3::{
    Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry, SearchOptions, ldap_escape,
};
use url::Url;
use zeroize::Zeroizing;

const TIMEOUT: Duration = Duration::from_secs(10);
/// Identifiers that stay when somebody gets another name. Those of Active Directory first.
const IDENTIFIERS: [&str; 2] = ["objectGUID", "entryUUID"];
/// What people may type as their name.
const NAMES: [&str; 4] = ["mail", "userPrincipalName", "sAMAccountName", "uid"];
/// Bit of `userAccountControl` in Active Directory.
const DISABLED: i64 = 2;
/// Result codes for trouble of the directory: operations error, busy, unavailable, other.
/// Everything else is a refusal.
const TROUBLES: [u32; 4] = [1, 51, 52, 80];

/// Result code for more matches than asked for.
const SIZE_LIMIT: u32 = 4;
/// Result codes for names that lead nowhere.
const NO_SUCH_OBJECT: u32 = 32;
const INVALID_NAME: u32 = 34;
/// What directories call a group.
const GROUPS: &str =
    "(|(objectClass=group)(objectClass=groupOfNames)(objectClass=groupOfUniqueNames))";
/// How many groups a search returns.
const MAX_FOUND: i32 = 20;
/// Rule of Active Directory that follows groups within groups.
const NESTED: &str = "1.2.840.113556.1.4.1941";

/// Everything about it stays out of the log, because messages of a directory can contain
/// names of people.
#[derive(Debug, thiserror::Error)]
#[error("the directory does not answer as expected")]
pub(crate) struct Unavailable;

impl From<ldap3::LdapError> for Unavailable {
    fn from(_: ldap3::LdapError) -> Self {
        Self
    }
}

/// Why a directory does not work, for the administrator who sets it up.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Problem {
    /// No connection, or no usable answer.
    Unreachable,
    /// Its certificate is not trusted, has expired or belongs to another name.
    Certificate,
    /// It refuses the account for searching.
    Account,
    /// Nobody matches the place and the filter.
    Nobody,
}

impl From<Problem> for Unavailable {
    fn from(_: Problem) -> Self {
        Self
    }
}

impl From<ldap3::LdapError> for Problem {
    fn from(error: ldap3::LdapError) -> Self {
        let tls = match &error {
            ldap3::LdapError::Io { source } => source
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>()),
            ldap3::LdapError::Rustls { source } => Some(source),
            ldap3::LdapError::FilterParsing => return Self::Nobody,
            _ => None,
        };
        match tls {
            Some(rustls::Error::InvalidCertificate(_)) => Self::Certificate,
            _ => Self::Unreachable,
        }
    }
}

/// How to reach a directory.
pub(crate) struct Connection {
    pub(crate) address: String,
    pub(crate) account: String,
    pub(crate) password: Zeroizing<String>,
    pub(crate) directory: Directory,
}

/// Who belongs where.
pub(crate) struct Memberships {
    /// The groups that were found, with their present names.
    pub(crate) groups: Vec<Group>,
    /// For each person, the identifiers of these groups.
    pub(crate) answers: HashMap<String, Vec<(String, bool)>>,
}

/// A group as the directory knows it.
pub(crate) struct Group {
    pub(crate) identifier: String,
    /// Changes when somebody moves or renames it.
    pub(crate) name: String,
}

pub(crate) struct Person {
    pub(crate) identifier: String,
    pub(crate) email: Option<String>,
    disabled: bool,
    name: String,
}

/// What a directory says about a name and a password.
pub(crate) enum Answer {
    Proven(Person),
    /// Unknown, ambiguous, disabled or wrong password.
    Refused,
    /// The directory was not asked about the password.
    TooManyAttempts,
}

/// Only addresses without a path or credentials. `ldap` means StartTLS here.
pub(crate) fn is_address(address: &str) -> bool {
    Url::parse(address).is_ok_and(|url| {
        matches!(url.scheme(), "ldaps" | "ldap")
            && url.host_str().is_some_and(|host| !host.is_empty())
            && url.username().is_empty()
            && url.password().is_none()
            && matches!(url.path(), "" | "/")
            && url.query().is_none()
    })
}

/// Reads an entry without relying on the case of attribute names.
fn person(entry: SearchEntry) -> Option<Person> {
    let text = |name: &str| {
        let found = entry
            .attrs
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name));
        found.and_then(|(_, values)| values.first())
    };
    let bytes = |name: &str| {
        let found = entry
            .bin_attrs
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name));
        found
            .and_then(|(_, values)| values.first().map(Vec::as_slice))
            // Random bytes that happen to be valid text.
            .or_else(|| text(name).map(String::as_bytes))
            .filter(|value| !value.is_empty())
    };
    let identifier = IDENTIFIERS.iter().find_map(|name| {
        let value = data_encoding::HEXLOWER.encode(bytes(name)?);
        Some(format!("{name}:{value}"))
    })?;
    let disabled = text("userAccountControl")
        .and_then(|flags| flags.parse::<i64>().ok())
        .is_some_and(|flags| flags & DISABLED != 0);
    Some(Person {
        identifier,
        email: text("mail").cloned(),
        disabled,
        name: entry.dn,
    })
}

/// A condition for exactly the person with this identifier.
fn by_identifier(identifier: &str) -> Option<String> {
    let (name, value) = identifier.split_once(':')?;
    let name = IDENTIFIERS.iter().find(|known| **known == name)?;
    let value = data_encoding::HEXLOWER.decode(value.as_bytes()).ok()?;
    let escaped: String = value.iter().map(|byte| format!("\\{byte:02x}")).collect();
    Some(format!("({name}={escaped})"))
}

/// A condition for a name that somebody typed.
fn by_name(name: &str) -> String {
    let name = ldap_escape(name);
    let names: String = NAMES
        .iter()
        .map(|attribute| format!("({attribute}={name})"))
        .collect();
    format!("(|{names})")
}

impl Connection {
    /// Connects as the account for searching.
    async fn open(&self) -> Result<Ldap, Problem> {
        // An empty password would make it an anonymous connection.
        if !is_address(&self.address) || self.password.is_empty() {
            return Err(Problem::Account);
        }
        let settings = LdapConnSettings::new()
            .set_conn_timeout(TIMEOUT)
            // Ignored for `ldaps`, which is encrypted from the beginning.
            .set_starttls(true);
        let (connection, mut ldap) = LdapConnAsync::with_settings(settings, &self.address).await?;
        tokio::spawn(async move { connection.drive().await });
        match ldap.simple_bind(&self.account, &self.password).await?.rc {
            0 => Ok(ldap),
            rc if TROUBLES.contains(&rc) => Err(Problem::Unreachable),
            _ => Err(Problem::Account),
        }
    }

    /// The people who match the condition and the filter of the configuration.
    async fn find(
        &self,
        ldap: &mut Ldap,
        condition: &str,
        limit: i32,
    ) -> Result<Vec<Person>, Problem> {
        let attributes = [IDENTIFIERS.as_slice(), &["mail", "userAccountControl"]].concat();
        let filter = format!("(&{}{condition})", self.directory.filter);
        let result = ldap
            .with_search_options(SearchOptions::new().sizelimit(limit))
            .search(&self.directory.base, Scope::Subtree, &filter, attributes)
            .await?;
        match result.1.rc {
            // Reaching the limit is not a failure.
            0 | SIZE_LIMIT => {}
            NO_SUCH_OBJECT | INVALID_NAME => return Err(Problem::Nobody),
            _ => return Err(Problem::Unreachable),
        }
        Ok(result
            .0
            .into_iter()
            .filter(|entry| !entry.is_ref() && !entry.is_intermediate())
            .filter_map(|entry| person(SearchEntry::construct(entry)))
            .collect())
    }

    /// The group with this distinguished name.
    async fn group_at(
        &self,
        ldap: &mut Ldap,
        base: &str,
        scope: Scope,
        condition: &str,
    ) -> Result<Option<Group>, Unavailable> {
        let filter = format!("(&{GROUPS}{condition})");
        let result = ldap
            .with_search_options(SearchOptions::new().sizelimit(2))
            .search(base, scope, &filter, IDENTIFIERS)
            .await?;
        match result.1.rc {
            0 | SIZE_LIMIT => {}
            NO_SUCH_OBJECT | INVALID_NAME => return Ok(None),
            _ => return Err(Unavailable),
        }
        let mut found = result
            .0
            .into_iter()
            .filter(|entry| !entry.is_ref() && !entry.is_intermediate())
            .filter_map(|entry| person(SearchEntry::construct(entry)));
        let first = found.next();
        // Two with the same identifier: nobody can say which one is meant.
        if found.next().is_some() {
            return Ok(None);
        }
        Ok(first.map(|entry| Group {
            identifier: entry.identifier,
            name: entry.name,
        }))
    }

    /// The group with this distinguished name, and whether it has members that can be seen.
    pub(crate) async fn find_group(
        &self,
        name: &str,
    ) -> Result<Option<(Group, bool)>, Unavailable> {
        limited(async {
            let mut ldap = self.open().await?;
            let Some(found) = self.group_at(&mut ldap, name, Scope::Base, "").await? else {
                return Ok(None);
            };
            let (members, _) = ldap
                .search(name, Scope::Base, "(|(member=*)(uniqueMember=*))", ["1.1"])
                .await?
                .success()?;
            let _ = ldap.unbind().await;
            Ok(Some((found, !members.is_empty())))
        })
        .await
    }

    /// Where a known group is now. It may have been moved.
    async fn locate(&self, ldap: &mut Ldap, group: &Group) -> Result<Option<String>, Unavailable> {
        let condition = by_identifier(&group.identifier).ok_or(Unavailable)?;
        let same = self.group_at(ldap, &group.name, Scope::Base, &condition);
        if let Some(found) = same.await? {
            return Ok(Some(found.name));
        }
        let base = &self.directory.base;
        let moved = self.group_at(ldap, base, Scope::Subtree, &condition);
        Ok(moved.await?.map(|found| found.name))
    }

    /// Whether a group contains somebody. In Active Directory also through other groups, a
    /// condition that other directories do not know and skip.
    async fn contains(ldap: &mut Ldap, group: &str, person: &str) -> Result<bool, Unavailable> {
        let person = ldap_escape(person);
        let filter =
            format!("(|(member={person})(uniqueMember={person})(member:{NESTED}:={person}))");
        let (found, _) = ldap
            .search(group, Scope::Base, &filter, ["1.1"])
            .await?
            .success()?;
        Ok(!found.is_empty())
    }

    /// Which of the people belong to which of the groups. Groups that the directory does not
    /// find are left out, and so is who cannot be told apart. People who are missing or
    /// disabled belong nowhere. Fails unless the directory certainly works.
    pub(crate) async fn memberships(
        &self,
        groups: &[Group],
        people: &[String],
    ) -> Result<Memberships, Unavailable> {
        self.check().await?;
        let mut ldap = limited(self.open()).await?;
        let mut places = Vec::new();
        for group in groups {
            match limited(self.locate(&mut ldap, group)).await? {
                Some(name) => places.push(Group {
                    identifier: group.identifier.clone(),
                    name,
                }),
                None => tracing::warn!("a directory does not know a linked group any more"),
            }
        }
        let mut answers = HashMap::new();
        for identifier in people {
            let condition = by_identifier(identifier).ok_or(Unavailable)?;
            let mut found = limited(self.find(&mut ldap, &condition, 2)).await?;
            if found.len() > 1 {
                continue;
            }
            found.retain(|person| !person.disabled);
            let mut answer = Vec::new();
            for group in &places {
                let belongs = match found.as_slice() {
                    [person] => {
                        limited(Self::contains(&mut ldap, &group.name, &person.name)).await?
                    }
                    _ => false,
                };
                answer.push((group.identifier.clone(), belongs));
            }
            answers.insert(identifier.clone(), answer);
        }
        let _ = ldap.unbind().await;
        Ok(Memberships {
            groups: places,
            answers,
        })
    }

    /// Groups whose name contains the text, wherever they are in the domain. At most
    /// [`MAX_FOUND`], in no particular order if there are more.
    pub(crate) async fn search_groups(
        &self,
        text: &str,
    ) -> Result<Vec<DirectoryGroup>, Unavailable> {
        let text = ldap_escape(text);
        let filter = format!("(&{GROUPS}(cn=*{text}*))");
        limited(async {
            let mut ldap = self.open().await?;
            let result = ldap
                .with_search_options(SearchOptions::new().sizelimit(MAX_FOUND))
                .search(
                    domain_of(&self.directory.base),
                    Scope::Subtree,
                    &filter,
                    ["cn"],
                )
                .await?;
            let _ = ldap.unbind().await;
            if !matches!(result.1.rc, 0 | SIZE_LIMIT) {
                return Err(Unavailable);
            }
            let mut found: Vec<_> = result
                .0
                .into_iter()
                .filter(|entry| !entry.is_ref() && !entry.is_intermediate())
                .map(SearchEntry::construct)
                .filter_map(|entry| {
                    let (_, names) = entry
                        .attrs
                        .iter()
                        .find(|(name, _)| name.eq_ignore_ascii_case("cn"))?;
                    Some(DirectoryGroup {
                        title: names.first()?.clone(),
                        name: entry.dn,
                    })
                })
                .collect();
            found.sort_by_key(|group| (group.title.to_lowercase(), group.name.clone()));
            Ok(found)
        })
        .await
    }

    /// Whether the configuration works. It has to find somebody.
    pub(crate) async fn check(&self) -> Result<(), Problem> {
        limited(async {
            let mut ldap = self.open().await?;
            let found = self.find(&mut ldap, "", 1).await?;
            let _ = ldap.unbind().await;
            if found.is_empty() {
                Err(Problem::Nobody)
            } else {
                Ok(())
            }
        })
        .await
    }

    /// Checks name and password. Asks `may_try` with the identifier of the person first.
    pub(crate) async fn verify(
        &self,
        name: &str,
        password: &str,
        may_try: impl Fn(&str) -> bool,
    ) -> Result<Answer, Unavailable> {
        // Directories accept an empty password as an anonymous connection.
        if name.is_empty() || password.is_empty() {
            return Ok(Answer::Refused);
        }
        limited(async {
            let mut ldap = self.open().await?;
            let mut found = self.find(&mut ldap, &by_name(name), 2).await?;
            // Several people with the same name: nobody can say who is meant.
            let person = if found.len() == 1 { found.pop() } else { None };
            let Some(person) = person.filter(|person| !person.disabled) else {
                // The time must not tell who exists, so somebody who does not is tried.
                let nobody = format!("cn=nobody,{}", self.directory.base);
                ldap.simple_bind(&nobody, password).await?;
                let _ = ldap.unbind().await;
                return Ok(Answer::Refused);
            };
            if !may_try(&person.identifier) {
                let _ = ldap.unbind().await;
                return Ok(Answer::TooManyAttempts);
            }
            let answer = ldap.simple_bind(&person.name, password).await?;
            let _ = ldap.unbind().await;
            match answer.rc {
                0 => Ok(Answer::Proven(person)),
                rc if TROUBLES.contains(&rc) => Err(Unavailable),
                // Wrong, expired, locked and so on: only the log of the directory tells.
                _ => Ok(Answer::Refused),
            }
        })
        .await
    }

    /// Those of the identifiers who are missing, disabled or no longer match the filter.
    /// Fails unless the directory certainly works.
    pub(crate) async fn missing(&self, identifiers: &[String]) -> Result<Vec<String>, Unavailable> {
        // A changed base or lost rights look like an empty directory.
        self.check().await?;
        let mut ldap = limited(self.open()).await?;
        let mut missing = Vec::new();
        for identifier in identifiers {
            let condition = by_identifier(identifier).ok_or(Unavailable)?;
            let found = limited(self.find(&mut ldap, &condition, 2)).await?;
            if !found.iter().any(|person| !person.disabled) {
                missing.push(identifier.clone());
            }
        }
        let _ = ldap.unbind().await;
        Ok(missing)
    }
}

async fn limited<T, E: From<Problem>>(action: impl Future<Output = Result<T, E>>) -> Result<T, E> {
    tokio::time::timeout(TIMEOUT, action)
        .await
        .unwrap_or_else(|_| Err(Problem::Unreachable.into()))
}

/// The whole domain that a place belongs to. Groups are often kept beside the people.
fn domain_of(base: &str) -> &str {
    let mut start = base.len();
    let mut found = base;
    for part in base.rsplit(',') {
        start -= part.len();
        if !part.trim_start().to_ascii_lowercase().starts_with("dc=") {
            break;
        }
        found = &base[start..];
        start = start.saturating_sub(1);
    }
    found.trim_start()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_domain_of_a_place_is_found() {
        for (base, expected) in [
            ("OU=Staff,DC=example,DC=com", "DC=example,DC=com"),
            ("ou=a\\,b, dc=example , dc=com", "dc=example , dc=com"),
            ("dc=example,dc=com", "dc=example,dc=com"),
            // Without a domain, only the place itself.
            ("ou=staff,o=example", "ou=staff,o=example"),
            ("dc=odd,o=example", "dc=odd,o=example"),
        ] {
            assert_eq!(domain_of(base), expected);
        }
    }

    #[test]
    fn addresses_are_checked() {
        for (address, expected) in [
            ("ldaps://dc.example.com", true),
            ("ldap://dc.example.com:389/", true),
            ("https://dc.example.com", false),
            ("ldapi:///var/run/ldap", false),
            ("ldaps://user:secret@dc.example.com", false),
            ("ldaps://dc.example.com/dc=example", false),
            ("ldaps://", false),
        ] {
            assert_eq!(is_address(address), expected, "{address}");
        }
    }

    #[test]
    fn names_cannot_change_the_filter() {
        let condition = by_name("*)(uid=admin");
        assert!(!condition.contains('*'));
        assert_eq!(condition.matches('(').count(), 1 + NAMES.len());
    }

    #[test]
    fn identifiers_are_exact() {
        assert_eq!(
            by_identifier("objectGUID:2a00ff").unwrap(),
            r"(objectGUID=\2a\00\ff)"
        );
        for wrong in ["", "objectGUID", "uid:2a", "objectGUID:*", "objectGUID:2"] {
            assert_eq!(by_identifier(wrong), None, "{wrong}");
        }
    }
}
