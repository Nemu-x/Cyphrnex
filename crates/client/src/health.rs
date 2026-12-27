//! Finds records that need attention. Everything happens on the device.

use std::collections::HashMap;

use cyphrnex_vault::{ExposeSecret, Item, ItemKind, password_strength};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

const OLD_SECONDS: i64 = 365 * 24 * 60 * 60;
/// Below this, guessing is realistic if a website loses its password database.
const MIN_STRENGTH: u8 = 3;

/// What is wrong with one record. Contains no secrets.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)]
pub struct Finding {
    /// The record.
    pub record: Uuid,
    /// The password is easy to guess.
    pub weak: bool,
    /// How many other records use the same password.
    pub reused: usize,
    /// Another record has the same website and user name.
    pub duplicate: bool,
    /// A website login without a one-time code. The website may not offer any.
    pub without_otp: bool,
    /// An address without encryption.
    pub insecure_url: bool,
    /// Not changed for a year.
    pub old: bool,
    /// A secret is still the same as when someone who could read it lost access.
    pub exposed: bool,
}

/// What the check needs to know about a record.
pub(crate) struct Record<'a> {
    pub(crate) id: Uuid,
    pub(crate) item: &'a Item,
    pub(crate) updated_at: i64,
    pub(crate) exposed: bool,
}

fn value<'a>(item: &'a Item, name: &str) -> Option<&'a str> {
    item.fields
        .iter()
        .find(|field| field.name == name)
        .map(|field| field.value.expose_secret())
        .filter(|value| !value.is_empty())
}

/// Scheme and path do not matter for telling whether two logins are the same.
fn site(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .to_lowercase()
}

/// Checks all records that have a password, and warns about any exposed secret. `now` and the
/// times are Unix seconds.
pub(crate) fn check<'a>(records: impl Iterator<Item = Record<'a>>, now: i64) -> Vec<Finding> {
    // Hashes, so that no further copies of the passwords appear in memory.
    let records: Vec<_> = records
        .filter_map(|record| {
            let password = value(record.item, "password").or(record.exposed.then_some(""))?;
            let hash: [u8; 32] = Sha256::digest(password.as_bytes()).into();
            Some((record, password, hash))
        })
        .collect();
    let mut uses = HashMap::<_, usize>::new();
    let mut logins = HashMap::<_, usize>::new();
    let login = |item: &Item| {
        let site = site(item.urls.first()?);
        Some((site, value(item, "username")?.to_lowercase()))
    };
    for (Record { item, .. }, password, hash) in &records {
        if password.is_empty() {
            continue;
        }
        *uses.entry(*hash).or_default() += 1;
        if let Some(login) = login(item) {
            *logins.entry(login).or_default() += 1;
        }
    }
    records
        .iter()
        .map(|(record, password, hash)| {
            let item = record.item;
            if password.is_empty() {
                return Finding {
                    record: record.id,
                    weak: false,
                    reused: 0,
                    duplicate: false,
                    without_otp: false,
                    insecure_url: false,
                    old: false,
                    exposed: true,
                };
            }
            let mut related: Vec<&str> = vec![&item.title];
            related.extend(value(item, "username"));
            related.extend(item.urls.iter().map(String::as_str));
            let is_website = item.kind == ItemKind::WebsiteLogin;
            Finding {
                record: record.id,
                weak: password_strength(password, &related) < MIN_STRENGTH,
                reused: uses[hash] - 1,
                duplicate: login(item).is_some_and(|login| logins[&login] > 1),
                without_otp: is_website && item.otps.is_empty(),
                insecure_url: item
                    .urls
                    .iter()
                    .any(|url| url.to_ascii_lowercase().starts_with("http://")),
                old: now - record.updated_at > OLD_SECONDS,
                exposed: record.exposed,
            }
        })
        .filter(|finding| {
            finding.weak
                || finding.reused > 0
                || finding.duplicate
                || finding.without_otp
                || finding.insecure_url
                || finding.old
                || finding.exposed
        })
        .collect()
}
