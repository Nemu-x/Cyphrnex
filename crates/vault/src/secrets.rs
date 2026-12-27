//! Since when the secrets of a record are the same, counted in versions of the collection key.
//!
//! The key of a collection gets a new version whenever somebody loses access. A secret that
//! is older than that may be known to them, however often the rest of the record changed.
//! Everything stays inside the encrypted record, because a comparable value outside would
//! tell others which secrets are the same. See ADR 0021.

use secrecy::{ExposeSecret, SecretString};

use crate::{FieldKind, Item};

/// Known to somebody without access already before it came to its collection.
const EXPOSED_BEFORE: u32 = 0;

/// The key version since which each value is the same, in the order of the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretVersions {
    /// For all fields: a visible value can become concealed later.
    pub fields: Vec<u32>,
    /// For authenticator entries.
    pub otps: Vec<u32>,
    /// For files.
    pub attachments: Vec<u32>,
    /// For the notes, also if there are none.
    pub notes: u32,
}

impl SecretVersions {
    fn each(item: &Item, version: u32) -> Self {
        Self {
            fields: vec![version; item.fields.len()],
            otps: vec![version; item.otps.len()],
            attachments: vec![version; item.attachments.len()],
            notes: version,
        }
    }

    pub(crate) fn fits(&self, item: &Item) -> bool {
        self.fields.len() == item.fields.len()
            && self.otps.len() == item.otps.len()
            && self.attachments.len() == item.attachments.len()
    }

    fn all(&mut self) -> impl Iterator<Item = &mut u32> {
        let lists = [&mut self.fields, &mut self.otps, &mut self.attachments];
        lists
            .into_iter()
            .flatten()
            .chain(std::iter::once(&mut self.notes))
    }
}

fn is_empty(text: Option<&SecretString>) -> bool {
    text.is_none_or(|text| text.expose_secret().is_empty())
}

impl Item {
    /// The versions of a record that was encrypted with version `key_version` of the key.
    fn versions(&self, key_version: u32) -> SecretVersions {
        let mut versions = match &self.secret_versions {
            Some(versions) if versions.fits(self) => versions.clone(),
            _ => SecretVersions::each(self, key_version),
        };
        // Nothing can be newer than the record.
        for version in versions.all() {
            *version = (*version).min(key_version);
        }
        versions
    }

    fn set_versions(&mut self, mut versions: SecretVersions, key_version: u32) {
        // Most records need no list.
        let new = versions.all().all(|version| *version == key_version);
        self.secret_versions = (!new).then_some(versions);
    }

    /// The oldest version among the secrets, or none without secrets. Notes only count if
    /// there is nothing else: hardly anybody keeps the secret there and something else in a
    /// concealed field, and otherwise harmless remarks would never stop warning.
    #[must_use]
    pub fn oldest_secret(&self, key_version: u32) -> Option<u32> {
        let versions = self.versions(key_version);
        let concealed = self
            .fields
            .iter()
            .zip(&versions.fields)
            .filter(|(field, _)| {
                field.kind == FieldKind::Concealed && !is_empty(Some(&field.value))
            })
            .map(|(_, version)| *version);
        concealed
            .chain(versions.otps.iter().copied())
            .chain(versions.attachments.iter().copied())
            .min()
            .or_else(|| (!is_empty(self.notes.as_ref())).then_some(versions.notes))
    }

    /// Takes over since when the secrets are the same from the content before, which was
    /// encrypted with `old_version`. Changed ones count from `key_version` on.
    pub fn follow(&mut self, old: &Self, old_version: u32, key_version: u32) {
        let known = old.versions(old_version);
        let oldest = |matching: &mut dyn Iterator<Item = u32>| matching.min();
        let fields = self.fields.iter().map(|field| {
            // Whatever the field is called now.
            let same = old
                .fields
                .iter()
                .zip(&known.fields)
                .filter(|(old, _)| old.value.expose_secret() == field.value.expose_secret());
            oldest(&mut same.map(|(_, version)| *version)).unwrap_or(key_version)
        });
        let otps = self.otps.iter().map(|otp| {
            let same = old.otps.iter().zip(&known.otps);
            let same = same.filter(|(old, _)| old.is_same_enrolment(otp));
            oldest(&mut same.map(|(_, version)| *version)).unwrap_or(key_version)
        });
        let attachments = self.attachments.iter().map(|file| {
            let same = old.attachments.iter().zip(&known.attachments);
            let same = same.filter(|(old, _)| old.id == file.id);
            oldest(&mut same.map(|(_, version)| *version)).unwrap_or(key_version)
        });
        let versions = SecretVersions {
            fields: fields.collect(),
            otps: otps.collect(),
            attachments: attachments.collect(),
            // A corrected word does not mean that a secret in the text is a new one.
            notes: if is_empty(old.notes.as_ref()) {
                key_version
            } else {
                known.notes
            },
        };
        self.set_versions(versions, key_version);
    }

    /// Prepares the record for another collection, whose key versions mean something else.
    /// `present` is the version of the old collection, or none if somebody without access
    /// knows even that one.
    pub fn transfer(&mut self, old_version: u32, present: Option<u32>, key_version: u32) {
        let mut versions = self.versions(old_version);
        for version in versions.all() {
            let secure = present.is_some_and(|present| *version >= present);
            *version = if secure { key_version } else { EXPOSED_BEFORE };
        }
        self.set_versions(versions, key_version);
    }

    /// Counts all secrets as new, because a person says that they are, or need not be.
    pub fn renew_secrets(&mut self) {
        self.secret_versions = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Field, ItemKind, TotpConfig};

    fn field(name: &str, value: &str, kind: FieldKind) -> Field {
        Field {
            name: name.into(),
            value: value.to_owned().into(),
            kind,
        }
    }

    fn login() -> Item {
        Item {
            kind: ItemKind::WebsiteLogin,
            title: "Example".into(),
            urls: Vec::new(),
            fields: vec![
                field("username", "alice", FieldKind::Text),
                field("password", "one", FieldKind::Concealed),
                field("pin", "1234", FieldKind::Concealed),
            ],
            otps: vec![TotpConfig::with_defaults("GEZDGNBVGY3TQOJQ").unwrap()],
            tags: Vec::new(),
            favorite: false,
            notes: Some("remark".to_owned().into()),
            attachments: Vec::new(),
            secret_versions: None,
        }
    }

    #[test]
    fn only_new_values_make_a_secret_new() {
        let old = login();
        let mut item = old.clone();
        item.title = "Other".into();
        item.tags.push("work".into());
        item.notes = Some("another remark".to_owned().into());
        item.fields[1].name = "secret".into();
        item.fields[0].value = "bob".to_owned().into();
        item.follow(&old, 1, 2);
        assert_eq!(item.oldest_secret(2), Some(1));

        // One of three is not enough.
        let mut half = item.clone();
        half.fields[1].value = "two".to_owned().into();
        half.follow(&item, 2, 2);
        assert_eq!(half.oldest_secret(2), Some(1));
        let versions = half.secret_versions.clone().unwrap();
        assert_eq!(versions.fields, [2, 2, 1]);

        let mut whole = half.clone();
        whole.fields[2].value = "5678".to_owned().into();
        whole.otps.clear();
        whole.follow(&half, 2, 2);
        assert_eq!(whole.oldest_secret(2), Some(2));

        // Written down as an old revision, the old password comes back.
        let mut restored = item.clone();
        restored.follow(&item, 2, 3);
        assert_eq!(restored.oldest_secret(3), Some(1));
    }

    #[test]
    fn values_cannot_hide() {
        let mut old = login();
        old.otps.clear();
        old.fields.truncate(2);
        // Shown for one revision, and copied to another field.
        let mut shown = old.clone();
        shown.fields[1].kind = FieldKind::Text;
        shown.follow(&old, 1, 2);
        let mut hidden = shown.clone();
        hidden.fields = vec![field("new", "one", FieldKind::Concealed)];
        hidden.follow(&shown, 2, 2);
        assert_eq!(hidden.oldest_secret(2), Some(1));
        // A list that does not fit proves nothing.
        hidden.secret_versions.as_mut().unwrap().fields.clear();
        assert_eq!(hidden.oldest_secret(1), Some(1));
        // Nothing can be newer than the record.
        hidden.secret_versions = Some(SecretVersions::each(&hidden, 9));
        assert_eq!(hidden.oldest_secret(2), Some(2));
    }

    #[test]
    fn notes_count_only_alone() {
        let mut item = login();
        item.fields.truncate(1);
        item.otps.clear();
        assert_eq!(item.oldest_secret(1), Some(1));
        let mut edited = item.clone();
        edited.notes = Some("remark, corrected".to_owned().into());
        edited.follow(&item, 1, 2);
        assert_eq!(edited.oldest_secret(2), Some(1));
        edited.renew_secrets();
        assert_eq!(edited.oldest_secret(2), Some(2));
        edited.notes = None;
        assert_eq!(edited.oldest_secret(2), None);
    }

    #[test]
    fn exposure_moves_along() {
        let mut item = login();
        item.transfer(1, Some(2), 7);
        assert_eq!(item.oldest_secret(7), Some(EXPOSED_BEFORE));
        let mut fresh = login();
        fresh.transfer(2, Some(2), 7);
        assert_eq!(fresh.oldest_secret(7), Some(7));
        assert!(fresh.secret_versions.is_none());
        let mut leaking = login();
        leaking.transfer(2, None, 7);
        assert_eq!(leaking.oldest_secret(7), Some(EXPOSED_BEFORE));
    }
}
