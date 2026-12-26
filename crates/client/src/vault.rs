//! The decrypted vault, kept in memory until it is dropped.

use std::collections::{BTreeMap, HashMap};

use cyphrnex_crypto::{
    AccountContext, AccountKey, CollectionContext, CollectionKey, EncryptedRecord, RecordContext,
    Scope, SigningKeyPair, SigningPublicKey, decrypt_collection_name, unwrap_personal_key,
};
use cyphrnex_protocol::{self as protocol, SaveRecord};
use cyphrnex_vault::{ExposeSecret, Field, FieldKind, Item, ItemKind, SecretString, TotpConfig};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{ClientError, account::id};

/// What a list may show: nothing concealed, only whether it exists.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    /// The record.
    pub id: Uuid,
    /// Record type.
    pub kind: ItemKind,
    /// Display name.
    pub title: String,
    /// Associated URLs.
    pub urls: Vec<String>,
    /// Tags.
    pub tags: Vec<String>,
    /// Favorite mark.
    pub favorite: bool,
    /// Fields, without concealed values.
    pub fields: Vec<FieldSummary>,
    /// Authenticator entries, without secrets.
    pub otps: Vec<OtpSummary>,
    /// Whether there are notes.
    pub has_notes: bool,
}

/// A field without its concealed value.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldSummary {
    /// Field label.
    pub name: String,
    /// Whether the value has to be revealed explicitly.
    pub concealed: bool,
    /// Only set for visible fields.
    pub value: Option<String>,
}

/// An authenticator entry without its secret.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OtpSummary {
    /// Service name.
    pub issuer: String,
    /// Account label.
    pub account: String,
    /// Code lifetime in seconds.
    pub period: u64,
}

/// A new or changed record from an editor. `keep` refers to the position in the
/// stored record, so that unchanged secrets never have to leave the core.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Draft {
    /// The record to change, or none for a new one.
    pub id: Option<Uuid>,
    /// Record type.
    pub kind: ItemKind,
    /// Display name.
    pub title: String,
    /// Associated URLs.
    pub urls: Vec<String>,
    /// Tags.
    pub tags: Vec<String>,
    /// Favorite mark.
    pub favorite: bool,
    /// All fields.
    pub fields: Vec<DraftField>,
    /// All authenticator entries.
    pub otps: Vec<DraftOtp>,
    /// Notes, or none to keep the stored ones.
    pub notes: Option<SecretString>,
}

/// A field from an editor.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DraftField {
    /// Field label.
    pub name: String,
    /// Whether the value is concealed.
    pub concealed: bool,
    /// The new value, or none to keep the stored one.
    pub value: Option<SecretString>,
    /// Position of the stored value to keep.
    pub keep: Option<usize>,
}

/// An authenticator entry from an editor.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DraftOtp {
    /// Position of the stored entry to keep.
    pub keep: Option<usize>,
    /// A new `otpauth://` URI or Base32 secret.
    pub secret: Option<SecretString>,
    /// Service name for a Base32 secret. The record title is used without it.
    #[serde(default)]
    pub issuer: String,
    /// Account label for a Base32 secret.
    #[serde(default)]
    pub account: String,
}

/// A record that is encrypted but not stored yet.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedSave {
    /// The collection to store it in.
    pub collection: Uuid,
    /// The record.
    pub record: Uuid,
    /// The message for the server.
    pub body: SaveRecord,
}

/// The outcome of loading.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct LoadReport {
    /// Records and collections that failed verification, or were rolled back.
    pub rejected: usize,
}

struct OpenCollection {
    key: CollectionKey,
    context: CollectionContext,
    name: String,
}

struct Entry {
    collection: Uuid,
    revision: u64,
    item: Item,
}

/// An unlocked account. Dropping it locks the vault.
pub struct Vault {
    account: Uuid,
    email: String,
    context: AccountContext,
    account_key: AccountKey,
    signing: SigningKeyPair,
    signing_public: SigningPublicKey,
    collections: BTreeMap<Uuid, OpenCollection>,
    entries: BTreeMap<Uuid, Entry>,
    pending: HashMap<Uuid, Entry>,
}

impl Vault {
    pub(crate) fn new(
        account: Uuid,
        email: String,
        context: AccountContext,
        account_key: AccountKey,
        signing: SigningKeyPair,
    ) -> Self {
        Self {
            account,
            email,
            context,
            account_key,
            // Derived from the private key, not taken from the server.
            signing_public: signing.public(),
            signing,
            collections: BTreeMap::new(),
            entries: BTreeMap::new(),
            pending: HashMap::new(),
        }
    }

    /// Email address of the account.
    pub fn email(&self) -> &str {
        &self.email
    }

    /// Replaces the content with what the server returned. Data that cannot be
    /// verified is left out and counted.
    pub fn load(&mut self, vault: &protocol::Vault) -> LoadReport {
        let mut report = LoadReport::default();
        let previous = std::mem::take(&mut self.entries);
        self.collections.clear();
        for collection in &vault.collections {
            match self.open_collection(collection) {
                Ok(open) => {
                    self.collections.insert(collection.id, open);
                }
                Err(_) => report.rejected += 1,
            }
        }
        for record in &vault.records {
            let seen = previous.get(&record.id).map_or(0, |entry| entry.revision);
            match self.open_record(record) {
                Ok(entry) if entry.revision >= seen => {
                    self.entries.insert(record.id, entry);
                }
                _ => report.rejected += 1,
            }
        }
        report
    }

    fn open_collection(
        &self,
        collection: &protocol::Collection,
    ) -> Result<OpenCollection, ClientError> {
        let context = CollectionContext {
            scope: Scope::Personal(id(self.account)),
            collection: id(collection.id),
            key_version: collection.key_version,
        };
        let key = unwrap_personal_key(
            collection.wrapped_key.as_ref(),
            &context,
            &self.account_key,
            &self.context,
        )?;
        let name = decrypt_collection_name(
            collection.name.as_ref(),
            &key,
            &context,
            collection.name_revision,
        )?;
        let name = String::from_utf8(name.expose_secret().to_vec())
            .map_err(|_| ClientError::UntrustedServer)?;
        Ok(OpenCollection { key, context, name })
    }

    fn open_record(&self, record: &protocol::Record) -> Result<Entry, ClientError> {
        let collection = self
            .collections
            .get(&record.collection)
            .ok_or(ClientError::UntrustedServer)?;
        // A personal vault has a single author.
        if record.author != self.account || record.key_version != collection.context.key_version {
            return Err(ClientError::UntrustedServer);
        }
        let content = EncryptedRecord::from_bytes(record.data.as_ref())?.open(
            &RecordContext {
                collection: collection.context,
                record: id(record.id),
                revision: record.revision,
            },
            &collection.key,
            id(record.author),
            &self.signing_public,
        )?;
        Ok(Entry {
            collection: record.collection,
            revision: record.revision,
            item: Item::from_document(content.expose_secret())?,
        })
    }

    /// Names of all collections.
    pub fn collection_names(&self) -> impl Iterator<Item = &str> {
        self.collections
            .values()
            .map(|collection| collection.name.as_str())
    }

    /// Describes all records without concealed values.
    pub fn summaries(&self) -> Vec<Summary> {
        self.entries
            .iter()
            .map(|(&id, entry)| summarize(id, &entry.item))
            .collect()
    }

    fn item(&self, record: Uuid) -> Result<&Item, ClientError> {
        self.entries
            .get(&record)
            .map(|entry| &entry.item)
            .ok_or(ClientError::UnknownRecord)
    }

    /// Returns one field value.
    pub fn reveal_field(&self, record: Uuid, index: usize) -> Result<&str, ClientError> {
        self.item(record)?
            .fields
            .get(index)
            .map(|field| field.value.expose_secret())
            .ok_or(ClientError::UnknownRecord)
    }

    /// Returns the notes.
    pub fn reveal_notes(&self, record: Uuid) -> Result<&str, ClientError> {
        Ok(self
            .item(record)?
            .notes
            .as_ref()
            .map_or("", |notes| notes.expose_secret()))
    }

    /// Returns one authenticator entry.
    pub fn otp(&self, record: Uuid, index: usize) -> Result<&TotpConfig, ClientError> {
        self.item(record)?
            .otps
            .get(index)
            .ok_or(ClientError::UnknownRecord)
    }

    /// Encrypts a new or changed record. Call [`Self::commit`] once it is stored.
    pub fn prepare(&mut self, draft: Draft) -> Result<PreparedSave, ClientError> {
        let stored = match draft.id {
            Some(record) => Some(
                self.entries
                    .get(&record)
                    .ok_or(ClientError::UnknownRecord)?,
            ),
            None => None,
        };
        let record = draft.id.unwrap_or_else(Uuid::new_v4);
        let revision = stored.map_or(1, |entry| entry.revision + 1);
        let collection_id = match stored {
            Some(entry) => entry.collection,
            // An account has exactly one collection until there are organizations.
            None => *self
                .collections
                .keys()
                .next()
                .ok_or(ClientError::UntrustedServer)?,
        };
        let item = apply(draft, stored.map(|entry| &entry.item))?;
        if self.has_duplicate_otp(record, &item) {
            return Err(ClientError::DuplicateOtp);
        }
        let collection = self
            .collections
            .get(&collection_id)
            .ok_or(ClientError::UntrustedServer)?;
        let data = EncryptedRecord::seal(
            &item.to_document()?,
            &RecordContext {
                collection: collection.context,
                record: id(record),
                revision,
            },
            &collection.key,
            id(self.account),
            &self.signing,
        )?
        .to_bytes();
        let body = SaveRecord {
            key_version: collection.context.key_version,
            revision,
            data: data.into(),
        };
        self.pending.insert(
            record,
            Entry {
                collection: collection_id,
                revision,
                item,
            },
        );
        Ok(PreparedSave {
            collection: collection_id,
            record,
            body,
        })
    }

    /// Whether an authenticator entry occurs twice, here or in another record.
    fn has_duplicate_otp(&self, record: Uuid, item: &Item) -> bool {
        let others = self
            .entries
            .iter()
            .filter(|(id, _)| **id != record)
            .flat_map(|(_, entry)| &entry.item.otps);
        item.otps.iter().enumerate().any(|(index, otp)| {
            item.otps[..index]
                .iter()
                .chain(others.clone())
                .any(|other| other.is_same_enrolment(otp))
        })
    }

    /// Applies a prepared change after the server stored it.
    pub fn commit(&mut self, record: Uuid) -> Result<(), ClientError> {
        let entry = self
            .pending
            .remove(&record)
            .ok_or(ClientError::UnknownRecord)?;
        self.entries.insert(record, entry);
        Ok(())
    }

    /// Collection and revision of a record, needed to delete it.
    pub fn location(&self, record: Uuid) -> Result<(Uuid, u64), ClientError> {
        self.entries
            .get(&record)
            .map(|entry| (entry.collection, entry.revision))
            .ok_or(ClientError::UnknownRecord)
    }

    /// Forgets a record after the server deleted it.
    pub fn remove(&mut self, record: Uuid) {
        self.entries.remove(&record);
        self.pending.remove(&record);
    }
}

fn summarize(id: Uuid, item: &Item) -> Summary {
    Summary {
        id,
        kind: item.kind,
        title: item.title.clone(),
        urls: item.urls.clone(),
        tags: item.tags.clone(),
        favorite: item.favorite,
        fields: item
            .fields
            .iter()
            .map(|field| {
                let concealed = field.kind == FieldKind::Concealed;
                FieldSummary {
                    name: field.name.clone(),
                    concealed,
                    value: (!concealed).then(|| field.value.expose_secret().to_owned()),
                }
            })
            .collect(),
        otps: item
            .otps
            .iter()
            .map(|otp| OtpSummary {
                issuer: otp.issuer.clone().unwrap_or_default(),
                account: otp.account.clone(),
                period: otp.period(),
            })
            .collect(),
        has_notes: item.notes.is_some(),
    }
}

fn trimmed(texts: Vec<String>) -> Vec<String> {
    texts
        .into_iter()
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
        .collect()
}

fn apply(draft: Draft, stored: Option<&Item>) -> Result<Item, ClientError> {
    let title = draft.title.trim().to_owned();
    if title.is_empty() {
        return Err(ClientError::MissingTitle);
    }
    let fields = draft
        .fields
        .into_iter()
        .map(|field| {
            let value = match (field.value, field.keep) {
                (Some(value), _) => value,
                (None, Some(index)) => stored
                    .and_then(|item| item.fields.get(index))
                    .ok_or(ClientError::UnknownRecord)?
                    .value
                    .clone(),
                (None, None) => return Err(ClientError::UnknownRecord),
            };
            Ok(Field {
                name: field.name,
                value,
                kind: if field.concealed {
                    FieldKind::Concealed
                } else {
                    FieldKind::Text
                },
            })
        })
        .collect::<Result<_, _>>()?;
    let otps = draft
        .otps
        .into_iter()
        .map(|otp| match (&otp.secret, otp.keep) {
            (Some(secret), _) => parse_otp(secret.expose_secret(), &otp, &title),
            (None, Some(index)) => stored
                .and_then(|item| item.otps.get(index))
                .cloned()
                .ok_or(ClientError::UnknownRecord),
            (None, None) => Err(ClientError::UnknownRecord),
        })
        .collect::<Result<_, _>>()?;
    let notes = match draft.notes {
        Some(notes) => (!notes.expose_secret().is_empty()).then_some(notes),
        None => stored.and_then(|item| item.notes.clone()),
    };
    Ok(Item {
        kind: draft.kind,
        title,
        urls: trimmed(draft.urls),
        fields,
        otps,
        tags: trimmed(draft.tags),
        favorite: draft.favorite,
        notes,
    })
}

fn parse_otp(text: &str, draft: &DraftOtp, title: &str) -> Result<TotpConfig, ClientError> {
    let text = text.trim();
    let is_uri = text
        .get(..8)
        .is_some_and(|start| start.eq_ignore_ascii_case("otpauth:"));
    if is_uri {
        return Ok(TotpConfig::from_uri(text)?);
    }
    let mut otp = TotpConfig::with_defaults(text)?;
    let issuer = draft.issuer.trim();
    otp.issuer = Some(if issuer.is_empty() { title } else { issuer }.to_owned());
    draft.account.trim().clone_into(&mut otp.account);
    Ok(otp)
}
