//! The decrypted vault, kept in memory until it is dropped.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use cyphrnex_crypto::{
    AccountContext, AccountKey, CollectionContext, CollectionKey, EncryptedRecord, RecordContext,
    Scope, SealingKeyPair, SigningKeyPair, SigningPublicKey, decrypt_collection_name,
    unwrap_personal_key, unwrap_previous_key,
};
use cyphrnex_protocol::{
    self as protocol, AddRecord, ExportRule, Handled, MAX_ATTACHMENTS, MAX_BATCH, MoveOne,
    MoveRecord, SaveRecord, TrashRecord,
};
use cyphrnex_vault::{ExposeSecret, Field, FieldKind, Item, ItemKind, SecretString, TotpConfig};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    ClientError,
    account::id,
    attachment::{AttachmentSummary, NewFile, file_name},
    health::{self, Finding},
    organization::{OpenOrganization, Request},
};

/// What a list may show: nothing concealed, only whether it exists.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    /// The record.
    pub id: Uuid,
    /// Which state of the record this is. A [`Draft`] repeats it.
    pub revision: u64,
    /// Its collection.
    pub collection: Uuid,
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
    /// Files, without their keys.
    pub attachments: Vec<AttachmentSummary>,
    /// Unix time of the last change, as claimed by the server.
    pub updated_at: i64,
    /// Unix time of the deletion, if the record is in the trash.
    pub deleted_at: Option<i64>,
}

/// An earlier state of a record.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Revision {
    /// Its number, needed to reveal or restore it.
    pub revision: u64,
    /// The content without concealed values. `updated_at` is when it was written.
    pub content: Summary,
}

/// The verified history of a record.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryView {
    /// Newest first.
    pub revisions: Vec<Revision>,
    /// Revisions that failed verification.
    pub rejected: usize,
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
    /// The state the draft is based on. Needed to change a record: `keep` would otherwise
    /// pick values from a state that the person never saw.
    #[serde(default)]
    pub revision: Option<u64>,
    /// Where a new record is created. See [`Vault::place`] without it.
    #[serde(default)]
    pub collection: Option<Uuid>,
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
    /// All files, or none to keep the stored ones.
    #[serde(default)]
    pub attachments: Option<Vec<DraftAttachment>>,
}

/// A file from an editor.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum DraftAttachment {
    /// A stored file.
    Keep(Uuid),
    /// A new one, see [`Vault::seal_file`].
    Add(Uuid),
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

/// A collection whose key is known.
pub(crate) struct OpenCollection {
    /// All versions of the key. The present one is in `context`.
    pub(crate) keys: BTreeMap<u32, CollectionKey>,
    pub(crate) context: CollectionContext,
    pub(crate) name: String,
    pub(crate) writes: bool,
    /// Only for collections of organizations.
    pub(crate) shared: Option<Shared>,
}

/// What is only known about collections of organizations.
pub(crate) struct Shared {
    pub(crate) organization: Uuid,
    pub(crate) parent: Option<Uuid>,
    pub(crate) name_revision: u64,
    /// Whether this account hands out keys. More than deciding who gets them, see
    /// [`Shared::manages`].
    pub(crate) shares: bool,
    pub(crate) readers: Vec<protocol::Reader>,
    pub(crate) outdated: bool,
    /// Whose workspace it is.
    pub(crate) workspace_of: Option<Uuid>,
    /// When the access of a corporate recovery ends.
    pub(crate) recovered_until: Option<i64>,
    pub(crate) sealed_for_recovery: bool,
}

impl Shared {
    /// Whether this account decides who else has access. Neither the person of a workspace
    /// nor a trustee does.
    fn manages(&self) -> bool {
        self.shares && self.workspace_of.is_none() && self.recovered_until.is_none()
    }
}

impl OpenCollection {
    pub(crate) fn key(&self) -> Result<&CollectionKey, ClientError> {
        self.keys
            .get(&self.context.key_version)
            .ok_or(ClientError::UntrustedServer)
    }
}

/// Adds the earlier versions of a key. Returns how many parts were rejected: records with
/// older keys are rejected later, the others stay readable.
pub(crate) fn with_previous(
    present: CollectionKey,
    context: &CollectionContext,
    previous: &[protocol::PreviousKey],
) -> (BTreeMap<u32, CollectionKey>, usize) {
    let mut keys = BTreeMap::from([(context.key_version, present)]);
    let mut successor = context.key_version;
    for previous in previous {
        let place = CollectionContext {
            key_version: successor,
            ..*context
        };
        let wrapped = previous.wrapped_key.as_ref();
        let key = (previous.key_version.checked_add(1) == Some(successor))
            .then(|| unwrap_previous_key(wrapped, &keys[&successor], &place).ok())
            .flatten();
        let Some(key) = key else {
            return (keys, 1);
        };
        successor = previous.key_version;
        keys.insert(successor, key);
    }
    (keys, 0)
}

/// A collection for display.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectionSummary {
    /// The collection.
    pub id: Uuid,
    /// Its organization, or none for the personal vault.
    pub organization: Option<Uuid>,
    /// The collection above it, if it is known.
    pub parent: Option<Uuid>,
    /// Its name, or empty if it could not be decrypted.
    pub name: String,
    /// Someone who lost access still knows the key, because it was not replaced yet.
    pub outdated: bool,
    /// Whose workspace it is, or none for a shared collection and the personal vault.
    pub workspace_of: Option<Uuid>,
    /// When the access of a corporate recovery ends, as Unix time.
    pub recovered_until: Option<i64>,
    /// Whether the trustees of the organization can open it, as claimed by the server. Only
    /// known to those who hand out its key.
    pub recoverable: bool,
    /// New records go here without another choice.
    pub default: bool,
    /// Whether records can be moved and deleted.
    pub writes: bool,
    /// Whether records can be added and changed. The personal vault may be switched off.
    pub accepts: bool,
    /// Whether access can be managed.
    pub shares: bool,
    /// Whether the organization allows to export the records.
    pub exports: bool,
}

pub(crate) struct Entry {
    pub(crate) collection: Uuid,
    /// Version of the collection key with which it is encrypted.
    key_version: u32,
    revision: u64,
    pub(crate) item: Item,
    updated_at: i64,
    pub(crate) deleted_at: Option<i64>,
}

/// An unlocked account. Dropping it locks the vault.
pub struct Vault {
    pub(crate) account: Uuid,
    pub(crate) email: String,
    pub(crate) context: AccountContext,
    pub(crate) account_key: AccountKey,
    pub(crate) sealing: SealingKeyPair,
    pub(crate) signing: SigningKeyPair,
    signing_public: SigningPublicKey,
    pub(crate) organizations: BTreeMap<Uuid, OpenOrganization>,
    pub(crate) joining: Vec<String>,
    /// Whether the server accepts new and changed records in the personal vault.
    personal_vault_allowed: bool,
    pub(crate) collections: BTreeMap<Uuid, OpenCollection>,
    /// Collections with a key that was sealed for this account, but does not open.
    pub(crate) unusable: Vec<(Uuid, u32)>,
    /// Highest key version seen of each collection.
    seen_keys: HashMap<Uuid, u32>,
    pub(crate) entries: BTreeMap<Uuid, Entry>,
    /// Highest revision seen of each record, to notice when the server goes back.
    seen: HashMap<Uuid, u64>,
    pending: HashMap<Uuid, Entry>,
    /// Earlier revisions of the record whose history is open.
    history: Option<(Uuid, Vec<Entry>)>,
    /// Encrypted files that no stored record uses yet.
    pub(crate) new_files: BTreeMap<Uuid, NewFile>,
}

impl Vault {
    pub(crate) fn new(
        account: Uuid,
        email: String,
        context: AccountContext,
        account_key: AccountKey,
        sealing: SealingKeyPair,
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
            sealing,
            organizations: BTreeMap::new(),
            joining: Vec::new(),
            personal_vault_allowed: true,
            collections: BTreeMap::new(),
            unusable: Vec::new(),
            seen_keys: HashMap::new(),
            entries: BTreeMap::new(),
            seen: HashMap::new(),
            pending: HashMap::new(),
            history: None,
            new_files: BTreeMap::new(),
        }
    }

    pub(crate) fn account_key(&self) -> (&AccountKey, &AccountContext) {
        (&self.account_key, &self.context)
    }

    /// The account.
    pub fn account(&self) -> Uuid {
        self.account
    }

    /// Email address of the account.
    pub fn email(&self) -> &str {
        &self.email
    }

    /// Replaces the content with what the server returned. Data that cannot be
    /// verified is left out and counted.
    pub fn load(&mut self, vault: &protocol::Vault) -> LoadReport {
        let mut report = LoadReport::default();
        self.entries.clear();
        self.collections.clear();
        self.history = None;
        for collection in &vault.collections {
            match self.open_collection(collection) {
                Ok((open, rejected)) => {
                    report.rejected += rejected;
                    self.collections.insert(collection.id, open);
                }
                Err(_) => report.rejected += 1,
            }
        }
        // Otherwise new records would have no place but a shared one.
        if vault.collections.is_empty() {
            report.rejected += 1;
        }
        self.organizations.clear();
        self.joining.clone_from(&vault.joining);
        self.personal_vault_allowed = vault.personal_vault_allowed;
        for organization in &vault.organizations {
            match self.open_organization(organization) {
                Ok((open, rejected)) => {
                    report.rejected += rejected;
                    self.organizations.insert(organization.id, open);
                }
                Err(_) => report.rejected += 1,
            }
        }
        self.unusable.clear();
        for collection in &vault.shared {
            let seen = self.seen_keys.get(&collection.id).copied().unwrap_or(0);
            match self.open_shared(collection) {
                // Going back to an old key would let a former member read along.
                Ok((open, rejected)) if collection.key_version >= seen => {
                    report.rejected += rejected;
                    self.seen_keys.insert(collection.id, collection.key_version);
                    self.collections.insert(collection.id, open);
                }
                Ok(_) => report.rejected += 1,
                Err(_) => {
                    report.rejected += 1;
                    // Without the organization, nobody can tell whether the key is good.
                    if self.organizations.contains_key(&collection.organization) {
                        self.unusable.push((collection.id, collection.key_version));
                    }
                }
            }
        }
        for record in &vault.records {
            let seen = self.seen.get(&record.id).copied().unwrap_or(0);
            match self.open_record(record) {
                Ok(entry) if entry.revision >= seen => {
                    self.seen.insert(record.id, entry.revision);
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
    ) -> Result<(OpenCollection, usize), ClientError> {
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
        let (keys, rejected) = with_previous(key, &context, &collection.previous);
        let open = OpenCollection {
            keys,
            context,
            name,
            writes: true,
            shared: None,
        };
        Ok((open, rejected))
    }

    fn open_record(&self, record: &protocol::Record) -> Result<Entry, ClientError> {
        let collection = self
            .collections
            .get(&record.collection)
            .ok_or(ClientError::UntrustedServer)?;
        let key = collection
            .keys
            .get(&record.key_version)
            .ok_or(ClientError::UntrustedServer)?;
        let context = RecordContext {
            collection: CollectionContext {
                key_version: record.key_version,
                ..collection.context
            },
            record: id(record.id),
            revision: record.revision,
        };
        let encrypted = EncryptedRecord::from_bytes(record.data.as_ref())?;
        let content = self
            .author_keys(collection, record.author)
            .into_iter()
            .find_map(|author| {
                encrypted
                    .open(&context, key, id(record.author), author)
                    .ok()
            })
            .ok_or(ClientError::UntrustedServer)?;
        Ok(Entry {
            collection: record.collection,
            key_version: record.key_version,
            revision: record.revision,
            item: Item::from_document(content.expose_secret())?,
            updated_at: record.updated_at,
            deleted_at: record.deleted_at,
        })
    }

    /// Keys with which an author may have signed. In a personal vault, only the owner.
    fn author_keys(&self, collection: &OpenCollection, author: Uuid) -> Vec<&SigningPublicKey> {
        match &collection.shared {
            None if author == self.account => vec![&self.signing_public],
            None => Vec::new(),
            Some(shared) => self
                .organizations
                .get(&shared.organization)
                .map(|organization| organization.signing_keys(author))
                .unwrap_or_default(),
        }
    }

    /// All collections, the personal vault first.
    pub fn collections(&self) -> Vec<CollectionSummary> {
        let default = self.default_place().ok();
        let mut collections: Vec<_> = self
            .collections
            .iter()
            .map(|(&id, open)| CollectionSummary {
                id,
                organization: open.shared.as_ref().map(|shared| shared.organization),
                parent: open
                    .shared
                    .as_ref()
                    .and_then(|shared| shared.parent)
                    .filter(|parent| self.collections.contains_key(parent)),
                name: open.name.clone(),
                outdated: open.shared.as_ref().is_some_and(|shared| shared.outdated),
                workspace_of: open.shared.as_ref().and_then(|shared| shared.workspace_of),
                recovered_until: open
                    .shared
                    .as_ref()
                    .and_then(|shared| shared.recovered_until),
                recoverable: open
                    .shared
                    .as_ref()
                    .is_some_and(|shared| shared.sealed_for_recovery),
                default: default == Some(id),
                writes: open.writes,
                accepts: self.accepts(open).is_ok(),
                shares: open.shared.as_ref().is_some_and(Shared::manages),
                exports: self.may_export(open),
            })
            .collect();
        collections.sort_by(|a, b| (a.organization, &a.name).cmp(&(b.organization, &b.name)));
        collections
    }

    /// Follows the rule of the organization. Not a barrier: whoever reads a record can copy it.
    fn may_export(&self, collection: &OpenCollection) -> bool {
        let Some(shared) = &collection.shared else {
            return true;
        };
        // Trustees continue the work of somebody. They do not take it with them.
        if shared.recovered_until.is_some() {
            return false;
        }
        let organization = self.organizations.get(&shared.organization);
        match organization.map(|organization| organization.export_rule) {
            Some(ExportRule::Everyone) => true,
            Some(ExportRule::Managers) => shared.manages(),
            Some(ExportRule::Nobody) | None => false,
        }
    }

    /// Whether the records of a collection may be saved in a file.
    pub fn exports(&self, collection: Uuid) -> bool {
        self.collections
            .get(&collection)
            .is_some_and(|open| self.may_export(open))
    }

    /// Where a record is, or where a new one goes without another choice.
    pub fn place(
        &self,
        record: Option<Uuid>,
        collection: Option<Uuid>,
    ) -> Result<Uuid, ClientError> {
        match record {
            Some(record) => self.location(record).map(|(collection, _)| collection),
            None => collection.map_or_else(|| self.default_place(), Ok),
        }
    }

    /// The personal vault, or the own workspace where that is switched off. Decided here, so
    /// that the applications cannot differ, and never a collection that others read.
    fn default_place(&self) -> Result<Uuid, ClientError> {
        if self.personal_vault_allowed {
            return self
                .personal_collection()
                .ok_or(ClientError::UntrustedServer);
        }
        let mut workspaces: Vec<_> = self
            .collections
            .iter()
            .filter_map(|(id, open)| Some((*id, open.shared.as_ref()?, open.writes)))
            .filter(|(_, shared, writes)| *writes && shared.workspace_of == Some(self.account))
            .filter(|(_, shared, _)| shared.recovered_until.is_none())
            .collect();
        // First the organization because of which there is no personal vault.
        workspaces.sort_by_key(|(_, shared, _)| {
            let organization = self.organizations.get(&shared.organization);
            organization.is_none_or(|organization| organization.personal_vaults)
        });
        workspaces
            .first()
            .map(|(id, _, _)| *id)
            .ok_or(ClientError::NoPlace)
    }

    /// Whether new and changed records can be stored in a collection.
    fn accepts(&self, collection: &OpenCollection) -> Result<(), ClientError> {
        if collection.shared.is_none() && !self.personal_vault_allowed {
            Err(ClientError::PersonalVaultDisabled)
        } else if collection.writes {
            Ok(())
        } else {
            Err(ClientError::NotAllowed)
        }
    }

    fn personal_collection(&self) -> Option<Uuid> {
        self.collections
            .iter()
            .find(|(_, collection)| collection.shared.is_none())
            .map(|(id, _)| *id)
    }

    /// Describes all records without concealed values.
    pub fn summaries(&self) -> Vec<Summary> {
        self.entries
            .iter()
            .map(|(&id, entry)| summarize(id, entry))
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

    /// Sorts records by collection. Those that are already where they should go are left
    /// out, so that repeating a request that failed halfway only needs the rest.
    fn by_collection(
        &self,
        records: &[Uuid],
        trashed: bool,
    ) -> Result<BTreeMap<Uuid, BTreeSet<Uuid>>, ClientError> {
        let mut sorted: BTreeMap<Uuid, BTreeSet<Uuid>> = BTreeMap::new();
        for record in records {
            let entry = self.entries.get(record).ok_or(ClientError::UnknownRecord)?;
            if entry.deleted_at.is_some() == trashed {
                sorted.entry(entry.collection).or_default().insert(*record);
            }
        }
        Ok(sorted)
    }

    /// Requests that move records to the trash, one per collection and batch.
    pub fn trash_requests(&self, records: &[Uuid]) -> Result<Vec<Request>, ClientError> {
        let mut requests = Vec::new();
        for (collection, records) in self.by_collection(records, false)? {
            let mut messages = Vec::new();
            for record in records {
                let (_, revision) = self.location(record)?;
                messages.push(message(&TrashRecord { record, revision })?);
            }
            requests.extend(batches("POST", collection, "/trash", "records", messages));
        }
        Ok(requests)
    }

    /// Requests that take records out of the trash, or erase them for good.
    pub fn trashed_requests(
        &self,
        records: &[Uuid],
        erase: bool,
    ) -> Result<Vec<Request>, ClientError> {
        let path = if erase { "/erase" } else { "/restore" };
        let mut requests = Vec::new();
        for (collection, records) in self.by_collection(records, true)? {
            let messages = records.iter().map(message).collect::<Result<_, _>>()?;
            requests.extend(batches("POST", collection, path, "records", messages));
        }
        Ok(requests)
    }

    /// Encrypts the same change of several records. Call [`Self::commit`] for each record of
    /// a request once it is stored. Records that already look like that are left out.
    pub fn change_requests(
        &mut self,
        records: &[Uuid],
        change: &Change,
    ) -> Result<Vec<Request>, ClientError> {
        let mut requests = Vec::new();
        for (collection, records) in self.by_collection(records, false)? {
            let mut messages = Vec::new();
            for record in records {
                let entry = &self.entries[&record];
                let revision = entry.revision + 1;
                let mut item = entry.item.clone();
                let handled = change.handled.filter(|_| self.is_exposed(entry));
                if change.apply(&mut item) || handled.is_some() {
                    if handled.is_some() {
                        item.renew_secrets();
                    } else {
                        item.follow(
                            &entry.item,
                            entry.key_version,
                            self.key_version(collection)?,
                        );
                    }
                    let mut body = self.seal(record, collection, revision, item)?.body;
                    body.handled = handled;
                    messages.push(message(&AddRecord { record, body })?);
                }
            }
            requests.extend(batches("PUT", collection, "", "records", messages));
        }
        Ok(requests)
    }

    /// Encrypts copies of several records for another collection, see
    /// [`Self::prepare_move`]. Records that are already there are left out.
    pub fn move_requests(
        &self,
        records: &[Uuid],
        target: Uuid,
    ) -> Result<Vec<Request>, ClientError> {
        let mut requests = Vec::new();
        for (collection, records) in self.by_collection(records, false)? {
            if collection == target {
                continue;
            }
            // Refused before anything is sent, not halfway.
            if !self.collections[&collection].writes {
                return Err(ClientError::NotAllowed);
            }
            let mut messages = Vec::new();
            for original in records {
                let to = self.prepare_move(original, target)?;
                messages.push(message(&MoveOne { original, to })?);
            }
            requests.extend(batches("POST", collection, "/move", "moves", messages));
        }
        Ok(requests)
    }

    /// Encrypts a new or changed record. Call [`Self::commit`] once it is stored.
    pub fn prepare(&mut self, draft: Draft) -> Result<PreparedSave, ClientError> {
        let stored = match draft.id {
            Some(record) => Some(
                self.entries
                    .get(&record)
                    .filter(|entry| entry.deleted_at.is_none())
                    .ok_or(ClientError::UnknownRecord)?,
            ),
            None => None,
        };
        if stored.is_some_and(|entry| draft.revision != Some(entry.revision)) {
            return Err(ClientError::Outdated);
        }
        let record = draft.id.unwrap_or_else(Uuid::new_v4);
        let revision = stored.map_or(1, |entry| entry.revision + 1);
        let collection_id = match stored {
            Some(entry) => entry.collection,
            None => self.place(None, draft.collection)?,
        };
        let mut item = apply(draft, stored.map(|entry| &entry.item), &self.new_files)?;
        if let Some(entry) = stored {
            item.follow(
                &entry.item,
                entry.key_version,
                self.key_version(collection_id)?,
            );
        }
        if self.has_duplicate_otp(record, &item) {
            return Err(ClientError::DuplicateOtp);
        }
        self.seal(record, collection_id, revision, item)
    }

    /// Erases a prepared record that will not be sent, or was refused.
    pub fn forget(&mut self, record: Uuid) {
        self.pending.remove(&record);
    }

    /// Encrypts an item as the next revision of a record. The caller has decided which of its
    /// secrets are new, see [`Item::follow`].
    pub(crate) fn seal(
        &mut self,
        record: Uuid,
        collection_id: Uuid,
        revision: u64,
        item: Item,
    ) -> Result<PreparedSave, ClientError> {
        let key_version = self.key_version(collection_id)?;
        let body = self.encrypt(record, collection_id, revision, &item)?;
        self.pending.insert(
            record,
            Entry {
                collection: collection_id,
                key_version,
                revision,
                item,
                updated_at: 0,
                deleted_at: None,
            },
        );
        Ok(PreparedSave {
            collection: collection_id,
            record,
            body,
        })
    }

    fn key_version(&self, collection: Uuid) -> Result<u32, ClientError> {
        self.collections
            .get(&collection)
            .map(|open| open.context.key_version)
            .ok_or(ClientError::UnknownRecord)
    }

    /// Whether somebody who lost access may know a secret of a record.
    fn is_exposed(&self, entry: &Entry) -> bool {
        let present = self.key_version(entry.collection);
        let oldest = entry.item.oldest_secret(entry.key_version);
        present.is_ok_and(|present| oldest.is_some_and(|oldest| oldest < present))
    }

    fn encrypt(
        &self,
        record: Uuid,
        collection: Uuid,
        revision: u64,
        item: &Item,
    ) -> Result<SaveRecord, ClientError> {
        let collection = self
            .collections
            .get(&collection)
            .ok_or(ClientError::UnknownRecord)?;
        self.accepts(collection)?;
        let data = EncryptedRecord::seal(
            &item.to_document()?,
            &RecordContext {
                collection: collection.context,
                record: id(record),
                revision,
            },
            collection.key()?,
            id(self.account),
            &self.signing,
        )?
        .to_bytes();
        Ok(SaveRecord {
            key_version: collection.context.key_version,
            revision,
            data: data.into(),
            attachments: item.attachments.iter().map(|file| file.id).collect(),
            secrets_key_version: item.oldest_secret(collection.context.key_version),
            handled: None,
        })
    }

    /// Encrypts a copy of a record for another collection. The original goes to the
    /// trash of its own collection, with its history. Load the vault again afterwards.
    pub fn prepare_move(&self, record: Uuid, target: Uuid) -> Result<MoveRecord, ClientError> {
        let entry = self
            .entries
            .get(&record)
            .filter(|entry| entry.deleted_at.is_none() && entry.collection != target)
            .ok_or(ClientError::UnknownRecord)?;
        let source = &self.collections[&entry.collection];
        // The records would get another owner. The server refuses it as well.
        if let Some(shared) = &source.shared {
            let target = self
                .collections
                .get(&target)
                .and_then(|open| open.shared.as_ref());
            let stays = target.is_some_and(|other| other.organization == shared.organization);
            // Nor do trustees make their own access permanent.
            let keeps = shared.recovered_until.is_some()
                && target.is_some_and(|other| other.workspace_of.is_some());
            if keeps || (!stays && !shared.manages()) {
                return Err(ClientError::NotAllowed);
            }
        }
        let copy = Uuid::new_v4();
        let mut item = entry.item.clone();
        for file in &mut item.attachments {
            // Other people can read the target, so they get other keys.
            *file = self
                .new_files
                .values()
                .find(|new| new.copy_of == Some(file.id))
                .ok_or(ClientError::UnknownRecord)?
                .file
                .clone();
        }
        // Somebody without access knows the present key as well, as long as it is not replaced.
        let known = source.shared.as_ref().is_some_and(|shared| shared.outdated);
        let present = (!known).then_some(source.context.key_version);
        item.transfer(entry.key_version, present, self.key_version(target)?);
        Ok(MoveRecord {
            collection: target,
            record: copy,
            revision: entry.revision,
            copy: self.encrypt(copy, target, 1, &item)?,
        })
    }

    /// Whether an authenticator entry occurs twice, here or in another record.
    fn has_duplicate_otp(&self, record: Uuid, item: &Item) -> bool {
        // An import may bring the same enrolment twice. Such records can still be edited.
        let stored = self.entries.get(&record).map(|entry| &entry.item.otps);
        let is_new = |otp: &TotpConfig| {
            stored.is_none_or(|stored| !stored.iter().any(|known| known.is_same_enrolment(otp)))
        };
        let others = self
            .entries
            .iter()
            .filter(|(id, entry)| **id != record && entry.deleted_at.is_none())
            .flat_map(|(_, entry)| &entry.item.otps);
        item.otps.iter().enumerate().any(|(index, otp)| {
            item.otps[..index]
                .iter()
                .chain(others.clone().filter(|_| is_new(otp)))
                .any(|other| other.is_same_enrolment(otp))
        })
    }

    /// Verifies and decrypts the history of a record. Only one history is open at a time.
    pub fn open_history(
        &mut self,
        record: Uuid,
        history: &protocol::History,
    ) -> Result<HistoryView, ClientError> {
        let current = self
            .entries
            .get(&record)
            .ok_or(ClientError::UnknownRecord)?;
        let mut revisions: Vec<Entry> = Vec::new();
        for old in &history.revisions {
            let expected = old.id == record
                && old.collection == current.collection
                // Strictly descending: two versions of one revision cannot both be true.
                && old.revision < revisions.last().map_or(current.revision, |last| last.revision);
            match self.open_record(old) {
                Ok(entry) if expected => revisions.push(entry),
                _ => {}
            }
        }
        let view = HistoryView {
            rejected: history.revisions.len() - revisions.len(),
            revisions: revisions
                .iter()
                .map(|entry| Revision {
                    revision: entry.revision,
                    content: summarize(record, entry),
                })
                .collect(),
        };
        self.history = Some((record, revisions));
        Ok(view)
    }

    /// Erases the open history from memory.
    pub fn close_history(&mut self) {
        self.history = None;
    }

    pub(crate) fn old_entry(&self, revision: u64) -> Result<(Uuid, &Entry), ClientError> {
        let (record, revisions) = self.history.as_ref().ok_or(ClientError::UnknownRecord)?;
        revisions
            .iter()
            .find(|entry| entry.revision == revision)
            .map(|entry| (*record, entry))
            .ok_or(ClientError::UnknownRecord)
    }

    /// Returns one field value from the open history.
    pub fn reveal_old_field(&self, revision: u64, index: usize) -> Result<&str, ClientError> {
        let (_, entry) = self.old_entry(revision)?;
        entry
            .item
            .fields
            .get(index)
            .map(|field| field.value.expose_secret())
            .ok_or(ClientError::UnknownRecord)
    }

    /// Returns the notes from the open history.
    pub fn reveal_old_notes(&self, revision: u64) -> Result<&str, ClientError> {
        let (_, entry) = self.old_entry(revision)?;
        let notes = entry.item.notes.as_ref();
        Ok(notes.map_or("", |notes| notes.expose_secret()))
    }

    /// Encrypts the content of an earlier revision as a new one. Nothing is lost: the
    /// present content becomes part of the history.
    pub fn prepare_old(&mut self, revision: u64) -> Result<PreparedSave, ClientError> {
        let (record, entry) = self.old_entry(revision)?;
        let mut item = entry.item.clone();
        // Old secrets come back with their age.
        item.follow(
            &entry.item,
            entry.key_version,
            self.key_version(entry.collection)?,
        );
        let current = self
            .entries
            .get(&record)
            .filter(|entry| entry.deleted_at.is_none())
            .ok_or(ClientError::UnknownRecord)?;
        let (collection, next) = (current.collection, current.revision + 1);
        self.seal(record, collection, next, item)
    }

    /// Finds records that need attention. `now` is the Unix time.
    pub fn check_health(&self, now: i64) -> Vec<Finding> {
        let records = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.deleted_at.is_none())
            .map(|(id, entry)| health::Record {
                id: *id,
                item: &entry.item,
                updated_at: entry.updated_at,
                exposed: self.is_exposed(entry),
            });
        health::check(records, now)
    }

    /// Marks a record as deleted or restored after the server did the same.
    pub fn set_deleted(&mut self, record: Uuid, at: Option<i64>) -> Result<(), ClientError> {
        let entry = self
            .entries
            .get_mut(&record)
            .ok_or(ClientError::UnknownRecord)?;
        entry.deleted_at = at;
        Ok(())
    }

    /// Applies a prepared change after the server stored it. `now` is the Unix time.
    pub fn commit(&mut self, record: Uuid, now: i64) -> Result<(), ClientError> {
        let mut entry = self
            .pending
            .remove(&record)
            .ok_or(ClientError::UnknownRecord)?;
        entry.updated_at = now;
        self.seen.insert(record, entry.revision);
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

    /// Forgets a record after the server erased it.
    pub fn remove(&mut self, record: Uuid) {
        self.entries.remove(&record);
        self.pending.remove(&record);
    }
}

/// The server accepts requests of up to 1 MB.
const MAX_BATCH_LENGTH: usize = 700_000;

fn message(value: &impl Serialize) -> Result<serde_json::Value, ClientError> {
    serde_json::to_value(value).map_err(|_| ClientError::TooLarge)
}

/// Splits a list into requests that the server accepts.
fn batches(
    method: &'static str,
    collection: Uuid,
    path: &str,
    name: &str,
    messages: Vec<serde_json::Value>,
) -> Vec<Request> {
    let mut lists: Vec<(usize, Vec<serde_json::Value>)> = Vec::new();
    for message in messages {
        let length = message.to_string().len();
        match lists.last_mut() {
            Some((total, list))
                if list.len() < MAX_BATCH && *total + length <= MAX_BATCH_LENGTH =>
            {
                *total += length;
                list.push(message);
            }
            _ => lists.push((length, vec![message])),
        }
    }
    lists
        .into_iter()
        .map(|(_, list)| Request {
            method,
            path: format!("/api/collections/{collection}/records{path}"),
            body: serde_json::Value::Object([(name.to_owned(), list.into())].into_iter().collect()),
        })
        .collect()
}

/// A change of several records at once. Tags are compared exactly.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Change {
    /// The new favorite mark, or none to keep it.
    #[serde(default)]
    pub favorite: Option<bool>,
    /// Tags to add.
    #[serde(default)]
    pub add_tags: Vec<String>,
    /// Tags to remove.
    #[serde(default)]
    pub remove_tags: Vec<String>,
    /// How a person dealt with exposed secrets. Other records are left out.
    #[serde(default)]
    pub handled: Option<Handled>,
}

impl Change {
    /// Returns whether anything is different now.
    fn apply(&self, item: &mut Item) -> bool {
        let before = (item.favorite, item.tags.clone());
        item.favorite = self.favorite.unwrap_or(item.favorite);
        item.tags.retain(|tag| !self.remove_tags.contains(tag));
        for tag in trimmed(self.add_tags.clone()) {
            if !item.tags.contains(&tag) {
                item.tags.push(tag);
            }
        }
        before != (item.favorite, item.tags.clone())
    }
}

fn summarize(id: Uuid, entry: &Entry) -> Summary {
    let item = &entry.item;
    Summary {
        id,
        revision: entry.revision,
        collection: entry.collection,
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
        attachments: item
            .attachments
            .iter()
            .map(|file| AttachmentSummary {
                id: file.id,
                name: file_name(&file.name),
                size: file.size,
            })
            .collect(),
        updated_at: entry.updated_at,
        deleted_at: entry.deleted_at,
    }
}

fn trimmed(texts: Vec<String>) -> Vec<String> {
    texts
        .into_iter()
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
        .collect()
}

fn apply(
    draft: Draft,
    stored: Option<&Item>,
    new_files: &BTreeMap<Uuid, NewFile>,
) -> Result<Item, ClientError> {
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
    let stored_files = stored.map_or(&[][..], |item| &item.attachments);
    let attachments: Vec<_> = match draft.attachments {
        None => stored_files.to_vec(),
        Some(files) => files
            .into_iter()
            .map(|file| match file {
                DraftAttachment::Keep(id) => {
                    stored_files.iter().find(|file| file.id == id).cloned()
                }
                DraftAttachment::Add(id) => new_files.get(&id).map(|new| new.file.clone()),
            })
            .collect::<Option<_>>()
            .ok_or(ClientError::UnknownRecord)?,
    };
    if attachments.len() > MAX_ATTACHMENTS {
        return Err(ClientError::TooLarge);
    }
    Ok(Item {
        kind: draft.kind,
        title,
        urls: trimmed(draft.urls),
        fields,
        otps,
        tags: trimmed(draft.tags),
        favorite: draft.favorite,
        notes,
        attachments,
        secret_versions: None,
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
