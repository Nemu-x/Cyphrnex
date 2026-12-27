//! Moving records in and out: files of other programs, and the own encrypted export.
//!
//! The export is a file in the format of `age` with a passphrase, see ADR 0015. Nothing
//! here writes anything: the caller sends what [`Vault::prepare_import`] returns.

use std::{
    collections::{HashMap, HashSet},
    io::{Read, Write},
    iter,
};

use cyphrnex_crypto::MAX_RECORD_LEN;
use cyphrnex_migration::{
    IssueKind, MAX_EXPORT_BYTES, MAX_RECORDS, ParseError, Plan, Severity, Source, plan_codes,
    plan_import,
    psono::{Access, PersonAccess},
    write_export,
};
use cyphrnex_vault::{
    EnrolmentKey, ExposeSecret, FieldKind, Item, ItemKind, SecretString, password_strength,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{ClientError, PreparedSave, Vault};

const HEADER: &[u8] = b"age-encryption.org/v1\n";
/// Cost of guessing the passphrase, as a power of two: 128 MiB, as OWASP recommends.
const WORK_FACTOR: u8 = 17;
/// The program `age` uses 18. More could exhaust the memory of a browser.
const MAX_WORK_FACTOR: u8 = 19;
/// From 0 to 4. The file can be attacked without limits.
const MIN_STRENGTH: u8 = 3;

/// An opened file, kept until the person decided. Dropping it erases the records.
pub struct Import {
    source: Source,
    folders: Vec<Vec<String>>,
    /// Records with the position of their folder.
    entries: Vec<Entry>,
    blocked: usize,
    issues: Vec<IssueView>,
}

struct Entry {
    /// Position of its folder.
    folder: usize,
    item: Item,
    /// How Psono identifies it.
    source_id: Option<String>,
}

/// Who had access in Psono, for the folders of a file.
#[derive(Clone, Debug, Serialize)]
pub struct AccessView {
    /// When the file was made, in seconds since 1970.
    pub created: i64,
    /// One for each folder of the file.
    pub folders: Vec<FolderAccessView>,
    /// All groups, for creating them again.
    pub groups: Vec<GroupView>,
}

/// Who could use every record of a folder.
#[derive(Clone, Debug, Serialize)]
pub struct FolderAccessView {
    /// Each person with rights.
    pub people: Vec<PersonAccessView>,
    /// Somebody has more rights for some of the records than for others.
    pub differs: bool,
    /// Number of records whose access is not known.
    pub unknown: usize,
}

/// What a person could do. Only rights without an end count, because the ones here have none.
#[derive(Clone, Debug, Serialize)]
pub struct PersonAccessView {
    /// The user name in Psono.
    pub name: String,
    /// Whether they could read.
    pub reads: bool,
    /// Whether they could change records.
    pub writes: bool,
    /// Whether they could share.
    pub shares: bool,
    /// Groups contradict each other. The rights are those that all of them give.
    pub unclear: bool,
    /// Has more than these rights, but only until some date.
    pub temporary: bool,
}

/// A group in Psono.
#[derive(Clone, Debug, Serialize)]
pub struct GroupView {
    /// Its name.
    pub name: String,
    /// The user names of its members.
    pub members: Vec<String>,
}

/// What a file contains, without concealed values.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportView {
    /// The program it comes from.
    pub source: Source,
    /// All folders with records.
    pub folders: Vec<FolderView>,
    /// All records that can be imported.
    pub entries: Vec<EntryView>,
    /// How many records cannot be imported. The issues tell why.
    pub blocked: usize,
    /// What needs attention.
    pub issues: Vec<IssueView>,
}

/// A folder of the file.
#[derive(Clone, Debug, Serialize)]
pub struct FolderView {
    /// Names from the outermost.
    pub path: Vec<String>,
    /// Number of records.
    pub count: usize,
}

/// A record of the file.
#[derive(Clone, Debug, Serialize)]
pub struct EntryView {
    /// Position of its folder.
    pub folder: usize,
    /// Record type.
    pub kind: ItemKind,
    /// Display name.
    pub title: String,
    /// The user name, to tell similar records apart.
    pub username: Option<String>,
    /// Number of authenticator entries.
    pub otps: usize,
}

/// Something that needs attention.
#[derive(Clone, Debug, Serialize)]
pub struct IssueView {
    /// Folders and title.
    pub location: Vec<String>,
    /// Stable code that the interface translates.
    pub kind: &'static str,
    /// A name or number that belongs to it. Never a value of a record.
    pub detail: String,
    /// Whether the record is left out because of it.
    pub blocking: bool,
}

/// How a record of the file relates to the vault.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ImportState {
    /// Unknown so far.
    New,
    /// The same name and user, or the same authenticator entry, exists with other content.
    Similar,
    /// The same record occurs earlier in the file.
    Repeated,
    /// Exactly this record is in the chosen collection.
    Present,
    /// The folder is left out.
    Skipped,
}

/// Whether a file can only be opened with a passphrase.
#[must_use]
pub fn is_encrypted_export(file: &[u8]) -> bool {
    file.starts_with(HEADER)
}

fn decrypt(file: &[u8], passphrase: &SecretString) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    let damaged = ClientError::Import(ParseError::Malformed);
    let mut identity = age::scrypt::Identity::new(passphrase.clone());
    identity.set_max_work_factor(MAX_WORK_FACTOR);
    let decryptor = age::Decryptor::new(file).map_err(|_| damaged)?;
    if !decryptor.is_scrypt() {
        // For a key instead of a passphrase.
        return Err(ClientError::Import(ParseError::Encrypted));
    }
    let mut reader = decryptor
        .decrypt(iter::once(&identity as &dyn age::Identity))
        .map_err(|error| match error {
            age::DecryptError::ExcessiveWork { .. } | age::DecryptError::InvalidHeader => damaged,
            _ => ClientError::WrongPassphrase,
        })?;
    // Never longer than the file, so it does not grow and leave copies in memory.
    let mut content = Zeroizing::new(Vec::with_capacity(file.len()));
    reader.read_to_end(&mut content).map_err(|_| damaged)?;
    Ok(content)
}

fn encrypt(content: &[u8], passphrase: &SecretString) -> Result<Vec<u8>, ClientError> {
    let failed = ClientError::RandomUnavailable;
    let mut recipient = age::scrypt::Recipient::new(passphrase.clone());
    recipient.set_work_factor(WORK_FACTOR);
    let encryptor = age::Encryptor::with_recipients(iter::once(&recipient as &dyn age::Recipient))
        .map_err(|_| failed)?;
    let mut file = Vec::with_capacity(content.len() + content.len() / 1000 + 1000);
    let mut writer = encryptor.wrap_output(&mut file).map_err(|_| failed)?;
    writer.write_all(content).map_err(|_| failed)?;
    writer.finish().map_err(|_| failed)?;
    Ok(file)
}

fn describe(kind: &IssueKind) -> (&'static str, String) {
    match kind {
        IssueKind::UnsupportedType(name) => ("unsupportedType", name.clone()),
        IssueKind::MalformedField(name) => ("malformedField", name.clone()),
        IssueKind::InvalidOtp(_) => ("invalidOtp", String::new()),
        IssueKind::Deleted => ("deleted", String::new()),
        IssueKind::UnmappedField(name) => ("unmappedField", name.clone()),
        IssueKind::AttachmentsNotIncluded(count) => ("attachments", count.to_string()),
        IssueKind::HistoryNotIncluded(count) => ("history", count.to_string()),
        IssueKind::LooksLikeRows(name) => ("looksLikeRows", name.clone()),
        IssueKind::MissingCodes(count) => ("missingCodes", count.to_string()),
        IssueKind::SeveralFolders => ("severalFolders", String::new()),
        IssueKind::WeakOtpSecret => ("weakOtp", String::new()),
        IssueKind::DuplicateOtp { first } => ("duplicateOtp", first.join(" / ")),
    }
}

/// Never a concealed value: it is shown in lists.
fn username(item: &Item) -> Option<&str> {
    let mut fields = item.fields.iter();
    let field = fields.find(|field| field.name == "username" && field.kind == FieldKind::Text)?;
    Some(field.value.expose_secret()).filter(|name| !name.is_empty())
}

/// Exports have no files, only the server does.
fn without_files(item: &Item) -> Item {
    Item {
        attachments: Vec::new(),
        // Another collection counts them differently.
        secret_versions: None,
        ..item.clone()
    }
}

/// Stands for the whole content of a record, except its files.
fn digest(item: &Item) -> Result<[u8; 32], ClientError> {
    Ok(Sha256::digest(&*without_files(item).to_document()?).into())
}

/// What makes records look the same to a person.
fn likeness(item: &Item) -> (String, String) {
    let lower = |text: &str| text.trim().to_lowercase();
    (
        lower(&item.title),
        lower(username(item).unwrap_or_default()),
    )
}

impl Import {
    /// Reads a file of another program or an encrypted export.
    pub fn open(file: &[u8], passphrase: Option<&SecretString>) -> Result<Self, ClientError> {
        if !is_encrypted_export(file) {
            return Self::new(plan_import(file)?);
        }
        let passphrase = passphrase.ok_or(ClientError::PassphraseNeeded)?;
        Self::new(plan_import(&decrypt(file, passphrase)?)?)
    }

    /// Reads the texts of QR codes.
    pub fn from_codes(texts: &[String]) -> Result<Self, ClientError> {
        Self::new(plan_codes(texts)?)
    }

    fn new(plan: Plan) -> Result<Self, ClientError> {
        let mut folders: Vec<Vec<String>> = Vec::new();
        let mut positions: HashMap<Vec<String>, usize> = HashMap::new();
        let mut blocked = plan.blocked;
        let mut too_large = Vec::new();
        let mut entries = Vec::with_capacity(plan.items.len());
        for planned in plan.items {
            // References to files of another vault would lead nowhere.
            let mut item = without_files(&planned.item);
            // Folders can end up in the same collection. The tag keeps them apart. The own
            // export has the names of collections instead, which exist already.
            let tag = planned.folder.join("/");
            if plan.source != Source::Cyphrnex && !tag.is_empty() && !item.tags.contains(&tag) {
                item.tags.push(tag);
            }
            if item.to_document()?.len() > MAX_RECORD_LEN {
                blocked += 1;
                too_large.push(IssueView {
                    location: [
                        planned.folder.as_slice(),
                        &[item.title.chars().take(100).collect()],
                    ]
                    .concat(),
                    kind: "tooLarge",
                    detail: String::new(),
                    blocking: true,
                });
                continue;
            }
            let folder = *positions.entry(planned.folder).or_insert_with_key(|path| {
                folders.push(path.clone());
                folders.len() - 1
            });
            entries.push(Entry {
                folder,
                item,
                source_id: planned.source_id,
            });
        }
        let issues = plan.issues.into_iter().map(|issue| {
            let (kind, detail) = describe(&issue.kind);
            IssueView {
                location: issue.location,
                kind,
                detail,
                blocking: issue.kind.severity() == Severity::Blocking,
            }
        });
        Ok(Self {
            source: plan.source,
            folders,
            entries,
            blocked,
            issues: issues.chain(too_large).collect(),
        })
    }

    /// Describes the content.
    #[must_use]
    pub fn view(&self) -> ImportView {
        let mut counts = vec![0; self.folders.len()];
        for entry in &self.entries {
            if let Some(count) = counts.get_mut(entry.folder) {
                *count += 1;
            }
        }
        let folders = self.folders.iter().zip(counts);
        ImportView {
            source: self.source,
            folders: folders
                .map(|(path, count)| FolderView {
                    path: path.clone(),
                    count,
                })
                .collect(),
            entries: self
                .entries
                .iter()
                .map(|Entry { folder, item, .. }| EntryView {
                    folder: *folder,
                    kind: item.kind,
                    title: item.title.clone(),
                    username: username(item).map(str::to_owned),
                    otps: item.otps.len(),
                })
                .collect(),
            blocked: self.blocked,
            issues: self.issues.clone(),
        }
    }

    /// Reads who had access in Psono, from the file of `scripts/psono-access.sql`. `now` is
    /// in seconds since 1970, because rights can expire.
    pub fn access(&self, file: &[u8], now: i64) -> Result<AccessView, ClientError> {
        let access = Access::read(file)?;
        let records = self.entries.iter();
        let records = records.map(|entry| (entry.folder, entry.source_id.as_deref()));
        let folders = access.of_folders(self.folders.len(), records, now);
        let people = |people: Vec<PersonAccess>| {
            let people = people.into_iter().map(|person| PersonAccessView {
                name: person.name,
                reads: person.lasting.read,
                writes: person.lasting.write,
                shares: person.lasting.grant,
                unclear: person.access.ambiguous,
                temporary: person.lasting != person.access.rights,
            });
            people.collect()
        };
        Ok(AccessView {
            created: access.created(),
            folders: folders
                .into_iter()
                .map(|folder| FolderAccessView {
                    people: people(folder.people),
                    differs: folder.differs,
                    unknown: folder.unknown,
                })
                .collect(),
            groups: access
                .groups()
                .into_iter()
                .map(|group| GroupView {
                    name: group.name,
                    members: group.members,
                })
                .collect(),
        })
    }
}

impl Vault {
    /// Compares the records of a file with the vault. `targets` has the collection for each
    /// folder, or none to leave it out. After an import and a new `load`, everything that
    /// was imported has to be [`ImportState::Present`].
    pub fn compare_import(
        &self,
        import: &Import,
        targets: &[Option<Uuid>],
    ) -> Result<Vec<ImportState>, ClientError> {
        let active = || {
            self.entries
                .values()
                .filter(|entry| entry.deleted_at.is_none())
        };
        let mut present: HashMap<(Uuid, [u8; 32]), bool> = HashMap::new();
        for entry in active() {
            present.insert((entry.collection, digest(&entry.item)?), true);
        }
        let similar: HashSet<_> = active().map(|entry| likeness(&entry.item)).collect();
        let otps: HashSet<EnrolmentKey<'_>> = active()
            .flat_map(|entry| &entry.item.otps)
            .map(|otp| otp.enrolment_key())
            .collect();
        let states = import.entries.iter().map(|Entry { folder, item, .. }| {
            let Some(target) = targets.get(*folder).copied().flatten() else {
                return Ok(ImportState::Skipped);
            };
            let key = (target, digest(item)?);
            Ok(match present.get(&key) {
                Some(true) => ImportState::Present,
                Some(false) => ImportState::Repeated,
                None => {
                    present.insert(key, false);
                    let is_similar = similar.contains(&likeness(item))
                        || item
                            .otps
                            .iter()
                            .any(|otp| otps.contains(&otp.enrolment_key()));
                    if is_similar {
                        ImportState::Similar
                    } else {
                        ImportState::New
                    }
                }
            })
        });
        states.collect()
    }

    /// Encrypts one record of a file for a collection. Call [`Vault::commit`] once it is
    /// stored.
    pub fn prepare_import(
        &mut self,
        import: &Import,
        entry: usize,
        target: Uuid,
    ) -> Result<PreparedSave, ClientError> {
        let entry = import
            .entries
            .get(entry)
            .ok_or(ClientError::UnknownRecord)?;
        let item = entry.item.clone();
        self.seal(Uuid::new_v4(), target, 1, item)
    }

    /// The names of a collection and those above it.
    fn path(&self, collection: Uuid) -> Vec<String> {
        let mut names = Vec::new();
        let mut next = Some(collection);
        while let Some(open) = next.and_then(|id| self.collections.get(&id)) {
            names.push(open.name.clone());
            next = open.shared.as_ref().and_then(|shared| shared.parent);
            // A dishonest server could send a circle.
            if names.len() > self.collections.len() {
                break;
            }
        }
        names.reverse();
        names
    }

    /// Encrypts all records of the collections, except those in the trash, with a
    /// passphrase. The file opens in Cyphrnex, and with the program `age`.
    pub fn export(
        &self,
        collections: &[Uuid],
        passphrase: &SecretString,
    ) -> Result<Vec<u8>, ClientError> {
        if password_strength(passphrase.expose_secret(), &[&self.email]) < MIN_STRENGTH {
            return Err(ClientError::PasswordTooWeak);
        }
        if collections
            .iter()
            .any(|id| !self.collections.contains_key(id))
        {
            return Err(ClientError::UnknownRecord);
        }
        if collections.iter().any(|id| !self.exports(*id)) {
            return Err(ClientError::NotAllowed);
        }
        let records: Vec<_> = self
            .entries
            .values()
            .filter(|entry| entry.deleted_at.is_none() && collections.contains(&entry.collection))
            .map(|entry| (entry.collection, without_files(&entry.item)))
            .collect();
        // A file that nobody can open again would be worse than none.
        let too_large = ClientError::Import(ParseError::TooLarge);
        if records.len() > MAX_RECORDS {
            return Err(too_large);
        }
        let content = write_export(
            records
                .iter()
                .map(|(collection, item)| (self.path(*collection), item)),
        )?;
        if content.len() > MAX_EXPORT_BYTES {
            return Err(too_large);
        }
        encrypt(&content, passphrase)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_passphrase_protects_the_file() {
        let passphrase = |text: &str| SecretString::from(text.to_owned());
        let file = encrypt(b"synthetic", &passphrase("right")).unwrap();
        assert!(is_encrypted_export(&file));
        assert!(!file.windows(9).any(|part| part == b"synthetic"));
        assert_eq!(*decrypt(&file, &passphrase("right")).unwrap(), b"synthetic");
        let wrong = decrypt(&file, &passphrase("wrong")).unwrap_err();
        assert_eq!(wrong, ClientError::WrongPassphrase);
        let needed = Import::open(&file, None).err().unwrap();
        assert_eq!(needed, ClientError::PassphraseNeeded);
        // Every change is noticed, also a file that ends too early.
        let mut changed = file.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(decrypt(&changed, &passphrase("right")).is_err());
        assert!(decrypt(&file[..file.len() - 1], &passphrase("right")).is_err());
    }

    #[test]
    fn hostile_files_do_not_cause_endless_work() {
        let file = encrypt(b"x", &SecretString::from("right".to_owned())).unwrap();
        let start = b"-> scrypt ".len();
        let at = file
            .windows(start)
            .position(|part| part == b"-> scrypt ")
            .unwrap();
        let end = at + file[at..].iter().position(|byte| *byte == b'\n').unwrap();
        // The cost stands at the end of the line.
        let costly = [&file[..end - 2], b"63", &file[end..]].concat();
        let error = decrypt(&costly, &SecretString::from("right".to_owned()));
        assert_eq!(
            error.unwrap_err(),
            ClientError::Import(ParseError::Malformed)
        );
    }
}
