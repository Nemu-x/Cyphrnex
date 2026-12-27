//! What all formats have in common: a dry run with everything that needs attention.

use std::collections::{HashMap, HashSet, hash_map::Entry};

use cyphrnex_vault::{
    EnrolmentKey, Field, FieldKind, Item, ItemKind, OtpError, SecretString, TotpConfig,
};
use serde::Serialize;

/// Far more than a company has. Together with the other limits, it keeps small hostile files
/// from filling the memory, because folders and titles are repeated for each record.
pub const MAX_RECORDS: usize = 20_000;
const MAX_ISSUES: usize = 20_000;
const MAX_OTPS: usize = 20_000;
const MAX_FOLDER_DEPTH: usize = 100;
const MAX_FOLDER_BYTES: usize = 1000;
/// Enough to recognize a record. Only the description of an issue is shortened.
const MAX_TITLE_IN_ISSUE: usize = 100;

/// The program an export comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Source {
    /// JSON of Psono.
    Psono,
    /// Unencrypted JSON of Bitwarden or a compatible server.
    Bitwarden,
    /// Unencrypted XML of KeePass or KeePassXC.
    KeePass,
    /// A table, for example from a browser.
    Csv,
    /// QR codes of an authenticator app.
    Codes,
    /// The decrypted content of an export of Cyphrnex.
    Cyphrnex,
}

/// Why an export could not be read at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// The file exceeds the size limit.
    #[error("the export is too large")]
    TooLarge,
    /// Damaged, or nested too deeply.
    #[error("the export is damaged")]
    Malformed,
    /// Nothing that can be recognized.
    #[error("the format of the file is unknown")]
    UnknownFormat,
    /// Only the program that made it can decrypt it.
    #[error("the export is encrypted by the other program")]
    Encrypted,
}

/// Whether an issue prevents a record from being imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// The record is excluded from the plan until someone resolves the issue.
    Blocking,
    /// The record can be imported, but something needs review.
    Warning,
}

/// Something the user has to know before confirming an import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    /// Folder names followed by the record title.
    pub location: Vec<String>,
    /// What happened.
    pub kind: IssueKind,
}

/// Kinds of import issues. They name fields, but never contain values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssueKind {
    /// No equivalent record type exists yet.
    UnsupportedType(String),
    /// A field has an unexpected structure.
    MalformedField(String),
    /// A TOTP enrolment cannot be reproduced exactly.
    InvalidOtp(OtpError),
    /// It was in the trash of the other program.
    Deleted,
    /// A field has no destination and would be lost.
    UnmappedField(String),
    /// Files need the separate attachment transfer.
    AttachmentsNotIncluded(usize),
    /// A cell contains what looks like further rows, probably after a stray quote.
    LooksLikeRows(String),
    /// Earlier versions or passwords stay behind.
    HistoryNotIncluded(usize),
    /// An export of several QR codes is not complete.
    MissingCodes(usize),
    /// It was in several places. Only the first one is kept.
    SeveralFolders,
    /// The TOTP secret is shorter than RFC 4226 recommends but works.
    WeakOtpSecret,
    /// Another record holds the same enrolment.
    DuplicateOtp {
        /// Location of the first occurrence.
        first: Vec<String>,
    },
}

impl IssueKind {
    /// Severity of this kind.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::UnsupportedType(_)
            | Self::MalformedField(_)
            | Self::InvalidOtp(_)
            | Self::Deleted => Severity::Blocking,
            Self::UnmappedField(_)
            | Self::AttachmentsNotIncluded(_)
            | Self::HistoryNotIncluded(_)
            | Self::MissingCodes(_)
            | Self::LooksLikeRows(_)
            | Self::SeveralFolders
            | Self::WeakOtpSecret
            | Self::DuplicateOtp { .. } => Severity::Warning,
        }
    }
}

/// A record ready to be imported.
#[derive(Debug, Clone)]
pub struct PlannedItem {
    /// Folder names from the root.
    pub folder: Vec<String>,
    /// The converted record.
    pub item: Item,
    /// How the other program identifies it, if the export says so. Not stored.
    pub source_id: Option<String>,
}

/// The result of a dry run.
///
/// Exports do not contain who had access. Records land where the person who imports them
/// decides. For Psono, [`crate::psono::Access`] tells who had it.
#[derive(Debug, Clone)]
pub struct Plan {
    /// Where it comes from.
    pub source: Source,
    /// Records that can be imported.
    pub items: Vec<PlannedItem>,
    /// Number of records excluded by blocking issues.
    pub blocked: usize,
    /// Everything that needs review.
    pub issues: Vec<Issue>,
    otps: usize,
}

/// Refuses names of folders that nobody chose by hand.
pub(crate) fn check_folder(folder: &[String]) -> Result<(), ParseError> {
    let bytes: usize = folder.iter().map(String::len).sum();
    if folder.len() > MAX_FOLDER_DEPTH || bytes > MAX_FOLDER_BYTES {
        return Err(ParseError::TooLarge);
    }
    Ok(())
}

fn location(folder: &[String], title: &str) -> Vec<String> {
    let mut short: String = title.chars().take(MAX_TITLE_IN_ISSUE).collect();
    if short.len() < title.len() {
        short.push('…');
    }
    [folder, &[short]].concat()
}

impl Plan {
    pub(crate) const fn new(source: Source) -> Self {
        Self {
            source,
            items: Vec::new(),
            blocked: 0,
            issues: Vec::new(),
            otps: 0,
        }
    }

    /// Adds a record, or counts it as blocked. Nothing disappears without a reason.
    pub(crate) fn add(
        &mut self,
        folder: &[String],
        title: &str,
        item: Option<Item>,
        issues: Vec<IssueKind>,
    ) -> Result<(), ParseError> {
        check_folder(folder)?;
        let is_blocked = issues
            .iter()
            .any(|kind| kind.severity() == Severity::Blocking);
        match item {
            Some(mut item) if !is_blocked => {
                // Some programs keep the same one twice, in different notations.
                let mut seen = HashSet::new();
                let is_new: Vec<bool> = item
                    .otps
                    .iter()
                    .map(|otp| seen.insert(otp.enrolment_key()))
                    .collect();
                let mut is_new = is_new.into_iter();
                item.otps.retain(|_| is_new.next().unwrap_or(true));
                self.otps += item.otps.len();
                self.items.push(PlannedItem {
                    folder: folder.to_vec(),
                    item,
                    source_id: None,
                });
            }
            _ => self.blocked += 1,
        }
        if self.items.len() + self.blocked > MAX_RECORDS
            || self.issues.len() + issues.len() > MAX_ISSUES
            || self.otps > MAX_OTPS
        {
            return Err(ParseError::TooLarge);
        }
        if issues.is_empty() {
            return Ok(());
        }
        let location = location(folder, title);
        self.issues.extend(issues.into_iter().map(|kind| Issue {
            location: location.clone(),
            kind,
        }));
        Ok(())
    }

    /// Reports something that belongs to no single record.
    pub(crate) fn report(&mut self, folder: &[String], kind: IssueKind) -> Result<(), ParseError> {
        if self.issues.len() >= MAX_ISSUES {
            return Err(ParseError::TooLarge);
        }
        self.issues.push(Issue {
            location: folder.to_vec(),
            kind,
        });
        Ok(())
    }

    pub(crate) fn report_duplicate_otps(&mut self) {
        let mut seen: HashMap<EnrolmentKey<'_>, &PlannedItem> = HashMap::new();
        for planned in &self.items {
            for otp in &planned.item.otps {
                match seen.entry(otp.enrolment_key()) {
                    Entry::Occupied(first) => self.issues.push(Issue {
                        location: location(&planned.folder, &planned.item.title),
                        kind: IssueKind::DuplicateOtp {
                            first: location(&first.get().folder, &first.get().item.title),
                        },
                    }),
                    Entry::Vacant(place) => {
                        place.insert(planned);
                    }
                }
            }
        }
    }
}

pub(crate) fn field(name: &str, value: String, kind: FieldKind) -> Field {
    Field {
        name: name.to_owned(),
        value: SecretString::from(value),
        kind,
    }
}

pub(crate) const fn empty_item(kind: ItemKind, title: String) -> Item {
    Item {
        kind,
        title,
        urls: Vec::new(),
        fields: Vec::new(),
        otps: Vec::new(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        attachments: Vec::new(),
        secret_versions: None,
    }
}

/// Reads an enrolment that is stored as a link or as a bare secret with the usual defaults.
/// Without a label of its own, it gets those of the record.
pub(crate) fn read_otp(text: &str, title: &str, account: &str) -> Result<TotpConfig, OtpError> {
    let text = text.trim();
    if text.contains("://") {
        return TotpConfig::from_uri(text);
    }
    let mut otp = TotpConfig::with_defaults(text)?;
    otp.issuer = Some(title.to_owned());
    account.clone_into(&mut otp.account);
    Ok(otp)
}

pub(crate) fn add_otp(
    item: &mut Item,
    otp: Result<TotpConfig, OtpError>,
    issues: &mut Vec<IssueKind>,
) {
    match otp {
        Ok(otp) => {
            if otp.has_weak_secret() {
                issues.push(IssueKind::WeakOtpSecret);
            }
            item.otps.push(otp);
        }
        Err(error) => issues.push(IssueKind::InvalidOtp(error)),
    }
}

/// Something to call a record that has no name.
pub(crate) fn title_from(url: Option<&str>, username: Option<&str>) -> String {
    url.and_then(|url| {
        let url = url::Url::parse(url).ok()?;
        Some(url.host_str()?.to_owned())
    })
    .or_else(|| username.or(url).map(str::to_owned))
    .filter(|title| !title.trim().is_empty())
    .unwrap_or_else(|| "Unnamed entry".to_owned())
}

/// `None` for text that says nothing.
pub(crate) fn filled(text: &str) -> Option<&str> {
    (!text.trim().is_empty()).then_some(text)
}
