//! What all formats have in common: a dry run with everything that needs attention.

use cyphrnex_vault::{Field, FieldKind, Item, ItemKind, OtpError, SecretString, TotpConfig};
use serde::Serialize;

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
}

/// The result of a dry run.
///
/// Exports do not contain who had access, so a plan can never recreate it. Records land
/// where the person who imports them decides.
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
}

impl Plan {
    pub(crate) const fn new(source: Source) -> Self {
        Self {
            source,
            items: Vec::new(),
            blocked: 0,
            issues: Vec::new(),
        }
    }

    /// Adds a record, or counts it as blocked. Nothing disappears without a reason.
    pub(crate) fn add(
        &mut self,
        folder: &[String],
        title: String,
        item: Option<Item>,
        issues: Vec<IssueKind>,
    ) {
        let is_blocked = issues
            .iter()
            .any(|kind| kind.severity() == Severity::Blocking);
        match item {
            Some(item) if !is_blocked => self.items.push(PlannedItem {
                folder: folder.to_vec(),
                item,
            }),
            _ => self.blocked += 1,
        }
        let location = [folder, &[title]].concat();
        self.issues.extend(issues.into_iter().map(|kind| Issue {
            location: location.clone(),
            kind,
        }));
    }

    pub(crate) fn report_duplicate_otps(&mut self) {
        let mut seen: Vec<(&TotpConfig, Vec<String>)> = Vec::new();
        for planned in &self.items {
            let title = std::slice::from_ref(&planned.item.title);
            let location = [planned.folder.as_slice(), title].concat();
            for otp in &planned.item.otps {
                match seen.iter().find(|(known, _)| known.is_same_enrolment(otp)) {
                    Some((_, first)) => self.issues.push(Issue {
                        location: location.clone(),
                        kind: IssueKind::DuplicateOtp {
                            first: first.clone(),
                        },
                    }),
                    None => seen.push((otp, location.clone())),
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
    }
}

/// Reads an enrolment that is stored as a link or as a bare secret with the usual defaults.
/// Without a label of its own, it gets those of the record.
pub(crate) fn read_otp(text: &str, title: &str, account: &str) -> Result<TotpConfig, OtpError> {
    let text = text.trim();
    if text.contains("://") {
        // Codes of Steam have letters. They would silently come out wrong.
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
