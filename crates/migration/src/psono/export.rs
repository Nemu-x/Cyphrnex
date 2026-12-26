//! Turns a decrypted Psono JSON export into a dry-run import plan.
//!
//! Nothing is dropped silently: records and fields without a mapping are reported.
//! Reports name fields but never include their values.

use cyphrnex_vault::{
    Field, FieldKind, Item, ItemKind, OtpAlgorithm, OtpError, SecretString, TotpConfig,
};
use serde_json::{Map, Value};

const MAX_EXPORT_BYTES: usize = 64 * 1024 * 1024;

/// Bookkeeping that carries no user data, plus autofill behaviour that Cyphrnex
/// deliberately resets to its own safe defaults.
const IGNORED: &[&str] = &[
    "allow_http",
    "auto_submit",
    "create_date",
    "description",
    "id",
    "name",
    "password_hash",
    "read_count",
    "secret_id",
    "type",
    "urlfilter",
    "write_date",
];

/// How the part of a field name after its type prefix is imported.
#[derive(Clone, Copy)]
enum Role {
    Title,
    Url,
    Notes,
    Text(&'static str),
    Concealed(&'static str),
    /// `code`, `period`, `algorithm` and `digits` below the given sub-prefix.
    Otp(&'static str),
    /// A list of key/value pairs.
    Pairs,
}

struct TypeMapping {
    source: &'static str,
    kind: ItemKind,
    fields: &'static [(&'static str, Role)],
}

use Role::{Concealed, Notes, Otp, Pairs, Text, Title, Url};

const USERNAME: Role = Text("Username");
const PASSWORD: Role = Concealed("Password");
const URL_FILTER: Role = Text("URL filter");

const MAPPINGS: &[TypeMapping] = &[
    TypeMapping {
        source: "website_password",
        kind: ItemKind::WebsiteLogin,
        fields: &[
            ("title", Title),
            ("url", Url),
            ("username", USERNAME),
            ("password", PASSWORD),
            ("url_filter", URL_FILTER),
            ("totp", Otp("totp_")),
            ("notes", Notes),
        ],
    },
    TypeMapping {
        source: "application_password",
        kind: ItemKind::ApplicationLogin,
        fields: &[
            ("title", Title),
            ("username", USERNAME),
            ("password", PASSWORD),
            ("notes", Notes),
        ],
    },
    TypeMapping {
        source: "totp",
        kind: ItemKind::Authenticator,
        fields: &[
            ("title", Title),
            ("url_filter", URL_FILTER),
            ("otp", Otp("")),
            ("notes", Notes),
        ],
    },
    TypeMapping {
        source: "note",
        kind: ItemKind::SecureNote,
        fields: &[("title", Title), ("notes", Notes)],
    },
    TypeMapping {
        source: "bookmark",
        kind: ItemKind::Custom,
        fields: &[
            ("title", Title),
            ("url", Url),
            ("url_filter", URL_FILTER),
            ("notes", Notes),
        ],
    },
    TypeMapping {
        source: "environment_variables",
        kind: ItemKind::Custom,
        fields: &[("title", Title), ("variables", Pairs), ("notes", Notes)],
    },
    TypeMapping {
        source: "ssh_own_key",
        kind: ItemKind::SshKey,
        fields: &[
            ("title", Title),
            ("name", Text("Name")),
            ("email", Text("Email")),
            ("public", Text("Public key")),
            ("private", Concealed("Private key")),
            ("notes", Notes),
        ],
    },
    TypeMapping {
        source: "mail_gpg_own_key",
        kind: ItemKind::Custom,
        fields: &[
            ("title", Title),
            ("name", Text("Name")),
            ("email", Text("Email")),
            ("public", Text("Public key")),
            ("private", Concealed("Private key")),
        ],
    },
    TypeMapping {
        source: "ssh_connection",
        kind: ItemKind::ServerCredential,
        fields: &[
            ("title", Title),
            ("host", Text("Host")),
            ("port", Text("Port")),
            ("authentication_type", Text("Authentication type")),
            ("username", USERNAME),
            ("password", PASSWORD),
            ("private_key", Concealed("Private key")),
            ("notes", Notes),
        ],
    },
    TypeMapping {
        source: "rdp_connection",
        kind: ItemKind::ServerCredential,
        fields: &[
            ("title", Title),
            ("host", Text("Host")),
            ("port", Text("Port")),
            ("domain", Text("Domain")),
            ("username", USERNAME),
            ("password", PASSWORD),
            ("ignore_certificate", Text("Ignore certificate")),
            ("resize_method", Text("Resize method")),
            ("server_layout", Text("Keyboard layout")),
            ("notes", Notes),
        ],
    },
    TypeMapping {
        source: "vnc_connection",
        kind: ItemKind::ServerCredential,
        fields: &[
            ("title", Title),
            ("host", Text("Host")),
            ("port", Text("Port")),
            ("username", USERNAME),
            ("password", PASSWORD),
            ("notes", Notes),
        ],
    },
    TypeMapping {
        source: "credit_card",
        kind: ItemKind::PaymentCard,
        fields: &[
            ("title", Title),
            ("name", Text("Cardholder")),
            ("number", Concealed("Number")),
            ("valid_through", Text("Valid through")),
            ("cvc", Concealed("CVC")),
            ("pin", Concealed("PIN")),
            ("notes", Notes),
        ],
    },
    TypeMapping {
        source: "identity",
        kind: ItemKind::Identity,
        fields: &[
            ("title", Title),
            ("first_name", Text("First name")),
            ("last_name", Text("Last name")),
            ("company", Text("Company")),
            ("address", Text("Address")),
            ("postal_code", Text("Postal code")),
            ("city", Text("City")),
            ("state", Text("State")),
            ("country", Text("Country")),
            ("phone_number", Text("Phone number")),
            ("email", Text("Email")),
            ("notes", Notes),
        ],
    },
];

/// Why an export could not be read at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// The file exceeds the size limit.
    #[error("the export is too large")]
    TooLarge,
    /// Not JSON, or nested too deeply.
    #[error("the export is not valid JSON")]
    InvalidJson,
    /// JSON without the Psono folder structure.
    #[error("the file is not a Psono export")]
    NotPsono,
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

/// Kinds of import issues.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssueKind {
    /// No equivalent record type exists yet.
    UnsupportedType(String),
    /// A field has an unexpected structure.
    MalformedField(String),
    /// A TOTP enrolment cannot be reproduced exactly.
    InvalidOtp(OtpError),
    /// A field has no destination and would be lost.
    UnmappedField(String),
    /// Files need the separate attachment transfer.
    AttachmentsNotIncluded(usize),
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
            Self::UnsupportedType(_) | Self::MalformedField(_) | Self::InvalidOtp(_) => {
                Severity::Blocking
            }
            Self::UnmappedField(_)
            | Self::AttachmentsNotIncluded(_)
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
    /// Creation time as reported by Psono.
    pub created: Option<String>,
    /// Modification time as reported by Psono.
    pub modified: Option<String>,
}

/// The result of a dry run.
///
/// Psono strips every share id and right from its exports, so a plan can never
/// recreate access. Records must land in a private vault until sharing has been
/// mapped explicitly.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    /// Records that can be imported.
    pub items: Vec<PlannedItem>,
    /// Number of records excluded by blocking issues.
    pub blocked: usize,
    /// Everything that needs review.
    pub issues: Vec<Issue>,
}

/// Parses an export and plans its import without side effects.
pub fn plan_import(export: &[u8]) -> Result<Plan, ParseError> {
    if export.len() > MAX_EXPORT_BYTES {
        return Err(ParseError::TooLarge);
    }
    // serde_json limits nesting to 128 levels, which also bounds `visit`.
    let root: Value = serde_json::from_slice(export).map_err(|_| ParseError::InvalidJson)?;
    let root = root.as_object().ok_or(ParseError::NotPsono)?;
    if !root.contains_key("items") && !root.contains_key("folders") {
        return Err(ParseError::NotPsono);
    }
    let mut plan = Plan::default();
    visit(root, &[], &mut plan)?;
    report_duplicate_otps(&mut plan);
    Ok(plan)
}

fn visit(folder: &Map<String, Value>, path: &[String], plan: &mut Plan) -> Result<(), ParseError> {
    for record in children(folder, "items")? {
        let title = title_of(record);
        let location = [path, &[title]].concat();
        let mut issues = Vec::new();
        let item = convert(record, &mut issues);
        let blocked = issues
            .iter()
            .any(|kind| kind.severity() == Severity::Blocking);
        match item {
            Some(item) if !blocked => plan.items.push(PlannedItem {
                folder: path.to_vec(),
                item,
                created: text(record, "create_date"),
                modified: text(record, "write_date"),
            }),
            _ => plan.blocked += 1,
        }
        plan.issues.extend(issues.into_iter().map(|kind| Issue {
            location: location.clone(),
            kind,
        }));
    }
    for child in children(folder, "folders")? {
        let name = text(child, "name").unwrap_or_else(|| "Unnamed folder".to_owned());
        visit(child, &[path, &[name]].concat(), plan)?;
    }
    Ok(())
}

fn children<'a>(
    folder: &'a Map<String, Value>,
    key: &str,
) -> Result<Vec<&'a Map<String, Value>>, ParseError> {
    match folder.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(entries)) => entries
            .iter()
            .map(|entry| entry.as_object().ok_or(ParseError::NotPsono))
            .collect(),
        Some(_) => Err(ParseError::NotPsono),
    }
}

/// A non-empty string value.
fn text(record: &Map<String, Value>, key: &str) -> Option<String> {
    record
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn title_of(record: &Map<String, Value>) -> String {
    text(record, "type")
        .and_then(|source| text(record, &format!("{source}_title")))
        .or_else(|| text(record, "name"))
        .unwrap_or_else(|| "Unnamed entry".to_owned())
}

/// Older exports store numbers as strings and newer ones as numbers.
fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

fn is_blank(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => true,
        Value::String(value) => value.is_empty(),
        Value::Array(value) => value.is_empty(),
        Value::Object(value) => value.is_empty(),
        Value::Bool(true) | Value::Number(_) => false,
    }
}

fn convert(record: &Map<String, Value>, issues: &mut Vec<IssueKind>) -> Option<Item> {
    let source = text(record, "type").unwrap_or_default();
    let Some(mapping) = MAPPINGS.iter().find(|mapping| mapping.source == source) else {
        issues.push(IssueKind::UnsupportedType(source));
        return None;
    };

    let mut item = Item {
        kind: mapping.kind,
        title: title_of(record),
        urls: Vec::new(),
        fields: Vec::new(),
        otps: Vec::new(),
        favorite: false,
        tags: Vec::new(),
        notes: None,
    };
    let mut handled = Vec::new();

    for &(suffix, role) in mapping.fields {
        if let Otp(prefix) = role {
            let prefix = format!("{source}_{prefix}");
            handled
                .extend(["code", "period", "algorithm", "digits"].map(|p| format!("{prefix}{p}")));
            match read_otp(record, &prefix, &item.title) {
                Ok(Some(otp)) => {
                    if otp.has_weak_secret() {
                        issues.push(IssueKind::WeakOtpSecret);
                    }
                    item.otps.push(otp);
                }
                Ok(None) if item.kind == ItemKind::Authenticator => {
                    issues.push(IssueKind::InvalidOtp(OtpError::MissingSecret));
                }
                Ok(None) => {}
                Err(error) => issues.push(IssueKind::InvalidOtp(error)),
            }
            continue;
        }

        let key = format!("{source}_{suffix}");
        let value = record.get(&key).filter(|value| !is_blank(value));
        handled.push(key.clone());
        let Some(value) = value else { continue };
        if matches!(role, Pairs) {
            match read_pairs(value, "key") {
                Some(fields) => item.fields.extend(fields),
                None => issues.push(IssueKind::MalformedField(key)),
            }
            continue;
        }
        let Some(value) = scalar(value) else {
            issues.push(IssueKind::MalformedField(key));
            continue;
        };
        match role {
            Url => item.urls.push(value),
            Notes => item.notes = Some(SecretString::from(value)),
            Text(name) => item.fields.push(field(name, value, FieldKind::Text)),
            Concealed(name) => item.fields.push(field(name, value, FieldKind::Concealed)),
            // The title was read by `title_of`; the others were handled above.
            Title | Otp(_) | Pairs => {}
        }
    }

    for (key, value) in record {
        if is_blank(value) || handled.contains(key) {
            continue;
        }
        let suffix = key
            .strip_prefix(&source)
            .and_then(|rest| rest.strip_prefix('_'))
            .unwrap_or(key);
        match key.as_str() {
            "custom_fields" => match read_pairs(value, "name") {
                Some(fields) => item.fields.extend(fields),
                None => issues.push(IssueKind::MalformedField(key.clone())),
            },
            "tags" => match read_tags(value) {
                Some(tags) => item.tags = tags,
                None => issues.push(IssueKind::MalformedField(key.clone())),
            },
            "attachments" => {
                let count = value.as_array().map_or(1, Vec::len);
                issues.push(IssueKind::AttachmentsNotIncluded(count));
            }
            _ if IGNORED.contains(&key.as_str())
                || matches!(suffix, "auto_submit" | "allow_http") => {}
            _ => issues.push(IssueKind::UnmappedField(key.clone())),
        }
    }
    Some(item)
}

fn field(name: &str, value: String, kind: FieldKind) -> Field {
    Field {
        name: name.to_owned(),
        value: SecretString::from(value),
        kind,
    }
}

fn read_tags(value: &Value) -> Option<Vec<String>> {
    value
        .as_array()?
        .iter()
        .map(|tag| tag.as_str().map(str::to_owned))
        .collect()
}

/// Reads `[{<name_key>, value}]`. Values stay concealed: their sensitivity is unknown.
fn read_pairs(value: &Value, name_key: &str) -> Option<Vec<Field>> {
    value
        .as_array()?
        .iter()
        .map(|pair| {
            let name = pair.get(name_key)?.as_str()?;
            let value = scalar(pair.get("value")?)?;
            Some(field(name, value, FieldKind::Concealed))
        })
        .collect()
}

/// Missing parameters use the defaults Psono itself applies. Invalid ones are an
/// error, because guessing would produce wrong codes.
fn read_otp(
    record: &Map<String, Value>,
    prefix: &str,
    title: &str,
) -> Result<Option<TotpConfig>, OtpError> {
    let read = |name: &str| {
        record
            .get(&format!("{prefix}{name}"))
            .filter(|value| !is_blank(value))
    };
    let Some(secret) = read("code") else {
        return Ok(None);
    };
    let secret = secret.as_str().ok_or(OtpError::InvalidSecret)?;
    let algorithm = match read("algorithm") {
        Some(value) => OtpAlgorithm::parse(value.as_str().ok_or(OtpError::UnsupportedAlgorithm)?)?,
        None => OtpAlgorithm::default(),
    };
    let digits = number(read("digits"), 6, OtpError::InvalidDigits)?;
    let period = number(read("period"), 30, OtpError::InvalidPeriod)?;

    let mut otp = TotpConfig::new(secret, algorithm, digits, period)?;
    // Psono stores neither issuer nor account, so the title is all there is.
    title.clone_into(&mut otp.account);
    Ok(Some(otp))
}

fn number<T: std::str::FromStr>(
    value: Option<&Value>,
    default: T,
    error: OtpError,
) -> Result<T, OtpError> {
    value.map_or(Ok(default), |value| {
        scalar(value)
            .and_then(|value| value.trim().parse().ok())
            .ok_or(error)
    })
}

fn report_duplicate_otps(plan: &mut Plan) {
    let mut seen: Vec<(&TotpConfig, Vec<String>)> = Vec::new();
    for planned in &plan.items {
        let location = [
            planned.folder.as_slice(),
            std::slice::from_ref(&planned.item.title),
        ]
        .concat();
        for otp in &planned.item.otps {
            match seen.iter().find(|(known, _)| known.is_same_enrolment(otp)) {
                Some((_, first)) => plan.issues.push(Issue {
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
