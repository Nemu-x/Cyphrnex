//! Turns a decrypted Psono JSON export into a dry-run import plan.
//!
//! Nothing is dropped silently: records and fields without a mapping are reported.
//! Reports name fields but never include their values.

use cyphrnex_vault::{
    Field, FieldKind, Item, ItemKind, OtpAlgorithm, OtpError, SecretString, TotpConfig,
};
use serde_json::{Map, Value};

use crate::plan::{IssueKind, ParseError, Plan, Source, check_folder, field};

/// Bookkeeping that carries no user data, plus autofill behaviour that Cyphrnex
/// deliberately resets to its own safe defaults.
const IGNORED: &[&str] = &[
    "allow_http",
    "auto_submit",
    "create_date",
    "description",
    // The place in the tree says the same.
    "folder_path",
    "id",
    "name",
    "password_hash",
    "password_modification_datetime",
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

const USERNAME: Role = Text("username");
const PASSWORD: Role = Concealed("password");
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
            ("email", Text("email")),
            ("public", Text("publicKey")),
            ("private", Concealed("privateKey")),
            ("notes", Notes),
        ],
    },
    TypeMapping {
        source: "mail_gpg_own_key",
        kind: ItemKind::Custom,
        fields: &[
            ("title", Title),
            ("name", Text("Name")),
            ("email", Text("email")),
            ("public", Text("publicKey")),
            ("private", Concealed("privateKey")),
        ],
    },
    TypeMapping {
        source: "ssh_connection",
        kind: ItemKind::ServerCredential,
        fields: &[
            ("title", Title),
            ("host", Text("host")),
            ("port", Text("port")),
            ("authentication_type", Text("Authentication type")),
            ("username", USERNAME),
            ("password", PASSWORD),
            ("private_key", Concealed("privateKey")),
            ("notes", Notes),
        ],
    },
    TypeMapping {
        source: "rdp_connection",
        kind: ItemKind::ServerCredential,
        fields: &[
            ("title", Title),
            ("host", Text("host")),
            ("port", Text("port")),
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
            ("host", Text("host")),
            ("port", Text("port")),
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
            ("name", Text("cardholder")),
            ("number", Concealed("cardNumber")),
            ("valid_through", Text("expiry")),
            ("cvc", Concealed("securityCode")),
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
            ("address", Text("address")),
            ("postal_code", Text("Postal code")),
            ("city", Text("City")),
            ("state", Text("State")),
            ("country", Text("Country")),
            ("phone_number", Text("phone")),
            ("email", Text("email")),
            ("notes", Notes),
        ],
    },
];

/// Reads an export of Psono.
pub(crate) fn read(root: &Map<String, Value>) -> Result<Plan, ParseError> {
    let mut plan = Plan::new(Source::Psono);
    visit(root, &[], &mut plan)?;
    Ok(plan)
}

fn visit(folder: &Map<String, Value>, path: &[String], plan: &mut Plan) -> Result<(), ParseError> {
    check_folder(path)?;
    for record in children(folder, "items")? {
        let mut issues = Vec::new();
        let item = convert(record, &mut issues);
        let planned = plan.items.len();
        plan.add(path, &title_of(record), item, issues)?;
        // Missing if the record was left out.
        if let Some(planned) = plan.items.get_mut(planned) {
            planned.source_id = text(record, "secret_id");
        }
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
            .map(|entry| entry.as_object().ok_or(ParseError::UnknownFormat))
            .collect(),
        Some(_) => Err(ParseError::UnknownFormat),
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
        attachments: Vec::new(),
        secret_versions: None,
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
