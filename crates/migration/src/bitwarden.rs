//! The unencrypted JSON export of Bitwarden, also for organizations.
//! Based on its public documentation, not on its code.

use std::collections::HashMap;

use cyphrnex_vault::{FieldKind, Item, ItemKind, SecretString};
use serde_json::{Map, Value};

use crate::plan::{
    IssueKind, ParseError, Plan, Source, add_otp, check_folder, empty_item, field, filled,
    read_otp, title_from,
};

type Object = Map<String, Value>;

/// Bookkeeping without data of the user, or read elsewhere.
const KNOWN: [&str; 18] = [
    "card",
    "collectionIds",
    "creationDate",
    "deletedDate",
    "favorite",
    "fields",
    "folderId",
    "id",
    "identity",
    "login",
    "name",
    "notes",
    "organizationId",
    "passwordHistory",
    "revisionDate",
    "secureNote",
    "sshKey",
    "type",
];

/// The part of a record that belongs to its type.
const PARTS: [&str; 5] = ["card", "identity", "login", "secureNote", "sshKey"];

const CARD: [(&str, &str, FieldKind); 4] = [
    ("cardholderName", "cardholder", FieldKind::Text),
    ("number", "cardNumber", FieldKind::Concealed),
    ("code", "securityCode", FieldKind::Concealed),
    ("brand", "Brand", FieldKind::Text),
];
const IDENTITY: [(&str, &str, FieldKind); 9] = [
    ("title", "Title", FieldKind::Text),
    ("company", "Company", FieldKind::Text),
    ("email", "email", FieldKind::Text),
    ("phone", "phone", FieldKind::Text),
    ("ssn", "Social security number", FieldKind::Concealed),
    ("username", "username", FieldKind::Text),
    ("passportNumber", "Passport number", FieldKind::Concealed),
    ("licenseNumber", "License number", FieldKind::Concealed),
    ("country", "Country", FieldKind::Text),
];
const SSH: [(&str, &str, FieldKind); 3] = [
    ("privateKey", "privateKey", FieldKind::Concealed),
    ("publicKey", "publicKey", FieldKind::Text),
    ("keyFingerprint", "Fingerprint", FieldKind::Text),
];

fn text<'a>(object: &'a Object, name: &str) -> Option<&'a str> {
    object.get(name).and_then(Value::as_str).and_then(filled)
}

/// Reports values that are not text where text belongs, or no list where one belongs.
fn check_types(
    object: &Object,
    prefix: &str,
    texts: &[&str],
    lists: &[&str],
    issues: &mut Vec<IssueKind>,
) {
    for (name, value) in object {
        let is_wrong = !is_blank(value)
            && ((texts.contains(&name.as_str()) && !value.is_string())
                || (lists.contains(&name.as_str()) && !value.is_array()));
        if is_wrong {
            issues.push(IssueKind::MalformedField(format!("{prefix}{name}")));
        }
    }
}

fn list<'a>(object: &'a Object, name: &str) -> &'a [Value] {
    object
        .get(name)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn is_blank(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(false) => true,
        Value::String(text) => text.trim().is_empty(),
        Value::Array(list) => list.is_empty(),
        Value::Object(object) => object.is_empty(),
        Value::Number(number) => number.as_u64() == Some(0),
        Value::Bool(true) => false,
    }
}

/// Whether an object contains nothing but the kind of a note, or blank values.
fn is_blank_part(value: &Value) -> bool {
    let object = value.as_object();
    object.map_or_else(|| is_blank(value), |object| object.values().all(is_blank))
}

/// Reports everything that is filled in and nobody looked at.
fn report_unknown(object: &Object, prefix: &str, known: &[&str], issues: &mut Vec<IssueKind>) {
    for (name, value) in object {
        if !is_blank(value) && !known.contains(&name.as_str()) {
            issues.push(IssueKind::UnmappedField(format!("{prefix}{name}")));
        }
    }
}

/// Copies texts under the names used here.
fn copy(
    item: &mut Item,
    object: &Object,
    prefix: &str,
    fields: &[(&str, &str, FieldKind)],
    joined: &[&str],
    issues: &mut Vec<IssueKind>,
) {
    for (source, name, kind) in fields {
        match object.get(*source) {
            Some(Value::String(value)) if !value.trim().is_empty() => {
                item.fields.push(field(name, value.clone(), *kind));
            }
            Some(value) if !is_blank(value) => {
                issues.push(IssueKind::MalformedField(format!("{prefix}{source}")));
            }
            _ => {}
        }
    }
    let known: Vec<_> = fields
        .iter()
        .map(|(name, ..)| *name)
        .chain(joined.iter().copied())
        .collect();
    check_types(object, prefix, joined, &[], issues);
    report_unknown(object, prefix, &known, issues);
}

fn read_login(item: &mut Item, login: &Object, issues: &mut Vec<IssueKind>) {
    let texts = ["username", "password", "totp"];
    check_types(login, "login.", &texts, &["uris"], issues);
    for uri in list(login, "uris") {
        if let Some(address) = uri.get("uri").and_then(Value::as_str).and_then(filled) {
            item.urls.push(address.to_owned());
        } else if uri.get("uri").is_none_or(|address| !is_blank(address)) {
            issues.push(IssueKind::MalformedField("login.uris".to_owned()));
        }
        if uri.get("match").is_some_and(|rule| !rule.is_null()) {
            issues.push(IssueKind::UnmappedField("login.uris.match".to_owned()));
        }
    }
    if item.urls.is_empty() {
        item.kind = ItemKind::ApplicationLogin;
    }
    let username = text(login, "username");
    if let Some(username) = username {
        item.fields
            .push(field("username", username.to_owned(), FieldKind::Text));
    }
    if let Some(password) = text(login, "password") {
        item.fields
            .push(field("password", password.to_owned(), FieldKind::Concealed));
    }
    if let Some(otp) = text(login, "totp") {
        let otp = read_otp(otp, &item.title, username.unwrap_or_default());
        add_otp(item, otp, issues);
    }
    // Passkeys among them: they cannot be stored yet.
    let known = [
        "uris",
        "username",
        "password",
        "totp",
        "passwordRevisionDate",
    ];
    report_unknown(login, "login.", &known, issues);
}

fn join(object: &Object, names: &[&str], separator: &str) -> Option<String> {
    let parts: Vec<_> = names.iter().filter_map(|name| text(object, name)).collect();
    (!parts.is_empty()).then(|| parts.join(separator))
}

fn convert(record: &Object, title: &str, issues: &mut Vec<IssueKind>) -> Option<Item> {
    let kind = record.get("type").and_then(Value::as_u64);
    let (kind, part) = match kind {
        Some(1) => (ItemKind::WebsiteLogin, "login"),
        Some(2) => (ItemKind::SecureNote, "secureNote"),
        Some(3) => (ItemKind::PaymentCard, "card"),
        Some(4) => (ItemKind::Identity, "identity"),
        Some(5) => (ItemKind::SshKey, "sshKey"),
        other => {
            let name = other.map_or_else(String::new, |kind| kind.to_string());
            issues.push(IssueKind::UnsupportedType(name));
            return None;
        }
    };
    let mut item = empty_item(kind, title.to_owned());
    let nothing = Object::new();
    let content = record.get(part).unwrap_or(&Value::Null);
    if !is_blank(content) && !content.is_object() {
        issues.push(IssueKind::MalformedField(part.to_owned()));
    }
    let content = content.as_object().unwrap_or(&nothing);
    for other in PARTS.iter().filter(|other| **other != part) {
        if record
            .get(*other)
            .is_some_and(|value| !is_blank_part(value))
        {
            issues.push(IssueKind::UnmappedField((*other).to_owned()));
        }
    }
    match kind {
        ItemKind::WebsiteLogin => read_login(&mut item, content, issues),
        ItemKind::PaymentCard => {
            copy(
                &mut item,
                content,
                "card.",
                &CARD,
                &["expMonth", "expYear"],
                issues,
            );
            if let Some(expiry) = join(content, &["expMonth", "expYear"], "/") {
                item.fields.push(field("expiry", expiry, FieldKind::Text));
            }
        }
        ItemKind::Identity => {
            let names = ["firstName", "middleName", "lastName"];
            let address = [
                "address1",
                "address2",
                "address3",
                "postalCode",
                "city",
                "state",
            ];
            if let Some(name) = join(content, &names, " ") {
                item.fields.push(field("fullName", name, FieldKind::Text));
            }
            if let Some(address) = join(content, &address, "\n") {
                item.fields.push(field("address", address, FieldKind::Text));
            }
            let joined = [names.as_slice(), &address].concat();
            copy(&mut item, content, "identity.", &IDENTITY, &joined, issues);
        }
        ItemKind::SshKey => copy(&mut item, content, "sshKey.", &SSH, &[], issues),
        _ => {}
    }
    let texts = ["name", "notes", "folderId"];
    let lists = ["fields", "passwordHistory", "collectionIds"];
    check_types(record, "", &texts, &lists, issues);
    for custom in list(record, "fields") {
        let name = custom
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let kind = custom.get("type").and_then(Value::as_u64);
        match (kind, custom.get("value")) {
            // Only refers to another field, for filling in.
            (Some(3), _) => issues.push(IssueKind::UnmappedField(name.to_owned())),
            (Some(0..=2), Some(Value::String(value))) => {
                let kind = if kind == Some(1) {
                    FieldKind::Concealed
                } else {
                    FieldKind::Text
                };
                item.fields.push(field(name, value.clone(), kind));
            }
            (Some(0..=2), None | Some(Value::Null)) => {
                item.fields
                    .push(field(name, String::new(), FieldKind::Text));
            }
            _ => issues.push(IssueKind::MalformedField(name.to_owned())),
        }
    }
    item.notes = text(record, "notes").map(|notes| SecretString::from(notes.to_owned()));
    item.favorite = record.get("favorite") == Some(&Value::Bool(true));
    let old = list(record, "passwordHistory").len();
    if old > 0 {
        issues.push(IssueKind::HistoryNotIncluded(old));
    }
    if record
        .get("deletedDate")
        .is_some_and(|date| !is_blank(date))
    {
        issues.push(IssueKind::Deleted);
    }
    report_unknown(record, "", &KNOWN, issues);
    Some(item)
}

fn path(name: &str) -> Vec<String> {
    name.split('/')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

pub(crate) fn read(root: &Object) -> Result<Plan, ParseError> {
    // Folders of a person, or collections of an organization.
    let folders: HashMap<&str, Vec<String>> = ["folders", "collections"]
        .iter()
        .flat_map(|name| list(root, name))
        .filter_map(|folder| {
            let id = folder.get("id")?.as_str()?;
            Some((id, path(folder.get("name")?.as_str()?)))
        })
        .collect();
    for folder in folders.values() {
        check_folder(folder)?;
    }
    let mut plan = Plan::new(Source::Bitwarden);
    let records = root
        .get("items")
        .and_then(Value::as_array)
        .ok_or(ParseError::Malformed)?;
    for record in records {
        let record = record.as_object().ok_or(ParseError::Malformed)?;
        let mut issues = Vec::new();
        let mut places = list(record, "collectionIds")
            .iter()
            .filter_map(Value::as_str);
        let place = text(record, "folderId").or_else(|| places.next());
        if places.next().is_some() {
            issues.push(IssueKind::SeveralFolders);
        }
        let folder = place.and_then(|id| folders.get(id));
        if place.is_some() && folder.is_none() {
            issues.push(IssueKind::UnmappedField("folderId".to_owned()));
        }
        let title = text(record, "name").map_or_else(|| title_from(None, None), str::to_owned);
        let item = convert(record, &title, &mut issues);
        plan.add(folder.map_or(&[], Vec::as_slice), &title, item, issues)?;
    }
    Ok(plan)
}
