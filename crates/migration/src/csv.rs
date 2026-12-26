//! Tables, as browsers and most password managers can export them. The columns are
//! recognized by their names. Unknown ones become fields, so nothing is lost.

use ::csv::{ReaderBuilder, StringRecord};
use cyphrnex_vault::{FieldKind, ItemKind, SecretString};

use crate::plan::{
    IssueKind, ParseError, Plan, Source, add_otp, empty_item, field, filled, read_otp, title_from,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Column {
    Title,
    Url,
    Username,
    Password,
    Notes,
    Otp,
    Folder,
    Tags,
    Favorite,
    /// Bookkeeping of the other program.
    Ignored,
    Other,
}

fn recognize(name: &str) -> Column {
    let name: String = name
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect();
    match name.as_str() {
        "name" | "title" | "itemname" => Column::Title,
        "url" | "urls" | "uri" | "website" | "loginuri" | "loginurl" => Column::Url,
        "username" | "loginusername" | "user" | "login" => Column::Username,
        "password" | "loginpassword" => Column::Password,
        "notes" | "note" | "extra" | "comments" => Column::Notes,
        "totp" | "logintotp" | "otp" | "otpauth" | "otpurl" | "otpsecret" => Column::Otp,
        "folder" | "group" | "grouping" | "collections" | "vault" => Column::Folder,
        "tags" => Column::Tags,
        "favorite" | "fav" | "favourite" => Column::Favorite,
        "icon"
        | "lastmodified"
        | "created"
        | "guid"
        | "timecreated"
        | "timelastused"
        | "timepasswordchanged"
        | "formactionorigin"
        | "reprompt"
        | "type" => Column::Ignored,
        _ => Column::Other,
    }
}

/// The character that separates the most names in the first line.
fn separator(text: &str) -> u8 {
    let header = text.lines().next().unwrap_or_default();
    let count = |separator: &u8| header.bytes().filter(|byte| byte == separator).count();
    // The last one wins a tie, and the comma is the most common.
    b"\t;,".iter().copied().max_by_key(count).unwrap_or(b',')
}

fn path(name: &str) -> Vec<String> {
    let parts = name
        .split(['/', '\\'])
        .map(str::trim)
        .filter(|part| !part.is_empty());
    // KeePassXC starts with the name of the whole database.
    let parts = parts
        .enumerate()
        .filter(|(index, part)| *index > 0 || *part != "Root");
    parts.map(|(_, part)| part.to_owned()).collect()
}

fn add(plan: &mut Plan, columns: &[(Column, String)], row: &StringRecord) {
    let mut issues = Vec::new();
    let all = |wanted: Column| {
        let cells = columns.iter().zip(row);
        cells.filter_map(move |((column, _), text)| {
            (*column == wanted).then(|| filled(text)).flatten()
        })
    };
    let first = |wanted| all(wanted).next();
    let username = first(Column::Username);
    let title = first(Column::Title)
        .map_or_else(|| title_from(first(Column::Url), username), str::to_owned);
    let folder = first(Column::Folder).map(path).unwrap_or_default();
    if row.len() != columns.len() {
        issues.push(IssueKind::MalformedField("columns".to_owned()));
        plan.add(&folder, title, None, issues);
        return;
    }

    let has_login = username.is_some() || first(Column::Password).is_some();
    let kind = if first(Column::Url).is_some() {
        ItemKind::WebsiteLogin
    } else if has_login {
        ItemKind::ApplicationLogin
    } else if first(Column::Otp).is_some() {
        ItemKind::Authenticator
    } else {
        ItemKind::SecureNote
    };
    let mut item = empty_item(kind, title.clone());
    item.urls = all(Column::Url).map(str::to_owned).collect();
    for (index, name) in all(Column::Username).enumerate() {
        let label = if index == 0 { "username" } else { "Username 2" };
        item.fields
            .push(field(label, name.to_owned(), FieldKind::Text));
    }
    for (index, password) in all(Column::Password).enumerate() {
        let label = if index == 0 { "password" } else { "Password 2" };
        item.fields
            .push(field(label, password.to_owned(), FieldKind::Concealed));
    }
    for ((column, name), text) in columns.iter().zip(row) {
        // Nobody knows what it is, so it stays concealed.
        if *column == Column::Other && filled(text).is_some() {
            item.fields
                .push(field(name, text.to_owned(), FieldKind::Concealed));
        }
    }
    for otp in all(Column::Otp) {
        let otp = read_otp(otp, &title, username.unwrap_or_default());
        add_otp(&mut item, otp, &mut issues);
    }
    let notes: Vec<_> = all(Column::Notes).collect();
    if !notes.is_empty() {
        item.notes = Some(SecretString::from(notes.join("\n\n")));
    }
    item.tags = all(Column::Tags)
        .flat_map(|tags| tags.split([',', ';']))
        .filter_map(|tag| filled(tag).map(|tag| tag.trim().to_owned()))
        .collect();
    item.favorite = first(Column::Favorite).is_some_and(|mark| mark != "0" && mark != "false");
    plan.add(&folder, title, Some(item), issues);
}

pub(crate) fn read(text: &str) -> Result<Plan, ParseError> {
    let mut reader = ReaderBuilder::new()
        .delimiter(separator(text))
        .has_headers(false)
        // Rows of another length are reported instead of ending the import.
        .flexible(true)
        .from_reader(text.as_bytes());
    let mut rows = reader.records();
    let header = rows.next().ok_or(ParseError::UnknownFormat)?;
    let header = header.map_err(|_| ParseError::Malformed)?;
    let columns: Vec<_> = header
        .iter()
        .map(|name| (recognize(name), name.trim().to_owned()))
        .collect();
    let is_useful = |(column, _): &(Column, String)| {
        matches!(column, Column::Password | Column::Otp | Column::Notes)
    };
    // Without known names, the first line is probably a record. Guessing would mix up
    // passwords and names.
    if columns.len() < 2 || !columns.iter().any(is_useful) {
        return Err(ParseError::UnknownFormat);
    }
    let mut plan = Plan::new(Source::Csv);
    for row in rows {
        let row = row.map_err(|_| ParseError::Malformed)?;
        if row.iter().any(|text| filled(text).is_some()) {
            add(&mut plan, &columns, &row);
        }
    }
    Ok(plan)
}
