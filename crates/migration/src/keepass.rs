//! The unencrypted XML export of KeePass 2 and KeePassXC.

use cyphrnex_vault::{FieldKind, Item, ItemKind, OtpAlgorithm, OtpError, SecretString, TotpConfig};
use quick_xml::{
    Reader,
    escape::resolve_predefined_entity,
    events::{BytesStart, Event},
};

use crate::plan::{
    IssueKind, ParseError, Plan, Source, add_otp, check_folder, empty_item, field, filled,
    read_otp, title_from,
};

/// Groups in groups. Also protects the stack.
const MAX_DEPTH: usize = 100;

#[derive(Default)]
struct Element {
    name: String,
    text: String,
    /// The value is encrypted with a key that only the database contains.
    is_encrypted: bool,
    /// The value is marked as sensitive.
    is_protected: bool,
    children: Vec<Element>,
}

impl Element {
    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Self> {
        self.children.iter().filter(move |child| child.name == name)
    }

    fn get(&self, name: &str) -> Option<&Self> {
        self.children.iter().find(|child| child.name == name)
    }

    fn text_of(&self, name: &str) -> &str {
        self.get(name).map_or("", |child| child.text.as_str())
    }
}

fn open(tag: &BytesStart<'_>) -> Result<Element, ParseError> {
    let mut element = Element {
        name: tag.name().as_ref().to_owned(),
        ..Element::default()
    };
    for attribute in tag.attributes() {
        let attribute = attribute.map_err(|_| ParseError::Malformed)?;
        let is_true = attribute.value.eq_ignore_ascii_case("true");
        match attribute.key.as_ref() {
            "Protected" => element.is_encrypted = is_true,
            "ProtectInMemory" => element.is_protected = is_true,
            _ => {}
        }
    }
    Ok(element)
}

/// Reads the whole document. Entities that the document defines itself are refused.
fn parse(text: &str) -> Result<Element, ParseError> {
    let malformed = ParseError::Malformed;
    let mut reader = Reader::from_str(text);
    let mut stack = vec![Element::default()];
    loop {
        let event = reader.read_event().map_err(|_| malformed)?;
        let depth = stack.len();
        let current = stack.last_mut().ok_or(malformed)?;
        match event {
            Event::Start(tag) if depth <= MAX_DEPTH => stack.push(open(&tag)?),
            Event::Start(_) => return Err(malformed),
            Event::Empty(tag) => current.children.push(open(&tag)?),
            Event::End(_) => {
                let done = stack.pop().ok_or(malformed)?;
                stack.last_mut().ok_or(malformed)?.children.push(done);
            }
            Event::Text(part) => current.text.push_str(&part),
            Event::CData(part) => current.text.push_str(&part),
            Event::GeneralRef(reference) => {
                match reference.resolve_char_ref().map_err(|_| malformed)? {
                    Some(character) => current.text.push(character),
                    None => current
                        .text
                        .push_str(resolve_predefined_entity(&reference).ok_or(malformed)?),
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    let mut root = stack.pop().ok_or(malformed)?;
    if stack.is_empty() && root.children.len() == 1 {
        root.children.pop().ok_or(malformed)
    } else {
        Err(malformed)
    }
}

/// The settings that KeePass 2 keeps in fields of their own.
fn read_own_otp(strings: &[(&str, &Element)]) -> Option<Result<TotpConfig, OtpError>> {
    let get = |name: &str| {
        let found = strings.iter().find(|(key, _)| *key == name);
        found.and_then(|(_, value)| filled(&value.text))
    };
    let secret = get("TimeOtp-Secret-Base32")?;
    Some((|| {
        let number = |name, default, error| {
            get(name).map_or(Ok(default), |text| {
                text.trim().parse::<u64>().map_err(|_| error)
            })
        };
        let algorithm = get("TimeOtp-Algorithm");
        let digits = number("TimeOtp-Length", 6, OtpError::InvalidDigits)?;
        TotpConfig::new(
            secret,
            algorithm.map_or(Ok(OtpAlgorithm::default()), OtpAlgorithm::parse)?,
            u8::try_from(digits).map_err(|_| OtpError::InvalidDigits)?,
            number("TimeOtp-Period", 30, OtpError::InvalidPeriod)?,
        )
    })())
}

/// The older fields of KeeTrayTOTP and KeePassXC: a secret, and `30;6` for its settings.
fn read_old_otp(secret: &str, settings: &str) -> Result<TotpConfig, OtpError> {
    let Some(settings) = filled(settings) else {
        return TotpConfig::with_defaults(secret);
    };
    let mut parts = settings.split(';').map(str::trim);
    let period = parts.next().and_then(|text| text.parse().ok());
    // `S` stands for Steam, whose codes are different.
    let digits = parts.next().and_then(|text| text.parse().ok());
    TotpConfig::new(
        secret,
        OtpAlgorithm::default(),
        digits.ok_or(OtpError::InvalidDigits)?,
        period.ok_or(OtpError::InvalidPeriod)?,
    )
}

fn convert(entry: &Element, issues: &mut Vec<IssueKind>) -> (String, Item) {
    let strings: Vec<(&str, &Element)> = entry
        .all("String")
        .filter_map(|string| Some((string.text_of("Key"), string.get("Value")?)))
        .collect();
    let get = |name: &str| {
        let found = strings.iter().find(|(key, _)| *key == name);
        found.and_then(|(_, value)| filled(&value.text))
    };
    let username = get("UserName");
    let url = get("URL");
    let title = get("Title").map_or_else(|| title_from(url, username), str::to_owned);
    let has_login = username.is_some() || get("Password").is_some();
    let mut item = empty_item(ItemKind::SecureNote, title.clone());
    item.urls.extend(url.map(str::to_owned));

    let label = |otp: Result<TotpConfig, OtpError>| {
        otp.map(|mut otp| {
            otp.issuer = Some(title.clone());
            username.unwrap_or_default().clone_into(&mut otp.account);
            otp
        })
    };
    if let Some(otp) = get("otp") {
        let otp = read_otp(otp, &title, username.unwrap_or_default());
        add_otp(&mut item, otp, issues);
    }
    if let Some(otp) = read_own_otp(&strings) {
        add_otp(&mut item, label(otp), issues);
    }
    if let Some(secret) = get("TOTP Seed") {
        let otp = read_old_otp(secret, get("TOTP Settings").unwrap_or_default());
        add_otp(&mut item, label(otp), issues);
    }

    for (key, value) in &strings {
        let Some(text) = filled(&value.text) else {
            continue;
        };
        // Stands for a value of another entry. As text it would look like the password.
        if text.to_ascii_uppercase().contains("{REF:") {
            issues.push(IssueKind::MalformedField((*key).to_owned()));
        }
        let (name, kind) = match *key {
            "Title"
            | "URL"
            | "otp"
            | "TOTP Seed"
            | "TOTP Settings"
            | "TimeOtp-Secret-Base32"
            | "TimeOtp-Length"
            | "TimeOtp-Period"
            | "TimeOtp-Algorithm" => continue,
            "Notes" => {
                item.notes = Some(SecretString::from(text.to_owned()));
                continue;
            }
            "UserName" => ("username", FieldKind::Text),
            "Password" => ("password", FieldKind::Concealed),
            address if address.starts_with("KP2A_URL") => {
                item.urls.push(text.to_owned());
                continue;
            }
            // Counters and other encodings of secrets: importing them as text would look
            // as if the codes worked.
            other if other.starts_with("TimeOtp-") || other.starts_with("HmacOtp-") => {
                issues.push(IssueKind::InvalidOtp(OtpError::UnsupportedType));
                continue;
            }
            other if value.is_protected => (other, FieldKind::Concealed),
            other => (other, FieldKind::Text),
        };
        item.fields.push(field(name, text.to_owned(), kind));
    }
    item.kind = if !item.urls.is_empty() {
        ItemKind::WebsiteLogin
    } else if has_login {
        ItemKind::ApplicationLogin
    } else if !item.otps.is_empty() {
        ItemKind::Authenticator
    } else {
        ItemKind::SecureNote
    };
    let tags = entry.text_of("Tags").split([',', ';']);
    item.tags = tags
        .filter_map(filled)
        .map(|tag| tag.trim().to_owned())
        .collect();

    let files = entry.all("Binary").count();
    if files > 0 {
        issues.push(IssueKind::AttachmentsNotIncluded(files));
    }
    let old = entry
        .get("History")
        .map_or(0, |history| history.all("Entry").count());
    if old > 0 {
        issues.push(IssueKind::HistoryNotIncluded(old));
    }
    let expires = entry
        .get("Times")
        .is_some_and(|times| times.text_of("Expires").trim().eq_ignore_ascii_case("true"));
    if expires {
        issues.push(IssueKind::UnmappedField("ExpiryTime".to_owned()));
    }
    report_rest(entry, issues);
    (title, item)
}

/// Reports what has no place in a record.
fn report_rest(entry: &Element, issues: &mut Vec<IssueKind>) {
    let mut report = |name: &str| issues.push(IssueKind::UnmappedField(name.to_owned()));
    if filled(entry.text_of("OverrideURL")).is_some() {
        report("OverrideURL");
    }
    let typing = entry.get("AutoType");
    if typing.is_some_and(|typing| {
        filled(typing.text_of("DefaultSequence")).is_some() || typing.get("Association").is_some()
    }) {
        report("AutoType");
    }
    let data = entry.all("CustomData").flat_map(|data| data.all("Item"));
    // KeePassXC notes there for itself when it changed something.
    if data.into_iter().any(|item| {
        let key = item.text_of("Key");
        !key.starts_with('_') && !key.starts_with("KPXC") && !key.starts_with("KeePassXC")
    }) {
        report("CustomData");
    }
}

fn has_encrypted(element: &Element) -> bool {
    element.is_encrypted || element.children.iter().any(has_encrypted)
}

fn visit(
    group: &Element,
    path: &[String],
    trash: Option<&str>,
    is_deleted: bool,
    plan: &mut Plan,
) -> Result<(), ParseError> {
    check_folder(path)?;
    let is_trash = trash.is_some_and(|trash| trash == group.text_of("UUID").trim());
    let is_deleted = is_deleted || is_trash;
    if !is_deleted && filled(group.text_of("Notes")).is_some() {
        plan.report(path, IssueKind::UnmappedField("Notes".to_owned()))?;
    }
    for entry in group.all("Entry") {
        let mut issues = Vec::new();
        let (title, item) = convert(entry, &mut issues);
        if is_deleted {
            issues = vec![IssueKind::Deleted];
        }
        plan.add(path, &title, Some(item), issues)?;
    }
    for child in group.all("Group") {
        let name = child.text_of("Name").trim().to_owned();
        visit(child, &[path, &[name]].concat(), trash, is_deleted, plan)?;
    }
    Ok(())
}

pub(crate) fn read(text: &str) -> Result<Plan, ParseError> {
    let file = parse(text)?;
    if file.name != "KeePassFile" {
        return Err(ParseError::UnknownFormat);
    }
    if has_encrypted(&file) {
        return Err(ParseError::Encrypted);
    }
    let trash = file
        .get("Meta")
        .map(|meta| meta.text_of("RecycleBinUUID").trim());
    let trash = trash.filter(|trash| !trash.is_empty());
    let mut plan = Plan::new(Source::KeePass);
    // The outermost group is the database itself.
    for database in file.get("Root").ok_or(ParseError::Malformed)?.all("Group") {
        visit(database, &[], trash, false, &mut plan)?;
    }
    Ok(plan)
}
