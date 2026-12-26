//! Exercises the readers for Bitwarden, KeePass, tables and the own format. The data is
//! synthetic and follows the public descriptions of the formats.

// Clippy only exempts functions marked #[test], not the helpers they share.
#![allow(clippy::unwrap_used)]

use cyphrnex_migration::{
    IssueKind, ParseError, Plan, PlannedItem, Source, plan_import, write_export,
};
use cyphrnex_vault::{ExposeSecret, FieldKind, ItemKind, OtpError};
use proptest::prelude::*;
use serde_json::{Value, json};

const SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

fn find<'a>(plan: &'a Plan, title: &str) -> &'a PlannedItem {
    plan.items.iter().find(|i| i.item.title == title).unwrap()
}

fn fields(planned: &PlannedItem) -> Vec<(&str, &str, bool)> {
    let fields = planned.item.fields.iter();
    fields
        .map(|f| {
            let concealed = f.kind == FieldKind::Concealed;
            (f.name.as_str(), f.value.expose_secret(), concealed)
        })
        .collect()
}

fn issues<'a>(plan: &'a Plan, title: &str) -> Vec<&'a IssueKind> {
    let issues = plan.issues.iter();
    issues
        .filter(|issue| issue.location.last().is_some_and(|last| last == title))
        .map(|issue| &issue.kind)
        .collect()
}

#[test]
fn bitwarden_values_of_a_wrong_type_are_never_dropped_silently() {
    let good = json!({"type": 1, "name": "A", "login": {"uris": [{"uri": null}]}, "notes": null});
    let count = |record: &Value| {
        let export = json!({"encrypted": false, "items": [record]});
        let plan = plan_import(export.to_string().as_bytes()).unwrap();
        (plan.items.len(), plan.blocked)
    };
    assert_eq!(count(&good), (1, 0));
    for (pointer, value) in [
        ("/notes", json!(3)),
        ("/login", json!("text")),
        ("/login/uris", json!("text")),
        ("/login/uris/0", json!("text")),
        ("/login/uris/0/uri", json!(["text"])),
    ] {
        let mut record = good.clone();
        *record.pointer_mut(pointer).unwrap() = value;
        assert_eq!(count(&record), (0, 1), "{pointer}");
    }
}

#[test]
fn bitwarden_records_keep_their_content() {
    let export = json!({
        "encrypted": false,
        "folders": [{"id": "f1", "name": "Work/Servers"}],
        "items": [
            {
                "id": "1", "organizationId": null, "folderId": "f1", "type": 1, "reprompt": 1,
                "name": "Grafana", "notes": "synthetic note", "favorite": true,
                "revisionDate": "2026-01-02T03:04:05Z", "creationDate": "2026-01-02T03:04:05Z",
                "deletedDate": null, "collectionIds": null,
                "fields": [
                    {"name": "Realm", "value": "ldap", "type": 0, "linkedId": null},
                    {"name": "PIN", "value": "1234", "type": 1, "linkedId": null},
                    {"name": "Active", "value": "true", "type": 2, "linkedId": null},
                    {"name": "Login", "value": null, "type": 3, "linkedId": 100},
                ],
                "login": {
                    "uris": [{"match": null, "uri": "https://grafana.example.com"}],
                    "username": "alice", "password": "synthetic-password", "totp": SECRET,
                    "fido2Credentials": [{"credentialId": "synthetic"}],
                },
                "passwordHistory": [{"lastUsedDate": "2026-01-01T00:00:00Z", "password": "old"}],
            },
            {"type": 1, "name": "App", "login": {"username": "bob", "uris": []}},
            {"type": 1, "name": "Steam", "login": {"totp": "steam://ABCDEF"}},
            {"type": 3, "name": "Card", "card": {
                "cardholderName": "Alice Example", "brand": "Visa", "number": "4111111111111111",
                "expMonth": "4", "expYear": "2030", "code": "123",
            }},
            {"type": 4, "name": "Me", "identity": {
                "firstName": "Alice", "lastName": "Example", "address1": "Street 1",
                "city": "Town", "ssn": "synthetic-ssn", "somethingNew": "x",
            }},
            {"type": 5, "name": "Key", "sshKey": {
                "privateKey": "synthetic private", "publicKey": "synthetic public",
                "keyFingerprint": "SHA256:synthetic",
            }},
            {"type": 2, "name": "Gone", "deletedDate": "2026-01-01T00:00:00Z"},
            {"type": 9, "name": "Future"},
        ],
    });
    let plan = plan_import(export.to_string().as_bytes()).unwrap();
    assert_eq!(plan.source, Source::Bitwarden);
    assert_eq!((plan.items.len(), plan.blocked), (5, 3));

    let grafana = find(&plan, "Grafana");
    assert_eq!(grafana.folder, ["Work", "Servers"]);
    assert_eq!(grafana.item.kind, ItemKind::WebsiteLogin);
    assert_eq!(grafana.item.urls, ["https://grafana.example.com"]);
    assert!(grafana.item.favorite);
    assert_eq!(
        fields(grafana),
        [
            ("username", "alice", false),
            ("password", "synthetic-password", true),
            ("Realm", "ldap", false),
            ("PIN", "1234", true),
            ("Active", "true", false),
        ]
    );
    let notes = grafana.item.notes.as_ref().unwrap();
    assert_eq!(notes.expose_secret(), "synthetic note");
    let otp = &grafana.item.otps[0];
    assert_eq!(
        (otp.issuer.as_deref(), otp.account.as_str()),
        (Some("Grafana"), "alice")
    );
    // Protection by another question, passkeys, history and links stay behind, visibly.
    let unmapped = |name: &str| IssueKind::UnmappedField(name.to_owned());
    assert_eq!(
        issues(&plan, "Grafana"),
        [
            &unmapped("login.fido2Credentials"),
            &unmapped("Login"),
            &IssueKind::HistoryNotIncluded(1),
            &unmapped("reprompt"),
        ]
    );
    assert_eq!(find(&plan, "App").item.kind, ItemKind::ApplicationLogin);
    assert_eq!(
        fields(find(&plan, "Card")),
        [
            ("cardholder", "Alice Example", false),
            ("cardNumber", "4111111111111111", true),
            ("securityCode", "123", true),
            ("Brand", "Visa", false),
            ("expiry", "4/2030", false),
        ]
    );
    assert_eq!(
        fields(find(&plan, "Me")),
        [
            ("fullName", "Alice Example", false),
            ("address", "Street 1\nTown", false),
            ("Social security number", "synthetic-ssn", true),
        ]
    );
    assert_eq!(issues(&plan, "Me"), [&unmapped("identity.somethingNew")]);
    assert_eq!(find(&plan, "Key").item.kind, ItemKind::SshKey);

    // Not imported, with a reason.
    let refused = IssueKind::InvalidOtp(OtpError::InvalidUri);
    let refused_type = IssueKind::InvalidOtp(OtpError::UnsupportedType);
    let steam = issues(&plan, "Steam");
    assert!(steam == [&refused] || steam == [&refused_type], "{steam:?}");
    assert_eq!(issues(&plan, "Gone"), [&IssueKind::Deleted]);
    let future = IssueKind::UnsupportedType("9".to_owned());
    assert_eq!(issues(&plan, "Future"), [&future]);
}

#[test]
fn collections_of_organizations_become_folders() {
    let export = json!({
        "encrypted": false,
        "collections": [{"id": "a", "name": "Team"}, {"id": "b", "name": "Office"}],
        "items": [{"type": 2, "name": "Shared", "collectionIds": ["a", "b"], "notes": "x"}],
    });
    let plan = plan_import(export.to_string().as_bytes()).unwrap();
    assert_eq!(find(&plan, "Shared").folder, ["Team"]);
    assert_eq!(issues(&plan, "Shared"), [&IssueKind::SeveralFolders]);
}

#[test]
fn tables_are_recognized_by_their_columns() {
    // As Chrome, Firefox, KeePassXC and Bitwarden write them.
    let chrome = "name,url,username,password,note\r\n\
        example.com,https://example.com/,alice,\"syn\"\"thetic, password\",\"two\r\nlines\"\r\n";
    let plan = plan_import(chrome.as_bytes()).unwrap();
    let record = find(&plan, "example.com");
    assert_eq!(record.item.kind, ItemKind::WebsiteLogin);
    assert_eq!(
        fields(record),
        [
            ("username", "alice", false),
            ("password", "syn\"thetic, password", true)
        ]
    );
    let notes = record.item.notes.as_ref().unwrap();
    assert_eq!(notes.expose_secret(), "two\r\nlines");

    let firefox = "\u{feff}\"url\",\"username\",\"password\",\"httpRealm\",\"guid\"\n\
        \"https://intern.example.com\",\"bob\",\"synthetic\",\"Area 1\",\"{1}\"\n";
    let plan = plan_import(firefox.as_bytes()).unwrap();
    // Without a name, and with a column that nobody knows.
    let record = find(&plan, "intern.example.com");
    assert_eq!(fields(record)[2], ("httpRealm", "Area 1", true));

    let keepass = format!(
        "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\"\n\
         \"Root/Servers/Edge\",\"Node\",\"root\",\"synthetic\",\"\",\"\",\
         \"otpauth://totp/Node:root?secret={SECRET}&period=60&digits=8\",\"0\"\n"
    );
    let plan = plan_import(keepass.as_bytes()).unwrap();
    let record = find(&plan, "Node");
    assert_eq!(record.folder, ["Servers", "Edge"]);
    assert_eq!(record.item.kind, ItemKind::ApplicationLogin);
    let otp = &record.item.otps[0];
    assert_eq!((otp.period(), otp.digits()), (60, 8));

    let german = "Title;Password\nA;synthetic,with;extra\nB;fine\n;\n";
    let plan = plan_import(german.as_bytes()).unwrap();
    // A shifted row would put a password into the wrong field.
    assert_eq!((plan.items.len(), plan.blocked), (1, 1));
    assert_eq!(find(&plan, "B").item.kind, ItemKind::ApplicationLogin);

    for unknown in [
        "example.com,alice,secret\n",
        "just a line\n",
        "password\nx\n",
    ] {
        let error = plan_import(unknown.as_bytes()).unwrap_err();
        assert_eq!(error, ParseError::UnknownFormat);
    }
}

fn keepass(entries: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<KeePassFile>
  <Meta><DatabaseName>Test</DatabaseName><RecycleBinUUID>dHJhc2g=</RecycleBinUUID></Meta>
  <Root>
    <Group><UUID>cm9vdA==</UUID><Name>Database</Name>
      <Group><UUID>c2VydmVycw==</UUID><Name>R&amp;D</Name>{entries}</Group>
      <Group><UUID>dHJhc2g=</UUID><Name>Recycle Bin</Name>
        <Entry><String><Key>Title</Key><Value>Old</Value></String></Entry>
      </Group>
    </Group>
  </Root>
</KeePassFile>"#
    )
}

#[test]
fn keepass_records_keep_their_content() {
    let entries = format!(
        r#"<Entry>
  <Tags>ops;web</Tags>
  <String><Key>Title</Key><Value>Grafana</Value></String>
  <String><Key>UserName</Key><Value>alice</Value></String>
  <String><Key>Password</Key><Value ProtectInMemory="True">a &lt;b&gt; &#x26; c</Value></String>
  <String><Key>URL</Key><Value>https://grafana.example.com</Value></String>
  <String><Key>Notes</Key><Value></Value></String>
  <String><Key>Realm</Key><Value>ldap</Value></String>
  <String><Key>PIN</Key><Value ProtectInMemory="True">1234</Value></String>
  <String><Key>TimeOtp-Secret-Base32</Key><Value ProtectInMemory="True">{SECRET}</Value></String>
  <String><Key>TimeOtp-Algorithm</Key><Value>HMAC-SHA-256</Value></String>
  <String><Key>TimeOtp-Length</Key><Value>8</Value></String>
  <Binary><Key>file.txt</Key><Value Ref="0"/></Binary>
  <History><Entry><String><Key>Title</Key><Value>Earlier</Value></String></Entry></History>
</Entry>
<Entry>
  <String><Key>Title</Key><Value>Old codes</Value></String>
  <String><Key>TOTP Seed</Key><Value>{SECRET}</Value></String>
  <String><Key>TOTP Settings</Key><Value>60;7</Value></String>
</Entry>
<Entry>
  <String><Key>Title</Key><Value>Steam</Value></String>
  <String><Key>TOTP Seed</Key><Value>{SECRET}</Value></String>
  <String><Key>TOTP Settings</Key><Value>30;S</Value></String>
</Entry>"#
    );
    let plan = plan_import(keepass(&entries).as_bytes()).unwrap();
    assert_eq!(plan.source, Source::KeePass);
    assert_eq!((plan.items.len(), plan.blocked), (2, 2));
    let grafana = find(&plan, "Grafana");
    assert_eq!(grafana.folder, ["R&D"]);
    assert_eq!(grafana.item.tags, ["ops", "web"]);
    assert_eq!(
        fields(grafana),
        [
            ("username", "alice", false),
            ("password", "a <b> & c", true),
            ("Realm", "ldap", false),
            ("PIN", "1234", true),
        ]
    );
    assert!(grafana.item.notes.is_none());
    let otp = &grafana.item.otps[0];
    assert_eq!((otp.algorithm().as_str(), otp.digits()), ("SHA256", 8));
    assert_eq!(
        issues(&plan, "Grafana"),
        [
            &IssueKind::AttachmentsNotIncluded(1),
            &IssueKind::HistoryNotIncluded(1)
        ]
    );
    let old = find(&plan, "Old codes");
    assert_eq!(old.item.kind, ItemKind::Authenticator);
    let otp = &old.item.otps[0];
    assert_eq!((otp.period(), otp.digits()), (60, 7));
    // Other codes than usual, and the trash.
    let steam = IssueKind::InvalidOtp(OtpError::InvalidDigits);
    assert_eq!(issues(&plan, "Steam"), [&steam]);
    assert_eq!(issues(&plan, "Old"), [&IssueKind::Deleted]);
}

#[test]
fn hostile_xml_is_refused() {
    let refused = |text: &str, expected| {
        assert_eq!(plan_import(text.as_bytes()).unwrap_err(), expected);
    };
    // Encrypted within the database, with a key that the file does not contain.
    let entry = r#"<Entry><String><Key>Password</Key><Value Protected="True">c3lu</Value></String></Entry>"#;
    refused(&keepass(entry), ParseError::Encrypted);
    refused("\u{3}", ParseError::UnknownFormat);
    let database = [0x03, 0xd9, 0xa2, 0x9a, 0x67];
    assert_eq!(plan_import(&database).unwrap_err(), ParseError::Encrypted);
    // Entities that name files or multiply.
    refused(
        r#"<!DOCTYPE a [<!ENTITY b SYSTEM "file:///etc/passwd">]><KeePassFile>&b;</KeePassFile>"#,
        ParseError::Malformed,
    );
    refused(&"<a>".repeat(100_000), ParseError::Malformed);
    refused("<KeePassFile></Root></KeePassFile>", ParseError::Malformed);
    refused("<html></html>", ParseError::UnknownFormat);
}

#[test]
fn the_own_format_loses_nothing() {
    let source = plan_import(keepass(&format!(
        r#"<Entry><Tags>a</Tags><String><Key>Title</Key><Value>"Кавычки" \ и ещё</Value></String>
        <String><Key>Password</Key><Value>synthetic</Value></String>
        <String><Key>otp</Key><Value>otpauth://totp/A:b?secret={SECRET}&amp;period=45</Value></String></Entry>"#
    )).as_bytes())
    .unwrap();
    let records = || source.items.iter().map(|i| (i.folder.clone(), &i.item));
    let export = write_export(records()).unwrap();
    let plan = plan_import(&export).unwrap();
    assert_eq!(plan.source, Source::Cyphrnex);
    assert_eq!(
        (plan.items.len(), plan.blocked, plan.issues.len()),
        (1, 0, 0)
    );
    assert_eq!(plan.items[0].folder, ["R&D"]);
    assert_eq!(
        *plan.items[0].item.to_document().unwrap(),
        *source.items[0].item.to_document().unwrap()
    );
    assert_eq!(
        plan_import(&write_export(std::iter::empty()).unwrap())
            .unwrap()
            .items
            .len(),
        0
    );

    // A newer version is not guessed, and a damaged record is reported.
    let text = std::str::from_utf8(&export).unwrap();
    let newer = text.replacen("\"version\":1", "\"version\":2", 1);
    assert_eq!(
        plan_import(newer.as_bytes()).unwrap_err(),
        ParseError::UnknownFormat
    );
    let damaged = text.replacen("\"kind\":", "\"sort\":", 1);
    let plan = plan_import(damaged.as_bytes()).unwrap();
    assert_eq!(
        (plan.items.len(), plan.blocked, plan.issues.len()),
        (0, 1, 1)
    );
}

const OTP: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/// Names and titles are repeated for every record, so a small file can become huge.
#[test]
fn small_files_cannot_fill_the_memory() {
    let long = "x".repeat(200_000);
    let records = vec![r#"{"type":2,"folderId":"f"}"#; 8000].join(",");
    let folders = format!(
        r#"{{"encrypted":false,"folders":[{{"id":"f","name":"{long}"}}],"items":[{records}]}}"#
    );
    assert_eq!(
        plan_import(folders.as_bytes()).unwrap_err(),
        ParseError::TooLarge
    );
    let deep = "a/".repeat(500);
    let folders =
        format!(r#"{{"encrypted":false,"folders":[{{"id":"f","name":"{deep}"}}],"items":[]}}"#);
    assert_eq!(
        plan_import(folders.as_bytes()).unwrap_err(),
        ParseError::TooLarge
    );

    let fields = vec!["{}"; 5000].join(",");
    let titles = format!(
        r#"{{"encrypted":false,"items":[{{"type":2,"name":"{long}","fields":[{fields}]}}]}}"#
    );
    let plan = plan_import(titles.as_bytes()).unwrap();
    let described: usize = plan
        .issues
        .iter()
        .flat_map(|i| &i.location)
        .map(String::len)
        .sum();
    assert!(described < 1_000_000, "{described}");

    let rows = "a,x\n".repeat(20_001);
    let table = format!("title,password\n{rows}");
    assert_eq!(
        plan_import(table.as_bytes()).unwrap_err(),
        ParseError::TooLarge
    );
}

#[test]
fn many_authenticators_do_not_take_minutes() {
    let mut table = String::from("title,otp\n");
    for number in 0..20_000u32 {
        let secret = data_encoding::BASE32_NOPAD.encode(&number.to_be_bytes());
        table += &format!("a,{secret}\n");
    }
    let start = std::time::Instant::now();
    assert_eq!(plan_import(table.as_bytes()).unwrap().items.len(), 20_000);
    // Comparing each with each took much longer, also in optimized builds.
    assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
}

#[test]
fn a_stray_quote_never_swallows_rows_silently() {
    let open = b"name,url,username,password,note\nA,,a,pw-a,\"\nB,,b,pw-b,\nC,,c,pw-c,\n";
    assert_eq!(plan_import(open).unwrap_err(), ParseError::Malformed);
    let open = b"url,username,password\nhttps://a.example,a,\"pw-a\nhttps://b.example,b,pw-b\n";
    assert_eq!(plan_import(open).unwrap_err(), ParseError::Malformed);
    // Another quote further down ends it.
    let joined =
        b"name,username,password,note\nA,a,pw-a,\"\nB,b,pw-b,\nC,c,pw-c,\"x\"\nD,d,pw-d,\n";
    let plan = plan_import(joined).unwrap();
    assert_eq!(
        issues(&plan, "A"),
        [&IssueKind::LooksLikeRows("note".to_owned())]
    );
    let joined = b"name,username,password,note\nA,a,\"pw-a,\nB,b,pw-b\",\n";
    let plan = plan_import(joined).unwrap();
    assert_eq!(plan.blocked, 1);
    // Notes with several lines are usual.
    let usual = b"name,username,password,note\nA,a,pw-a,\"one, two\nthree\"\n";
    assert!(plan_import(usual).unwrap().issues.is_empty());
}

#[test]
fn issues_never_contain_passwords_of_shifted_rows() {
    let plan = plan_import(b"username,password,name\nalice,synthetic,TOPSECRET,Mail\n").unwrap();
    assert_eq!(plan.blocked, 1);
    assert_eq!(plan.issues[0].location, ["#2"]);
}

#[test]
fn further_columns_of_a_table_are_kept_or_reported() {
    let table = b"name,title,folder,group,password,type\nA,Second,F,G,x,server\nB,,,,y,server\n";
    let plan = plan_import(table).unwrap();
    let kept = fields(find(&plan, "A"));
    assert!(kept.contains(&("title", "Second", true)), "{kept:?}");
    assert!(kept.contains(&("group", "G", true)), "{kept:?}");
    assert_eq!(plan.issues.len(), 1);
    assert_eq!(
        plan.issues[0].kind,
        IssueKind::UnmappedField("type".to_owned())
    );
}

#[test]
fn codes_of_steam_are_refused() {
    let table =
        format!("title,password,otp\nSteam,x,otpauth://totp/a?secret={OTP}&encoder=steam\n");
    assert_eq!(plan_import(table.as_bytes()).unwrap().blocked, 1);
}

#[test]
fn bitwarden_reports_everything_it_leaves_out() {
    let file = br#"{"encrypted":false,"folders":[],"items":[
        {"type":3,"name":"numbers","card":{"number":"4111","expMonth":4,"expYear":2030}},
        {"type":4,"name":"parts","identity":{"firstName":5,"city":["x"]}},
        {"type":2,"name":"folder","folderId":"gone"},
        {"type":2,"name":"other part","login":{"username":"u","password":"p"}},
        {"type":1,"name":"history","login":{},"passwordHistory":{"password":"x"}},
        {"type":1,"name":"usual","login":{},"secureNote":{"type":0},"card":{"code":null}},
        {"type":1,"name":"trash","login":{},"deletedDate":1700000000}]}"#;
    let plan = plan_import(file).unwrap();
    for title in [
        "numbers",
        "parts",
        "folder",
        "other part",
        "history",
        "trash",
    ] {
        assert!(!issues(&plan, title).is_empty(), "{title}");
    }
    assert_eq!(issues(&plan, "trash"), [&IssueKind::Deleted]);
    assert!(issues(&plan, "usual").is_empty());
}

#[test]
fn keepass_reports_references_and_everything_it_leaves_out() {
    let string =
        |key: &str, value: &str| format!("<String><Key>{key}</Key><Value>{value}</Value></String>");
    let reference = string("Title", "A") + &string("Password", "{REF:P@I:46C9B1FFBD4ABC4B}");
    let plan = plan_import(keepass(&format!("<Entry>{reference}</Entry>")).as_bytes()).unwrap();
    let expected = IssueKind::MalformedField("Password".to_owned());
    assert_eq!(issues(&plan, "A"), [&expected]);
    assert!(plan.items.is_empty());

    let rest = "<OverrideURL>cmd://ssh</OverrideURL>
        <CustomData><Item><Key>k</Key><Value>v</Value></Item></CustomData>
        <AutoType><Association><Window>w</Window></Association></AutoType>";
    let usual = "<OverrideURL/><AutoType><Enabled>True</Enabled><DefaultSequence/></AutoType>
        <CustomData><Item><Key>_LAST_MODIFIED</Key><Value>v</Value></Item></CustomData>";
    let entries = format!(
        "<Notes>synthetic</Notes><Entry>{rest}{}</Entry><Entry>{usual}{}</Entry>",
        string("Title", "A"),
        string("Title", "B")
    );
    let plan = plan_import(keepass(&entries).as_bytes()).unwrap();
    assert_eq!(issues(&plan, "A").len(), 3);
    assert!(issues(&plan, "B").is_empty());
    // The notes of the group, and the record in the trash.
    assert_eq!(plan.issues.len(), 5);
}

#[test]
fn the_same_authenticator_in_two_notations_is_kept_once() {
    let entry = format!(
        "<Entry><String><Key>otp</Key><Value>otpauth://totp/a?secret={OTP}</Value></String>
        <String><Key>TimeOtp-Secret-Base32</Key><Value>{OTP}</Value></String></Entry>"
    );
    let plan = plan_import(keepass(&entry).as_bytes()).unwrap();
    assert_eq!(plan.items[0].item.otps.len(), 1);
}

proptest! {
    #[test]
    fn no_format_panics(
        start in prop::sample::select(vec!["{\"encrypted\":false,\"items\":", "<KeePassFile>", "name,password\n", "{\"format\":\"cyphrnex-export\",\"version\":1,\"items\":"]),
        rest in "[<>&;/\\[\\]{}\",:a-z0-9\\n]{0,200}",
    ) {
        let _ = plan_import(format!("{start}{rest}").as_bytes());
    }

    #[test]
    fn every_row_is_accounted_for(
        rows in prop::collection::vec(("[a-z ,\";]{0,8}", "[a-z\"\\n]{1,8}"), 0..10),
    ) {
        let quote = |text: &str| format!("\"{}\"", text.replace('"', "\"\""));
        let table: String = rows
            .iter()
            .map(|(name, password)| format!("{},{}\n", quote(name), quote(password)))
            .collect();
        let plan = plan_import(format!("title,password\n{table}").as_bytes()).unwrap();
        let filled = rows.iter().filter(|(n, p)| !n.trim().is_empty() || !p.trim().is_empty());
        prop_assert_eq!(plan.items.len() + plan.blocked, filled.count());
    }

    #[test]
    fn bitwarden_records_of_any_shape_are_accounted_for(kind in 0..7, value in "\\PC{0,30}") {
        let export = json!({"encrypted": false, "items": [{
            "type": kind, "name": value, "notes": 3, "login": {"totp": value, "uris": value},
            "card": {"number": [value]}, "identity": value, "fields": [value, {"type": value}],
        }]});
        let plan = plan_import(export.to_string().as_bytes()).unwrap();
        prop_assert_eq!(plan.items.len() + plan.blocked, 1);
    }
}
