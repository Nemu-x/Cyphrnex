//! Files that Psono itself wrote: server 7.6.0, client 4.9.9 (631d36e), Community Edition, on
//! 2026-12-27. An own installation with synthetic records, entered through its interface.
//! Only the random `secret_id` were replaced, because scanners take them for secrets.

use cyphrnex_migration::{ParseError, plan_import};
use cyphrnex_vault::{ExposeSecret, ItemKind, ItemKind::*};

/// Title, kind, folder, fields and number of codes.
type Record<'a> = (&'a str, ItemKind, &'a str, &'a [(&'a str, &'a str)], usize);

#[test]
fn records_of_the_real_program_arrive_completely() {
    let plan = plan_import(include_bytes!("fixtures/psono-real-4.9.9.json")).unwrap();
    let issues: Vec<_> = plan
        .issues
        .iter()
        .map(|issue| format!("{issue:?}"))
        .collect();
    assert_eq!(issues, [""; 0]);
    assert_eq!(plan.blocked, 0);
    let mut found: Vec<_> = plan
        .items
        .iter()
        .map(|one| {
            let fields = one.item.fields.iter();
            (
                one.item.title.as_str(),
                one.item.kind,
                one.folder.join("/"),
                fields
                    .map(|field| (field.name.as_str(), field.value.expose_secret()))
                    .collect::<Vec<_>>(),
                one.item.otps.len(),
            )
        })
        .collect();
    found.sort_by_key(|one| one.0);
    let expected: [Record<'_>; 8] = [
        (
            "Card",
            PaymentCard,
            "",
            &[
                ("cardholder", "Alice Example"),
                ("cardNumber", "4111111111111111"),
                ("expiry", "1230"),
                ("securityCode", "123"),
                ("PIN", "9876"),
            ],
            0,
        ),
        (
            "ERP",
            ApplicationLogin,
            "",
            &[("username", "alice.erp"), ("password", "synthetic-2")],
            0,
        ),
        ("Me", Identity, "", &[], 0),
        ("Plan", SecureNote, "", &[], 0),
        (
            "Portal",
            WebsiteLogin,
            "",
            &[
                ("username", "alice"),
                ("password", "synthetic-1 \"quoted\" ü"),
                ("URL filter", "portal.example.test"),
                ("PIN code", "synthetic 4711"),
            ],
            1,
        ),
        ("Portal code", Authenticator, "", &[], 1),
        (
            "Router",
            WebsiteLogin,
            "Servers",
            &[("username", "admin"), ("password", "synthetic-3")],
            0,
        ),
        ("Site", Custom, "", &[("URL filter", "example.test")], 0),
    ];
    assert_eq!(found.len(), expected.len());
    for (found, (title, kind, folder, fields, codes)) in found.iter().zip(expected) {
        assert_eq!((found.0, found.1, &*found.2), (title, kind, folder));
        assert_eq!((found.3.as_slice(), found.4), (fields, codes), "{title}");
    }
    let find = |title| {
        &plan
            .items
            .iter()
            .find(|one| one.item.title == title)
            .unwrap()
            .item
    };
    assert_eq!(
        find("Portal").notes.as_ref().unwrap().expose_secret(),
        "First line"
    );
    assert_eq!(
        find("Plan").notes.as_ref().unwrap().expose_secret(),
        "Secret plan"
    );
    assert_eq!(find("Portal").urls, ["https://portal.example.test/login"]);
    assert_eq!(find("Site").urls, ["https://example.test"]);
    let code = &find("Portal code").otps[0];
    assert_eq!((code.digits(), code.period()), (6, 30));
}

#[test]
fn encrypted_files_are_named_as_such() {
    let file = include_bytes!("fixtures/psono-real-4.9.9-encrypted.json");
    assert!(matches!(plan_import(file), Err(ParseError::Encrypted)));
}
