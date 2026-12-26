//! Exercises the Psono import planner against synthetic data only.

// Clippy only exempts functions marked #[test], not the helpers they share.
#![allow(clippy::unwrap_used)]

use cyphrnex_migration::{IssueKind, ParseError, Plan, PlannedItem, plan_import};
use cyphrnex_vault::{ExposeSecret, FieldKind, ItemKind, OtpAlgorithm, OtpError};
use proptest::prelude::*;

const FIXTURE: &[u8] = include_bytes!("fixtures/psono-synthetic.json");

fn plan() -> Plan {
    plan_import(FIXTURE).unwrap()
}

fn find<'a>(plan: &'a Plan, title: &str) -> &'a PlannedItem {
    plan.items.iter().find(|i| i.item.title == title).unwrap()
}

fn issues<'a>(plan: &'a Plan, title: &str) -> Vec<&'a IssueKind> {
    plan.issues
        .iter()
        .filter(|issue| issue.location.last().is_some_and(|last| last == title))
        .map(|issue| &issue.kind)
        .collect()
}

#[test]
fn accounts_for_every_record() {
    let plan = plan();
    assert_eq!((plan.items.len(), plan.blocked), (6, 2));
}

#[test]
fn preserves_records_and_folders() {
    let plan = plan();
    let grafana = find(&plan, "Grafana");
    assert_eq!(grafana.folder, ["Infrastructure"]);
    assert_eq!(grafana.item.kind, ItemKind::WebsiteLogin);
    assert_eq!(grafana.item.urls, ["https://grafana.example.com"]);
    assert_eq!(grafana.item.tags, ["monitoring"]);
    let fields: Vec<_> = grafana
        .item
        .fields
        .iter()
        .map(|f| (f.name.as_str(), f.value.expose_secret(), f.kind))
        .collect();
    assert_eq!(
        fields,
        [
            ("username", "monitor", FieldKind::Text),
            ("password", "synthetic-password", FieldKind::Concealed),
            ("Realm", "synthetic-realm", FieldKind::Concealed),
        ]
    );

    let node = find(&plan, "Edge node");
    assert_eq!(node.folder, ["Infrastructure", "Servers"]);
    let port = node.item.fields.iter().find(|f| f.name == "port").unwrap();
    assert_eq!(port.value.expose_secret(), "22");
}

#[test]
fn preserves_totp_parameters_and_codes() {
    let plan = plan();
    let otp = &find(&plan, "Grafana").item.otps[0];
    assert_eq!(otp.algorithm(), OtpAlgorithm::Sha256);
    assert_eq!((otp.digits(), otp.period()), (8, 60));

    // Without stored parameters, Psono's own defaults apply.
    let otp = &find(&plan, "Mail").item.otps[0];
    assert_eq!(otp.algorithm(), OtpAlgorithm::Sha1);
    assert_eq!((otp.digits(), otp.period()), (6, 30));
    assert_eq!(otp.account, "Mail");
}

#[test]
fn reports_instead_of_guessing_or_dropping() {
    let plan = plan();
    assert_eq!(
        issues(&plan, "Broken"),
        [&IssueKind::InvalidOtp(OtpError::UnsupportedAlgorithm)]
    );
    assert_eq!(
        issues(&plan, "Passkey"),
        [&IssueKind::UnsupportedType("passkey".into())]
    );
    assert_eq!(
        issues(&plan, "Note"),
        [&IssueKind::UnmappedField("note_from_the_future".into())]
    );
    assert_eq!(
        issues(&plan, "Grafana"),
        [&IssueKind::AttachmentsNotIncluded(1)]
    );
    assert_eq!(
        issues(&plan, "Mail copy"),
        [
            &IssueKind::WeakOtpSecret,
            &IssueKind::DuplicateOtp {
                first: vec!["Mail".into()]
            }
        ]
    );
}

#[test]
fn debug_output_contains_no_secret_values() {
    let output = format!("{:?}", plan());
    for secret in [
        "synthetic-password",
        "synthetic-note",
        "synthetic-token",
        "synthetic-unknown",
        "SYNTHETIC-PRIVATE-KEY",
        "JBSWY3DP",
    ] {
        assert!(!output.contains(secret), "{secret} leaked");
    }
}

#[test]
fn rejects_foreign_and_hostile_files() {
    let nested = format!("{{\"items\":{}", "[".repeat(10_000));
    let cases: [(&[u8], ParseError); 7] = [
        (b"", ParseError::UnknownFormat),
        (b"not json", ParseError::UnknownFormat),
        (b"{not json", ParseError::Malformed),
        (nested.as_bytes(), ParseError::Malformed),
        (b"[]", ParseError::UnknownFormat),
        (br#"{"encrypted":true}"#, ParseError::Encrypted),
        (br#"{"items":[1]}"#, ParseError::UnknownFormat),
    ];
    for (input, expected) in cases {
        assert_eq!(plan_import(input).unwrap_err(), expected);
    }
}

proptest! {
    #[test]
    fn never_panics(input in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = plan_import(&input);
    }

    #[test]
    fn accounts_for_records_of_any_shape(
        kind in "(totp|note|website_password|environment_variables|\\PC{0,8})",
        value in "\\PC{0,40}",
    ) {
        let export = serde_json::json!({ "items": [{
            "type": kind,
            "totp_code": value,
            "website_password_totp_code": value,
            "website_password_totp_digits": value,
            "environment_variables_variables": value,
            "note_notes": [value],
        }]});
        let plan = plan_import(export.to_string().as_bytes()).unwrap();
        prop_assert_eq!(plan.items.len() + plan.blocked, 1);
    }
}
