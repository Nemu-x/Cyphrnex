//! Compares who can use a record with the answers of a real Psono server 7.6.0, Community
//! Edition. `fixtures/psono-access.py` created the installation, and the query of
//! `scripts/psono-access.sql` read the rights from its database.

#![allow(clippy::unwrap_used)]

use cyphrnex_migration::{ParseError, psono::Access};
use serde_json::{Value, json};

/// Between the rights that expired and those that expire in ten years.
const NOW: i64 = 1_800_000_000;

fn read(file: &Value) -> Result<Access, ParseError> {
    Access::read(file.to_string().as_bytes())
}

/// Names with `r`, `w` and `s` for the rights, and `?` if they are not clear.
fn people(access: &Access, records: &[&str]) -> Vec<String> {
    let records = records.iter().map(|record| (0, Some(*record)));
    let folder = access.of_folders(1, records, NOW).remove(0);
    let people = folder.people.iter().map(|person| {
        let rights = person.access.rights;
        let mut text = format!("{} ", person.name);
        for (is_set, letter) in [
            (rights.read, 'r'),
            (rights.write, 'w'),
            (rights.grant, 's'),
            (person.access.ambiguous, '?'),
        ] {
            if is_set {
                text.push(letter);
            }
        }
        text
    });
    people.collect()
}

#[test]
fn the_same_people_as_on_a_real_server() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/psono-access.json")).unwrap();
    let access = read(&fixture["access"]).unwrap();
    let (mut compared, mut granted, mut unclear) = (0, 0, 0);
    for (record, answers) in fixture["answers"].as_object().unwrap() {
        let folder = access
            .of_folders(1, [(0, Some(record.as_str()))], NOW)
            .remove(0);
        assert_eq!((folder.unknown, folder.differs), (0, false));
        for (index, answer) in answers.as_array().unwrap().iter().enumerate() {
            let name = format!("person{index}@example.test");
            let found = folder.people.iter().find(|person| person.name == name);
            let rights = found.map(|person| person.access).unwrap_or_default();
            let expected = [answer[0].as_bool().unwrap(), answer[1].as_bool().unwrap()];
            let given = [rights.rights.read, rights.rights.write];
            if rights.ambiguous {
                assert!(given[0] <= expected[0] && given[1] <= expected[1]);
                unclear += 1;
            } else {
                assert_eq!(given, expected, "{record} {name}");
            }
            compared += 1;
            granted += usize::from(expected[0]);
        }
    }
    assert_eq!(compared, 480);
    assert!(granted > 50 && unclear < 20, "{granted} {unclear}");
    let disabled = access.groups().iter().any(|group| {
        let mut members = group.members.iter();
        members.any(|name| name.starts_with("person7"))
    });
    assert!(!disabled);
}

fn installation() -> Value {
    let person = |id: &str| json!({"id": id, "name": id, "active": id != "left"});
    let right = |share: &str, user: &str, write: bool| {
        json!({"share": share, "user": user, "group": null, "read": true, "write": write,
               "grant": false, "accepted": true, "expires": null})
    };
    json!({
        "format": "psono-access",
        "version": 1,
        "created": NOW - 60,
        "people": (["ann", "ben", "cem", "left"].map(person)),
        "groups": [{"id": "g", "name": "Ops"}],
        "memberships": [
            {"user": "cem", "group": "g", "accepted": true},
            {"user": "ben", "group": "g", "accepted": false},
            {"user": "left", "group": "g", "accepted": true},
        ],
        "rights": [
            right("team", "ann", true), right("team", "ben", true), right("team", "left", true),
            right("inner", "ben", false),
            {"share": "inner", "user": null, "group": "g", "read": true, "write": true,
             "grant": true, "accepted": true, "expires": null},
        ],
        "paths": [["team"], ["team", "inner"]],
        "records": [
            {"id": "router", "share": "team", "owner": null},
            {"id": "switch", "share": "inner", "owner": null},
            {"id": "diary", "share": null, "owner": "ann"},
        ],
    })
}

#[test]
fn rights_of_a_folder_apply_to_all_of_its_records() {
    let access = read(&installation()).unwrap();
    assert_eq!(people(&access, &["router"]), ["ann rw", "ben rw"]);
    assert_eq!(people(&access, &["switch"]), ["ann rw", "ben r", "cem rws"]);
    assert_eq!(people(&access, &["diary"]), ["ann rws"]);
    // Never what applies to one of them only.
    assert_eq!(people(&access, &["router", "switch"]), ["ann rw", "ben r"]);
    assert_eq!(people(&access, &["switch", "diary"]), ["ann rw"]);
    assert_eq!(access.groups()[0].members, ["cem"]);

    let folders = access.of_folders(
        3,
        [
            (0, Some("router")),
            (0, Some("switch")),
            (1, Some("diary")),
            (9, Some("diary")),
        ],
        NOW,
    );
    assert!(folders[0].differs && !folders[1].differs);
    assert_eq!(folders[2].people.len(), 0);
}

#[test]
fn rights_that_end_are_told_apart() {
    let mut file = installation();
    let lasting = |file: &Value| {
        let folders = read(file)
            .unwrap()
            .of_folders(1, [(0, Some("switch"))], NOW);
        let people = folders[0].people.iter();
        let people =
            people.map(|one| (one.name.clone(), one.access.rights.write, one.lasting.write));
        people.collect::<Vec<_>>()
    };
    let expected = |cem| {
        [
            ("ann", true, true),
            ("ben", false, false),
            ("cem", true, cem),
        ]
        .map(|(name, now, later)| (name.to_owned(), now, later))
    };
    assert_eq!(lasting(&file), expected(true));
    // The group loses it tomorrow.
    file["rights"][4]["expires"] = json!(NOW + 86_400);
    assert_eq!(lasting(&file), expected(false));
    // A right that hides a smaller one from further above: what appears later counts.
    file["rights"][3]["write"] = json!(true);
    file["rights"][3]["expires"] = json!(NOW + 86_400);
    file["rights"][1]["write"] = json!(false);
    assert_eq!(lasting(&file)[1], ("ben".to_owned(), true, false));
    assert_eq!(read(&file).unwrap().created(), NOW - 60);
}

#[test]
fn nobody_has_rights_on_unknown_records() {
    let access = read(&installation()).unwrap();
    assert_eq!(people(&access, &["other"]), [""; 0]);
    assert_eq!(people(&access, &["router", "other"]), [""; 0]);
    let records = [(0, Some("router")), (0, Some("other")), (0, None)];
    assert_eq!(access.of_folders(1, records, NOW)[0].unknown, 2);
}

#[test]
fn unexpected_files_are_refused() {
    let change = |path: &str, value: Value| {
        let mut file = installation();
        *file.pointer_mut(path).unwrap() = value;
        read(&file).err()
    };
    assert_eq!(change("/version", json!(1)), None);
    assert_eq!(
        change("/version", json!(2)),
        Some(ParseError::UnknownFormat)
    );
    assert_eq!(
        change("/format", json!("other")),
        Some(ParseError::UnknownFormat)
    );
    for (path, value) in [
        ("/rights/0/user", json!(null)),
        ("/rights/0/group", json!("g")),
        ("/rights/0/read", json!("yes")),
        ("/rights/0/accepted", json!(null)),
        ("/rights/0/expires", json!("tomorrow")),
        ("/records/0/owner", json!("ann")),
        ("/people/0/active", json!(null)),
        ("/paths", json!(null)),
    ] {
        assert_eq!(change(path, value), Some(ParseError::Malformed), "{path}");
    }
    let export = include_bytes!("fixtures/psono-real-4.9.9.json");
    assert_eq!(Access::read(export).err(), Some(ParseError::UnknownFormat));
}
