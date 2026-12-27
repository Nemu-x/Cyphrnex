//! Compares the calculation of rights with answers of a real Psono server 7.6.0, Community
//! Edition, in random situations. `fixtures/psono-rights.py` created them.

#![allow(clippy::unwrap_used)]

use cyphrnex_migration::psono::{Membership, Principal, Rights, RightsGraph, ShareRight};
use serde_json::Value;

const NOW: i64 = 1_000;

fn id(kind: &str, number: &Value) -> String {
    format!("{kind}{number}")
}

fn rights(of: &[Value]) -> Rights {
    Rights {
        read: of[0].as_bool().unwrap(),
        write: of[1].as_bool().unwrap(),
        grant: of[2].as_bool().unwrap(),
    }
}

fn graph(situation: &Value) -> RightsGraph {
    let list = |name: &str| situation[name].as_array().unwrap().clone();
    RightsGraph {
        rights: list("rights")
            .iter()
            .map(|one| ShareRight {
                share: id("share", &one[0]),
                principal: if one[1] == "user" {
                    Principal::User(id("user", &one[2]))
                } else {
                    Principal::Group(id("group", &one[2]))
                },
                rights: rights(&one.as_array().unwrap()[3..6]),
                accepted: one[6].as_bool().unwrap(),
                expires_at: one[7].as_i64().map(|days| NOW + days),
            })
            .collect(),
        memberships: list("members")
            .iter()
            .map(|one| Membership {
                user: id("user", &one[0]),
                group: id("group", &one[1]),
                accepted: one[2].as_bool().unwrap(),
            })
            .collect(),
        paths: list("paths")
            .iter()
            .map(|path| {
                let shares = path.as_array().unwrap().iter();
                shares.map(|share| id("share", share)).collect()
            })
            .collect(),
    }
}

/// Another file, with more of them: `SITUATIONS=file cargo test -p cyphrnex-migration`.
#[test]
fn rights_are_those_of_a_real_server() {
    let text = std::env::var("SITUATIONS").map_or_else(
        |_| include_str!("fixtures/psono-rights.jsonl").to_owned(),
        |file| std::fs::read_to_string(file).unwrap(),
    );
    let (mut compared, mut unclear, mut granted) = (0, 0, 0);
    for line in text.lines() {
        let situation: Value = serde_json::from_str(line).unwrap();
        let graph = graph(&situation);
        for (user, shares) in situation["answers"].as_array().unwrap().iter().enumerate() {
            for (share, answer) in shares.as_array().unwrap().iter().enumerate() {
                let expected = rights(answer.as_array().unwrap());
                let found = graph.effective(&format!("user{user}"), &format!("share{share}"), NOW);
                // Psono picks any of several groups there. We never give more than it does.
                if found.ambiguous {
                    assert!(!found.rights.widens(expected), "{line}");
                    unclear += 1;
                } else {
                    assert_eq!(found.rights, expected, "{user} {share} {line}");
                }
                compared += 1;
                granted += usize::from(expected.read || expected.write || expected.grant);
            }
        }
    }
    // Otherwise the situations would say little.
    assert!(granted > compared / 5 && unclear < compared / 50);
}
