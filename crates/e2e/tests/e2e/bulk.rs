//! Changing, moving, restoring and erasing several records at once, and the rule for exports.

use axum::http::{Method, StatusCode};
use cyphrnex_client::{Change, ClientError, Request, SecretString, protocol::Role};
use cyphrnex_server::MIGRATOR;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    now, server,
    teams::{Person, done},
};

impl Person {
    /// Sends requests like the web vault, which applies changes only once they are stored.
    async fn carry_out(&mut self, requests: Vec<Request>) {
        for request in requests {
            let method = request.method.parse().unwrap();
            done(&self.call(method, &request.path, &request.body).await);
            if request.method == "PUT" {
                for one in request.body["records"].as_array().unwrap() {
                    let record: Uuid = one["record"].as_str().unwrap().parse().unwrap();
                    self.vault.commit(record, now()).unwrap();
                }
            }
        }
        self.sync().await;
    }

    pub(crate) fn personal(&self) -> Uuid {
        let collections = self.vault.collections();
        let personal = collections.iter().find(|c| c.organization.is_none());
        personal.unwrap().id
    }

    fn tags(&self, record: Uuid) -> Vec<String> {
        let summaries = self.vault.summaries();
        summaries.into_iter().find(|s| s.id == record).unwrap().tags
    }
}

fn change(value: Value) -> Change {
    serde_json::from_value(value).unwrap()
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn several_records_change_move_and_disappear_together(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Person::first(&app).await;
    let organization = alice.create_organization("Example Ltd").await;
    let shared = alice.create_collection(organization, None, false).await;
    let personal = alice.personal();
    let mut records = Vec::new();
    for title in ["One", "Two", "Three"] {
        records.push(alice.write(personal, title).await);
    }
    records.push(alice.write(shared, "Four").await);

    // One request for each collection.
    let work = change(json!({"favorite": true, "addTags": [" work ", "work"]}));
    let requests = alice.vault.change_requests(&records, &work).unwrap();
    assert_eq!(requests.len(), 2);
    alice.carry_out(requests).await;
    for record in &records {
        assert_eq!(alice.tags(*record), ["work"]);
        // Concealed values stay.
        assert_eq!(
            alice.vault.reveal_field(*record, 1),
            Ok("synthetic password")
        );
    }
    // Nothing to do, so no new revisions.
    assert!(
        alice
            .vault
            .change_requests(&records, &work)
            .unwrap()
            .is_empty()
    );
    let undo = change(json!({"removeTags": ["work"]}));
    let requests = alice.vault.change_requests(&records[..1], &undo).unwrap();
    alice.carry_out(requests).await;
    assert_eq!(alice.tags(records[0]), Vec::<String>::new());

    // The one that is there already stays as it is.
    let requests = alice.vault.move_requests(&records, shared).unwrap();
    assert_eq!(requests.len(), 1);
    alice.carry_out(requests).await;
    let inside: Vec<_> = alice
        .vault
        .summaries()
        .into_iter()
        .filter(|s| s.collection == shared && s.deleted_at.is_none())
        .collect();
    assert_eq!(inside.len(), 4);
    let trashed = &records[..3];
    let is_trashed = |person: &Person, record: Uuid| {
        let summaries = person.vault.summaries();
        summaries
            .iter()
            .find(|s| s.id == record)
            .map(|s| s.deleted_at.is_some())
    };
    assert!(trashed.iter().all(|r| is_trashed(&alice, *r) == Some(true)));

    // Only what is in the trash can be restored or erased.
    let requests = alice.vault.trashed_requests(&records[..1], false).unwrap();
    alice.carry_out(requests).await;
    assert_eq!(is_trashed(&alice, records[0]), Some(false));
    let requests = alice.vault.trashed_requests(trashed, true).unwrap();
    alice.carry_out(requests).await;
    assert_eq!(is_trashed(&alice, records[0]), Some(false));
    assert_eq!(is_trashed(&alice, records[1]), None);
    assert!(
        alice
            .vault
            .trashed_requests(&[Uuid::new_v4()], true)
            .is_err()
    );
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_bulk_change_happens_completely_or_not_at_all(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Person::first(&app).await;
    let organization = alice.create_organization("Example Ltd").await;
    let shared = alice.create_collection(organization, None, false).await;
    let other = alice.create_collection(organization, None, false).await;
    let first = alice.write(shared, "One").await;
    let second = alice.write(shared, "Two").await;
    let records = [first, second];
    let present = alice.browser.fetch().await.records;
    let present = serde_json::to_value(&present).unwrap();

    let tag = change(json!({"addTags": ["new"]}));
    let changes = alice.vault.change_requests(&records, &tag).unwrap();
    let moves = alice.vault.move_requests(&records, other).unwrap();
    // Somebody else was faster with the second record of each request.
    let mut outdated = Vec::new();
    for (request, list) in [(&changes[0], "records"), (&moves[0], "moves")] {
        let mut body = request.body.clone();
        if list == "records" {
            body[list][1]["body"]["revision"] = json!(3);
        } else {
            body[list][1]["to"]["revision"] = json!(2);
        }
        outdated.push((request.method, request.path.clone(), body));
    }
    // Moving to two places, moving nowhere, and one record that is not in the trash.
    let mut mixed = moves[0].body.clone();
    mixed["moves"][1]["to"]["collection"] = json!(alice.personal());
    let mut nowhere = moves[0].body.clone();
    for one in nowhere["moves"].as_array_mut().unwrap() {
        one["to"]["collection"] = json!(shared);
    }
    let base = format!("/api/collections/{shared}/records");
    let cases = [
        (outdated.remove(0), StatusCode::CONFLICT),
        (outdated.remove(0), StatusCode::CONFLICT),
        (
            ("POST", format!("{base}/move"), mixed),
            StatusCode::BAD_REQUEST,
        ),
        (
            ("POST", format!("{base}/move"), nowhere),
            StatusCode::BAD_REQUEST,
        ),
        (
            ("POST", format!("{base}/move"), json!({"moves": []})),
            StatusCode::BAD_REQUEST,
        ),
        (
            ("POST", format!("{base}/erase"), json!({"records": records})),
            StatusCode::CONFLICT,
        ),
        (
            (
                "POST",
                format!("{base}/restore"),
                json!({"records": vec![first; 101]}),
            ),
            StatusCode::BAD_REQUEST,
        ),
    ];
    for ((method, path, body), status) in cases {
        let reply = alice.call(method.parse().unwrap(), &path, &body).await;
        assert_eq!(reply.status, status, "{path}");
        let after = alice.browser.fetch().await.records;
        assert_eq!(serde_json::to_value(&after).unwrap(), present, "{path}");
    }

    // A reader is stopped by the own client, and by the server.
    let mut bob = alice
        .add(organization, "bob@example.com", Role::Member)
        .await;
    alice.grant(shared, &[(&bob, false, false)]).await;
    bob.sync().await;
    let personal = bob.personal();
    assert_eq!(
        bob.vault.change_requests(&records, &tag).err(),
        Some(ClientError::NotAllowed)
    );
    assert_eq!(
        bob.vault.move_requests(&records, personal).err(),
        Some(ClientError::NotAllowed)
    );
    for request in changes.iter().chain(&moves) {
        let method = request.method.parse().unwrap();
        bob.call(method, &request.path, &request.body)
            .await
            .fails(StatusCode::FORBIDDEN, "forbidden");
    }
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn organizations_decide_about_exports(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Person::first(&app).await;
    let organization = alice.create_organization("Example Ltd").await;
    let shared = alice.create_collection(organization, None, false).await;
    alice.write(shared, "Router").await;
    let mut bob = alice
        .add(organization, "bob@example.com", Role::Member)
        .await;
    alice.grant(shared, &[(&bob, true, false)]).await;
    let passphrase: SecretString = "correct horse battery staple synthetic".to_owned().into();
    let path = format!("/api/organizations/{organization}/rules");

    let body =
        |rule: &str| json!({"exportRule": rule, "workspaces": false, "personalVaults": true});
    // Rule, and who may export: Alice manages the collection, Bob only writes.
    for (rule, managers, others) in [
        ("everyone", true, true),
        ("managers", true, false),
        ("nobody", false, false),
    ] {
        done(&alice.call(Method::PUT, &path, &body(rule)).await);
        for (person, allowed) in [(&mut alice, managers), (&mut bob, others)] {
            person.sync().await;
            assert_eq!(person.vault.exports(shared), allowed, "{rule}");
            let result = person.vault.export(&[shared], &passphrase);
            assert_eq!(result.err(), (!allowed).then_some(ClientError::NotAllowed));
            // The personal vault is nobody else's business, unless it is mixed in.
            let personal = person.personal();
            assert!(person.vault.export(&[personal], &passphrase).is_ok());
            let both = person.vault.export(&[personal, shared], &passphrase);
            assert_eq!(both.is_ok(), allowed);
        }
    }
    bob.call(Method::PUT, &path, &body("everyone"))
        .await
        .fails(StatusCode::FORBIDDEN, "forbidden");
    let unknown = alice.call(Method::PUT, &path, &body("sometimes")).await;
    assert!(unknown.status.is_client_error());
    let logged: Vec<String> =
        sqlx::query_scalar("SELECT detail FROM events WHERE kind = 'rulesChanged' ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    // The first one was the rule before.
    assert_eq!(logged, ["", "export=managers", "export=nobody"]);
}
