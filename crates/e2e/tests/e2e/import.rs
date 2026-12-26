//! Import, verification, undo and the encrypted export.

use axum::http::{Method, StatusCode};
use cyphrnex_client::{
    ClientError, ExposeSecret, Import, ImportState, PreparedSave, SecretString, Vault,
    protocol::MAX_BATCH,
};
use cyphrnex_server::MIGRATOR;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    Browser, PASSWORD, draft, now, server,
    teams::{Person, done},
};

const EMAIL: &str = "alice@example.com";
const FILE: &str = r#"{
    "encrypted": false,
    "folders": [{"id": "f1", "name": "Work/Servers"}],
    "items": [
        {"type": 1, "name": "Mail", "folderId": null, "login": {
            "username": "alice", "password": "synthetic mail",
            "totp": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "uris": [{"uri": "https://example.com"}]}},
        {"type": 1, "name": "Router", "folderId": "f1",
            "login": {"username": "root", "password": "synthetic router"}},
        {"type": 1, "name": "Router", "folderId": "f1",
            "login": {"username": "root", "password": "synthetic router"}},
        {"type": 1, "name": "Broken", "login": {"totp": "no key!"}}
    ]
}"#;

fn passphrase() -> SecretString {
    "correct horse battery staple synthetic".to_owned().into()
}

fn body(saves: &[PreparedSave]) -> Value {
    let records = saves.iter().map(|save| {
        assert_eq!(save.collection, saves[0].collection);
        json!({"record": save.record, "body": save.body})
    });
    json!({"records": records.collect::<Vec<_>>()})
}

fn path(collection: Uuid) -> String {
    format!("/api/collections/{collection}/records")
}

/// Imports everything that is not there yet, like the web vault does.
async fn import(browser: &Browser, vault: &mut Vault, file: &Import, target: Uuid) -> Vec<Uuid> {
    let targets = vec![Some(target); file.view().folders.len()];
    let states = vault.compare_import(file, &targets).unwrap();
    let wanted = states.iter().enumerate();
    let wanted = wanted.filter(|(_, s)| matches!(s, ImportState::New | ImportState::Similar));
    let mut records = Vec::new();
    let wanted: Vec<_> = wanted.map(|(index, _)| index).collect();
    for batch in wanted.chunks(MAX_BATCH) {
        let saves = batch
            .iter()
            .map(|index| vault.prepare_import(file, *index, target).unwrap());
        let saves: Vec<_> = saves.collect();
        done(&browser.post(&path(target), &body(&saves)).await);
        for save in saves {
            vault.commit(save.record, now()).unwrap();
            records.push(save.record);
        }
    }
    records
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_file_is_imported_once_and_can_be_undone(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Browser::new(&app);
    alice.register(EMAIL, PASSWORD).await;
    let mut vault = alice.sign_in(EMAIL, PASSWORD).await.unwrap();
    let personal = vault.collections()[0].id;
    let file = Import::open(FILE.as_bytes(), None).unwrap();
    let view = file.view();
    assert_eq!((view.entries.len(), view.blocked), (3, 1));
    // The preview contains no secrets.
    let shown = serde_json::to_string(&view).unwrap();
    assert!(!shown.contains("synthetic") && !shown.contains("GEZDG"));

    let targets = vec![Some(personal); view.folders.len()];
    let compare = |vault: &Vault| vault.compare_import(&file, &targets).unwrap();
    let new = [ImportState::New, ImportState::New, ImportState::Repeated];
    assert_eq!(compare(&vault), new);
    // Nothing chosen, nothing imported.
    let skipped = vault.compare_import(&file, &[]).unwrap();
    assert!(skipped.iter().all(|state| *state == ImportState::Skipped));

    let records = import(&alice, &mut vault, &file, personal).await;
    assert_eq!(records.len(), 2);
    // Checked with what the server has, not with what was sent.
    let mut fresh = alice.sign_in(EMAIL, PASSWORD).await.unwrap();
    assert_eq!(alice.load(&mut fresh).await.rejected, 0);
    assert_eq!(compare(&fresh), [ImportState::Present; 3]);
    let router = fresh
        .summaries()
        .into_iter()
        .find(|s| s.title == "Router")
        .unwrap();
    assert_eq!(router.tags, ["Work/Servers"]);
    // Again: nothing to do.
    assert!(import(&alice, &mut fresh, &file, personal).await.is_empty());

    for request in fresh.trash_requests(&records).unwrap() {
        done(&alice.call(Method::POST, &request.path, &request.body).await);
        // The second time they are already there.
        let again = alice.call(Method::POST, &request.path, &request.body).await;
        assert_eq!(again.status, StatusCode::CONFLICT);
    }
    alice.load(&mut fresh).await;
    assert!(
        fresh
            .summaries()
            .iter()
            .all(|record| record.deleted_at.is_some())
    );
    assert_eq!(compare(&fresh), new);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_batch_is_stored_completely_or_not_at_all(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Browser::new(&app);
    alice.register(EMAIL, PASSWORD).await;
    let mut vault = alice.sign_in(EMAIL, PASSWORD).await.unwrap();
    let personal = vault.collections()[0].id;
    let file = Import::open(FILE.as_bytes(), None).unwrap();
    let saves: Vec<_> = (0..2)
        .map(|entry| vault.prepare_import(&file, entry, personal).unwrap())
        .collect();
    let good = body(&saves);
    let change = |edit: &dyn Fn(&mut Value)| {
        let mut body = good.clone();
        edit(&mut body["records"]);
        body
    };
    let first = good["records"][0].clone();
    let refused = [
        (
            change(&|r| r[1]["body"]["revision"] = json!(2)),
            StatusCode::BAD_REQUEST,
        ),
        (
            change(&|r| r[1]["body"]["keyVersion"] = json!(9)),
            StatusCode::CONFLICT,
        ),
        // The same identifier twice.
        (change(&|r| r[1] = first.clone()), StatusCode::CONFLICT),
        (change(&|r| *r = json!([])), StatusCode::BAD_REQUEST),
        (
            change(&|r| *r = json!(vec![first.clone(); MAX_BATCH + 1])),
            StatusCode::BAD_REQUEST,
        ),
    ];
    for (body, status) in refused {
        assert_eq!(alice.post(&path(personal), &body).await.status, status);
        assert!(alice.fetch().await.records.is_empty());
    }
    done(&alice.post(&path(personal), &good).await);

    // One of them has another revision, so none is moved.
    let trash = json!({"records": [
        {"record": saves[0].record, "revision": 1}, {"record": saves[1].record, "revision": 2},
    ]});
    let reply = alice
        .post(&format!("{}/trash", path(personal)), &trash)
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    let records = alice.fetch().await.records;
    assert!(records.len() == 2 && records.iter().all(|record| record.deleted_at.is_none()));

    // Records of somebody else are out of reach, also through the own collection.
    let mut bob = Browser::new(&app);
    bob.register("bob@example.com", PASSWORD).await;
    let other = bob.sign_in("bob@example.com", PASSWORD).await.unwrap();
    let theirs = other.collections()[0].id;
    for (collection, status) in [
        (personal, StatusCode::NOT_FOUND),
        (theirs, StatusCode::CONFLICT),
    ] {
        let trash = json!({"records": [{"record": saves[0].record, "revision": 1}]});
        let reply = bob
            .post(&format!("{}/trash", path(collection)), &trash)
            .await;
        assert_eq!(reply.status, status);
        assert_eq!(bob.post(&path(collection), &good).await.status, status);
    }
    assert_eq!(alice.fetch().await.records.len(), 2);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn an_export_opens_in_another_account(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Person::first(&app).await;
    let organization = alice.create_organization("Example Ltd").await;
    let parent = alice.create_collection(organization, None, false).await;
    let below = alice
        .create_collection(organization, Some(parent), true)
        .await;
    alice.write(below, "Shared").await;
    let trashed = alice.write(below, "Trashed").await;
    alice.vault.set_deleted(trashed, Some(now())).unwrap();
    let personal = alice
        .vault
        .collections()
        .into_iter()
        .find(|c| c.organization.is_none());
    let personal = personal.unwrap().id;
    let note = draft(&json!({
        "title": "Every part", "tags": ["a"], "favorite": true, "notes": "several\nlines",
        "otps": [{"secret": "otpauth://totp/A?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA512&digits=8"}],
    }));
    let id = alice.browser.save(&mut alice.vault, note).await;

    let weak = alice
        .vault
        .export(&[personal], &"password123".to_owned().into());
    assert_eq!(weak.unwrap_err(), ClientError::PasswordTooWeak);
    assert!(
        alice
            .vault
            .export(&[Uuid::new_v4()], &passphrase())
            .is_err()
    );
    let file = alice
        .vault
        .export(&[personal, below], &passphrase())
        .unwrap();
    assert_eq!(
        Import::open(&file, Some(&"wrong".to_owned().into())).err(),
        Some(ClientError::WrongPassphrase)
    );
    let import_file = Import::open(&file, Some(&passphrase())).unwrap();
    let view = import_file.view();
    assert_eq!(
        (view.entries.len(), view.blocked, view.issues.len()),
        (2, 0, 0)
    );
    let mut folders: Vec<_> = view
        .folders
        .iter()
        .map(|folder| folder.path.len())
        .collect();
    folders.sort_unstable();
    assert_eq!(folders, [1, 2]);

    let mut bob = Browser::new(&app);
    bob.register("bob@example.com", PASSWORD).await;
    let mut vault = bob.sign_in("bob@example.com", PASSWORD).await.unwrap();
    let target = vault.collections()[0].id;
    assert_eq!(
        import(&bob, &mut vault, &import_file, target).await.len(),
        2
    );
    let copy = vault
        .summaries()
        .into_iter()
        .find(|s| s.title == "Every part")
        .unwrap();
    assert!(copy.favorite && copy.tags == ["a"]);
    assert_eq!(vault.reveal_notes(copy.id), Ok("several\nlines"));
    let code = |vault: &Vault, id| {
        vault
            .otp(id, 0)
            .unwrap()
            .code_at(59)
            .expose_secret()
            .to_owned()
    };
    assert_eq!(code(&vault, copy.id), code(&alice.vault, id));
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn records_with_a_shared_authenticator_stay_editable(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Browser::new(&app);
    alice.register(EMAIL, PASSWORD).await;
    let mut vault = alice.sign_in(EMAIL, PASSWORD).await.unwrap();
    let personal = vault.collections()[0].id;
    let totp = "otpauth://totp/A?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    let link = |name: &str| totp.replace("/A", &format!("/{name}"));
    let file = Import::from_codes(&[link("first"), link("second")]).unwrap();
    assert_eq!(file.view().issues.len(), 1);
    let records = import(&alice, &mut vault, &file, personal).await;
    let edit = json!({
        "id": records[1], "kind": "authenticator", "title": "Renamed", "fields": [],
        "otps": [{"keep": 0}],
    });
    alice.save(&mut vault, draft(&edit)).await;
    // A new record must not repeat it.
    let new = draft(&json!({}));
    assert_eq!(vault.prepare(new).unwrap_err(), ClientError::DuplicateOtp);
}

fn notes(count: usize) -> Import {
    let items: Vec<_> = (0..count)
        .map(|number| json!({"type": 2, "name": format!("Note {number}")}))
        .collect();
    let file = json!({"encrypted": false, "items": items}).to_string();
    Import::open(file.as_bytes(), None).unwrap()
}

#[test]
fn the_preview_never_shows_concealed_values() {
    let fields = json!([{"name": "username", "value": "TOPSECRET", "type": 1}]);
    let file = json!({"encrypted": false, "items": [{"type": 2, "name": "A", "fields": fields}]});
    let file = Import::open(file.to_string().as_bytes(), None).unwrap();
    let view = serde_json::to_string(&file.view()).unwrap();
    assert!(!view.contains("TOPSECRET"));
}

#[test]
fn a_record_that_is_too_large_is_announced() {
    let file = json!({"encrypted": false, "items": [
        {"type": 2, "name": "Small"},
        {"type": 2, "name": "Large", "notes": "x".repeat(300_000)}]});
    let view = Import::open(file.to_string().as_bytes(), None)
        .unwrap()
        .view();
    assert_eq!((view.entries.len(), view.blocked), (1, 1));
    let issue = &view.issues[0];
    assert_eq!((issue.kind, issue.blocking), ("tooLarge", true));
    assert_eq!(issue.location, ["Large"]);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn undo_can_continue_after_a_failure(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Browser::new(&app);
    alice.register(EMAIL, PASSWORD).await;
    let mut vault = alice.sign_in(EMAIL, PASSWORD).await.unwrap();
    let personal = vault.collections()[0].id;
    let records = import(&alice, &mut vault, &notes(150), personal).await;
    // The first of two requests arrives, the second one does not.
    let first = &vault.trash_requests(&records).unwrap()[0];
    done(&alice.call(Method::POST, &first.path, &first.body).await);
    alice.load(&mut vault).await;
    let rest = vault.trash_requests(&records).unwrap();
    assert_eq!(rest.len(), 1);
    done(&alice.call(Method::POST, &rest[0].path, &rest[0].body).await);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn crossed_requests_do_not_block_each_other(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Browser::new(&app);
    alice.register(EMAIL, PASSWORD).await;
    let mut vault = alice.sign_in(EMAIL, PASSWORD).await.unwrap();
    let personal = vault.collections()[0].id;
    let file = notes(100);
    let mut saves: Vec<_> = (0..100)
        .map(|index| vault.prepare_import(&file, index, personal).unwrap())
        .collect();
    let forward = body(&saves);
    saves.reverse();
    let backward = body(&saves);
    for _ in 0..10 {
        sqlx::query("DELETE FROM records")
            .execute(&pool)
            .await
            .unwrap();
        let path = path(personal);
        let (one, other) = tokio::join!(alice.post(&path, &forward), alice.post(&path, &backward));
        let mut statuses = [one.status, other.status];
        statuses.sort_unstable();
        assert_eq!(statuses, [StatusCode::NO_CONTENT, StatusCode::CONFLICT]);
    }
}
