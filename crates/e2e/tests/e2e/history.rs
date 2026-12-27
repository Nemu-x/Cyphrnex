//! Trash, earlier revisions and the health check.

use axum::http::{Method, StatusCode};
use cyphrnex_client::{
    ClientError,
    protocol::{History, Policies, Profile},
};
use cyphrnex_server::{MIGRATOR, maintenance::clean_up};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{Browser, PASSWORD, Reply, administrator, based_on, draft, now, record_path, server};

const EMAIL: &str = "alice@example.com";

fn done(reply: &Reply) {
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.error());
}

fn password(id: Option<Uuid>, value: &str) -> cyphrnex_client::Draft {
    draft(&json!({
        "id": id, "otps": [], "notes": value,
        "fields": [{"name": "password", "concealed": true, "value": value}],
    }))
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn earlier_revisions_can_be_read_and_restored(pool: PgPool) {
    let app = server(pool.clone()).await;
    let admin = administrator(&app).await;
    let mut alice = Browser::new(&app);
    alice.register(EMAIL, PASSWORD).await;
    let mut vault = alice.sign_in(EMAIL, PASSWORD).await.unwrap();
    let id = alice.save(&mut vault, password(None, "synthetic 1")).await;
    for value in ["synthetic 2", "synthetic 3"] {
        alice.save(&mut vault, password(Some(id), value)).await;
    }
    let (collection, _) = vault.location(id).unwrap();
    let path = format!("{}/history", record_path(collection, id));
    let history: History = alice.call(Method::GET, &path, &()).await.json();
    let view = vault.open_history(id, &history).unwrap();
    let numbers: Vec<_> = view.revisions.iter().map(|r| r.revision).collect();
    assert_eq!((numbers, view.rejected), (vec![2, 1], 0));
    // The description contains no secrets.
    assert!(!serde_json::to_string(&view).unwrap().contains("synthetic"));
    assert_eq!(vault.reveal_old_field(1, 0), Ok("synthetic 1"));
    assert_eq!(vault.reveal_old_notes(2), Ok("synthetic 2"));
    assert_eq!(
        vault.reveal_old_field(3, 0),
        Err(ClientError::UnknownRecord)
    );

    // Modified, or presented as something it is not.
    let mut modified = history.clone();
    *modified.revisions[0].data.0.last_mut().unwrap() ^= 1;
    modified.revisions[1].revision = 2;
    assert_eq!(vault.open_history(id, &modified).unwrap().rejected, 2);
    let mut other = history.clone();
    other.revisions[0].id = Uuid::new_v4();
    assert_eq!(vault.open_history(id, &other).unwrap().rejected, 1);

    vault.open_history(id, &history).unwrap();
    let save = vault.prepare_old(1).unwrap();
    assert_eq!(save.body.revision, 4);
    done(
        &alice
            .call(Method::PUT, &record_path(collection, id), &save.body)
            .await,
    );
    vault.commit(id, now()).unwrap();
    assert_eq!(vault.reveal_field(id, 0), Ok("synthetic 1"));
    vault.close_history();
    assert!(vault.reveal_old_field(1, 0).is_err());

    // Only as many as the rules allow, at the next change and when cleaning up.
    let policies = |history_limit| Policies {
        second_factor_required: false,
        min_password_length: 12,
        max_lock_minutes: 10,
        trash_days: 30,
        history_limit,
        event_days: 365,
        company_sign_in_required: false,
        attachment_mib: 10,
        attachment_space_mib: 1024,
        profile: Profile::Personal,
        personal_vaults: true,
    };
    let revisions = || async {
        let history: History = alice.call(Method::GET, &path, &()).await.json();
        let numbers = history.revisions.iter().map(|r| r.revision);
        numbers.collect::<Vec<_>>()
    };
    done(
        &admin
            .call(Method::PUT, "/api/admin/policies", &policies(2))
            .await,
    );
    alice
        .save(&mut vault, password(Some(id), "synthetic 5"))
        .await;
    assert_eq!(revisions().await, [4, 3]);
    done(
        &admin
            .call(Method::PUT, "/api/admin/policies", &policies(0))
            .await,
    );
    clean_up(&pool).await.unwrap();
    assert!(revisions().await.is_empty());
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn deleted_records_wait_in_the_trash(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Browser::new(&app);
    alice.register(EMAIL, PASSWORD).await;
    let mut vault = alice.sign_in(EMAIL, PASSWORD).await.unwrap();
    let id = alice.save(&mut vault, draft(&json!({}))).await;
    let (collection, _) = vault.location(id).unwrap();
    let path = record_path(collection, id);
    let trash = format!("{path}/trash");
    let delete = format!("{path}?revision=1");
    let change = draft(&json!({"id": id, "otps": []}));
    let change = vault.prepare(based_on(&vault, change)).unwrap();

    // Nothing skips the trash.
    for method in [Method::POST, Method::DELETE] {
        alice
            .call(method, &trash, &())
            .await
            .fails(StatusCode::CONFLICT, "conflict");
    }
    done(&alice.call(Method::DELETE, &delete, &()).await);
    for reply in [
        alice.call(Method::DELETE, &delete, &()).await,
        alice.call(Method::PUT, &path, &change.body).await,
    ] {
        reply.fails(StatusCode::CONFLICT, "conflict");
    }
    alice.load(&mut vault).await;
    assert!(vault.summaries()[0].deleted_at.is_some());
    let change = vault.prepare(draft(&json!({"id": id})));
    assert_eq!(change.err(), Some(ClientError::UnknownRecord));
    // Its authenticator entry may be used by a new record.
    assert!(vault.prepare(draft(&json!({}))).is_ok());

    done(&alice.call(Method::POST, &trash, &()).await);
    alice.load(&mut vault).await;
    assert_eq!(vault.summaries()[0].deleted_at, None);
    assert_eq!(vault.reveal_field(id, 1), Ok("synthetic password"));

    done(&alice.call(Method::DELETE, &delete, &()).await);
    clean_up(&pool).await.unwrap();
    assert_eq!(alice.fetch().await.records.len(), 1);
    done(&alice.call(Method::DELETE, &trash, &()).await);
    assert!(alice.fetch().await.records.is_empty());

    // The rules erase what stayed in the trash too long, and nothing else.
    alice.load(&mut vault).await;
    let old = alice.save(&mut vault, password(None, "old")).await;
    let kept = alice.save(&mut vault, password(None, "kept")).await;
    let path = format!("{}?revision=1", record_path(collection, old));
    done(&alice.call(Method::DELETE, &path, &()).await);
    sqlx::query("UPDATE records SET deleted_at = deleted_at - interval '31 days'")
        .execute(&pool)
        .await
        .unwrap();
    clean_up(&pool).await.unwrap();
    let left = alice.fetch().await.records;
    assert_eq!(left.iter().map(|r| r.id).collect::<Vec<_>>(), [kept]);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn history_and_trash_belong_to_the_owner(pool: PgPool) {
    let app = server(pool).await;
    let mut alice = Browser::new(&app);
    let mut bob = Browser::new(&app);
    alice.register(EMAIL, PASSWORD).await;
    bob.register("bob@example.com", PASSWORD).await;
    let mut vault = alice.sign_in(EMAIL, PASSWORD).await.unwrap();
    bob.sign_in("bob@example.com", PASSWORD).await.unwrap();
    let id = alice.save(&mut vault, draft(&json!({}))).await;
    alice.save(&mut vault, draft(&json!({"id": id}))).await;
    let (collection, revision) = vault.location(id).unwrap();
    let hers = record_path(collection, id);
    let through_his = record_path(bob.fetch().await.collections[0].id, id);
    let delete = format!("{hers}?revision={revision}");
    done(&alice.call(Method::DELETE, &delete, &()).await);

    for method in [Method::POST, Method::DELETE] {
        bob.call(method.clone(), &format!("{hers}/trash"), &())
            .await
            .fails(StatusCode::NOT_FOUND, "notFound");
        bob.call(method, &format!("{through_his}/trash"), &())
            .await
            .fails(StatusCode::CONFLICT, "conflict");
    }
    bob.call(Method::GET, &format!("{hers}/history"), &())
        .await
        .fails(StatusCode::NOT_FOUND, "notFound");
    let reply = bob
        .call(Method::GET, &format!("{through_his}/history"), &())
        .await;
    assert!(reply.json::<History>().revisions.is_empty());
    assert_eq!(alice.fetch().await.records.len(), 1);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn the_health_check_finds_problems(pool: PgPool) {
    let app = server(pool).await;
    let mut alice = Browser::new(&app);
    alice.register(EMAIL, PASSWORD).await;
    let mut vault = alice.sign_in(EMAIL, PASSWORD).await.unwrap();
    let login = |title: &str, url: &str, user: &str, value: &str| {
        draft(&json!({
            "title": title, "urls": [url], "otps": [],
            "fields": [
                {"name": "username", "concealed": false, "value": user},
                {"name": "password", "concealed": true, "value": value},
            ],
        }))
    };
    let strong = "vK9#xQ2$mL7&pR4!";
    let good = alice.save(&mut vault, draft(&json!({}))).await;
    let weak = login("Weak", "http://a.example.com", "alice", "password1");
    let weak = alice.save(&mut vault, weak).await;
    let first = login("First", "https://b.example.com/x", "Alice", strong);
    let first = alice.save(&mut vault, first).await;
    let second = login("Second", "https://B.example.com", "alice", strong);
    let second = alice.save(&mut vault, second).await;

    let findings = vault.check_health(now());
    let of = |id| findings.iter().find(|finding| finding.record == id);
    let found = of(weak).unwrap();
    assert!(found.weak && found.insecure_url && found.without_otp);
    assert!(found.reused == 0 && !found.duplicate && !found.old);
    for id in [first, second] {
        let found = of(id).unwrap();
        assert!(!found.weak && found.duplicate && found.reused == 1);
    }
    assert!(of(good).is_none_or(|found| found.reused == 0 && !found.without_otp));
    let later = vault.check_health(now() + 366 * 24 * 60 * 60);
    assert!(later.len() == 4 && later.iter().all(|finding| finding.old));
}
