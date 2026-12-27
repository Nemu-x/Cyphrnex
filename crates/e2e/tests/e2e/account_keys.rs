//! New account keys, after a lost password or on purpose.

use axum::http::{Method, StatusCode};
use cyphrnex_client::{
    ClientError, ExposeSecret, PasswordChange, Recovery,
    protocol::{
        KeyMaterial, RecoverAccount, RecoverChallenge, RecoverFinish, RegistrationChallenge, Role,
    },
};
use cyphrnex_server::MIGRATOR;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    Browser, PASSWORD, Reply, draft, server,
    teams::{Person, done},
};

const NEW_PASSWORD: &str = "another master password";
const CAROL: &str = "carol@example.com";

/// An owner, and a member with an own record, a shared one and a recovery code.
struct Team {
    app: axum::Router,
    collection: Uuid,
    record: Uuid,
    alice: Person,
    carol: Person,
    code: String,
}

impl Team {
    async fn new(pool: PgPool) -> Self {
        let app = server(pool).await;
        let mut alice = Person::first(&app).await;
        let organization = alice.create_organization("Example Ltd").await;
        let mut carol = alice.add(organization, CAROL, Role::Member).await;
        let collection = alice.create_collection(organization, None, false).await;
        alice.grant(collection, &[(&carol, true, false)]).await;
        carol.sync().await;
        let own = draft(&json!({}));
        let record = carol.browser.save(&mut carol.vault, own).await;
        carol.write(collection, "Written before").await;
        let (credential, code) = cyphrnex_client::renew_recovery_code(&carol.vault).unwrap();
        let credential = serde_json::to_value(credential).unwrap();
        let path = "/api/account/recovery";
        done(&carol.call(Method::PUT, path, &credential).await);
        Self {
            app,
            collection,
            record,
            alice,
            carol,
            code: code.expose_secret().to_owned(),
        }
    }
}

async fn recover_start(browser: &Browser, email: &str, code: &str) -> (Recovery, Reply) {
    let (state, lookup) = Recovery::start(email, code, NEW_PASSWORD).unwrap();
    let reply = browser.post("/api/auth/recover/lookup", &lookup).await;
    let account: RecoverAccount = reply.json();
    let start = state.prove(&account);
    let reply = browser.post("/api/auth/recover/start", &start).await;
    (state, reply)
}

async fn recover(browser: &Browser, email: &str, code: &str) -> (RecoverFinish, String) {
    let (state, reply) = recover_start(browser, email, code).await;
    let (finish, code) = state.finish(&reply.json()).unwrap();
    (finish, code.expose_secret().to_owned())
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_recovery_code_replaces_the_account_key(pool: PgPool) {
    let Team {
        app,
        collection,
        record,
        mut alice,
        mut carol,
        code,
    } = Team::new(pool).await;
    let mut browser = Browser::new(&app);
    let (finish, new_code) = recover(&browser, CAROL, &code).await;
    done(&browser.post("/api/auth/recover/finish", &finish).await);
    let reply = carol.get("/api/vault").await;
    reply.fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    let vault = browser.sign_in(CAROL, NEW_PASSWORD).await.unwrap();
    let mut old_vault = std::mem::replace(&mut carol, Person { browser, vault }).vault;

    // Everything is still there: own records, shared ones, and who wrote them.
    let password = carol.vault.reveal_field(record, 1);
    assert_eq!(password, Ok("synthetic password"));
    assert_eq!(carol.titles(), ["Example", "Written before"]);
    carol.write(collection, "Written after").await;
    alice.sync().await;
    assert_eq!(alice.titles(), ["Written after", "Written before"]);

    // The old account key opens nothing that is written from now on.
    let change = draft(&json!({"id": record, "title": "Changed"}));
    carol.browser.save(&mut carol.vault, change).await;
    let report = old_vault.load(&carol.browser.fetch().await);
    assert!(report.rejected > 0 && old_vault.reveal_field(record, 1).is_err());

    // The code works only once.
    let stranger = Browser::new(&app);
    let (_, reply) = recover_start(&stranger, CAROL, &code).await;
    reply.fails(StatusCode::FORBIDDEN, "invalidCredentials");
    let (_, reply) = recover_start(&stranger, CAROL, &new_code).await;
    assert_eq!(reply.json::<RecoverChallenge>().key_version, 2);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_recovery_must_replace_every_key(pool: PgPool) {
    let team = Team::new(pool).await;
    let code = team.code;
    let browser = Browser::new(&team.app);
    // A client that keeps the key, or loses a part of it, is refused.
    for change in [
        |finish: &mut Value| finish["keys"] = Value::Null,
        |finish: &mut Value| finish["keys"]["personal"] = json!([]),
        |finish: &mut Value| finish["keys"]["pins"] = json!([]),
        |finish: &mut Value| {
            let pin = finish["keys"]["pins"][0].clone();
            finish["keys"]["pins"].as_array_mut().unwrap().push(pin);
        },
        |finish: &mut Value| finish["keys"]["keys"]["keyVersion"] = json!(3),
        |finish: &mut Value| finish["keys"]["personal"][0]["keyVersion"] = json!(3),
        |finish: &mut Value| finish["keys"]["personal"][0]["id"] = json!(Uuid::new_v4()),
        // The key pairs must stay, because certificates name them.
        |finish: &mut Value| {
            finish["keys"]["keys"]["signingPublicKey"] =
                finish["keys"]["keys"]["sealingPublicKey"].clone();
        },
    ] {
        let (finish, _) = recover(&browser, CAROL, &code).await;
        let mut finish = serde_json::to_value(finish).unwrap();
        change(&mut finish);
        let reply = browser.post("/api/auth/recover/finish", &finish).await;
        assert!(
            [
                StatusCode::BAD_REQUEST,
                StatusCode::CONFLICT,
                StatusCode::UNPROCESSABLE_ENTITY
            ]
            .contains(&reply.status),
            "{} {}",
            reply.status,
            reply.error()
        );
    }
    // None of the attempts left a trace.
    let (finish, _) = recover(&browser, CAROL, &code).await;
    done(&browser.post("/api/auth/recover/finish", &finish).await);
    let mut browser = Browser::new(&team.app);
    let signed_in = browser.sign_in(CAROL, NEW_PASSWORD).await;
    assert!(signed_in.is_ok());
}

async fn change_with_new_keys(person: &Person) -> (Value, String) {
    let (state, message) = PasswordChange::start(&person.vault, NEW_PASSWORD).unwrap();
    let reply = person.browser.post("/api/account/password/start", &message);
    let challenge: RegistrationChallenge = reply.await.json();
    let material: KeyMaterial = person.get("/api/account/keys").await.json();
    let made = state.finish_with_new_keys(&person.vault, &challenge, &material);
    let (finish, code) = made.unwrap();
    let finish = serde_json::to_value(finish).unwrap();
    (finish, code.expose_secret().to_owned())
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_new_password_can_come_with_a_new_account_key(pool: PgPool) {
    let mut team = Team::new(pool).await;
    let record = team.record;
    let finish_path = "/api/account/password/finish";

    // An organization that still has to confirm the account counts as well.
    let other = team.alice.create_organization("Another").await;
    let invitation = team.alice.invite(other, CAROL, Role::Member).await;
    let (finish, _) = change_with_new_keys(&team.carol).await;
    team.carol.accept(&invitation).await;
    let reply = team.carol.browser.post(finish_path, &finish).await;
    reply.fails(StatusCode::CONFLICT, "conflict");

    let (finish, code) = change_with_new_keys(&team.carol).await;
    done(&team.carol.browser.post(finish_path, &finish).await);
    // Every session ends, this one as well: all of them know only the old key.
    let reply = team.carol.get("/api/vault").await;
    reply.fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    let mut browser = Browser::new(&team.app);
    let old = browser.sign_in(CAROL, PASSWORD).await;
    assert_eq!(old.err(), Some(ClientError::WrongPassword));
    let vault = browser.sign_in(CAROL, NEW_PASSWORD).await.unwrap();
    team.carol = Person { browser, vault };
    let password = team.carol.vault.reveal_field(record, 1);
    assert_eq!(password, Ok("synthetic password"));

    // The invitation from before is confirmed, with the pin in its new form.
    team.alice.sync().await;
    team.carol.sync().await;
    assert_eq!(team.carol.vault.organizations().len(), 2);

    // A second time, so that keys of more than two versions work.
    let change = draft(&json!({"id": record, "title": "Changed"}));
    team.carol.browser.save(&mut team.carol.vault, change).await;
    let browser = Browser::new(&team.app);
    let (finish, _) = recover(&browser, CAROL, &code).await;
    done(&browser.post("/api/auth/recover/finish", &finish).await);
    let mut browser = Browser::new(&team.app);
    let vault = browser.sign_in(CAROL, NEW_PASSWORD).await.unwrap();
    team.carol = Person { browser, vault };
    let (finish, _) = change_with_new_keys(&team.carol).await;
    done(&team.carol.browser.post(finish_path, &finish).await);
    let mut browser = Browser::new(&team.app);
    let vault = browser.sign_in(CAROL, NEW_PASSWORD).await.unwrap();
    team.carol = Person { browser, vault };
    let path = format!(
        "{}/history",
        crate::record_path(team.carol.vault.location(record).unwrap().0, record)
    );
    let history = team.carol.get(&path).await.json();
    let view = team.carol.vault.open_history(record, &history).unwrap();
    assert_eq!((view.revisions.len(), view.rejected), (1, 0));
}

/// The change waits while the session ends, for example because the account key is replaced.
/// It must not write back credentials that contain the old key.
#[sqlx::test(migrator = "MIGRATOR")]
async fn changes_of_credentials_fail_if_their_session_ended_meanwhile(pool: PgPool) {
    let app = server(pool.clone()).await;
    let alice = Person::first(&app).await;
    let id = alice.vault.account();
    let (credential, _) = cyphrnex_client::renew_recovery_code(&alice.vault).unwrap();
    let stored = "SELECT recovery_verifier FROM accounts WHERE id = $1";
    let before: Vec<u8> = sqlx::query_scalar(stored)
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();

    let mut other = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE")
        .bind(id)
        .execute(&mut *other)
        .await
        .unwrap();
    let change = alice
        .browser
        .call(Method::PUT, "/api/account/recovery", &credential);
    let end = async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        sqlx::query("DELETE FROM sessions WHERE account_id = $1")
            .bind(id)
            .execute(&mut *other)
            .await
            .unwrap();
        other.commit().await.unwrap();
    };
    let (reply, ()) = tokio::join!(change, end);
    reply.fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    let after: Vec<u8> = sqlx::query_scalar(stored)
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(before, after);
}
