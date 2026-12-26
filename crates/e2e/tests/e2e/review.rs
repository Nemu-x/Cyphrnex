//! Regressions found by the independent review of milestone 0.2.

use axum::http::{Method, StatusCode, header};
use cyphrnex_client::{
    Registration,
    protocol::{BackupCodes, History, LoginResult, PasswordChangeStart, SecondFactorFinish},
};
use cyphrnex_server::MIGRATOR;
use serde_json::json;
use sqlx::PgPool;

use crate::{
    ADMIN, Browser, ORIGIN, PASSWORD, administrator, based_on, draft, record_path, server,
};

const ALICE: &str = "alice@example.com";

#[sqlx::test(migrator = "MIGRATOR")]
async fn guessing_codes_from_many_addresses_is_limited(pool: PgPool) {
    let app = server(pool).await;
    administrator(&app).await;
    let attacker = Browser::new(&app);
    let mut answers = Vec::new();
    for address in 0..11 {
        let (_, reply) = attacker.prove(ADMIN, PASSWORD).await.unwrap();
        let challenge = reply.json::<LoginResult>().second_factor.unwrap();
        let body = SecondFactorFinish {
            attempt: challenge.attempt,
            code: Some("000000".into()),
            passkey: None,
        };
        let address = format!("192.0.2.{address}");
        let headers = [("origin", ORIGIN), ("x-real-ip", address.as_str())];
        let path = "/api/auth/login/second-factor";
        answers.push(attacker.send(Method::POST, path, &body, &headers).await);
    }
    for answer in &answers[..10] {
        answer.fails(StatusCode::FORBIDDEN, "wrongCode");
    }
    answers[10].fails(StatusCode::TOO_MANY_REQUESTS, "tooManyAttempts");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_stolen_session_does_not_gain_rights(pool: PgPool) {
    let app = server(pool).await;
    let mut owner = Browser::new(&app);
    owner.register(ALICE, PASSWORD).await;
    owner.sign_in(ALICE, PASSWORD).await.unwrap();

    // The owner confirms the password, which gives the session more rights.
    let thief = owner.clone();
    let reply = owner.confirm(ALICE, PASSWORD).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let change = PasswordChangeStart {
        request: vec![0; 32].into(),
    };
    thief
        .post("/api/account/password/start", &change)
        .await
        .fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    assert_eq!(owner.fetch().await.collections.len(), 1);

    // Changing a credential ends copies as well, without a new confirmation.
    let thief = owner.clone();
    let start: serde_json::Value = owner.post("/api/account/totp/start", &()).await.json();
    let body = json!({
        "attempt": start["attempt"], "code": crate::totp(start["secret"].as_str().unwrap(), 0),
    });
    let reply = owner.post("/api/account/totp/finish", &body).await;
    assert_eq!(reply.status, StatusCode::OK);
    thief
        .call(Method::GET, "/api/vault", &())
        .await
        .fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    owner.fetch().await;
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn clients_without_cookies_receive_the_new_token(pool: PgPool) {
    let app = server(pool).await;
    let browser = Browser::new(&app);
    browser.register(ALICE, PASSWORD).await;
    let extension = ("x-cyphrnex-client", "extension");
    let (state, start) = cyphrnex_client::SignIn::start(ALICE, PASSWORD).unwrap();
    let post = |path: &'static str, body: serde_json::Value, token: Option<String>| {
        let browser = browser.clone();
        async move {
            let bearer = token.map(|token| format!("Bearer {token}"));
            let mut headers = vec![extension];
            headers.extend(
                bearer
                    .as_deref()
                    .map(|bearer| (header::AUTHORIZATION.as_str(), bearer)),
            );
            browser.send(Method::POST, path, &body, &headers).await
        }
    };
    let reply = post(
        "/api/auth/login/start",
        serde_json::to_value(&start).unwrap(),
        None,
    )
    .await;
    let (_, finish) = state.finish(&reply.json()).unwrap();
    let reply = post(
        "/api/auth/login/finish",
        serde_json::to_value(&finish).unwrap(),
        None,
    )
    .await;
    let token = reply.json::<LoginResult>().session.unwrap().token.unwrap();

    let (state, start) = cyphrnex_client::SignIn::start(ALICE, PASSWORD).unwrap();
    let reply = post(
        "/api/account/confirm/start",
        serde_json::to_value(&start).unwrap(),
        Some(token.clone()),
    )
    .await;
    let (_, finish) = state.finish(&reply.json()).unwrap();
    let reply = post(
        "/api/account/confirm/finish",
        serde_json::to_value(&finish).unwrap(),
        Some(token.clone()),
    )
    .await;
    assert_eq!(reply.cookie, None);
    let renewed = reply.token.unwrap();
    post("/api/account/totp/start", json!(null), Some(token))
        .await
        .fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    let reply = post("/api/account/totp/start", json!(null), Some(renewed)).await;
    assert_eq!(reply.status, StatusCode::OK);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_tab_of_another_account_changes_nothing(pool: PgPool) {
    let app = server(pool).await;
    let mut browser = Browser::new(&app);
    browser.register(ALICE, PASSWORD).await;
    browser.register("bob@example.com", PASSWORD).await;
    let alice = browser.sign_in(ALICE, PASSWORD).await.unwrap();
    // Bob signs in within the same browser, so the cookie is his now.
    let bob = browser.sign_in("bob@example.com", PASSWORD).await.unwrap();

    let (credential, _) = cyphrnex_client::renew_recovery_code(&alice).unwrap();
    let send = |account: String| {
        let (browser, credential) = (browser.clone(), credential.clone());
        async move {
            let headers = [("origin", ORIGIN), ("x-cyphrnex-account", account.as_str())];
            browser
                .send(Method::PUT, "/api/account/recovery", &credential, &headers)
                .await
        }
    };
    send(alice.account().to_string())
        .await
        .fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    let reply = send(bob.account().to_string()).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn renewing_backup_codes_twice_leaves_one_set(pool: PgPool) {
    let app = server(pool.clone()).await;
    let admin = administrator(&app).await;
    let renew = || async { admin.post("/api/account/backup-codes", &()).await };
    for _ in 0..5 {
        let (first, second, third) = tokio::join!(renew(), renew(), renew());
        for reply in [first, second, third] {
            assert_eq!(reply.json::<BackupCodes>().codes.len(), 10);
        }
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM backup_codes")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 10);
    }
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn two_versions_of_one_revision_are_not_shown(pool: PgPool) {
    let app = server(pool).await;
    let mut browser = Browser::new(&app);
    browser.register(ALICE, PASSWORD).await;
    let mut vault = browser.sign_in(ALICE, PASSWORD).await.unwrap();
    let id = browser.save(&mut vault, draft(&json!({}))).await;
    // Both genuine: the client signed them, but the server claimed that the first failed.
    let change = |title: &str| draft(&json!({"id": id, "title": title, "otps": []}));
    let lost = vault.prepare(based_on(&vault, change("Lost"))).unwrap();
    browser.save(&mut vault, change("Stored")).await;
    browser.save(&mut vault, change("Newest")).await;

    let (collection, _) = vault.location(id).unwrap();
    let path = format!("{}/history", record_path(collection, id));
    let mut history: History = browser.call(Method::GET, &path, &()).await.json();
    assert_eq!(history.revisions.len(), 2);
    let mut twin = history.revisions[0].clone();
    twin.data = lost.body.data;
    history.revisions.insert(1, twin);
    let view = vault.open_history(id, &history).unwrap();
    assert_eq!((view.revisions.len(), view.rejected), (2, 1));
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn rolled_back_records_are_rejected_every_time(pool: PgPool) {
    let app = server(pool).await;
    let mut browser = Browser::new(&app);
    browser.register(ALICE, PASSWORD).await;
    let mut vault = browser.sign_in(ALICE, PASSWORD).await.unwrap();
    let id = browser.save(&mut vault, draft(&json!({}))).await;
    let old = browser.fetch().await;
    let change = json!({"id": id, "title": "Newer", "otps": []});
    browser.save(&mut vault, draft(&change)).await;
    assert_eq!(vault.load(&old).rejected, 1);
    assert_eq!(vault.load(&old).rejected, 1);
    assert_eq!(browser.load(&mut vault).await.rejected, 0);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn administrative_changes_need_a_recent_password(pool: PgPool) {
    let app = server(pool.clone()).await;
    let browser = Browser::new(&app);
    browser.register(ALICE, PASSWORD).await;
    let admin = administrator(&app).await;
    let people = admin.people().await;
    let alice = people.accounts.iter().find(|a| a.email == ALICE).unwrap();
    let policies: serde_json::Value = admin
        .call(Method::GET, "/api/admin/policies", &())
        .await
        .json();
    sqlx::query("UPDATE sessions SET confirmed_at = now() - interval '11 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    let account = format!("/api/admin/accounts/{}", alice.id);
    let state = json!({"administrator": true, "disabled": false});
    let invitation = json!({"email": "mallory@example.com", "administrator": true});
    for (method, path, body) in [
        (Method::POST, "/api/admin/invitations", invitation),
        (Method::PUT, account.as_str(), state),
        (
            Method::DELETE,
            &format!("{account}/second-factor"),
            json!(null),
        ),
        (Method::PUT, "/api/admin/policies", policies),
    ] {
        admin
            .call(method, path, &body)
            .await
            .fails(StatusCode::FORBIDDEN, "confirmationRequired");
    }
    // Looking is still possible.
    admin.people().await;
}

/// Strangers with wrong codes must not keep invited people out, but the setup code,
/// which a person chose, stays limited for everyone together.
#[sqlx::test(migrator = "MIGRATOR")]
async fn wrong_registrations_block_only_their_own_address(pool: PgPool) {
    let app = server(pool).await;
    let stranger = Browser::new(&app);
    let guess = async |number: u32, email: &str| {
        let (_, start) = Registration::start(email, "wrong", PASSWORD).unwrap();
        let address = format!("192.0.2.{number}");
        let headers = [("origin", ORIGIN), ("x-real-ip", address.as_str())];
        let path = "/api/auth/register/start";
        stranger.send(Method::POST, path, &start, &headers).await
    };
    administrator(&app).await;
    for number in 0..60 {
        guess(number, &format!("stranger{number}@example.com")).await;
    }
    Browser::new(&app)
        .register("alice@example.com", PASSWORD)
        .await;
    for number in 0..60 {
        guess(number, "bob@example.com").await;
    }
    guess(200, "bob@example.com")
        .await
        .fails(StatusCode::TOO_MANY_REQUESTS, "tooManyAttempts");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn the_setup_code_cannot_be_guessed_with_many_addresses(pool: PgPool) {
    let app = server(pool).await;
    let stranger = Browser::new(&app);
    for number in 0..60 {
        let email = format!("stranger{number}@example.com");
        let (_, start) = Registration::start(&email, "wrong", PASSWORD).unwrap();
        let address = format!("192.0.2.{number}");
        let headers = [("origin", ORIGIN), ("x-real-ip", address.as_str())];
        let path = "/api/auth/register/start";
        let reply = stranger.send(Method::POST, path, &start, &headers).await;
        if number >= 50 {
            reply.fails(StatusCode::TOO_MANY_REQUESTS, "tooManyAttempts");
        }
    }
}
