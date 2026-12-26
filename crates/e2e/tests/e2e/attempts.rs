//! Attempts that were started before the credentials changed must not succeed later.

use axum::http::StatusCode;
use cyphrnex_client::{
    ExposeSecret, Recovery, SecretString, SignIn,
    protocol::{LoginChallenge, RecoverChallenge, RecoverFinish},
};
use cyphrnex_server::MIGRATOR;
use sqlx::PgPool;

use crate::{Browser, PASSWORD, server};

const EMAIL: &str = "alice@example.com";

async fn start_recovery(
    browser: &Browser,
    code: &SecretString,
    password: &str,
) -> (RecoverFinish, SecretString) {
    let (state, lookup) = Recovery::start(EMAIL, code.expose_secret(), password).unwrap();
    let account = browser
        .post("/api/auth/recover/lookup", &lookup)
        .await
        .json();
    let challenge: RecoverChallenge = browser
        .post("/api/auth/recover/start", &state.prove(&account))
        .await
        .json();
    state.finish(&challenge).unwrap()
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_replaced_recovery_code_cannot_finish_an_old_attempt(pool: PgPool) {
    let app = server(pool).await;
    let mut browser = Browser::new(&app);
    let code = browser.register(EMAIL, PASSWORD).await;

    // Someone who found the code starts first, the owner finishes first.
    let (thief, _) = start_recovery(&browser, &code, "password of the thief").await;
    let (owner, _) = start_recovery(&browser, &code, "password of the owner").await;
    let reply = browser.post("/api/auth/recover/finish", &owner).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    browser
        .post("/api/auth/recover/finish", &thief)
        .await
        .fails(StatusCode::GONE, "attemptExpired");
    browser
        .sign_in(EMAIL, "password of the owner")
        .await
        .unwrap();
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_replaced_password_cannot_finish_an_old_sign_in(pool: PgPool) {
    let app = server(pool).await;
    let browser = Browser::new(&app);
    let code = browser.register(EMAIL, PASSWORD).await;
    let (state, start) = SignIn::start(EMAIL, PASSWORD).unwrap();
    let challenge: LoginChallenge = browser.post("/api/auth/login/start", &start).await.json();
    let (_, finish) = state.finish(&challenge).unwrap();

    let (recovery, _) = start_recovery(&browser, &code, "another master password").await;
    let reply = browser.post("/api/auth/recover/finish", &recovery).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    browser
        .post("/api/auth/login/finish", &finish)
        .await
        .fails(StatusCode::GONE, "attemptExpired");
}
