//! Changing the master password and the recovery code.

use axum::http::{Method, StatusCode};
use cyphrnex_client::{
    ClientError, ExposeSecret, PasswordChange, Recovery, Vault,
    protocol::{RecoverAccount, RegistrationChallenge},
    renew_recovery_code,
};
use cyphrnex_server::MIGRATOR;
use serde_json::json;
use sqlx::PgPool;

use crate::{Browser, PASSWORD, Reply, draft, server};

const EMAIL: &str = "alice@example.com";
const NEW_PASSWORD: &str = "another master password";

async fn start(browser: &Browser, vault: &Vault) -> (PasswordChange, RegistrationChallenge) {
    let (state, message) = PasswordChange::start(vault, NEW_PASSWORD).unwrap();
    let reply = browser.post("/api/account/password/start", &message).await;
    (state, reply.json())
}

async fn recovery_accepted(browser: &Browser, code: &str) -> Reply {
    let (state, lookup) = Recovery::start(EMAIL, code, NEW_PASSWORD).unwrap();
    let account: RecoverAccount = browser
        .post("/api/auth/recover/lookup", &lookup)
        .await
        .json();
    browser
        .post("/api/auth/recover/start", &state.prove(&account))
        .await
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn changing_the_password_keeps_records_and_ends_other_sessions(pool: PgPool) {
    let app = server(pool).await;
    let mut browser = Browser::new(&app);
    let code = browser.register(EMAIL, PASSWORD).await;
    let mut vault = browser.sign_in(EMAIL, PASSWORD).await.unwrap();
    let record = browser.save(&mut vault, draft(&json!({}))).await;
    let mut elsewhere = Browser::new(&app);
    elsewhere.sign_in(EMAIL, PASSWORD).await.unwrap();

    // Interrupted before the last step: the old password keeps working.
    start(&browser, &vault).await;
    browser.sign_in(EMAIL, PASSWORD).await.unwrap();

    let (state, challenge) = start(&browser, &vault).await;
    let finish = state.finish(&vault, &challenge).unwrap();
    let reply = browser.post("/api/account/password/finish", &finish).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.error());
    // The answer got lost and the client tries again: nothing breaks.
    browser
        .post("/api/account/password/finish", &finish)
        .await
        .fails(StatusCode::GONE, "attemptExpired");

    elsewhere
        .call(Method::GET, "/api/vault", &())
        .await
        .fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    browser.fetch().await;
    let old = elsewhere.sign_in(EMAIL, PASSWORD).await;
    assert_eq!(old.err(), Some(ClientError::WrongPassword));
    let vault = elsewhere.sign_in(EMAIL, NEW_PASSWORD).await.unwrap();
    assert_eq!(vault.reveal_field(record, 1), Ok("synthetic password"));
    // The recovery code protects the same key and stays valid.
    let reply = recovery_accepted(&browser, code.expose_secret()).await;
    assert_eq!(reply.status, StatusCode::OK);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn changes_need_a_recent_proof_of_the_password(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Browser::new(&app);
    alice.register(EMAIL, PASSWORD).await;
    let vault = alice.sign_in(EMAIL, PASSWORD).await.unwrap();
    let mut bob = Browser::new(&app);
    bob.register("bob@example.com", PASSWORD).await;
    bob.sign_in("bob@example.com", PASSWORD).await.unwrap();
    let forget = || async {
        sqlx::query("UPDATE sessions SET confirmed_at = now() - interval '11 minutes'")
            .execute(&pool)
            .await
            .unwrap();
    };

    let (state, challenge) = start(&alice, &vault).await;
    let finish = state.finish(&vault, &challenge).unwrap();
    // Someone else's attempt.
    bob.post("/api/account/password/finish", &finish)
        .await
        .fails(StatusCode::GONE, "attemptExpired");

    // An unattended session is not enough for anything that opens the account.
    let (state, challenge) = start(&alice, &vault).await;
    let finish = state.finish(&vault, &challenge).unwrap();
    let (recovery, _) = renew_recovery_code(&vault).unwrap();
    forget().await;
    let path = "/api/account/passkeys/00000000-0000-0000-0000-000000000000";
    let request = json!({"request": ""});
    for reply in [
        alice.post("/api/account/password/start", &request).await,
        alice.post("/api/account/password/finish", &finish).await,
        alice
            .call(Method::PUT, "/api/account/recovery", &recovery)
            .await,
        alice.post("/api/account/totp/start", &()).await,
        alice.post("/api/account/totp/finish", &()).await,
        alice.call(Method::DELETE, "/api/account/totp", &()).await,
        alice.post("/api/account/passkeys/start", &()).await,
        alice.post("/api/account/passkeys/finish", &()).await,
        alice.call(Method::DELETE, path, &()).await,
        alice.post("/api/account/backup-codes", &()).await,
    ] {
        reply.fails(StatusCode::FORBIDDEN, "confirmationRequired");
    }

    // The address in the message does not matter, only the own password.
    let reply = alice.confirm("bob@example.com", PASSWORD).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    start(&alice, &vault).await;
    forget().await;
    let (state, message) = cyphrnex_client::SignIn::start(EMAIL, "not the right password").unwrap();
    let challenge = alice
        .post("/api/account/confirm/start", &message)
        .await
        .json();
    assert_eq!(
        state.finish(&challenge).err(),
        Some(ClientError::WrongPassword)
    );

    // A proof for one account does not confirm the session of another.
    let (state, message) = cyphrnex_client::SignIn::start("bob@example.com", PASSWORD).unwrap();
    let challenge = bob.post("/api/auth/login/start", &message).await.json();
    let (_, proof) = state.finish(&challenge).unwrap();
    alice
        .post("/api/account/confirm/finish", &proof)
        .await
        .fails(StatusCode::FORBIDDEN, "invalidCredentials");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_new_recovery_code_replaces_the_old_one(pool: PgPool) {
    let app = server(pool).await;
    let mut browser = Browser::new(&app);
    let old = browser.register(EMAIL, PASSWORD).await;
    let vault = browser.sign_in(EMAIL, PASSWORD).await.unwrap();
    let (credential, new) = renew_recovery_code(&vault).unwrap();
    let reply = browser
        .call(Method::PUT, "/api/account/recovery", &credential)
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.error());
    recovery_accepted(&browser, old.expose_secret())
        .await
        .fails(StatusCode::FORBIDDEN, "invalidCredentials");
    let reply = recovery_accepted(&browser, new.expose_secret()).await;
    assert_eq!(reply.status, StatusCode::OK);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_challenge_for_another_account_is_refused(pool: PgPool) {
    let app = server(pool).await;
    let mut browser = Browser::new(&app);
    browser.register(EMAIL, PASSWORD).await;
    let vault = browser.sign_in(EMAIL, PASSWORD).await.unwrap();
    let (state, mut challenge) = start(&browser, &vault).await;
    challenge.account = uuid::Uuid::new_v4();
    let result = state.finish(&vault, &challenge);
    assert_eq!(result.err(), Some(ClientError::UntrustedServer));
}
