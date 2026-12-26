//! Connecting another client with a code from the web vault.

use axum::http::{Method, StatusCode};
use cyphrnex_client::{
    SignIn,
    protocol::{ConnectionCode, LoginChallenge, LoginResult, Session},
};
use cyphrnex_server::MIGRATOR;
use serde_json::json;
use sqlx::PgPool;

use crate::{Browser, PASSWORD, Reply, company::Setting, server};

const EMAIL: &str = "bob@example.com";
const CLIENT: [(&str, &str); 1] = [("x-cyphrnex-client", "extension")];

async fn new_code(web: &Browser) -> String {
    let reply = web.post("/api/account/connection-code", &()).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.error());
    reply.json::<ConnectionCode>().code
}

/// Signs in like the extension, which has no cookies.
async fn connect(extension: &Browser, email: &str, code: Option<&str>) -> Reply {
    let (state, start) = SignIn::start(email, PASSWORD).unwrap();
    let path = "/api/auth/login/start";
    let reply = extension.send(Method::POST, path, &start, &CLIENT).await;
    let challenge: LoginChallenge = reply.json();
    let (_, mut finish) = state.finish(&challenge).unwrap();
    finish.connection_code = code.map(str::to_owned);
    let path = "/api/auth/login/finish";
    extension.send(Method::POST, path, &finish, &CLIENT).await
}

fn session(reply: &Reply) -> Session {
    assert_eq!(reply.cookie, None);
    reply.json::<LoginResult>().session.unwrap()
}

async fn by_token(extension: &Browser, method: Method, path: &str, token: &str) -> Reply {
    let bearer = format!("Bearer {token}");
    let headers = [CLIENT[0], ("authorization", bearer.as_str())];
    extension.send(method, path, &(), &headers).await
}

async fn reads_vault(extension: &Browser, token: &str) -> StatusCode {
    by_token(extension, Method::GET, "/api/vault", token)
        .await
        .status
}

async fn count(pool: &PgPool, kind: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = $1")
        .bind(kind)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_code_replaces_company_account_and_second_factor_once(pool: PgPool) {
    let setting = Setting::new(pool.clone()).await;
    let mut web = Browser::new(&setting.app);
    web.register(EMAIL, PASSWORD).await;
    web.sign_in(EMAIL, PASSWORD).await.unwrap();
    web.enrol().await;
    setting.require().await;
    let extension = Browser::new(&setting.app);
    connect(&extension, EMAIL, None)
        .await
        .fails(StatusCode::FORBIDDEN, "companySignInRequired");

    let first = new_code(&web).await;
    let code = new_code(&web).await;
    // Only the latest one counts, and it is accepted however it is typed.
    connect(&extension, EMAIL, Some(&first))
        .await
        .fails(StatusCode::FORBIDDEN, "wrongCode");
    let typed = code.to_lowercase().replace('-', " ");
    let opened = session(&connect(&extension, EMAIL, Some(&typed)).await);
    let token = opened.token.unwrap();
    assert_eq!(reads_vault(&extension, &token).await, StatusCode::OK);
    connect(&extension, EMAIL, Some(&code))
        .await
        .fails(StatusCode::FORBIDDEN, "wrongCode");
    assert_eq!(count(&pool, "wrongSecondFactor").await, 2);
    assert_eq!(count(&pool, "connectionCodeUsed").await, 1);
    // Nobody else can use it.
    let code = new_code(&web).await;
    let other = Browser::new(&setting.app);
    other.register("mallory@example.com", PASSWORD).await;
    connect(&other, "mallory@example.com", Some(&code))
        .await
        .fails(StatusCode::FORBIDDEN, "wrongCode");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_connected_client_does_not_outlast_the_session(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut web = Browser::new(&app);
    web.register(EMAIL, PASSWORD).await;
    web.sign_in(EMAIL, PASSWORD).await.unwrap();
    let extension = Browser::new(&app);
    let age = |minutes: i32| {
        let pool = pool.clone();
        async move {
            sqlx::query("UPDATE sessions SET created_at = created_at - make_interval(mins => $1)")
                .bind(minutes)
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    age(11 * 60).await;
    let code = new_code(&web).await;
    let token = session(&connect(&extension, EMAIL, Some(&code)).await)
        .token
        .unwrap();
    assert_eq!(reads_vault(&extension, &token).await, StatusCode::OK);
    // Another code from the connected client gives no more time either.
    let next = by_token(
        &extension,
        Method::POST,
        "/api/account/connection-code",
        &token,
    )
    .await;
    let code = next.json::<ConnectionCode>().code;
    let chained = session(&connect(&extension, EMAIL, Some(&code)).await)
        .token
        .unwrap();
    assert_eq!(reads_vault(&extension, &chained).await, StatusCode::OK);
    age(61).await;
    assert_eq!(
        reads_vault(&extension, &chained).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        reads_vault(&extension, &token).await,
        StatusCode::UNAUTHORIZED
    );

    // Codes expire, and end with the session that created them.
    let mut web = Browser::new(&app);
    web.sign_in(EMAIL, PASSWORD).await.unwrap();
    let code = new_code(&web).await;
    sqlx::query("UPDATE connection_codes SET created_at = now() - interval '6 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    connect(&extension, EMAIL, Some(&code))
        .await
        .fails(StatusCode::FORBIDDEN, "wrongCode");
    let code = new_code(&web).await;
    web.post("/api/auth/logout", &()).await;
    connect(&extension, EMAIL, Some(&code))
        .await
        .fails(StatusCode::FORBIDDEN, "wrongCode");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_code_needs_the_master_password_on_both_sides(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut web = Browser::new(&app);
    web.register(EMAIL, PASSWORD).await;
    web.post("/api/account/connection-code", &())
        .await
        .fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    web.sign_in(EMAIL, PASSWORD).await.unwrap();
    sqlx::query("UPDATE sessions SET confirmed_at = now() - interval '11 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    web.post("/api/account/connection-code", &())
        .await
        .fails(StatusCode::FORBIDDEN, "confirmationRequired");
    assert_eq!(
        web.confirm(EMAIL, PASSWORD).await.status,
        StatusCode::NO_CONTENT
    );
    let code = new_code(&web).await;

    let (state, start) = SignIn::start(EMAIL, "another synthetic password").unwrap();
    let challenge: LoginChallenge = web.post("/api/auth/login/start", &start).await.json();
    assert!(state.finish(&challenge).is_err());
    let body = json!({
        "attempt": challenge.attempt, "finalization": challenge.response, "connectionCode": code,
    });
    web.post("/api/auth/login/finish", &body)
        .await
        .fails(StatusCode::FORBIDDEN, "invalidCredentials");

    // Guessing is limited even for somebody who knows the master password.
    let extension = Browser::new(&app);
    for _ in 0..10 {
        connect(&extension, EMAIL, Some("AAAA-AAAA-AAAA-AAAA"))
            .await
            .fails(StatusCode::FORBIDDEN, "wrongCode");
    }
    connect(&extension, EMAIL, Some(&code))
        .await
        .fails(StatusCode::TOO_MANY_REQUESTS, "tooManyAttempts");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn ending_other_sessions_or_changing_the_account_withdraws_a_code(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut web = Browser::new(&app);
    web.register(EMAIL, PASSWORD).await;
    web.sign_in(EMAIL, PASSWORD).await.unwrap();
    let extension = Browser::new(&app);

    let code = new_code(&web).await;
    let path = "/api/account/sessions";
    let reply = web.call(Method::DELETE, path, &()).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    connect(&extension, EMAIL, Some(&code))
        .await
        .fails(StatusCode::FORBIDDEN, "wrongCode");

    // A second factor is a change of the credentials, like a new password.
    let code = new_code(&web).await;
    web.enrol().await;
    connect(&extension, EMAIL, Some(&code))
        .await
        .fails(StatusCode::FORBIDDEN, "wrongCode");

    // A disabled account gets no session, and keeps nothing for later.
    let code = new_code(&web).await;
    sqlx::query("UPDATE accounts SET disabled = true")
        .execute(&pool)
        .await
        .unwrap();
    connect(&extension, EMAIL, Some(&code))
        .await
        .fails(StatusCode::FORBIDDEN, "accountDisabled");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn two_clients_cannot_use_one_code(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut web = Browser::new(&app);
    web.register(EMAIL, PASSWORD).await;
    web.sign_in(EMAIL, PASSWORD).await.unwrap();
    let (first, second) = (Browser::new(&app), Browser::new(&app));
    let code = new_code(&web).await;
    let (one, two) = tokio::join!(
        connect(&first, EMAIL, Some(&code)),
        connect(&second, EMAIL, Some(&code)),
    );
    let mut opened = [one.status, two.status];
    opened.sort();
    assert_eq!(opened, [StatusCode::OK, StatusCode::FORBIDDEN]);
    assert_eq!(count(&pool, "connectionCodeUsed").await, 1);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_locked_client_cannot_change_the_account(pool: PgPool) {
    let app = server(pool).await;
    let mut web = Browser::new(&app);
    web.register(EMAIL, PASSWORD).await;
    web.sign_in(EMAIL, PASSWORD).await.unwrap();
    let extension = Browser::new(&app);
    let code = new_code(&web).await;
    let opened = session(&connect(&extension, EMAIL, Some(&code)).await);
    let token = opened.token.unwrap();
    let confirmation = "/api/account/confirm";
    let reply = by_token(&extension, Method::DELETE, confirmation, &token).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    by_token(
        &extension,
        Method::POST,
        "/api/account/connection-code",
        &token,
    )
    .await
    .fails(StatusCode::FORBIDDEN, "confirmationRequired");
    // Only this session: the web vault is still open.
    new_code(&web).await;
}
