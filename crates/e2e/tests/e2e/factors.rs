//! Second factors, the rules about them, and sessions.

use axum::http::{Method, StatusCode};
use cyphrnex_client::{
    Recovery,
    protocol::{
        AccountSecurity, BackupCodes, LoginResult, PasskeyEnrolment, Policies, RecoverChallenge,
        SecondFactorChallenge, TotpConfirm, TotpEnrolment,
    },
};
use cyphrnex_server::{MIGRATOR, reset_second_factor_of};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{ADMIN, Browser, PASSWORD, Reply, administrator, server, totp};

const EMAIL: &str = "alice@example.com";

fn done(reply: &Reply) {
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.error());
}

async fn challenge(browser: &Browser) -> SecondFactorChallenge {
    let (_, reply) = browser.prove(EMAIL, PASSWORD).await.unwrap();
    let result: LoginResult = reply.json();
    assert!(result.session.is_none() && reply.cookie.is_none());
    // Neither keys nor anything else about the account before the second factor.
    assert!(!String::from_utf8(reply.body).unwrap().contains("rapped"));
    result.second_factor.unwrap()
}

async fn security(browser: &Browser) -> AccountSecurity {
    browser
        .call(Method::GET, "/api/account/security", &())
        .await
        .json()
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn an_authenticator_app_is_needed_once_it_is_set_up(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Browser::new(&app);
    alice.register(EMAIL, PASSWORD).await;
    alice.sign_in(EMAIL, PASSWORD).await.unwrap();
    let mut elsewhere = Browser::new(&app);
    elsewhere.sign_in(EMAIL, PASSWORD).await.unwrap();

    // Nothing changes until a code proves that the app works.
    let start: TotpEnrolment = alice.post("/api/account/totp/start", &()).await.json();
    assert!(
        start
            .uri
            .starts_with("otpauth://totp/Cyphrnex:alice@example.com?")
    );
    let confirm = |code: String| TotpConfirm {
        attempt: start.attempt,
        code,
    };
    alice
        .post("/api/account/totp/finish", &confirm("000000".into()))
        .await
        .fails(StatusCode::FORBIDDEN, "wrongCode");
    assert!(!security(&alice).await.totp);
    let reply = alice
        .post("/api/account/totp/finish", &confirm(totp(&start.secret, 0)))
        .await;
    let codes = reply.json::<BackupCodes>().codes;
    assert_eq!(codes.len(), 10);
    // Sessions from before could belong to someone else.
    elsewhere
        .call(Method::GET, "/api/vault", &())
        .await
        .fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    alice.fetch().await;

    // The code from the enrolment does not work again, the next one does, once.
    let attempt = challenge(&elsewhere).await;
    assert!(attempt.totp && attempt.passkey.is_none());
    let refused = |reply: Reply| reply.fails(StatusCode::FORBIDDEN, "wrongCode");
    refused(elsewhere.answer(&attempt, &totp(&start.secret, 0)).await);
    refused(elsewhere.answer(&attempt, "").await);
    let next = totp(&start.secret, 1);
    let reply = elsewhere.answer(&attempt, &next).await;
    elsewhere.accept(&reply);
    elsewhere.fetch().await;
    let attempt = challenge(&elsewhere).await;
    refused(elsewhere.answer(&attempt, &next).await);

    // Backup codes work once, however they are typed.
    let code = codes[0].to_lowercase().replace('-', " ");
    let reply = elsewhere.answer(&attempt, &code).await;
    elsewhere.accept(&reply);
    assert_eq!(security(&elsewhere).await.backup_codes, 9);
    let used: i64 = sqlx::query_scalar("SELECT count(*) FROM events WHERE kind = 'backupCodeUsed'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(used, 1);
    let attempt = challenge(&elsewhere).await;
    refused(elsewhere.answer(&attempt, &code).await);

    // The secret is not readable in the database.
    let stored: Vec<u8> = sqlx::query_scalar("SELECT totp_secret FROM accounts WHERE email = $1")
        .bind(EMAIL)
        .fetch_one(&pool)
        .await
        .unwrap();
    let secret = totp_rs::Secret::try_from_base32(&start.secret).unwrap();
    assert!(
        !stored
            .windows(8)
            .any(|part| secret.as_bytes().starts_with(part))
    );
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn guessing_a_second_factor_is_limited(pool: PgPool) {
    let app = server(pool).await;
    let mut alice = Browser::new(&app);
    alice.register(EMAIL, PASSWORD).await;
    alice.sign_in(EMAIL, PASSWORD).await.unwrap();
    alice.enrol().await;
    for _ in 0..2 {
        let attempt = challenge(&alice).await;
        for _ in 0..5 {
            alice
                .answer(&attempt, "000000")
                .await
                .fails(StatusCode::FORBIDDEN, "wrongCode");
        }
        alice
            .answer(&attempt, "000000")
            .await
            .fails(StatusCode::GONE, "attemptExpired");
    }
    // Knowing the password does not reset this limit.
    let attempt = challenge(&alice).await;
    let code = alice.backup_codes.pop().unwrap();
    alice
        .answer(&attempt, &code)
        .await
        .fails(StatusCode::TOO_MANY_REQUESTS, "tooManyAttempts");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn rules_can_require_a_second_factor(pool: PgPool) {
    let app = server(pool.clone()).await;
    let admin = administrator(&app).await;
    let mut alice = Browser::new(&app);
    alice.register(EMAIL, PASSWORD).await;
    alice.sign_in(EMAIL, PASSWORD).await.unwrap();

    let policies = |change: serde_json::Value| {
        let mut policies = json!({
            "secondFactorRequired": true, "minPasswordLength": 14, "maxLockMinutes": 15,
            "trashDays": 7, "historyLimit": 3, "eventDays": 365, "companySignInRequired": false,
            "attachmentMib": 5, "attachmentSpaceMib": 100, "profile": "personal", "personalVaults": true,
        });
        for (key, value) in change.as_object().unwrap() {
            policies[key] = value.clone();
        }
        policies
    };
    alice
        .call(Method::PUT, "/api/admin/policies", &policies(json!({})))
        .await
        .fails(StatusCode::NOT_FOUND, "notFound");
    for path in ["/api/admin/backups", "/api/admin/system"] {
        alice
            .call(Method::GET, path, &())
            .await
            .fails(StatusCode::NOT_FOUND, "notFound");
    }
    for invalid in [
        json!({"minPasswordLength": 11}),
        json!({"maxLockMinutes": 0}),
        json!({"trashDays": 0}),
        json!({"attachmentMib": 26}),
        json!({"attachmentSpaceMib": 0}),
        json!({"historyLimit": 101, "eventDays": 365, "companySignInRequired": false}),
    ] {
        admin
            .call(Method::PUT, "/api/admin/policies", &policies(invalid))
            .await
            .fails(StatusCode::BAD_REQUEST, "badRequest");
    }
    let change = policies(json!({}));
    done(
        &admin
            .call(Method::PUT, "/api/admin/policies", &change)
            .await,
    );
    let stored: Policies = admin
        .call(Method::GET, "/api/admin/policies", &())
        .await
        .json();
    assert_eq!(serde_json::to_value(stored).unwrap(), change);

    // At once, also in the running session. Setting one up is all that still works.
    alice
        .call(Method::GET, "/api/vault", &())
        .await
        .fails(StatusCode::FORBIDDEN, "secondFactorRequired");
    let (_, session) = alice.open(EMAIL, PASSWORD).await.unwrap();
    assert!(session.enrolment_required);
    alice.enrol().await;
    alice.fetch().await;
    alice
        .call(Method::DELETE, "/api/account/totp", &())
        .await
        .fails(StatusCode::FORBIDDEN, "secondFactorRequired");
    assert!(security(&alice).await.totp);

    // Without the rule it can be removed, together with the backup codes.
    let relaxed = policies(json!({"secondFactorRequired": false}));
    done(
        &admin
            .call(Method::PUT, "/api/admin/policies", &relaxed)
            .await,
    );
    done(&alice.call(Method::DELETE, "/api/account/totp", &()).await);
    assert_eq!(security(&alice).await.backup_codes, 0);
    alice.sign_in(EMAIL, PASSWORD).await.unwrap();
    // Administrators always need one.
    admin
        .call(Method::DELETE, "/api/account/totp", &())
        .await
        .fails(StatusCode::FORBIDDEN, "secondFactorRequired");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn lost_factors_can_be_reset_but_not_by_a_recovery_code(pool: PgPool) {
    let app = server(pool.clone()).await;
    let admin = administrator(&app).await;
    let mut alice = Browser::new(&app);
    let code = alice.register(EMAIL, PASSWORD).await;
    alice.sign_in(EMAIL, PASSWORD).await.unwrap();
    alice.enrol().await;

    let (state, lookup) = Recovery::start(
        EMAIL,
        cyphrnex_client::ExposeSecret::expose_secret(&code),
        PASSWORD,
    )
    .unwrap();
    let account = alice.post("/api/auth/recover/lookup", &lookup).await.json();
    let start: RecoverChallenge = alice
        .post("/api/auth/recover/start", &state.prove(&account))
        .await
        .json();
    let (finish, _) = state.finish(&start).unwrap();
    done(&alice.post("/api/auth/recover/finish", &finish).await);
    challenge(&alice).await;

    let people = admin.people().await.accounts;
    let alice_entry = people.iter().find(|entry| entry.email == EMAIL).unwrap();
    let admin_entry = people.iter().find(|entry| entry.email == ADMIN).unwrap();
    assert!(alice_entry.second_factor);
    let path = |id: Uuid| format!("/api/admin/accounts/{id}/second-factor");
    alice
        .call(Method::DELETE, &path(admin_entry.id), &())
        .await
        .fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    admin
        .call(Method::DELETE, &path(admin_entry.id), &())
        .await
        .fails(StatusCode::BAD_REQUEST, "badRequest");
    admin
        .call(Method::DELETE, &path(Uuid::new_v4()), &())
        .await
        .fails(StatusCode::NOT_FOUND, "notFound");
    done(&admin.call(Method::DELETE, &path(alice_entry.id), &()).await);
    alice.sign_in(EMAIL, PASSWORD).await.unwrap();

    alice.enrol().await;
    assert!(
        reset_second_factor_of(&pool, " Alice@example.com")
            .await
            .unwrap()
    );
    assert!(
        !reset_second_factor_of(&pool, "nobody@example.com")
            .await
            .unwrap()
    );
    alice
        .call(Method::GET, "/api/vault", &())
        .await
        .fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    alice.sign_in(EMAIL, PASSWORD).await.unwrap();
}

/// Real passkeys are tested in the browser. Here: attempts are personal, work once,
/// and garbage is refused.
#[sqlx::test(migrator = "MIGRATOR")]
async fn passkey_attempts_are_personal(pool: PgPool) {
    let app = server(pool).await;
    let mut alice = Browser::new(&app);
    let mut bob = Browser::new(&app);
    for (browser, email) in [(&mut alice, EMAIL), (&mut bob, "bob@example.com")] {
        browser.register(email, PASSWORD).await;
        browser.sign_in(email, PASSWORD).await.unwrap();
    }
    let start: PasskeyEnrolment = alice.post("/api/account/passkeys/start", &()).await.json();
    let options = &start.options["publicKey"];
    assert_eq!(options["rp"]["id"], "vault.example.com");
    assert_eq!(
        options["authenticatorSelection"]["userVerification"],
        "required"
    );
    let finish = json!({"attempt": start.attempt, "name": "Key", "credential": {}});
    let path = "/api/account/passkeys/finish";
    bob.post(path, &finish)
        .await
        .fails(StatusCode::GONE, "attemptExpired");
    let start: PasskeyEnrolment = alice.post("/api/account/passkeys/start", &()).await.json();
    let finish = json!({"attempt": start.attempt, "name": "Key", "credential": {}});
    alice
        .post(path, &finish)
        .await
        .fails(StatusCode::BAD_REQUEST, "badRequest");
    let other = format!("/api/account/passkeys/{}", Uuid::new_v4());
    alice
        .call(Method::DELETE, &other, &())
        .await
        .fails(StatusCode::NOT_FOUND, "notFound");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn people_see_and_end_their_own_sessions(pool: PgPool) {
    let app = server(pool).await;
    let mut alice = Browser::new(&app);
    alice.register(EMAIL, PASSWORD).await;
    alice.sign_in(EMAIL, PASSWORD).await.unwrap();
    let mut second = Browser::new(&app);
    second.sign_in(EMAIL, PASSWORD).await.unwrap();
    let mut third = Browser::new(&app);
    third.sign_in(EMAIL, PASSWORD).await.unwrap();
    let mut bob = Browser::new(&app);
    bob.register("bob@example.com", PASSWORD).await;
    bob.sign_in("bob@example.com", PASSWORD).await.unwrap();

    let current = |list: &AccountSecurity| {
        let own: Vec<_> = list.sessions.iter().filter(|s| s.current).collect();
        assert_eq!(own.len(), 1);
        own[0].id
    };
    assert_eq!(security(&alice).await.sessions.len(), 3);
    assert_eq!(security(&bob).await.sessions.len(), 1);
    let path = |id| format!("/api/account/sessions/{id}");
    let target = current(&security(&second).await);
    bob.call(Method::DELETE, &path(target), &())
        .await
        .fails(StatusCode::NOT_FOUND, "notFound");
    done(&alice.call(Method::DELETE, &path(target), &()).await);
    let ended = |browser: Browser| async move {
        for (method, path) in [
            (Method::GET, "/api/vault"),
            (Method::GET, "/api/account/security"),
            (Method::POST, "/api/account/totp/start"),
        ] {
            browser
                .call(method, path, &())
                .await
                .fails(StatusCode::UNAUTHORIZED, "unauthenticated");
        }
    };
    ended(second).await;
    third.fetch().await;
    done(
        &alice
            .call(Method::DELETE, "/api/account/sessions", &())
            .await,
    );
    ended(third).await;
    alice.fetch().await;
    bob.fetch().await;
}
