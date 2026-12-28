//! Accounts, sessions, administration, records and recovery.

use std::path::PathBuf;

use axum::http::{Method, StatusCode};
use cyphrnex_client::{
    ClientError, ExposeSecret, LoadReport, Recovery, Registration, SecretString, SignIn,
    protocol::{self, LoginChallenge, LoginResult, RecoverAccount, RecoverChallenge},
};
use cyphrnex_server::{AppState, MIGRATOR, SetupError, grant_administrator, router};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    Browser, CODE, PASSWORD, Reply, administrator, based_on, config, draft, record_path,
    secret_file, server, setup_needed,
};

#[sqlx::test(migrator = "MIGRATOR")]
async fn records_survive_signing_in_again(pool: PgPool) {
    let app = server(pool).await;
    let mut browser = Browser::new(&app);
    browser.register("Alice@Example.com", PASSWORD).await;
    let mut vault = browser
        .sign_in("alice@example.com", PASSWORD)
        .await
        .unwrap();
    let names: Vec<_> = vault.collections().into_iter().map(|c| c.name).collect();
    assert_eq!(names, ["Personal"]);
    let id = browser.save(&mut vault, draft(&json!({}))).await;

    // Authenticator entries are unique, whatever they are called.
    let duplicate = vault.prepare(draft(&json!({"title": "Other"})));
    assert_eq!(duplicate.err(), Some(ClientError::DuplicateOtp));

    // Another device changes the title and keeps the concealed values unseen.
    let mut second = Browser::new(&app);
    let mut other = second.sign_in("alice@example.com", PASSWORD).await.unwrap();
    let change = json!({
        "id": id, "title": "Renamed", "notes": null, "otps": [{"keep": 0}],
        "fields": [
            {"name": "username", "concealed": false, "keep": 0},
            {"name": "password", "concealed": true, "keep": 1},
        ],
    });
    second.save(&mut other, draft(&change)).await;

    assert_eq!(browser.load(&mut vault).await, LoadReport::default());
    let summary = vault.summaries().remove(0);
    assert_eq!((summary.id, summary.title.as_str()), (id, "Renamed"));
    assert_eq!(summary.fields[0].value.as_deref(), Some("alice"));
    assert_eq!(summary.fields[1].value, None);
    assert_eq!(vault.reveal_field(id, 1), Ok("synthetic password"));
    assert_eq!(vault.reveal_notes(id), Ok("synthetic note"));
    // RFC 6238, shortened to six digits.
    assert_eq!(
        vault.otp(id, 0).unwrap().code_at(59).expose_secret(),
        "287082"
    );

    let (collection, revision) = vault.location(id).unwrap();
    let path = record_path(collection, id);
    let delete = |revision| format!("{path}?revision={revision}");
    browser
        .call(Method::DELETE, &delete(revision - 1), &())
        .await
        .fails(StatusCode::CONFLICT, "conflict");
    let reply = browser.call(Method::DELETE, &delete(revision), &()).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(browser.fetch().await.records[0].deleted_at.is_some());
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn database_contains_no_plaintext(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut browser = Browser::new(&app);
    let code = browser.register("alice@example.com", PASSWORD).await;
    let mut vault = browser
        .sign_in("alice@example.com", PASSWORD)
        .await
        .unwrap();
    browser.save(&mut vault, draft(&json!({}))).await;

    let mut dump = Vec::new();
    for table in ["accounts", "sessions", "collections", "records"] {
        let query = format!("SELECT convert_to(string_agg(t::text, '|'), 'UTF8') FROM {table} t");
        let rows: Vec<u8> = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
            .fetch_one(&pool)
            .await
            .unwrap();
        dump.extend(rows);
    }
    let dump = String::from_utf8(dump).unwrap();
    assert!(dump.contains("alice@example.com"), "the dump works");
    let cookie = browser.cookie.into_inner().unwrap();
    let token = cookie.split_once('=').unwrap().1;
    for secret in [
        PASSWORD,
        code.expose_secret(),
        token,
        "synthetic password",
        "synthetic note",
        "https://example.com",
        "Personal",
        "Example",
    ] {
        // Binary columns are printed as hexadecimal.
        let hex: String = secret.bytes().map(|byte| format!("{byte:02x}")).collect();
        assert!(!dump.contains(secret) && !dump.contains(&hex), "{secret}");
    }
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn wrong_passwords_and_unknown_accounts_look_the_same(pool: PgPool) {
    let app = server(pool).await;
    let mut browser = Browser::new(&app);
    browser.register("alice@example.com", PASSWORD).await;
    for (email, password) in [
        ("alice@example.com", "wrong master password"),
        ("bob@example.com", PASSWORD),
    ] {
        let result = browser.sign_in(email, password).await;
        assert_eq!(result.err(), Some(ClientError::WrongPassword));
    }
    // The identifier for an unknown address is stable, like a real one.
    let mut answers = Vec::new();
    for email in ["bob@example.com", "bob@example.com", "alice@example.com"] {
        let lookup = json!({ "email": email });
        let answer: RecoverAccount = browser
            .post("/api/auth/recover/lookup", &lookup)
            .await
            .json();
        assert_eq!(answer.account.get_version_num(), 4);
        answers.push(answer.account);
    }
    assert_eq!(answers[0], answers[1]);
    assert_ne!(answers[0], answers[2]);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn guessing_is_limited_per_account(pool: PgPool) {
    let app = server(pool).await;
    let browser = Browser::new(&app);
    let (_, start) = SignIn::start("alice@example.com", "guess").unwrap();
    for _ in 0..10 {
        let reply = browser.post("/api/auth/login/start", &start).await;
        assert_eq!(reply.status, StatusCode::OK);
    }
    browser
        .post("/api/auth/login/start", &start)
        .await
        .fails(StatusCode::TOO_MANY_REQUESTS, "tooManyAttempts");
    let (_, other) = SignIn::start("bob@example.com", "guess").unwrap();
    let reply = browser.post("/api/auth/login/start", &other).await;
    assert_eq!(reply.status, StatusCode::OK);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn only_the_first_account_can_use_the_setup_code(pool: PgPool) {
    let app = server(pool.clone()).await;
    let browser = Browser::new(&app);
    assert!(setup_needed(&browser).await);
    let refused = |code: &'static str| {
        let browser = browser.clone();
        async move {
            let (_, start) = Registration::start("eve@example.com", code, PASSWORD).unwrap();
            browser
                .post("/api/auth/register/start", &start)
                .await
                .fails(StatusCode::FORBIDDEN, "registrationClosed");
        }
    };
    refused("wrong").await;

    // Two people set the server up at the same time: only the faster one wins.
    let (slow, start) = Registration::start("eve@example.com", CODE, PASSWORD).unwrap();
    let challenge = browser
        .post("/api/auth/register/start", &start)
        .await
        .json();
    let (slow, _) = slow.finish(&challenge, "Personal").unwrap();
    let admin = administrator(&app).await;
    browser
        .post("/api/auth/register/finish", &slow)
        .await
        .fails(StatusCode::FORBIDDEN, "registrationClosed");
    assert!(!setup_needed(&browser).await);
    refused(CODE).await;
    let people = admin.people().await;
    assert_eq!(people.accounts.len(), 1);
    assert!(people.accounts[0].administrator);

    let mut closed = config(secret_file());
    closed.setup_code = None;
    for table in ["accounts", "installation"] {
        sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM {table}")))
            .execute(&pool)
            .await
            .unwrap();
    }
    let app = router(AppState::new(&closed, pool).await.unwrap());
    Browser::new(&app)
        .post("/api/auth/register/start", &start)
        .await
        .fails(StatusCode::FORBIDDEN, "registrationClosed");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn invitations_are_personal_and_work_once(pool: PgPool) {
    let app = server(pool.clone()).await;
    let admin = administrator(&app).await;
    let browser = Browser::new(&app);
    let start = |email: &str, code: &str| {
        let (_, start) = Registration::start(email, code, PASSWORD).unwrap();
        let browser = browser.clone();
        async move { browser.post("/api/auth/register/start", &start).await }
    };

    let replaced = admin.invite("alice@example.com", false).await;
    let code = admin.invite("ALICE@example.com", false).await;
    for (email, code) in [
        ("eve@example.com", &code),
        ("alice@example.com", &replaced),
        ("alice@example.com", &String::new()),
    ] {
        start(email, code)
            .await
            .fails(StatusCode::FORBIDDEN, "registrationClosed");
    }

    // Withdrawn after the registration has started.
    let (state, message) = Registration::start("alice@example.com", &code, PASSWORD).unwrap();
    let challenge = browser
        .post("/api/auth/register/start", &message)
        .await
        .json();
    let (finish, _) = state.finish(&challenge, "Personal").unwrap();
    let id = admin.people().await.invitations[0].id;
    let path = format!("/api/admin/invitations/{id}");
    let reply = admin.call(Method::DELETE, &path, &()).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    browser
        .post("/api/auth/register/finish", &finish)
        .await
        .fails(StatusCode::FORBIDDEN, "registrationClosed");
    // An attempt works only once.
    browser
        .post("/api/auth/register/finish", &finish)
        .await
        .fails(StatusCode::GONE, "attemptExpired");

    let code = admin.invite("alice@example.com", false).await;
    sqlx::query("UPDATE invitations SET created_at = now() - interval '8 days'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(admin.people().await.invitations[0].expired);
    start("alice@example.com", &code)
        .await
        .fails(StatusCode::FORBIDDEN, "registrationClosed");

    let code = admin.invite("alice@example.com", false).await;
    browser
        .register_with("alice@example.com", &code, PASSWORD)
        .await;
    start("alice@example.com", &code)
        .await
        .fails(StatusCode::FORBIDDEN, "registrationClosed");
    let people = admin.people().await;
    assert!(people.invitations.is_empty());
    assert!(!people.accounts[1].administrator);
    let again = protocol::Invite {
        email: "alice@example.com".into(),
        administrator: false,
    };
    admin
        .post("/api/admin/invitations", &again)
        .await
        .fails(StatusCode::CONFLICT, "emailTaken");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn only_administrators_manage_people(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut member = Browser::new(&app);
    member.register("alice@example.com", PASSWORD).await;
    let id = Uuid::new_v4();
    let invite = json!({"email": "eve@example.com", "administrator": true});
    let change = json!({"administrator": true, "disabled": false});
    let requests = [
        (Method::GET, "/api/admin/people".to_owned(), json!(null)),
        (Method::POST, "/api/admin/invitations".to_owned(), invite),
        (
            Method::DELETE,
            format!("/api/admin/invitations/{id}"),
            json!(null),
        ),
        (Method::PUT, format!("/api/admin/accounts/{id}"), change),
        (
            Method::DELETE,
            format!("/api/admin/accounts/{id}"),
            json!(null),
        ),
    ];
    for (method, path, body) in &requests {
        member
            .call(method.clone(), path, body)
            .await
            .fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    member.sign_in("alice@example.com", PASSWORD).await.unwrap();
    for (method, path, body) in &requests {
        member
            .call(method.clone(), path, body)
            .await
            .fails(StatusCode::NOT_FOUND, "notFound");
    }
    assert!(
        administrator(&app)
            .await
            .people()
            .await
            .invitations
            .is_empty()
    );
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn administrators_disable_accounts_but_never_the_last_of_them(pool: PgPool) {
    let app = server(pool.clone()).await;
    let admin = administrator(&app).await;
    let mut alice = Browser::new(&app);
    let code = admin.invite("alice@example.com", true).await;
    alice
        .register_with("alice@example.com", &code, PASSWORD)
        .await;
    alice.open("alice@example.com", PASSWORD).await.unwrap();
    alice
        .call(Method::GET, "/api/admin/people", &())
        .await
        .fails(StatusCode::FORBIDDEN, "secondFactorRequired");
    alice.enrol().await;
    let accounts = admin.people().await.accounts;
    let [admin_id, alice_id] = [accounts[0].id, accounts[1].id];
    let changed = |reply: Reply| assert_eq!(reply.status, StatusCode::NO_CONTENT);

    // Rights end at once, in the running session.
    changed(alice.change(admin_id, true, false).await);
    changed(admin.change(alice_id, false, false).await);
    alice
        .change(alice_id, true, false)
        .await
        .fails(StatusCode::NOT_FOUND, "notFound");
    for (administrator, disabled) in [(false, false), (true, true)] {
        admin
            .change(admin_id, administrator, disabled)
            .await
            .fails(StatusCode::CONFLICT, "lastAdministrator");
    }

    // Disabling ends the session and prevents new ones.
    changed(admin.change(alice_id, false, true).await);
    alice
        .call(Method::GET, "/api/vault", &())
        .await
        .fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    let (state, start) = SignIn::start("alice@example.com", PASSWORD).unwrap();
    let challenge = alice.post("/api/auth/login/start", &start).await.json();
    let (_, finish) = state.finish(&challenge).unwrap();
    alice
        .post("/api/auth/login/finish", &finish)
        .await
        .fails(StatusCode::FORBIDDEN, "accountDisabled");
    changed(admin.change(alice_id, false, false).await);
    alice.sign_in("alice@example.com", PASSWORD).await.unwrap();

    // The way back for someone with access to the server itself.
    assert!(
        grant_administrator(&pool, " Alice@example.com")
            .await
            .unwrap()
    );
    assert!(
        !grant_administrator(&pool, "nobody@example.com")
            .await
            .unwrap()
    );
    assert!(!grant_administrator(&pool, "").await.unwrap());
    alice.people().await;
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn accounts_cannot_reach_each_other(pool: PgPool) {
    let app = server(pool).await;
    let mut alice = Browser::new(&app);
    let mut bob = Browser::new(&app);
    alice.register("alice@example.com", PASSWORD).await;
    bob.register("bob@example.com", PASSWORD).await;
    let mut alice_vault = alice.sign_in("alice@example.com", PASSWORD).await.unwrap();
    let mut bob_vault = bob.sign_in("bob@example.com", PASSWORD).await.unwrap();
    let record = alice.save(&mut alice_vault, draft(&json!({}))).await;
    let (collection, _) = alice_vault.location(record).unwrap();

    let own = bob_vault.prepare(draft(&json!({}))).unwrap();
    // Into her collection, over her record, and her record through his collection.
    for path in [
        record_path(collection, own.record),
        record_path(collection, record),
    ] {
        bob.call(Method::PUT, &path, &own.body)
            .await
            .fails(StatusCode::NOT_FOUND, "notFound");
    }
    bob.call(Method::PUT, &record_path(own.collection, record), &own.body)
        .await
        .fails(StatusCode::CONFLICT, "conflict");
    let mut update = own.body.clone();
    update.revision = 2;
    bob.call(Method::PUT, &record_path(own.collection, record), &update)
        .await
        .fails(StatusCode::CONFLICT, "conflict");
    for (collection, status, error) in [
        (collection, StatusCode::NOT_FOUND, "notFound"),
        (own.collection, StatusCode::CONFLICT, "conflict"),
    ] {
        let path = format!("{}?revision=1", record_path(collection, record));
        bob.call(Method::DELETE, &path, &())
            .await
            .fails(status, error);
    }
    assert!(bob.fetch().await.records.is_empty());
    let hers = alice.fetch().await.records;
    assert_eq!((hers.len(), hers[0].revision), (1, 1));

    // Even if the server mixes them up, the client does not accept foreign data.
    let mixed = protocol::Vault {
        organizations: Vec::new(),
        shared: Vec::new(),
        joining: Vec::new(),
        personal_vault_allowed: true,
        collections: alice.fetch().await.collections,
        records: hers,
    };
    assert_eq!(bob_vault.load(&mixed), LoadReport { rejected: 2 });
    assert!(bob_vault.summaries().is_empty());
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn client_rejects_modified_and_older_data(pool: PgPool) {
    let app = server(pool).await;
    let mut browser = Browser::new(&app);
    browser.register("alice@example.com", PASSWORD).await;
    let mut vault = browser
        .sign_in("alice@example.com", PASSWORD)
        .await
        .unwrap();
    let id = browser.save(&mut vault, draft(&json!({}))).await;
    let old = browser.fetch().await;
    browser.save(&mut vault, draft(&json!({"id": id}))).await;

    assert_eq!(vault.load(&old), LoadReport { rejected: 1 });

    let current = browser.fetch().await;
    let mut modified = current.clone();
    *modified.records[0].data.0.last_mut().unwrap() ^= 1;
    let mut renumbered = current.clone();
    renumbered.records[0].revision += 1;
    let mut other_author = current.clone();
    other_author.records[0].author = Uuid::new_v4();
    for bad in [modified, renumbered, other_author] {
        assert_eq!(vault.load(&bad), LoadReport { rejected: 1 });
        assert!(vault.summaries().is_empty());
    }
    assert_eq!(vault.load(&current), LoadReport::default());
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn conflicting_changes_are_not_lost(pool: PgPool) {
    let app = server(pool).await;
    let mut browser = Browser::new(&app);
    browser.register("alice@example.com", PASSWORD).await;
    let mut vault = browser
        .sign_in("alice@example.com", PASSWORD)
        .await
        .unwrap();
    let id = browser.save(&mut vault, draft(&json!({}))).await;
    let mut stale = browser
        .sign_in("alice@example.com", PASSWORD)
        .await
        .unwrap();

    browser
        .save(&mut vault, draft(&json!({"id": id, "title": "First"})))
        .await;
    let second = draft(&json!({"id": id, "title": "Second"}));
    let late = stale.prepare(based_on(&stale, second)).unwrap();
    browser
        .call(Method::PUT, &record_path(late.collection, id), &late.body)
        .await
        .fails(StatusCode::CONFLICT, "conflict");
    browser.load(&mut stale).await;
    assert_eq!(stale.summaries()[0].title, "First");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn sessions_end_and_cookies_need_the_right_origin(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut browser = Browser::new(&app);
    browser.register("alice@example.com", PASSWORD).await;
    browser
        .sign_in("alice@example.com", PASSWORD)
        .await
        .unwrap();

    for headers in [
        vec![],
        vec![("origin", "https://evil.example")],
        vec![("origin", "null")],
    ] {
        browser
            .send(Method::POST, "/api/auth/logout", &(), &headers)
            .await
            .fails(StatusCode::FORBIDDEN, "foreignOrigin");
    }
    Browser::new(&app)
        .call(Method::GET, "/api/vault", &())
        .await
        .fails(StatusCode::UNAUTHORIZED, "unauthenticated");

    let old = browser.clone();
    let reply = browser.post("/api/auth/logout", &()).await;
    assert!(reply.cookie.unwrap().contains("Max-Age=0"));
    old.call(Method::GET, "/api/vault", &())
        .await
        .fails(StatusCode::UNAUTHORIZED, "unauthenticated");

    for expired in [
        "last_used_at = now() - interval '61 minutes'",
        "created_at = now() - interval '13 hours'",
    ] {
        browser
            .sign_in("alice@example.com", PASSWORD)
            .await
            .unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE sessions SET {expired}"
        )))
        .execute(&pool)
        .await
        .unwrap();
        browser
            .call(Method::GET, "/api/vault", &())
            .await
            .fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    }
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn extensions_use_tokens_instead_of_cookies(pool: PgPool) {
    let app = server(pool).await;
    let browser = Browser::new(&app);
    browser.register("alice@example.com", PASSWORD).await;
    let client = [
        ("x-cyphrnex-client", "extension"),
        ("origin", "chrome-extension://synthetic"),
    ];
    let (state, start) = SignIn::start("alice@example.com", PASSWORD).unwrap();
    let challenge: LoginChallenge = browser
        .send(Method::POST, "/api/auth/login/start", &start, &client)
        .await
        .json();
    let (_, finish) = state.finish(&challenge).unwrap();
    let reply = browser
        .send(Method::POST, "/api/auth/login/finish", &finish, &client)
        .await;
    assert_eq!(reply.cookie, None);
    let bearer = format!(
        "Bearer {}",
        reply.json::<LoginResult>().session.unwrap().token.unwrap()
    );
    let reply = browser
        .send(
            Method::GET,
            "/api/vault",
            &(),
            &[("authorization", &bearer)],
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn recovery_replaces_password_and_code(pool: PgPool) {
    const NEW_PASSWORD: &str = "another master password";
    let app = server(pool).await;
    let mut browser = Browser::new(&app);
    let code = browser.register("alice@example.com", PASSWORD).await;
    let mut vault = browser
        .sign_in("alice@example.com", PASSWORD)
        .await
        .unwrap();
    browser.save(&mut vault, draft(&json!({}))).await;

    // A valid code of someone else does not help.
    let bobs_code = browser.register("bob@example.com", PASSWORD).await;
    let start = async |code: &SecretString| {
        let (state, lookup) =
            Recovery::start("alice@example.com", code.expose_secret(), NEW_PASSWORD).unwrap();
        let account = browser
            .post("/api/auth/recover/lookup", &lookup)
            .await
            .json();
        let prove = state.prove(&account);
        (state, browser.post("/api/auth/recover/start", &prove).await)
    };
    start(&bobs_code)
        .await
        .1
        .fails(StatusCode::FORBIDDEN, "invalidCredentials");

    let (state, reply) = start(&code).await;
    let challenge: RecoverChallenge = reply.json();
    let (finish, new_code) = state.finish(&challenge).unwrap();
    let reply = browser.post("/api/auth/recover/finish", &finish).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);

    // Old sessions, the old password and the old code are gone.
    browser
        .call(Method::GET, "/api/vault", &())
        .await
        .fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    start(&code)
        .await
        .1
        .fails(StatusCode::FORBIDDEN, "invalidCredentials");
    assert_eq!(start(&new_code).await.1.status, StatusCode::OK);
    let mut fresh = Browser::new(&app);
    let old = fresh.sign_in("alice@example.com", PASSWORD).await;
    assert_eq!(old.err(), Some(ClientError::WrongPassword));
    let vault = fresh
        .sign_in("alice@example.com", NEW_PASSWORD)
        .await
        .unwrap();
    assert_eq!(vault.summaries().len(), 1);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn malformed_input_is_rejected_quietly(pool: PgPool) {
    let app = server(pool).await;
    let mut browser = Browser::new(&app);
    browser.register("alice@example.com", PASSWORD).await;
    let mut vault = browser
        .sign_in("alice@example.com", PASSWORD)
        .await
        .unwrap();
    let valid = vault.prepare(draft(&json!({}))).unwrap();
    let path = record_path(valid.collection, valid.record);

    let mut too_large = valid.body.clone();
    too_large.data = vec![1; 300 * 1024 + 1].into();
    let mut revision_zero = valid.body.clone();
    revision_zero.revision = 0;
    let mut huge_revision = valid.body.clone();
    huge_revision.revision = u64::MAX;
    for body in [too_large, revision_zero, huge_revision] {
        browser
            .call(Method::PUT, &path, &body)
            .await
            .fails(StatusCode::BAD_REQUEST, "badRequest");
    }
    let mut other_key = valid.body;
    other_key.key_version = 2;
    browser
        .call(Method::PUT, &path, &other_key)
        .await
        .fails(StatusCode::CONFLICT, "conflict");

    let reply = browser
        .post(
            "/api/auth/login/start",
            &json!({"email": "a@b", "request": "SECRET!"}),
        )
        .await;
    assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!String::from_utf8(reply.body).unwrap().contains("SECRET"));
    browser
        .post(
            "/api/auth/login/start",
            &json!({"email": "a@b", "request": "AAAA"}),
        )
        .await
        .fails(StatusCode::BAD_REQUEST, "badRequest");
    browser
        .call(Method::GET, "/api/token-in-path", &())
        .await
        .fails(StatusCode::NOT_FOUND, "notFound");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_lost_server_secret_stops_the_server(pool: PgPool) {
    let path = secret_file();
    let app = router(
        AppState::new(&config(path.clone()), pool.clone())
            .await
            .unwrap(),
    );
    Browser::new(&app)
        .register("alice@example.com", PASSWORD)
        .await;

    // Restarting, or restoring the file from a backup, keeps passwords working.
    let backup = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    let missing = AppState::new(&config(path.clone()), pool.clone()).await;
    assert!(matches!(missing.err(), Some(SetupError::SecretMissing)));
    assert!(!path.exists(), "no new secret may be created");
    std::fs::write(&path, backup).unwrap();
    let app = router(
        AppState::new(&config(path.clone()), pool.clone())
            .await
            .unwrap(),
    );
    let mut browser = Browser::new(&app);
    browser
        .sign_in("alice@example.com", PASSWORD)
        .await
        .unwrap();

    std::fs::write(&path, "damaged").unwrap();
    let damaged = AppState::new(&config(path.clone()), pool.clone()).await;
    assert!(matches!(damaged.err(), Some(SetupError::SecretMalformed)));
    // A valid secret of another installation.
    sqlx::query("UPDATE installation SET secret_fingerprint = sha256('other')")
        .execute(&pool)
        .await
        .unwrap();
    std::fs::write(&path, std::fs::read(new_secret(&pool).await).unwrap()).unwrap();
    let mismatch = AppState::new(&config(path), pool).await;
    assert!(matches!(mismatch.err(), Some(SetupError::SecretMismatch)));
}

/// Creates a secret as a new installation would, without changing the fingerprint.
async fn new_secret(pool: &PgPool) -> PathBuf {
    let path = secret_file();
    let before: Vec<u8> = sqlx::query_scalar("SELECT secret_fingerprint FROM installation")
        .fetch_one(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM installation")
        .execute(pool)
        .await
        .unwrap();
    AppState::new(&config(path.clone()), pool.clone())
        .await
        .unwrap();
    sqlx::query("UPDATE installation SET secret_fingerprint = $1")
        .bind(before)
        .execute(pool)
        .await
        .unwrap();
    path
}

/// A form stays open while the vault loads a newer state. What it keeps "at position 0" is
/// something else by then.
#[sqlx::test(migrator = "MIGRATOR")]
async fn a_draft_of_an_older_state_changes_nothing(pool: PgPool) {
    let app = server(pool).await;
    let mut browser = Browser::new(&app);
    browser.register("alice@example.com", PASSWORD).await;
    let mut vault = browser
        .sign_in("alice@example.com", PASSWORD)
        .await
        .unwrap();
    let id = browser.save(&mut vault, draft(&json!({}))).await;
    let mut other = browser
        .sign_in("alice@example.com", PASSWORD)
        .await
        .unwrap();
    let kept = json!({
        "id": id, "revision": vault.summaries()[0].revision, "notes": null,
        "fields": [{"name": "username", "concealed": false, "keep": 0}], "otps": [],
    });
    let swapped = json!({"id": id, "otps": [], "fields": [
        {"name": "password", "concealed": true, "value": "synthetic, newer"},
        {"name": "username", "concealed": false, "value": "alice"},
    ]});
    browser.save(&mut other, draft(&swapped)).await;
    browser.load(&mut vault).await;
    let late = vault.prepare(draft(&kept));
    assert_eq!(late.err(), Some(ClientError::Outdated));
    let unknown = vault.prepare(draft(&json!({"id": id, "otps": []})));
    assert_eq!(unknown.err(), Some(ClientError::Outdated));
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_page_loaded_again_needs_only_the_master_password(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Browser::new(&app);
    alice.register("alice@example.com", PASSWORD).await;
    let owner = async |browser: &Browser| {
        let reply = browser.call(Method::GET, "/api/auth/session", &()).await;
        assert_eq!(reply.status, StatusCode::OK);
        reply.json::<Option<protocol::SessionOwner>>()
    };
    assert_eq!(owner(&alice).await, None);
    let vault = alice.sign_in("alice@example.com", PASSWORD).await.unwrap();
    let expected = protocol::SessionOwner {
        account: vault.account(),
        email: "alice@example.com".into(),
        passkey: false,
    };
    assert_eq!(owner(&alice).await, Some(expected));

    // The page is loaded again. The cookie alone gives no keys, not even encrypted ones.
    let forget = Method::DELETE;
    let reply = alice.call(forget, "/api/account/confirm", &()).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let reopen = async || alice.call(Method::GET, "/api/account/session", &()).await;
    reopen()
        .await
        .fails(StatusCode::FORBIDDEN, "confirmationRequired");

    let (state, start) = SignIn::start("alice@example.com", PASSWORD).unwrap();
    let challenge = alice.post("/api/account/confirm/start", &start).await;
    let (unlock, finish) = state.finish(&challenge.json::<LoginChallenge>()).unwrap();
    let before = alice.cookie.borrow().clone();
    let reply = alice.post("/api/account/confirm/finish", &finish).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    // A copy of the old cookie does not get the new rights.
    assert_ne!(*alice.cookie.borrow(), before);
    let session: protocol::Session = reopen().await.json();
    assert_eq!(session.token, None);
    let mut opened = unlock.open(&session).unwrap();
    assert_eq!(alice.load(&mut opened).await, LoadReport::default());

    // Somebody without a session finds nobody, also after the session has ended.
    assert_eq!(owner(&Browser::new(&app)).await, None);
    sqlx::query("UPDATE sessions SET last_used_at = now() - interval '61 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(owner(&alice).await, None);
    reopen()
        .await
        .fails(StatusCode::UNAUTHORIZED, "unauthenticated");
}
