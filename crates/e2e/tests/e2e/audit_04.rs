//! Findings of the review of 0.4, see `docs/architecture/audit-0.4.md`. The reviewer wrote
//! these tests so that they passed while the defects existed. They demand the opposite now.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Json, Router,
    http::{Method, StatusCode},
    routing::{get, post},
};
use cyphrnex_client::{Registration, protocol::ProvenIdentity};
use cyphrnex_server::{AppState, MIGRATOR, mail::send_notices, router};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};
use url::Url;
use uuid::Uuid;

use crate::{
    ADMIN, Browser, PASSWORD, administrator,
    company::{Company, Setting, returns},
    config,
    directory::{self, DIRECTORY_PASSWORD},
    secret_file,
};

async fn count_events(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(pool)
        .await
        .unwrap()
}

// ---- OpenID Connect ----------------------------------------------------------------

/// An identity proven at the old issuer proves nothing after the change.
#[sqlx::test(migrator = "MIGRATOR")]
async fn an_identity_of_the_old_issuer_does_not_count_for_the_new_one(pool: PgPool) {
    let setting = Setting::new(pool.clone()).await;
    let bob = Browser::new(&setting.app);
    bob.register("bob@example.com", PASSWORD).await;
    setting.require().await;
    // Proven at the old provider, which is then replaced, for example because it was hijacked.
    assert!(setting.visit(&bob, &json!({})).await);
    let new = Company::open().await;
    let reply = setting.configure(&json!({"issuer": new.issuer})).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let (_, reply) = bob.prove("bob@example.com", PASSWORD).await.unwrap();
    reply.fails(StatusCode::FORBIDDEN, "companySignInRequired");
    let links: i64 = sqlx::query_scalar("SELECT count(*) FROM identities")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(links, 0);
    // The same subject is somebody else at the new provider.
    let other = Browser::new(&setting.app);
    let address = setting.start(&other).await;
    let back = new.approve(&address, &json!({"email": "carol@example.com"}), 1);
    assert!(returns(&other, &back).await);
    let found: ProvenIdentity = other
        .call(Method::GET, "/api/auth/company", &())
        .await
        .json();
    assert_eq!(found.email, "carol@example.com");
}

/// Withdrawing the permission to create accounts also stops registrations under way.
#[sqlx::test(migrator = "MIGRATOR")]
async fn a_started_registration_ends_with_the_permission(pool: PgPool) {
    let setting = Setting::new(pool.clone()).await;
    setting.configure(&json!({"registers": true})).await;
    let browser = Browser::new(&setting.app);
    assert!(setting.visit(&browser, &json!({})).await);
    let (state, start) = Registration::start("bob@example.com", "", PASSWORD).unwrap();
    let challenge = browser
        .post("/api/auth/register/start", &start)
        .await
        .json();
    let changes = json!({"registers": false, "domains": ["example.org"]});
    let reply = setting.configure(&changes).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let (finish, _) = state.finish(&challenge, "Personal").unwrap();
    let reply = browser.post("/api/auth/register/finish", &finish).await;
    reply.fails(StatusCode::FORBIDDEN, "registrationClosed");
}

/// An invitation counts more than the proof of the company, because of its role.
#[sqlx::test(migrator = "MIGRATOR")]
async fn an_invitation_comes_before_the_company_account(pool: PgPool) {
    let setting = Setting::new(pool.clone()).await;
    setting.configure(&json!({"registers": true})).await;
    let code = setting.admin.invite("bob@example.com", true).await;
    let browser = Browser::new(&setting.app);
    assert!(setting.visit(&browser, &json!({})).await);
    browser
        .register_with("bob@example.com", &code, PASSWORD)
        .await;
    let people = setting.admin.people().await;
    let bob = people.accounts.iter().find(|a| a.email != ADMIN).unwrap();
    assert!(bob.administrator);
    assert_eq!(people.invitations.len(), 0);
}

/// A dishonest provider that is configured next to an honest one does not obtain codes of
/// the honest one. PKCE, state and nonce would not prevent that.
#[sqlx::test(migrator = "MIGRATOR")]
async fn no_provider_can_obtain_identities_of_another(pool: PgPool) {
    let setting = Setting::new(pool).await;
    // The dishonest provider. Only responsible for another domain.
    let codes: Arc<Mutex<Vec<String>>> = Arc::default();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let document = json!({
        "issuer": issuer, "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"), "jwks_uri": format!("{issuer}/keys"),
        "response_types_supported": ["code"], "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
    });
    let seen = Arc::clone(&codes);
    let dishonest = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || async move { Json(document) }),
        )
        .route("/keys", get(|| async { Json(json!({"keys": []})) }))
        .route(
            "/token",
            post(move |form: String| async move {
                let form: HashMap<_, _> = url::form_urlencoded::parse(form.as_bytes())
                    .into_owned()
                    .collect();
                seen.lock().unwrap().push(form["code"].clone());
                StatusCode::BAD_REQUEST
            }),
        );
    tokio::spawn(async move { axum::serve(listener, dishonest).await });
    let second = Uuid::new_v4();
    let body = json!({
        "name": "Partner", "issuer": issuer, "clientId": "partner",
        "clientSecret": "synthetic partner secret", "domains": ["partner.example"],
        "trustsEmail": false, "registers": false, "enabled": true,
    });
    let path = format!("/api/admin/identity-providers/{second}");
    let reply = setting.admin.call(Method::PUT, &path, &body).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.error());

    // The attacker starts at the honest provider and keeps nonce and challenge.
    let query = |address: &str| -> HashMap<String, String> {
        let address = Url::parse(address).unwrap();
        address.query_pairs().into_owned().collect()
    };
    let attacker = Browser::new(&setting.app);
    let own = setting.start(&attacker).await;
    // The victim chooses the partner, which sends them on to the honest provider.
    let victim = Browser::new(&setting.app);
    let path = format!("/api/auth/company/{second}/start");
    let started: Value = victim.post(&path, &()).await.json();
    let theirs = query(started["url"].as_str().unwrap());
    let mut forged = Url::parse(&own).unwrap();
    let mut pairs: Vec<_> = forged.query_pairs().into_owned().collect();
    for (name, value) in &mut pairs {
        if name == "state" {
            value.clone_from(&theirs["state"]);
        }
    }
    forged.query_pairs_mut().clear().extend_pairs(&pairs);
    let back = setting.company.approve(forged.as_str(), &json!({}), 1);
    assert!(!returns(&victim, &back).await);
    // The answer of the honest provider arrives at its own address, not at the other one.
    assert!(codes.lock().unwrap().is_empty());
}

/// The address of the signing keys is checked before anything is sent there.
#[sqlx::test(migrator = "MIGRATOR")]
async fn signing_keys_are_never_fetched_without_encryption(pool: PgPool) {
    let setting = Setting::new(pool).await;
    // Not one of the local names that may do without encryption.
    let internal = TcpListener::bind("127.0.0.2:0").await.unwrap();
    let keys = format!("http://{}/keys", internal.local_addr().unwrap());
    let was_asked = Arc::new(AtomicBool::new(false));
    let asked = Arc::clone(&was_asked);
    let service = Router::new().route(
        "/keys",
        get(move || async move {
            asked.store(true, Ordering::Relaxed);
            Json(json!({"keys": []}))
        }),
    );
    tokio::spawn(async move { axum::serve(internal, service).await });
    setting
        .configure(&json!({"issuer": keys}))
        .await
        .fails(StatusCode::BAD_REQUEST, "badRequest");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let document = json!({
        "issuer": issuer, "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"), "jwks_uri": keys,
        "response_types_supported": ["code"], "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["EdDSA"],
    });
    let provider = Router::new().route(
        "/.well-known/openid-configuration",
        get(move || async move { Json(document) }),
    );
    tokio::spawn(async move { axum::serve(listener, provider).await });
    let reply = setting.configure(&json!({"issuer": issuer})).await;
    reply.fails(StatusCode::BAD_GATEWAY, "providerUnavailable");
    assert!(!was_asked.load(Ordering::Relaxed));
}

/// People behind the same address do not use up each other's attempts.
#[sqlx::test(migrator = "MIGRATOR")]
async fn an_office_can_share_an_address(pool: PgPool) {
    let setting = Setting::new(pool).await;
    for _ in 0..301 {
        let colleague = Browser::new(&setting.app);
        assert!(setting.visit(&colleague, &json!({})).await);
    }
    // Visits without a result are limited nevertheless.
    let path = format!("/api/auth/company/{}/start", setting.provider);
    let stranger = Browser::new(&setting.app);
    for _ in 0..300 {
        assert_eq!(stranger.post(&path, &()).await.status, StatusCode::OK);
    }
    stranger
        .post(&path, &())
        .await
        .fails(StatusCode::TOO_MANY_REQUESTS, "tooManyAttempts");
}

/// Nobody waits while an administrator saves a provider that does not answer.
#[sqlx::test(migrator = "MIGRATOR")]
async fn saving_a_slow_provider_does_not_block_sign_ins(pool: PgPool) {
    let setting = Setting::new(pool).await;
    let mut bob = Browser::new(&setting.app);
    bob.register("bob@example.com", PASSWORD).await;
    assert!(setting.visit(&bob, &json!({})).await);
    // Accepts connections, but never answers.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", silent.local_addr().unwrap());
    let changes = json!({"issuer": issuer});
    let sign_in = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let begin = Instant::now();
        bob.sign_in("bob@example.com", PASSWORD).await.unwrap();
        begin.elapsed()
    };
    let (reply, waited) = tokio::join!(setting.configure(&changes), sign_in);
    assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
    // The request to the provider gives up after ten seconds.
    assert!(waited < Duration::from_secs(7), "{waited:?}");
}

/// Someone who knows the master password is stopped by the rule, and the log says so once.
#[sqlx::test(migrator = "MIGRATOR")]
async fn a_stolen_password_leaves_a_trace_without_the_company(pool: PgPool) {
    let setting = Setting::new(pool.clone()).await;
    let bob = Browser::new(&setting.app);
    bob.register("bob@example.com", PASSWORD).await;
    setting.require().await;
    let before = count_events(&pool).await;
    let thief = Browser::new(&setting.app);
    for _ in 0..12 {
        let (_, reply) = thief.prove("bob@example.com", PASSWORD).await.unwrap();
        // Confirms that the password is right.
        reply.fails(StatusCode::FORBIDDEN, "companySignInRequired");
    }
    assert_eq!(count_events(&pool).await, before + 1);
}

// ---- Directory ---------------------------------------------------------------------

/// The limit counts who is meant, not only what somebody types.
#[sqlx::test(migrator = "MIGRATOR")]
async fn all_spellings_of_a_name_share_the_attempts(pool: PgPool) {
    let setting = directory::Setting::new(pool).await;
    let stranger = Browser::new(&setting.app);
    // The names that Cyphrnex looks for, and wide letters that the directory treats alike.
    let names = [
        "bob",
        "bob@example.com",
        "bob.sam",
        "bob@corp.example.com",
        "\u{ff42}ob",
    ];
    // The spellings really mean Bob.
    let reply = setting.ask(&stranger, names[4], DIRECTORY_PASSWORD).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    for name in names {
        let reply = setting.ask(&stranger, name, "guess").await;
        reply.fails(StatusCode::FORBIDDEN, "invalidCredentials");
    }
    for name in ["b\u{ff4f}b", "bob@corp.example.com"] {
        let reply = setting.ask(&stranger, name, DIRECTORY_PASSWORD).await;
        reply.fails(StatusCode::TOO_MANY_REQUESTS, "tooManyAttempts");
    }
    // Somebody else is not affected.
    let reply = setting.ask(&stranger, "nobody", "guess").await;
    reply.fails(StatusCode::FORBIDDEN, "invalidCredentials");
}

// ---- Email -------------------------------------------------------------------------

fn tls() -> TlsAcceptor {
    let file = |name| std::env::var(name).unwrap();
    let chain = CertificateDer::pem_file_iter(file("TEST_CERTIFICATE")).unwrap();
    let key = PrivateKeyDer::from_pem_file(file("TEST_KEY")).unwrap();
    #[allow(deprecated)]
    let tls = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain.map(Result::unwrap).collect(), key)
        .unwrap();
    TlsAcceptor::from(Arc::new(tls))
}

#[derive(Default)]
struct Post {
    /// Recipients of accepted messages.
    delivered: Mutex<Vec<String>>,
    /// The password for the mail server is not valid any more.
    has_new_password: AtomicBool,
    /// This mailbox is full.
    full: Mutex<Option<String>>,
}

impl Post {
    async fn open() -> (Arc<Self>, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let post = Arc::new(Self::default());
        let shared = Arc::clone(&post);
        let tls = tls();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (post, tls) = (Arc::clone(&shared), tls.clone());
                tokio::spawn(async move {
                    if let Ok(stream) = tls.accept(stream).await {
                        post.talk(BufReader::new(stream)).await;
                    }
                });
            }
        });
        (post, port)
    }

    async fn talk(
        &self,
        mut stream: BufReader<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>,
    ) -> Option<()> {
        stream.write_all(b"220 synthetic\r\n").await.ok()?;
        stream.flush().await.ok()?;
        let mut recipient = String::new();
        loop {
            let mut line = String::new();
            if stream.read_line(&mut line).await.ok()? == 0 {
                return None;
            }
            let command = line.trim_end();
            let answer = if command.starts_with("EHLO") {
                "250-synthetic\r\n250 AUTH PLAIN"
            } else if command.starts_with("AUTH") {
                if self.has_new_password.load(Ordering::Relaxed) {
                    "535 wrong password"
                } else {
                    "235 welcome"
                }
            } else if let Some(address) = command.strip_prefix("RCPT TO:") {
                address.trim_matches(['<', '>']).clone_into(&mut recipient);
                if self.full.lock().unwrap().as_ref() == Some(&recipient) {
                    "452 4.2.2 mailbox full"
                } else {
                    "250 fine"
                }
            } else if command == "DATA" {
                stream.write_all(b"354 go on\r\n").await.ok()?;
                stream.flush().await.ok()?;
                let mut message = String::new();
                while !message.ends_with("\r\n.\r\n") {
                    stream.read_line(&mut message).await.ok()?;
                }
                self.delivered.lock().unwrap().push(recipient.clone());
                "250 accepted"
            } else {
                "250 fine"
            };
            let answer = format!("{answer}\r\n");
            stream.write_all(answer.as_bytes()).await.ok()?;
            stream.flush().await.ok()?;
        }
    }

    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.delivered.lock().unwrap())
    }
}

struct Mail {
    app: Router,
    state: AppState,
    pool: PgPool,
    post: Arc<Post>,
}

impl Mail {
    async fn new(pool: PgPool) -> Self {
        let state = AppState::new(&config(secret_file()), pool.clone())
            .await
            .unwrap();
        let app = router(state.clone());
        let admin = administrator(&app).await;
        let (post, port) = Post::open().await;
        let body = json!({"password": "synthetic mail password", "settings": {
            "host": "127.0.0.1", "port": port, "startsPlain": false, "username": "vault",
            "sender": "vault@example.com", "language": "en",
        }});
        let reply = admin.call(Method::PUT, "/api/admin/mail", &body).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.error());
        assert_eq!(post.take(), [ADMIN]);
        for name in ["alice", "mallory"] {
            Browser::new(&app)
                .register(&format!("{name}@example.com"), PASSWORD)
                .await;
        }
        post.take();
        Self {
            app,
            state,
            pool,
            post,
        }
    }

    async fn happens(&self, kind: &str, name: &str, minutes_ago: i32) {
        sqlx::query(
            "INSERT INTO events (at, actor_id, actor, kind, subject, detail)
             SELECT now() - make_interval(mins => $3), id, email, $1, '', ''
             FROM accounts WHERE email = $2",
        )
        .bind(kind)
        .bind(format!("{name}@example.com"))
        .bind(minutes_ago)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    /// Time passes for everything that was sent or waits.
    async fn wait(&self, minutes: i32) {
        sqlx::query(
            "UPDATE mail_notices SET sent_at = sent_at - make_interval(mins => $1),
                next_attempt = next_attempt - make_interval(mins => $1)",
        )
        .bind(minutes)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn sent(&self) -> Vec<String> {
        // Notices wait a moment for transactions that are not finished. Tests do not.
        sqlx::query(
            "UPDATE events SET at = at - interval '10 seconds'
             WHERE at > now() - interval '10 seconds'",
        )
        .execute(&self.pool)
        .await
        .unwrap();
        send_notices(&self.state).await.unwrap();
        self.post.take()
    }
}

/// An attempt every 59 minutes does not keep the owner from hearing about it again.
#[sqlx::test(migrations = false)]
async fn a_patient_thief_does_not_silence_the_notices(pool: PgPool) {
    let mail = Mail::new(pool).await;
    // The first one happened while the mail server was away for more than a day.
    for attempt in (0..30).rev() {
        mail.happens("wrongSecondFactor", "alice", 1 + attempt * 59)
            .await;
    }
    assert_eq!(mail.sent().await, ["alice@example.com"]);
    let mut messages = 0;
    for _ in 0..5 {
        mail.wait(59).await;
        mail.happens("wrongSecondFactor", "alice", 1).await;
        messages += mail.sent().await.len();
    }
    // Every second attempt is more than an hour after the last message.
    assert_eq!(messages, 2);
}

/// Notices wait while the mail server does not accept its password.
#[sqlx::test(migrations = false)]
async fn notices_survive_a_wrong_mail_password(pool: PgPool) {
    let mail = Mail::new(pool).await;
    mail.post.has_new_password.store(true, Ordering::Relaxed);
    mail.happens("accountRecovered", "alice", 1).await;
    assert_eq!(mail.sent().await, [""; 0]);
    mail.post.has_new_password.store(false, Ordering::Relaxed);
    assert_eq!(mail.sent().await, ["alice@example.com"]);
}

/// One mailbox that is full does not hold up the notices of everybody else.
#[sqlx::test(migrations = false)]
async fn a_full_mailbox_does_not_block_the_notices_of_others(pool: PgPool) {
    let mail = Mail::new(pool).await;
    *mail.post.full.lock().unwrap() = Some("mallory@example.com".into());
    mail.happens("recoveryCodeRenewed", "mallory", 2).await;
    mail.happens("accountRecovered", "alice", 1).await;
    assert_eq!(mail.sent().await, ["alice@example.com"]);
    *mail.post.full.lock().unwrap() = None;
    // Not tried again at once.
    assert_eq!(mail.sent().await, [""; 0]);
    mail.wait(2).await;
    assert_eq!(mail.sent().await, ["mallory@example.com"]);
}

/// Nobody gets hundreds of messages, or holds up others with them.
#[sqlx::test(migrations = false)]
async fn a_flood_of_changes_ends_after_some_notices(pool: PgPool) {
    let mail = Mail::new(pool).await;
    for _ in 0..60 {
        mail.happens("recoveryCodeRenewed", "mallory", 1).await;
    }
    mail.happens("accountRecovered", "alice", 1).await;
    let sent = mail.sent().await;
    assert_eq!(sent.len(), 21);
    assert!(sent.contains(&"alice@example.com".to_owned()));
}

/// New backup codes are a new way in, so the log and the person know.
#[sqlx::test(migrations = false)]
async fn new_backup_codes_are_reported(pool: PgPool) {
    let mail = Mail::new(pool).await;
    let mut alice = Browser::new(&mail.app);
    alice.sign_in("alice@example.com", PASSWORD).await.unwrap();
    alice.confirm("alice@example.com", PASSWORD).await;
    alice.enrol().await;
    let before = count_events(&mail.pool).await;
    let reply = alice.post("/api/account/backup-codes", &()).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.error());
    assert_eq!(count_events(&mail.pool).await, before + 1);
}
