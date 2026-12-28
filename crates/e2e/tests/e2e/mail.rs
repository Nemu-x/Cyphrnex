//! Sending email, against a small mail server that also refuses and hides its encryption.
//! Its certificate comes from the directory that `scripts/test-directory.mjs` starts.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    extract::Query,
    http::{Method, StatusCode},
    response::Redirect,
    routing::{get, post},
};
use cyphrnex_client::protocol::{Invitation, MailState};
use cyphrnex_server::{
    AppState,
    mail::{send_notices, warn_about_certificate},
    router,
};
use data_encoding::BASE64;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpListener,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

use crate::{ADMIN, Browser, PASSWORD, Reply, administrator, config, secret_file};

const MAIL_PASSWORD: &str = "synthetic mail password";
const TOKEN: &str = "synthetic.token";

/// Gives tokens to the application, like Entra ID does. Returns its address.
async fn token_provider() -> String {
    async fn answer(body: String) -> (StatusCode, Json<Value>) {
        let uri = format!("/?{body}").parse().unwrap();
        let Query(form) = Query::<HashMap<String, String>>::try_from_uri(&uri).unwrap();
        let expected = [
            ("grant_type", "client_credentials"),
            ("client_id", "application"),
            ("client_secret", MAIL_PASSWORD),
            ("scope", "https://outlook.office365.com/.default"),
        ];
        let known = expected
            .iter()
            .all(|(name, value)| form.get(*name).is_some_and(|given| given == value));
        if known && form.len() == expected.len() {
            let token = json!({"token_type": "Bearer", "expires_in": 3599, "access_token": TOKEN});
            (StatusCode::OK, Json(token))
        } else {
            let refusal = json!({"error": "invalid_client", "error_codes": [7_000_215],
                "error_description": "AADSTS7000215: secret details"});
            (StatusCode::UNAUTHORIZED, Json(refusal))
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/token", post(answer))
        .route(
            "/elsewhere",
            get(Redirect::temporary("/token")).post(Redirect::temporary("/token")),
        )
        .route(
            "/strange",
            post(async || Json(json!({"access_token": "a\r\nMAIL"}))),
        );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{address}")
}

/// What the mail server does and has seen.
#[derive(Default)]
struct Post {
    inbox: Mutex<Vec<String>>,
    /// Asks everybody to come back later.
    is_busy: AtomicBool,
    /// Pretends not to know encryption, like an attacker on the network would.
    hides_encryption: AtomicBool,
    /// Something secret arrived without encryption.
    was_careless: AtomicBool,
    /// Someone did not like the certificate.
    was_distrusted: AtomicBool,
}

impl Post {
    /// Starts with encryption at once, or after STARTTLS.
    async fn open(starts_plain: bool) -> (Arc<Self>, u16) {
        let file = |name| {
            // `scripts/test-directory.mjs` prints them.
            std::env::var(name).unwrap()
        };
        let chain = CertificateDer::pem_file_iter(file("TEST_CERTIFICATE")).unwrap();
        let key = PrivateKeyDer::from_pem_file(file("TEST_KEY")).unwrap();
        // The library recommends another provider, with C code that this project avoids.
        #[allow(deprecated)]
        let tls = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(chain.map(Result::unwrap).collect(), key)
            .unwrap();
        let tls = TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let post = Arc::new(Self::default());
        let shared = Arc::clone(&post);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (post, tls) = (Arc::clone(&shared), tls.clone());
                tokio::spawn(async move {
                    let stream = if starts_plain {
                        match post.talk(stream, true, true).await {
                            Some(stream) => stream,
                            None => return,
                        }
                    } else {
                        stream
                    };
                    match tls.accept(stream).await {
                        Ok(stream) => {
                            post.talk(stream, false, !starts_plain).await;
                        }
                        Err(_) => post.was_distrusted.store(true, Ordering::Relaxed),
                    }
                });
            }
        });
        (post, port)
    }

    /// Returns the stream when encryption should start.
    async fn talk<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: S,
        plain: bool,
        greets: bool,
    ) -> Option<S> {
        let mut stream = BufReader::new(stream);
        if greets {
            stream.write_all(b"220 synthetic\r\n").await.ok()?;
        }
        loop {
            let mut line = String::new();
            if stream.read_line(&mut line).await.ok()? == 0 {
                return None;
            }
            let command = line.trim_end();
            let answer = if command.starts_with("EHLO") {
                match (plain, self.hides_encryption.load(Ordering::Relaxed)) {
                    (true, false) => "250-synthetic\r\n250 STARTTLS",
                    _ => "250-synthetic\r\n250 AUTH PLAIN XOAUTH2",
                }
            } else if command == "STARTTLS" && plain {
                stream.write_all(b"220 go on\r\n").await.ok()?;
                return Some(stream.into_inner());
            } else if command == "QUIT" {
                "221 bye"
            } else if plain {
                self.was_careless.store(true, Ordering::Relaxed);
                "530 encryption first"
            } else if let Some(proof) = command.strip_prefix("AUTH PLAIN ") {
                let expected = format!("\0vault\0{MAIL_PASSWORD}");
                if BASE64.decode(proof.as_bytes()).ok()? == expected.as_bytes() {
                    "235 welcome"
                } else {
                    "535 wrong password"
                }
            } else if let Some(proof) = command.strip_prefix("AUTH XOAUTH2 ") {
                let expected = format!("user=vault\x01auth=Bearer {TOKEN}\x01\x01");
                if BASE64.decode(proof.as_bytes()).ok()? == expected.as_bytes() {
                    "235 welcome"
                } else {
                    "535 5.7.3 Authentication unsuccessful"
                }
            } else if command.starts_with("MAIL") && self.is_busy.load(Ordering::Relaxed) {
                "451 later"
            } else if command == "DATA" {
                stream.write_all(b"354 go on\r\n").await.ok()?;
                let mut message = String::new();
                while !message.ends_with("\r\n.\r\n") {
                    stream.read_line(&mut message).await.ok()?;
                }
                self.inbox.lock().unwrap().push(message);
                "250 accepted"
            } else {
                "250 fine"
            };
            stream.write_all(answer.as_bytes()).await.ok()?;
            stream.write_all(b"\r\n").await.ok()?;
        }
    }

    /// Everything that arrived since the last call.
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.inbox.lock().unwrap())
    }
}

struct Setting {
    app: Router,
    state: AppState,
    pool: PgPool,
    admin: Browser,
    post: Arc<Post>,
    port: u16,
}

impl Setting {
    async fn new(pool: PgPool, starts_plain: bool) -> Self {
        let state = AppState::new(&config(secret_file()), pool.clone())
            .await
            .unwrap();
        let app = router(state.clone());
        let (post, port) = Post::open(starts_plain).await;
        Self {
            admin: administrator(&app).await,
            app,
            state,
            pool,
            post,
            port,
        }
    }

    async fn configure(&self, changes: Value, password: Option<&str>) -> Reply {
        let mut settings = json!({
            "host": "127.0.0.1", "port": self.port, "startsPlain": true, "username": "vault",
            "sender": "Vault <vault@example.com>", "language": "en",
        });
        for (name, value) in changes.as_object().unwrap() {
            settings[name] = value.clone();
        }
        let body = json!({"settings": settings, "password": password});
        self.admin.call(Method::PUT, "/api/admin/mail", &body).await
    }

    async fn mail(&self) -> MailState {
        self.admin
            .call(Method::GET, "/api/admin/mail", &())
            .await
            .json()
    }

    /// Notices wait a moment for transactions that are not finished. Tests do not.
    async fn send_notices(&self) {
        sqlx::query("UPDATE events SET at = at - interval '1 minute'")
            .execute(&self.pool)
            .await
            .unwrap();
        // Nor for the next attempt after a failure.
        sqlx::query("UPDATE mail_notices SET next_attempt = now()")
            .execute(&self.pool)
            .await
            .unwrap();
        send_notices(&self.state).await.unwrap();
    }

    async fn happens(&self, kind: &str, email: &str) {
        sqlx::query(
            "INSERT INTO events (actor_id, actor, kind, subject, detail)
             SELECT id, email, $1, '', '' FROM accounts WHERE email = $2",
        )
        .bind(kind)
        .bind(email)
        .execute(&self.pool)
        .await
        .unwrap();
    }
}

fn done(reply: &Reply) {
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.error());
}

#[sqlx::test(migrations = false)]
async fn settings_are_tested_and_protected(pool: PgPool) {
    let setting = Setting::new(pool, true).await;
    let unavailable = |reply: Reply| reply.fails(StatusCode::BAD_GATEWAY, "mailUnavailable");
    let refused = |reply: Reply| reply.fails(StatusCode::BAD_REQUEST, "badRequest");
    let right = Some(MAIL_PASSWORD);

    // Only for administrators.
    let mut alice = Browser::new(&setting.app);
    alice.register("alice@example.com", PASSWORD).await;
    alice.sign_in("alice@example.com", PASSWORD).await.unwrap();
    let body = json!({"settings": {
        "host": "127.0.0.1", "port": setting.port, "startsPlain": true, "username": "",
        "sender": "vault@example.com", "language": "en",
    }, "password": null});
    for method in [Method::GET, Method::PUT, Method::DELETE] {
        alice
            .call(method, "/api/admin/mail", &body)
            .await
            .fails(StatusCode::NOT_FOUND, "notFound");
    }

    // Nothing is stored that does not work, and nothing is sent without encryption.
    unavailable(setting.configure(json!({}), Some("wrong")).await);
    unavailable(
        setting
            .configure(json!({"startsPlain": false}), right)
            .await,
    );
    // The certificate belongs to the address, not to this name.
    assert!(!setting.post.was_distrusted.load(Ordering::Relaxed));
    unavailable(setting.configure(json!({"host": "localhost"}), right).await);
    // The mail server notices a moment later.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(setting.post.was_distrusted.load(Ordering::Relaxed));
    setting
        .post
        .hides_encryption
        .store(false, Ordering::Relaxed);
    assert!(!setting.post.was_careless.load(Ordering::Relaxed));
    for wrong in [
        json!({"host": ""}),
        json!({"host": "example.com/path"}),
        json!({"port": 0}),
        json!({"sender": "nobody"}),
        json!({"sender": "a@example.com\r\nBcc: b@example.com"}),
    ] {
        refused(setting.configure(wrong, right).await);
    }
    refused(setting.configure(json!({}), None).await);
    assert!(setting.mail().await.settings.is_none());
    assert!(setting.post.take().is_empty());

    done(&setting.configure(json!({}), right).await);
    let [message] = setting.post.take().try_into().unwrap();
    assert!(message.contains(&format!("To: {ADMIN}")), "{message}");
    assert!(message.contains("Auto-Submitted: auto-generated"));
    let reply = setting.admin.call(Method::GET, "/api/admin/mail", &());
    let reply = reply.await;
    assert!(!String::from_utf8_lossy(&reply.body).contains("assword"));

    // The stored password stays, but only for the same server and user.
    done(&setting.configure(json!({"language": "ru"}), None).await);
    refused(setting.configure(json!({"port": 2525}), None).await);
    refused(setting.configure(json!({"username": "other"}), None).await);
    refused(setting.configure(json!({"host": "localhost"}), None).await);

    done(
        &setting
            .admin
            .call(Method::DELETE, "/api/admin/mail", &())
            .await,
    );
    assert!(setting.mail().await.settings.is_none());
}

#[sqlx::test(migrations = false)]
async fn an_application_signs_in_with_a_token(pool: PgPool) {
    let setting = Setting::new(pool, true).await;
    let provider = token_provider().await;
    let application = |path: &str, client: &str| {
        json!({"application": {
            "tokenAddress": format!("{provider}{path}"), "clientId": client,
            "scope": "https://outlook.office365.com/.default",
        }})
    };
    let refused = |reply: Reply| reply.fails(StatusCode::BAD_GATEWAY, "mailApplicationRefused");
    let wrong = |reply: Reply| reply.fails(StatusCode::BAD_REQUEST, "badRequest");
    let right = Some(MAIL_PASSWORD);

    let good = application("/token", "application");
    refused(setting.configure(good.clone(), Some("wrong")).await);
    refused(
        setting
            .configure(application("/token", "other"), right)
            .await,
    );
    // The secret does not follow to another address, and a token cannot smuggle in commands.
    refused(
        setting
            .configure(application("/elsewhere", "application"), right)
            .await,
    );
    refused(
        setting
            .configure(application("/strange", "application"), right)
            .await,
    );
    let mut open = good.clone();
    open["application"]["tokenAddress"] = "http://login.example.com/token".into();
    wrong(setting.configure(open, right).await);
    let mut nobody = good.clone();
    nobody["username"] = "".into();
    wrong(setting.configure(nobody, right).await);
    assert!(setting.mail().await.settings.is_none());
    assert!(setting.post.take().is_empty());

    done(&setting.configure(good.clone(), right).await);
    assert_eq!(setting.post.take().len(), 1);
    let stored = setting.mail().await.settings.unwrap().application.unwrap();
    assert_eq!(stored.client_id, "application");
    // The stored secret is only for the same provider and application.
    done(&setting.configure(good.clone(), None).await);
    wrong(
        setting
            .configure(application("/strange", "application"), None)
            .await,
    );
    wrong(
        setting
            .configure(application("/token", "other"), None)
            .await,
    );
    wrong(setting.configure(json!({}), None).await);
    setting.post.take();

    setting.happens("passwordChanged", ADMIN).await;
    // The provider does not know the application any more: notices wait, and people see it.
    sqlx::query("UPDATE mail_settings SET client_id = 'gone'")
        .execute(&setting.pool)
        .await
        .unwrap();
    setting.send_notices().await;
    assert!(setting.post.take().is_empty());
    assert!(setting.mail().await.failed);
    sqlx::query("UPDATE mail_settings SET client_id = 'application'")
        .execute(&setting.pool)
        .await
        .unwrap();
    setting.send_notices().await;
    assert_eq!(setting.post.take().len(), 1);
    assert!(!setting.mail().await.failed);
}

#[sqlx::test(migrations = false)]
async fn invitations_are_sent(pool: PgPool) {
    let setting = Setting::new(pool, false).await;
    let invite = async |email: &str| -> Invitation {
        let body = json!({"email": email, "administrator": false});
        let reply = setting.admin.post("/api/admin/invitations", &body).await;
        reply.json()
    };
    // Without a mail server, the administrator hands the code over.
    assert!(!invite("alice@example.com").await.emailed);

    let immediate = json!({"startsPlain": false});
    done(&setting.configure(immediate, Some(MAIL_PASSWORD)).await);
    setting.post.take();
    let invitation = invite("alice@example.com").await;
    assert!(invitation.emailed);
    let [message] = setting.post.take().try_into().unwrap();
    assert!(message.contains("To: alice@example.com"), "{message}");
    assert!(message.contains(&invitation.code), "{message}");
    assert!(message.contains(crate::ORIGIN), "{message}");

    // The invitation exists even if it cannot be sent.
    setting.post.is_busy.store(true, Ordering::Relaxed);
    let invitation = invite("bob@example.com").await;
    assert!(!invitation.emailed);
    assert!(setting.mail().await.failed);
    Browser::new(&setting.app)
        .register_with("bob@example.com", &invitation.code, PASSWORD)
        .await;
}

#[sqlx::test(migrations = false)]
async fn people_hear_about_changes_to_their_account(pool: PgPool) {
    let setting = Setting::new(pool, true).await;
    let mut alice = Browser::new(&setting.app);
    alice.register("alice@example.com", PASSWORD).await;
    alice.sign_in("alice@example.com", PASSWORD).await.unwrap();
    // Without settings, and for everything before them, nothing is sent.
    setting.send_notices().await;
    done(&setting.configure(json!({}), Some(MAIL_PASSWORD)).await);
    setting.post.take();
    setting.send_notices().await;
    assert!(setting.post.take().is_empty());

    alice.enrol().await;
    setting.happens("signedIn", "alice@example.com").await;
    // The mail server is away for a while.
    setting.post.is_busy.store(true, Ordering::Relaxed);
    setting.send_notices().await;
    assert!(setting.post.take().is_empty());
    assert!(setting.mail().await.failed);
    setting.post.is_busy.store(false, Ordering::Relaxed);
    setting.send_notices().await;
    let [message] = setting.post.take().try_into().unwrap();
    assert!(message.contains("To: alice@example.com"), "{message}");
    assert!(message.contains("second factors were changed"), "{message}");
    assert!(!message.contains("http"), "no links: {message}");
    assert!(!setting.mail().await.failed);
    setting.send_notices().await;
    assert!(setting.post.take().is_empty(), "nothing is sent twice");

    // Somebody knows the password. One message is enough for many attempts.
    for _ in 0..3 {
        setting
            .happens("wrongSecondFactor", "alice@example.com")
            .await;
    }
    setting.send_notices().await;
    let [message] = setting.post.take().try_into().unwrap();
    assert!(message.contains("change your master password"), "{message}");

    // Here nobody does, but somebody may have the company account.
    setting.happens("wrongPasskey", "alice@example.com").await;
    setting.send_notices().await;
    let [message] = setting.post.take().try_into().unwrap();
    assert!(message.contains("company account"), "{message}");
    assert!(!message.contains("master password"), "{message}");

    setting
        .happens("connectionCodeUsed", "alice@example.com")
        .await;
    setting.send_notices().await;
    let [message] = setting.post.take().try_into().unwrap();
    assert!(message.contains("connection code was used"), "{message}");

    // An administrator did it, the person hears about it.
    let people = setting.admin.people().await.accounts;
    let account = people
        .iter()
        .find(|account| account.email == "alice@example.com")
        .unwrap()
        .id;
    let path = format!("/api/admin/accounts/{account}/second-factor");
    done(&setting.admin.call(Method::DELETE, &path, &()).await);
    setting.send_notices().await;
    let [message] = setting.post.take().try_into().unwrap();
    assert!(message.contains("To: alice@example.com"), "{message}");

    // Nobody writes to disabled accounts.
    setting
        .happens("passwordChanged", "alice@example.com")
        .await;
    done(&setting.admin.change(account, false, true).await);
    setting.send_notices().await;
    assert!(setting.post.take().is_empty());
}

#[sqlx::test(migrations = false)]
async fn administrators_hear_about_an_expiring_certificate(pool: PgPool) {
    const SOON: i64 = 4_102_444_800; // 2100-01-01
    let setting = Setting::new(pool, true).await;
    let alice = Browser::new(&setting.app);
    alice.register("alice@example.com", PASSWORD).await;
    let warn = async |expires_at, urgency| {
        warn_about_certificate(&setting.state, expires_at, urgency)
            .await
            .unwrap();
        setting.post.take()
    };
    // Without a mail server nothing happens, and nothing counts as sent.
    assert!(warn(SOON, 1).await.is_empty());
    done(&setting.configure(json!({}), Some(MAIL_PASSWORD)).await);
    setting.post.take();

    // The mail server is away for a while.
    setting.post.is_busy.store(true, Ordering::Relaxed);
    assert!(warn(SOON, 1).await.is_empty());
    assert!(setting.mail().await.failed);
    setting.post.is_busy.store(false, Ordering::Relaxed);

    // Only administrators, and once.
    let [message] = warn(SOON, 1).await.try_into().unwrap();
    assert!(message.contains(&format!("To: {ADMIN}")), "{message}");
    assert!(message.contains("expires soon"), "{message}");
    assert!(message.contains("2100-01-01 00:00 UTC"), "{message}");
    assert!(!message.contains("http"), "no links: {message}");
    assert!(warn(SOON, 1).await.is_empty());

    // It becomes more urgent, or there is another certificate.
    assert_eq!(warn(SOON, 2).await.len(), 1);
    let [message] = warn(SOON, 3).await.try_into().unwrap();
    assert!(message.contains("has expired"), "{message}");
    assert!(warn(SOON, 3).await.is_empty());
    assert_eq!(warn(SOON + 1, 1).await.len(), 1);
}
