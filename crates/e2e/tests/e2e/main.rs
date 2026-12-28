//! Runs the real client core against the real server and `PostgreSQL`.
//!
//! Needs `DATABASE_URL` for a role that may create databases. Every test gets its
//! own database.

#![allow(clippy::unwrap_used)]

mod account_keys;
mod attachments;
mod attempts;
mod audit_04;
mod authorization;
mod basics;
mod bulk;
mod company;
mod connection;
mod corporate;
mod deletion;
mod directory;
mod factors;
mod group_links;
mod history;
mod hostile_members;
mod import;
mod load;
mod mail;
mod metrics;
mod ownership;
mod passkeys;
mod password;
mod review;
mod routes;
mod teams;
mod upgrade;

use std::{
    cell::RefCell,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use cyphrnex_client::{
    ClientError, Draft, LoadReport, Registration, SecretString, SignIn, Vault,
    protocol::{
        self, BackupCodes, ErrorBody, LoginChallenge, LoginResult, RegistrationChallenge,
        SecondFactorChallenge, SecondFactorFinish, Session, TotpConfirm, TotpEnrolment,
    },
};
use cyphrnex_server::{AppState, Config, router};
use http_body_util::BodyExt;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

pub(crate) const ORIGIN: &str = "https://vault.example.com";
pub(crate) const CODE: &str = "synthetic-setup-code";
pub(crate) const ADMIN: &str = "admin@example.com";
pub(crate) const PASSWORD: &str = "synthetic master password";

pub(crate) fn config(secret_file: PathBuf) -> Config {
    Config {
        bind: ([127, 0, 0, 1], 0).into(),
        log: String::new(),
        // The tests pass their own pool.
        database: "postgres://unused@localhost/unused".parse().unwrap(),
        origin: ORIGIN.into(),
        setup_code: Some(CODE.into()),
        secret_file,
        tls: None,
        backups: None,
        backup_hours: Some(24),
        metrics_token: None,
    }
}

pub(crate) fn secret_file() -> PathBuf {
    std::env::temp_dir()
        .join("cyphrnex-e2e")
        .join(Uuid::new_v4().to_string())
}

pub(crate) async fn server(pool: PgPool) -> Router {
    router(AppState::new(&config(secret_file()), pool).await.unwrap())
}

pub(crate) struct Reply {
    pub(crate) status: StatusCode,
    pub(crate) cookie: Option<String>,
    /// Where a redirect leads.
    pub(crate) location: Option<String>,
    /// New token for clients without cookies.
    pub(crate) token: Option<String>,
    pub(crate) body: Vec<u8>,
}

impl Reply {
    pub(crate) fn json<T: DeserializeOwned>(&self) -> T {
        assert!(self.status.is_success(), "{} {}", self.status, self.error());
        serde_json::from_slice(&self.body).unwrap()
    }

    pub(crate) fn error(&self) -> String {
        serde_json::from_slice::<ErrorBody>(&self.body).map_or_else(|_| String::new(), |b| b.error)
    }

    pub(crate) fn fails(&self, status: StatusCode, error: &str) {
        assert_eq!((self.status, self.error().as_str()), (status, error));
    }
}

/// A browser on the right website, with its cookie.
#[derive(Clone)]
pub(crate) struct Browser {
    pub(crate) app: Router,
    /// Follows every new cookie, like a real browser.
    pub(crate) cookie: RefCell<Option<String>>,
    /// Remembers that this browser was sent to an identity provider.
    pub(crate) company: RefCell<Option<String>>,
    /// Secret of the authenticator app, once one is set up.
    pub(crate) totp: Option<String>,
    pub(crate) backup_codes: Vec<String>,
}

impl Browser {
    pub(crate) fn new(app: &Router) -> Self {
        Self {
            app: app.clone(),
            cookie: RefCell::default(),
            company: RefCell::default(),
            totp: None,
            backup_codes: Vec::new(),
        }
    }

    pub(crate) async fn send(
        &self,
        method: Method,
        path: &str,
        body: &impl Serialize,
        headers: &[(&str, &str)],
    ) -> Reply {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json");
        for cookie in [&self.cookie, &self.company] {
            if let Some(cookie) = cookie.borrow().as_deref() {
                request = request.header(header::COOKIE, cookie);
            }
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request
            .body(Body::from(serde_json::to_vec(body).unwrap()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            response.headers()[header::X_CONTENT_TYPE_OPTIONS],
            "nosniff"
        );
        let read = |name: &str| {
            let value = response.headers().get(name)?;
            Some(value.to_str().unwrap().to_owned())
        };
        let cookie = read("set-cookie");
        // Kept after signing out, so that tests can try to use it again.
        if let Some(cookie) = cookie
            .as_ref()
            .filter(|cookie| !cookie.contains("Max-Age=0"))
        {
            let jar = if cookie.starts_with("__Host-cyphrnex-company=") {
                &self.company
            } else {
                &self.cookie
            };
            jar.replace(cookie.split(';').next().map(str::to_owned));
        }
        Reply {
            status: response.status(),
            cookie,
            location: read("location"),
            token: read("x-cyphrnex-token"),
            body: response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        }
    }

    pub(crate) async fn call(&self, method: Method, path: &str, body: &impl Serialize) -> Reply {
        let mut body = serde_json::to_value(body).unwrap();
        let headers = [("origin", ORIGIN)];
        // Tests say `true` for a person who looks at the preview and agrees.
        let Some(agrees) = body.get("confirmed").and_then(Value::as_bool) else {
            return self.send(method, path, &body, &headers).await;
        };
        body["confirmed"] = json!([]);
        let reply = self.send(method.clone(), path, &body, &headers).await;
        if !agrees || !reply.status.is_success() {
            return reply;
        }
        let change: protocol::AccessChange = reply.json();
        if change.applied {
            return reply;
        }
        body["confirmed"] = json!(change.gained);
        self.send(method, path, &body, &headers).await
    }

    pub(crate) async fn post(&self, path: &str, body: &impl Serialize) -> Reply {
        self.call(Method::POST, path, body).await
    }

    /// Creates an account like a new employee: an administrator sends an invitation.
    pub(crate) async fn register(&self, email: &str, password: &str) -> SecretString {
        let admin = administrator(&self.app).await;
        let code = admin.invite(email, false).await;
        self.register_with(email, &code, password).await
    }

    pub(crate) async fn invite(&self, email: &str, administrator: bool) -> String {
        let body = protocol::Invite {
            email: email.into(),
            administrator,
        };
        let reply = self.post("/api/admin/invitations", &body).await;
        reply.json::<protocol::Invitation>().code
    }

    pub(crate) async fn people(&self) -> protocol::People {
        self.call(Method::GET, "/api/admin/people", &())
            .await
            .json()
    }

    pub(crate) async fn change(&self, account: Uuid, administrator: bool, disabled: bool) -> Reply {
        let body = protocol::ChangeAccount {
            administrator,
            disabled,
        };
        let path = format!("/api/admin/accounts/{account}");
        self.call(Method::PUT, &path, &body).await
    }

    pub(crate) async fn register_with(
        &self,
        email: &str,
        code: &str,
        password: &str,
    ) -> SecretString {
        let (state, start) = Registration::start(email, code, password).unwrap();
        let challenge: RegistrationChallenge =
            self.post("/api/auth/register/start", &start).await.json();
        let (finish, code) = state.finish(&challenge, "Personal").unwrap();
        let reply = self.post("/api/auth/register/finish", &finish).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.error());
        code
    }

    /// Signs in and loads the vault, with a backup code if a second factor is set up.
    pub(crate) async fn sign_in(
        &mut self,
        email: &str,
        password: &str,
    ) -> Result<Vault, ClientError> {
        let (mut vault, session) = self.open(email, password).await?;
        assert!(!session.enrolment_required);
        assert_eq!(self.load(&mut vault).await, LoadReport::default());
        Ok(vault)
    }

    pub(crate) async fn open(
        &mut self,
        email: &str,
        password: &str,
    ) -> Result<(Vault, Session), ClientError> {
        let (unlock, mut reply) = self.prove(email, password).await?;
        let result: LoginResult = reply.json();
        if let Some(challenge) = result.second_factor {
            assert!(result.session.is_none());
            let code = self.backup_codes.pop().unwrap();
            reply = self.answer(&challenge, &code).await;
        }
        let session = self.accept(&reply);
        Ok((unlock.open(&session)?, session))
    }

    /// Proves the password and returns the answer of the server.
    pub(crate) async fn prove(
        &self,
        email: &str,
        password: &str,
    ) -> Result<(cyphrnex_client::Unlock, Reply), ClientError> {
        let (state, start) = SignIn::start(email, password)?;
        let challenge: LoginChallenge = self.post("/api/auth/login/start", &start).await.json();
        let (unlock, finish) = state.finish(&challenge)?;
        Ok((unlock, self.post("/api/auth/login/finish", &finish).await))
    }

    pub(crate) async fn answer(&self, challenge: &SecondFactorChallenge, code: &str) -> Reply {
        let body = SecondFactorFinish {
            attempt: challenge.attempt,
            code: Some(code.to_owned()),
            passkey: None,
        };
        self.post("/api/auth/login/second-factor", &body).await
    }

    /// Takes the cookie from a successful sign-in.
    pub(crate) fn accept(&self, reply: &Reply) -> Session {
        let session = reply.json::<LoginResult>().session.unwrap();
        assert_eq!(session.token, None);
        let cookie = reply.cookie.as_ref().unwrap();
        for attribute in ["__Host-", "Secure", "HttpOnly", "SameSite=Strict"] {
            assert!(cookie.contains(attribute), "{cookie}");
        }
        session
    }

    /// Proves the password again within the session.
    pub(crate) async fn confirm(&self, email: &str, password: &str) -> Reply {
        let (state, start) = SignIn::start(email, password).unwrap();
        let challenge: LoginChallenge =
            self.post("/api/account/confirm/start", &start).await.json();
        let (_, finish) = state.finish(&challenge).unwrap();
        self.post("/api/account/confirm/finish", &finish).await
    }

    /// Sets up an authenticator app.
    pub(crate) async fn enrol(&mut self) {
        let start: TotpEnrolment = self.post("/api/account/totp/start", &()).await.json();
        let body = TotpConfirm {
            attempt: start.attempt,
            code: totp(&start.secret, 0),
        };
        let reply = self.post("/api/account/totp/finish", &body).await;
        self.backup_codes = reply.json::<BackupCodes>().codes;
        self.totp = Some(start.secret);
    }

    pub(crate) async fn fetch(&self) -> protocol::Vault {
        self.call(Method::GET, "/api/vault", &()).await.json()
    }

    pub(crate) async fn load(&self, vault: &mut Vault) -> LoadReport {
        vault.load(&self.fetch().await)
    }

    pub(crate) async fn save(&self, vault: &mut Vault, draft: Draft) -> Uuid {
        let save = vault.prepare(based_on(vault, draft)).unwrap();
        let path = record_path(save.collection, save.record);
        let reply = self.call(Method::PUT, &path, &save.body).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.error());
        vault.commit(save.record, now()).unwrap();
        save.record
    }
}

pub(crate) fn now() -> i64 {
    let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    i64::try_from(time.as_secs()).unwrap()
}

/// The code an authenticator app shows, some 30-second steps from now.
pub(crate) fn totp(secret: &str, steps: i64) -> String {
    totp_rs::Builder::new()
        .with_secret(totp_rs::Secret::try_from_base32(secret).unwrap())
        .build()
        .unwrap()
        .generate(u64::try_from(now() + steps * 30).unwrap())
        .to_string()
}

thread_local! {
    /// Every test runs in its own thread, and needs its administrator several times.
    static ADMINISTRATOR: RefCell<Option<Browser>> = const { RefCell::new(None) };
}

/// A signed-in administrator. Sets the server up if nobody has done it yet.
pub(crate) async fn administrator(app: &Router) -> Browser {
    let mut browser = Browser::new(app);
    if setup_needed(&browser).await {
        browser.register_with(ADMIN, CODE, PASSWORD).await;
        let (_, session) = browser.open(ADMIN, PASSWORD).await.unwrap();
        assert!(session.administrator && session.enrolment_required);
        browser.enrol().await;
        ADMINISTRATOR.set(Some(browser.clone()));
        return browser;
    }
    ADMINISTRATOR.with_borrow(|known| known.clone().unwrap())
}

pub(crate) async fn setup_needed(browser: &Browser) -> bool {
    let reply = browser.call(Method::GET, "/api/setup", &()).await;
    reply.json::<protocol::SetupState>().needed
}

pub(crate) fn record_path(collection: Uuid, record: Uuid) -> String {
    format!("/api/collections/{collection}/records/{record}")
}

/// The draft as an editor makes it that opened the record just now.
pub(crate) fn based_on(vault: &Vault, mut draft: Draft) -> Draft {
    draft.revision = draft
        .id
        .and_then(|id| vault.location(id).ok())
        .map(|(_, revision)| revision);
    draft
}

pub(crate) fn draft(change: &Value) -> Draft {
    let mut draft = json!({
        "id": null, "kind": "websiteLogin", "title": "Example", "urls": ["https://example.com"],
        "tags": [], "favorite": false, "notes": "synthetic note",
        "fields": [
            {"name": "username", "concealed": false, "value": "alice"},
            {"name": "password", "concealed": true, "value": "synthetic password"},
        ],
        "otps": [{"secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}],
    });
    for (key, value) in change.as_object().unwrap() {
        draft[key] = value.clone();
    }
    serde_json::from_value(draft).unwrap()
}
