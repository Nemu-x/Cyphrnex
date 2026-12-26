//! Signing in at the company, with an identity provider that can also lie.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, Method, StatusCode},
    routing::{get, post},
};
use cyphrnex_client::{
    Registration,
    protocol::{CompanyRedirect, Events, LoginResult, ProvenIdentity, SetupState},
};
use cyphrnex_server::MIGRATOR;
use openidconnect::{
    PrivateSigningKey,
    core::{CoreEdDsaPrivateSigningKey, CoreJwsSigningAlgorithm},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use url::Url;
use uuid::Uuid;

use crate::{ADMIN, Browser, PASSWORD, Reply, administrator, now, server};

const CLIENT: &str = "synthetic-client";
const SECRET: &str = "synthetic-client-secret";

/// A key made of a number. Only for tests.
fn signing_key(seed: u8) -> CoreEdDsaPrivateSigningKey {
    let prefix = [
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    let der = [prefix.as_slice(), &[seed; 32]].concat();
    let label = "PRIVATE KEY";
    let pem = format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        data_encoding::BASE64.encode(&der)
    );
    CoreEdDsaPrivateSigningKey::from_ed25519_pem(&pem, None).unwrap()
}

/// Claims, signing key and challenge of a token that waits for its code.
type Waiting = (Value, u8, String);

#[derive(Clone)]
pub(crate) struct Company {
    pub(crate) issuer: String,
    codes: Arc<Mutex<HashMap<String, Waiting>>>,
    /// Wants the client secret in the header instead of the body.
    basic: Arc<AtomicBool>,
}

impl Company {
    pub(crate) async fn open() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let company = Self {
            issuer: format!("http://{}", listener.local_addr().unwrap()),
            codes: Arc::default(),
            basic: Arc::default(),
        };
        let router = Router::new()
            .route("/.well-known/openid-configuration", get(describe))
            .route("/keys", get(keys))
            .route("/token", post(token))
            .with_state(company.clone());
        tokio::spawn(async move { axum::serve(listener, router).await });
        company
    }

    /// Signs a person in who was sent here, and returns the way back.
    pub(crate) fn approve(&self, address: &str, changes: &Value, seed: u8) -> String {
        let query: HashMap<_, _> = Url::parse(address)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect();
        assert_eq!(query["client_id"], CLIENT);
        assert_eq!(query["code_challenge_method"], "S256");
        assert!(query["scope"].contains("openid"));
        let mut claims = json!({
            "iss": self.issuer, "aud": CLIENT, "sub": "person-1",
            "email": "bob@example.com", "email_verified": true,
            "iat": now(), "exp": now() + 300, "nonce": query["nonce"],
        });
        for (name, value) in changes.as_object().unwrap() {
            claims[name] = value.clone();
        }
        let code = Uuid::new_v4().to_string();
        let entry = (claims, seed, query["code_challenge"].clone());
        self.codes.lock().unwrap().insert(code.clone(), entry);
        let back = Url::parse(&query["redirect_uri"]).unwrap();
        format!("{}?code={code}&state={}", back.path(), query["state"])
    }
}

async fn describe(State(company): State<Company>) -> Json<Value> {
    let issuer = &company.issuer;
    let method = if company.basic.load(Ordering::Relaxed) {
        "client_secret_basic"
    } else {
        "client_secret_post"
    };
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/keys"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        // Shared secrets are offered as well, but must never be accepted.
        "id_token_signing_alg_values_supported": ["EdDSA", "HS256"],
        "token_endpoint_auth_methods_supported": [method],
    }))
}

async fn keys() -> Json<Value> {
    let key = serde_json::to_value(signing_key(1).as_verification_key()).unwrap();
    Json(json!({"keys": [key]}))
}

async fn token(
    State(company): State<Company>,
    headers: HeaderMap,
    form: String,
) -> Result<Json<Value>, StatusCode> {
    let form: HashMap<_, _> = url::form_urlencoded::parse(form.as_bytes())
        .into_owned()
        .collect();
    let entry = company.codes.lock().unwrap().remove(&form["code"]);
    let (claims, seed, challenge) = entry.ok_or(StatusCode::BAD_REQUEST)?;
    let verifier = form.get("code_verifier").ok_or(StatusCode::BAD_REQUEST)?;
    let verifier = openidconnect::PkceCodeVerifier::new(verifier.clone());
    let expected = openidconnect::PkceCodeChallenge::from_code_verifier_sha256(&verifier);
    let authenticated = if company.basic.load(Ordering::Relaxed) {
        let expected = data_encoding::BASE64.encode(format!("{CLIENT}:{SECRET}").as_bytes());
        headers.get("authorization").unwrap() == &format!("Basic {expected}")
    } else {
        form.get("client_secret").map(String::as_str) == Some(SECRET)
    };
    if expected.as_str() != challenge || !authenticated {
        return Err(StatusCode::BAD_REQUEST);
    }
    let encode = |bytes: &[u8]| data_encoding::BASE64URL_NOPAD.encode(bytes);
    let header = json!({"alg": "EdDSA", "typ": "JWT"}).to_string();
    let message = format!(
        "{}.{}",
        encode(header.as_bytes()),
        encode(claims.to_string().as_bytes())
    );
    let signature = signing_key(seed)
        .sign(&CoreJwsSigningAlgorithm::EdDsa, message.as_bytes())
        .unwrap();
    Ok(Json(json!({
        "access_token": "synthetic-access-token", "token_type": "Bearer", "expires_in": 300,
        "id_token": format!("{message}.{}", encode(&signature)),
    })))
}

pub(crate) struct Setting {
    pub(crate) app: Router,
    pub(crate) admin: Browser,
    pub(crate) company: Company,
    pub(crate) provider: Uuid,
}

impl Setting {
    pub(crate) async fn new(pool: PgPool) -> Self {
        let app = server(pool).await;
        let company = Company::open().await;
        let admin = administrator(&app).await;
        let setting = Self {
            app,
            admin,
            company,
            provider: Uuid::new_v4(),
        };
        let reply = setting.configure(&json!({})).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.error());
        setting
    }

    pub(crate) async fn configure(&self, changes: &Value) -> Reply {
        let mut body = json!({
            "name": "Example Ltd", "issuer": self.company.issuer, "clientId": CLIENT,
            "clientSecret": SECRET, "domains": ["Example.com"], "trustsEmail": false,
            "registers": false, "enabled": true,
        });
        for (name, value) in changes.as_object().unwrap() {
            body[name] = value.clone();
        }
        let path = format!("/api/admin/identity-providers/{}", self.provider);
        self.admin.call(Method::PUT, &path, &body).await
    }

    pub(crate) async fn require(&self) {
        let mut policies: Value = self
            .admin
            .call(Method::GET, "/api/admin/policies", &())
            .await
            .json();
        policies["companySignInRequired"] = json!(true);
        let reply = self
            .admin
            .call(Method::PUT, "/api/admin/policies", &policies)
            .await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT);
    }

    pub(crate) async fn start(&self, browser: &Browser) -> String {
        let path = format!("/api/auth/company/{}/start", self.provider);
        browser.post(&path, &()).await.json::<CompanyRedirect>().url
    }

    /// Goes to the company and back. Returns whether that proved an identity.
    pub(crate) async fn visit(&self, browser: &Browser, claims: &Value) -> bool {
        let address = self.start(browser).await;
        let back = self.company.approve(&address, claims, 1);
        returns(browser, &back).await
    }
}

/// A navigation from another website, so without the origin.
pub(crate) async fn returns(browser: &Browser, path: &str) -> bool {
    let reply = browser.send(Method::GET, path, &(), &[]).await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    let location = reply.location.unwrap();
    let done = location == format!("{}/#company=done", crate::ORIGIN);
    if !done {
        assert_eq!(location, format!("{}/#company=failed", crate::ORIGIN));
        assert_eq!(reply.cookie, None);
    }
    done
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_company_sign_in_is_needed_in_addition_to_the_password(pool: PgPool) {
    let setting = Setting::new(pool.clone()).await;
    let app = &setting.app;
    let mut bob = Browser::new(app);
    bob.register("bob@example.com", PASSWORD).await;
    setting.require().await;

    // The password alone does not suffice any more, and nothing is left behind.
    let (_, reply) = bob.prove("bob@example.com", PASSWORD).await.unwrap();
    reply.fails(StatusCode::FORBIDDEN, "companySignInRequired");
    assert_eq!(reply.cookie, None);
    // Neither does the company alone: there is no session.
    assert!(setting.visit(&bob, &json!({})).await);
    bob.call(Method::GET, "/api/vault", &())
        .await
        .fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    let found: ProvenIdentity = bob.call(Method::GET, "/api/auth/company", &()).await.json();
    assert_eq!(found.email, "bob@example.com");
    assert!(found.registered && !found.registers);
    // Both together open the vault, and the proof counts once.
    bob.sign_in("bob@example.com", PASSWORD).await.unwrap();
    let (_, reply) = bob.prove("bob@example.com", PASSWORD).await.unwrap();
    reply.fails(StatusCode::FORBIDDEN, "companySignInRequired");

    // From now on the identifier decides, not the address.
    let renamed = json!({"email": "robert@example.com"});
    assert!(setting.visit(&bob, &renamed).await);
    bob.sign_in("bob@example.com", PASSWORD).await.unwrap();
    let successor = json!({"sub": "person-2"});
    assert!(setting.visit(&bob, &successor).await);
    let (_, reply) = bob.prove("bob@example.com", PASSWORD).await.unwrap();
    reply.fails(StatusCode::FORBIDDEN, "companySignInRequired");
    // Unless an administrator allows a new link.
    let people = setting.admin.people().await.accounts;
    let linked = |email| people.iter().any(|a| a.email == email && a.linked);
    assert!(linked("bob@example.com") && !linked(ADMIN));
    let account: Uuid = sqlx::query_scalar("SELECT account_id FROM identities")
        .fetch_one(&pool)
        .await
        .unwrap();
    let path = format!("/api/admin/accounts/{account}/identities");
    let reply = setting.admin.call(Method::DELETE, &path, &()).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    bob.sign_in("bob@example.com", PASSWORD).await.unwrap();

    // Administrators stay able to repair a broken provider.
    let mut again = Browser::new(app);
    again.backup_codes.clone_from(&setting.admin.backup_codes);
    again.open(ADMIN, PASSWORD).await.unwrap();

    let events: Events = setting
        .admin
        .call(Method::GET, "/api/admin/events", &())
        .await
        .json();
    for kind in [
        "identityProviderChanged",
        "identityLinked",
        "identityUnlinked",
    ] {
        assert!(events.events.iter().any(|e| e.kind == kind), "{kind}");
    }
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_stolen_password_does_not_work_with_the_identity_of_a_colleague(pool: PgPool) {
    let setting = Setting::new(pool.clone()).await;
    let bob = Browser::new(&setting.app);
    bob.register("bob@example.com", PASSWORD).await;
    setting.require().await;
    let mallory = Browser::new(&setting.app);
    let own = json!({"sub": "person-9", "email": "mallory@example.com"});
    assert!(setting.visit(&mallory, &own).await);
    let (_, reply) = mallory.prove("bob@example.com", PASSWORD).await.unwrap();
    reply.fails(StatusCode::FORBIDDEN, "companySignInRequired");
    let linked: i64 = sqlx::query_scalar("SELECT count(*) FROM identities")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(linked, 0);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn false_answers_prove_nothing(pool: PgPool) {
    let setting = Setting::new(pool).await;
    let browser = Browser::new(&setting.app);
    for claims in [
        json!({"nonce": "another"}),
        json!({"aud": "another-client"}),
        json!({"iss": "https://login.example.com"}),
        json!({"exp": now() - 3600, "iat": now() - 7200}),
        json!({"email_verified": false}),
        // Not saying anything counts as unverified.
        json!({"email_verified": null}),
        json!({"email": null}),
        json!({"email": "bob@example.com.attacker.test"}),
        json!({"email": "bob@sub.example.com"}),
        json!({"sub": ""}),
    ] {
        assert!(!setting.visit(&browser, &claims).await, "{claims}");
    }
    browser
        .call(Method::GET, "/api/auth/company", &())
        .await
        .fails(StatusCode::GONE, "attemptExpired");

    // Signed by somebody else.
    let address = setting.start(&browser).await;
    let back = setting.company.approve(&address, &json!({}), 2);
    assert!(!returns(&browser, &back).await);
    // An answer for another browser, as in an attempt to sign someone in as the attacker.
    let attacker = Browser::new(&setting.app);
    let address = setting.start(&attacker).await;
    let back = setting.company.approve(&address, &json!({}), 1);
    assert!(!returns(&Browser::new(&setting.app), &back).await);
    setting.start(&browser).await;
    assert!(!returns(&browser, &back).await);
    // The right browser succeeds, but only once.
    assert!(returns(&attacker, &back).await);
    assert!(!returns(&attacker, &back).await);
    // Refused by the person or the company.
    let address = setting.start(&browser).await;
    let state = Url::parse(&address).unwrap();
    let state = state.query_pairs().find(|(name, _)| name == "state");
    let back = format!(
        "/api/auth/company/{}/callback?error=access_denied&state={}",
        setting.provider,
        state.unwrap().1
    );
    assert!(!returns(&browser, &back).await);
    // The provider names itself, or somebody else.
    for (issuer, expected) in [
        ("https://other.example.com", false),
        (setting.company.issuer.as_str(), true),
    ] {
        let address = setting.start(&browser).await;
        let back = setting.company.approve(&address, &json!({}), 1);
        let back = format!("{back}&iss={issuer}");
        assert_eq!(returns(&browser, &back).await, expected);
    }
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn employees_create_accounts_only_if_allowed(pool: PgPool) {
    let setting = Setting::new(pool.clone()).await;
    let browser = Browser::new(&setting.app);
    let begin = async |email: &str| {
        let (_, start) = Registration::start(email, "", PASSWORD).unwrap();
        browser.post("/api/auth/register/start", &start).await
    };
    assert!(setting.visit(&browser, &json!({})).await);
    begin("bob@example.com")
        .await
        .fails(StatusCode::FORBIDDEN, "registrationClosed");
    let reply = setting.configure(&json!({"registers": true})).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    // Only for the own address.
    begin("carol@example.com")
        .await
        .fails(StatusCode::FORBIDDEN, "registrationClosed");
    browser.register_with("bob@example.com", "", PASSWORD).await;
    let linked: i64 = sqlx::query_scalar("SELECT count(*) FROM identities")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(linked, 1);
    let administrators: i64 =
        sqlx::query_scalar("SELECT count(*) FROM accounts WHERE administrator")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(administrators, 1);
    // One person, one account: also with another address later.
    let second = json!({"email": "bob2@example.com"});
    assert!(setting.visit(&browser, &second).await);
    let found: ProvenIdentity = browser
        .call(Method::GET, "/api/auth/company", &())
        .await
        .json();
    assert_eq!(
        (found.email.as_str(), found.registers),
        ("bob@example.com", false)
    );
    let (state, start) = Registration::start("bob2@example.com", "", PASSWORD).unwrap();
    let challenge = browser
        .post("/api/auth/register/start", &start)
        .await
        .json();
    let (finish, _) = state.finish(&challenge, "Personal").unwrap();
    browser
        .post("/api/auth/register/finish", &finish)
        .await
        .fails(StatusCode::CONFLICT, "conflict");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn providers_are_configured_by_administrators_only(pool: PgPool) {
    let setting = Setting::new(pool.clone()).await;
    let state: SetupState = Browser::new(&setting.app)
        .call(Method::GET, "/api/setup", &())
        .await
        .json();
    assert_eq!(state.providers[0].name, "Example Ltd");
    // The secret is neither returned nor readable in the database.
    let list = setting
        .admin
        .call(Method::GET, "/api/admin/identity-providers", &())
        .await;
    assert!(
        !String::from_utf8(list.body.clone())
            .unwrap()
            .contains(SECRET)
    );
    let dump: String =
        sqlx::query_scalar("SELECT string_agg(t::text, '') FROM identity_providers t")
            .fetch_one(&pool)
            .await
            .unwrap();
    let hex: String = SECRET.bytes().map(|byte| format!("{byte:02x}")).collect();
    assert!(!dump.contains(SECRET) && !dump.contains(&hex));

    for wrong in [
        json!({"issuer": "http://login.example.com"}),
        json!({"domains": []}),
        json!({"domains": ["*"]}),
        json!({"name": " "}),
        // The stored secret must not go to another provider.
        json!({"issuer": "https://login.example.com", "clientSecret": null, "enabled": false}),
    ] {
        setting
            .configure(&wrong)
            .await
            .fails(StatusCode::BAD_REQUEST, "badRequest");
    }
    setting
        .configure(&json!({"issuer": format!("{}/other", setting.company.issuer)}))
        .await
        .fails(StatusCode::BAD_GATEWAY, "providerUnavailable");
    let kept = setting.configure(&json!({"clientSecret": null})).await;
    assert_eq!(kept.status, StatusCode::NO_CONTENT);
    let browser = Browser::new(&setting.app);
    assert!(setting.visit(&browser, &json!({})).await);

    setting.company.basic.store(true, Ordering::Relaxed);
    // Saving asks the provider again. Otherwise that takes up to a minute.
    let kept = setting.configure(&json!({"clientSecret": null})).await;
    assert_eq!(kept.status, StatusCode::NO_CONTENT);
    assert!(setting.visit(&browser, &json!({})).await);

    // Entra ID does not say whether addresses are verified. Believing it is a choice.
    let silent = json!({"email_verified": null});
    let reply = setting.configure(&json!({"trustsEmail": true})).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert!(setting.visit(&browser, &silent).await);
    let denied = json!({"email_verified": false});
    assert!(!setting.visit(&browser, &denied).await);

    let mut bob = Browser::new(&setting.app);
    bob.register("bob@example.com", PASSWORD).await;
    bob.sign_in("bob@example.com", PASSWORD).await.unwrap();
    let path = format!("/api/admin/identity-providers/{}", setting.provider);
    let account = Uuid::new_v4();
    for (method, path) in [
        (Method::GET, "/api/admin/identity-providers".to_owned()),
        (Method::DELETE, path.clone()),
        (
            Method::DELETE,
            format!("/api/admin/accounts/{account}/identities"),
        ),
    ] {
        bob.call(method, &path, &())
            .await
            .fails(StatusCode::NOT_FOUND, "notFound");
    }
    sqlx::query("UPDATE sessions SET confirmed_at = now() - interval '1 hour'")
        .execute(&pool)
        .await
        .unwrap();
    setting
        .configure(&json!({}))
        .await
        .fails(StatusCode::FORBIDDEN, "confirmationRequired");
    setting.admin.confirm(ADMIN, PASSWORD).await;
    let reply = setting.admin.call(Method::DELETE, &path, &()).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let start = format!("/api/auth/company/{}/start", setting.provider);
    browser
        .post(&start, &())
        .await
        .fails(StatusCode::NOT_FOUND, "notFound");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_wrong_second_factor_links_nothing(pool: PgPool) {
    let setting = Setting::new(pool.clone()).await;
    let mut bob = Browser::new(&setting.app);
    bob.register("bob@example.com", PASSWORD).await;
    bob.sign_in("bob@example.com", PASSWORD).await.unwrap();
    bob.enrol().await;
    assert!(setting.visit(&bob, &json!({})).await);
    let (_, reply) = bob.prove("bob@example.com", PASSWORD).await.unwrap();
    let challenge = reply.json::<LoginResult>().second_factor.unwrap();
    bob.answer(&challenge, "AAAA-AAAA-AAAA-AAAA")
        .await
        .fails(StatusCode::FORBIDDEN, "wrongCode");
    let linked = "SELECT count(*) FROM identities";
    let count: i64 = sqlx::query_scalar(linked).fetch_one(&pool).await.unwrap();
    assert_eq!(count, 0);
    let code = bob.backup_codes.pop().unwrap();
    bob.accept(&bob.answer(&challenge, &code).await);
    let count: i64 = sqlx::query_scalar(linked).fetch_one(&pool).await.unwrap();
    assert_eq!(count, 1);
}
