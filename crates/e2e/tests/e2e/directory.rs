//! Signing in with the password of a directory, against a real OpenLDAP that has the
//! attributes of Active Directory. `scripts/test-directory.mjs` starts it.

use std::collections::HashSet;

use axum::{
    Router,
    http::{Method, StatusCode},
};
use cyphrnex_client::protocol::{Events, ProvenIdentity, SetupState};
use cyphrnex_server::{AppState, MIGRATOR, router, synchronize};
use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Mod};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{ADMIN, Browser, PASSWORD, Reply, administrator, config, secret_file};

const PLAIN: &str = "ldap://127.0.0.1:55389";
const ENCRYPTED: &str = "ldaps://127.0.0.1:55636";
pub(crate) const DIRECTORY_PASSWORD: &str = "synthetic directory password";
const SEARCH_PASSWORD: &str = "synthetic search password";

/// A part of the directory that belongs to one test.
struct Office {
    ldap: Ldap,
    base: String,
}

impl Office {
    async fn open() -> Self {
        assert!(
            std::env::var_os("SSL_CERT_FILE").is_some(),
            "run scripts/test-directory.mjs first, and set what it prints"
        );
        let settings = LdapConnSettings::new().set_starttls(true);
        let (connection, mut ldap) = LdapConnAsync::with_settings(settings, PLAIN).await.unwrap();
        tokio::spawn(async move { connection.drive().await });
        ldap.simple_bind("cn=admin,dc=example,dc=com", "synthetic")
            .await
            .unwrap()
            .success()
            .unwrap();
        let id = Uuid::new_v4();
        let mut office = Self {
            ldap,
            base: format!("ou={id},dc=example,dc=com"),
        };
        let unit = vec![
            ("objectClass", HashSet::from(["organizationalUnit"])),
            ("ou", HashSet::from([id.to_string().leak() as &str])),
        ];
        let result = office.ldap.add(&office.base, unit).await.unwrap();
        result.success().unwrap();
        office
            .add("search", &[("userPassword", SEARCH_PASSWORD)])
            .await;
        for (name, control) in [("bob", "512"), ("carol", "514")] {
            office.employ(name, control).await;
        }
        office
    }

    fn name_of(&self, name: &str) -> String {
        format!("cn={name},{}", self.base)
    }

    async fn add(&mut self, name: &str, attributes: &[(&str, &str)]) {
        let mut entry = vec![
            (
                b"objectClass".to_vec(),
                HashSet::from([b"inetOrgPerson".to_vec(), b"syntheticUser".to_vec()]),
            ),
            (b"cn".to_vec(), HashSet::from([name.as_bytes().to_vec()])),
            (b"sn".to_vec(), HashSet::from([name.as_bytes().to_vec()])),
        ];
        for (key, value) in attributes {
            let value = value.as_bytes().to_vec();
            entry.push((key.as_bytes().to_vec(), HashSet::from([value])));
        }
        let result = self.ldap.add(&self.name_of(name), entry).await.unwrap();
        result.success().unwrap();
    }

    async fn employ(&mut self, name: &str, control: &str) {
        self.add(
            name,
            &[
                ("mail", &format!("{name}@example.com")),
                ("uid", name),
                ("sAMAccountName", &format!("{name}.sam")),
                ("userPrincipalName", &format!("{name}@corp.example.com")),
                ("userAccountControl", control),
                ("userPassword", DIRECTORY_PASSWORD),
            ],
        )
        .await;
        // Not valid text, like almost every real one.
        let guid = [&[0xff, 0x00, 0x2a], Uuid::new_v4().as_bytes().as_slice()].concat();
        let change = Mod::Replace(b"objectGUID".to_vec(), HashSet::from([guid]));
        let name = self.name_of(name);
        let result = self.ldap.modify(&name, vec![change]).await.unwrap();
        result.success().unwrap();
    }

    async fn set(&mut self, name: &str, attribute: &str, value: &str) {
        let name = self.name_of(name);
        let change = Mod::Replace(attribute, HashSet::from([value]));
        let result = self.ldap.modify(&name, vec![change]).await.unwrap();
        result.success().unwrap();
    }

    async fn dismiss(&mut self, name: &str) {
        let name = self.name_of(name);
        self.ldap.delete(&name).await.unwrap().success().unwrap();
    }
}

pub(crate) struct Setting {
    pub(crate) app: Router,
    state: AppState,
    admin: Browser,
    office: Office,
    provider: Uuid,
}

impl Setting {
    pub(crate) async fn new(pool: PgPool) -> Self {
        let state = AppState::new(&config(secret_file()), pool).await.unwrap();
        let app = router(state.clone());
        let setting = Self {
            admin: administrator(&app).await,
            office: Office::open().await,
            provider: Uuid::new_v4(),
            app,
            state,
        };
        let reply = setting.configure(&json!({})).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.error());
        setting
    }

    async fn configure(&self, changes: &Value) -> Reply {
        let mut body = json!({
            "name": "Office", "issuer": ENCRYPTED, "clientId": self.office.name_of("search"),
            "clientSecret": SEARCH_PASSWORD, "domains": ["example.com"], "trustsEmail": true,
            "registers": false, "enabled": true,
            "directory": {
                "base": self.office.base, "filter": "(uid=*)", "disables": true,
            },
        });
        for (name, value) in changes.as_object().unwrap() {
            match (value, &mut body[name]) {
                (Value::Object(changes), Value::Object(old)) => old.extend(changes.clone()),
                (_, old) => *old = value.clone(),
            }
        }
        let path = format!("/api/admin/identity-providers/{}", self.provider);
        self.admin.call(Method::PUT, &path, &body).await
    }

    pub(crate) async fn ask(&self, browser: &Browser, name: &str, password: &str) -> Reply {
        let path = format!("/api/auth/company/{}/directory", self.provider);
        let body = json!({"name": name, "password": password});
        browser.post(&path, &body).await
    }

    async fn enter(&self, browser: &Browser, name: &str) {
        let reply = self.ask(browser, name, DIRECTORY_PASSWORD).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT, "{name}");
    }

    async fn require(&self) {
        let reply = self.admin.call(Method::GET, "/api/admin/policies", &());
        let mut policies: Value = reply.await.json();
        policies["companySignInRequired"] = json!(true);
        let reply = self
            .admin
            .call(Method::PUT, "/api/admin/policies", &policies)
            .await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT);
    }

    async fn is_disabled(&self, email: &str) -> bool {
        let accounts = self.admin.people().await.accounts;
        accounts.iter().find(|a| a.email == email).unwrap().disabled
    }
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn the_password_of_the_directory_proves_an_identity(pool: PgPool) {
    let mut setting = Setting::new(pool.clone()).await;
    let mut bob = Browser::new(&setting.app);
    bob.register("bob@example.com", PASSWORD).await;
    setting.require().await;
    let state: SetupState = bob.call(Method::GET, "/api/setup", &()).await.json();
    assert!(state.providers[0].directory);

    // The first one links, the others are the same person.
    for name in ["bob@example.com", "BOB", "bob.sam", "bob@corp.example.com"] {
        setting.enter(&bob, name).await;
        // Still no session without the master password.
        bob.call(Method::GET, "/api/vault", &())
            .await
            .fails(StatusCode::UNAUTHORIZED, "unauthenticated");
        bob.sign_in("bob@example.com", PASSWORD).await.unwrap();
        bob.cookie.replace(None);
    }
    let (_, reply) = bob.prove("bob@example.com", PASSWORD).await.unwrap();
    reply.fails(StatusCode::FORBIDDEN, "companySignInRequired");

    // The identifier decides, not the address.
    setting
        .office
        .set("bob", "mail", "robert@example.com")
        .await;
    setting.enter(&bob, "bob").await;
    let found: ProvenIdentity = bob.call(Method::GET, "/api/auth/company", &()).await.json();
    assert_eq!(found.email, "bob@example.com");
    setting.office.dismiss("bob").await;
    setting.office.employ("bob", "512").await;
    setting.enter(&bob, "bob").await;
    let (_, reply) = bob.prove("bob@example.com", PASSWORD).await.unwrap();
    reply.fails(StatusCode::FORBIDDEN, "companySignInRequired");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn wrong_answers_prove_nothing(pool: PgPool) {
    let mut setting = Setting::new(pool).await;
    let browser = Browser::new(&setting.app);
    // The same name as an attribute of somebody else.
    setting.office.employ("eve", "512").await;
    setting.office.employ("mallory", "512").await;
    setting.office.set("mallory", "sAMAccountName", "eve").await;
    setting.office.employ("dave", "512").await;
    setting.office.set("dave", "mail", "dave@example.org").await;
    for (name, password) in [
        ("bob", "wrong"),
        // Directories treat this as an anonymous connection, which succeeds.
        ("bob", ""),
        ("nobody", DIRECTORY_PASSWORD),
        ("*", DIRECTORY_PASSWORD),
        ("bob)(uid=*", DIRECTORY_PASSWORD),
        // Disabled in Active Directory. OpenLDAP itself would accept the password.
        ("carol", DIRECTORY_PASSWORD),
        // Two people.
        ("eve", DIRECTORY_PASSWORD),
        // Another domain.
        ("dave", DIRECTORY_PASSWORD),
        // The account for searching does not match the filter.
        ("search", SEARCH_PASSWORD),
    ] {
        let reply = setting.ask(&browser, name, password).await;
        reply.fails(StatusCode::FORBIDDEN, "invalidCredentials");
        assert_eq!(reply.cookie, None, "{name}");
    }
    // Nobody can lock a person out of the directory by guessing here.
    for _ in 0..3 {
        setting.ask(&browser, "bob", "wrong").await;
    }
    setting
        .ask(&browser, "Bob", DIRECTORY_PASSWORD)
        .await
        .fails(StatusCode::TOO_MANY_REQUESTS, "tooManyAttempts");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn accounts_end_when_people_leave(pool: PgPool) {
    let mut setting = Setting::new(pool.clone()).await;
    setting.office.employ("erin", "512").await;
    let mut browsers = Vec::new();
    for name in ["bob", "erin"] {
        let email = format!("{name}@example.com");
        let mut browser = Browser::new(&setting.app);
        browser.register(&email, PASSWORD).await;
        setting.enter(&browser, name).await;
        browser.sign_in(&email, PASSWORD).await.unwrap();
        browsers.push(browser);
    }
    // Administrators never lose access through a directory.
    setting.office.employ("admin", "512").await;
    let mut again = Browser::new(&setting.app);
    again.backup_codes.clone_from(&setting.admin.backup_codes);
    setting.enter(&again, "admin").await;
    again.open(ADMIN, PASSWORD).await.unwrap();
    setting.office.dismiss("admin").await;

    synchronize(&setting.state).await.unwrap();
    assert!(!setting.is_disabled("bob@example.com").await);
    assert!(!setting.is_disabled(ADMIN).await);

    // A directory that suddenly looks empty is a mistake, not a mass dismissal.
    sqlx::query("UPDATE identity_providers SET directory_filter = '(uid=nobody)'")
        .execute(&pool)
        .await
        .unwrap();
    synchronize(&setting.state).await.unwrap();
    sqlx::query("UPDATE identity_providers SET directory_filter = '(uid=*)', issuer = $1")
        .bind("ldaps://127.0.0.1:1")
        .execute(&pool)
        .await
        .unwrap();
    synchronize(&setting.state).await.unwrap();
    assert!(!setting.is_disabled("bob@example.com").await);
    let reply = setting.configure(&json!({})).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    // That changed the address, which removed the links.
    for (browser, name) in browsers.iter_mut().zip(["bob", "erin"]) {
        setting.enter(browser, name).await;
        let email = format!("{name}@example.com");
        browser.sign_in(&email, PASSWORD).await.unwrap();
    }

    setting.office.set("bob", "userAccountControl", "514").await;
    setting.office.dismiss("erin").await;
    synchronize(&setting.state).await.unwrap();
    for (browser, email) in browsers.iter().zip(["bob@example.com", "erin@example.com"]) {
        assert!(setting.is_disabled(email).await, "{email}");
        browser
            .call(Method::GET, "/api/vault", &())
            .await
            .fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    }
    assert!(!setting.is_disabled(ADMIN).await);
    let events: Events = setting
        .admin
        .call(Method::GET, "/api/admin/events?kind=accountChanged", &())
        .await
        .json();
    let automatic = events.events.iter().filter(|e| e.actor.is_empty());
    assert_eq!(automatic.count(), 2);

    // Coming back needs the decision of an administrator.
    setting.office.set("bob", "userAccountControl", "512").await;
    synchronize(&setting.state).await.unwrap();
    assert!(setting.is_disabled("bob@example.com").await);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn connections_are_always_encrypted_and_verified(pool: PgPool) {
    let setting = Setting::new(pool.clone()).await;
    // StartTLS, on the port for unencrypted connections.
    setting
        .configure(&json!({"issuer": PLAIN, "clientSecret": null}))
        .await
        .fails(StatusCode::BAD_REQUEST, "badRequest");
    let changes = json!({"issuer": PLAIN, "clientSecret": SEARCH_PASSWORD});
    assert_eq!(
        setting.configure(&changes).await.status,
        StatusCode::NO_CONTENT
    );
    for wrong in [
        // The certificate is for another name.
        json!({"issuer": "ldaps://localhost:55636"}),
        json!({"issuer": "ldap://localhost:55389"}),
        // Not encrypted at all.
        json!({"issuer": "ldaps://127.0.0.1:55389"}),
        json!({"clientSecret": "wrong"}),
        json!({"directory": {"filter": "(uid=nobody)"}}),
        json!({"directory": {"filter": "(uid=*"}, "name": "Broken)"}),
        json!({"directory": {"base": "dc=example,dc=org"}}),
    ] {
        let reply = setting.configure(&wrong).await;
        let expected = [StatusCode::BAD_GATEWAY, StatusCode::BAD_REQUEST];
        assert!(expected.contains(&reply.status), "{wrong} {}", reply.status);
    }
    for wrong in [
        json!({"issuer": "https://login.example.com"}),
        json!({"directory": null}),
        json!({"directory": {"base": ""}}),
        json!({"directory": {"filter": "uid=*"}}),
    ] {
        let reply = setting.configure(&wrong).await;
        reply.fails(StatusCode::BAD_REQUEST, "badRequest");
    }
    // The other kind of sign-in does not work with it.
    let browser = Browser::new(&setting.app);
    let path = format!("/api/auth/company/{}/start", setting.provider);
    browser
        .post(&path, &())
        .await
        .fails(StatusCode::NOT_FOUND, "notFound");
}
