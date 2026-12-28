//! Passkeys that open the vault, see ADR 0024. A synthetic one signs here. The browser tests
//! use the one of Chromium.

use axum::http::{Method, StatusCode};
use cyphrnex_client::{
    ClientError, PasswordChange, Vault, open_with_passkey,
    protocol::{
        AccountSecurity, KeyMaterial, LoginResult, PasskeyChallenge, PasskeyEnrolment,
        ProvenIdentity, RegistrationChallenge, Session, SessionOwner,
    },
    wrap_for_passkey,
};
use cyphrnex_server::MIGRATOR;
use data_encoding::BASE64URL_NOPAD;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use crate::{Browser, ORIGIN, PASSWORD, Reply, company::Setting, server};

const BOB: &str = "bob@example.com";
const START: &str = "/api/account/unlock/start";
const FINISH: &str = "/api/account/unlock/finish";
const SIGN_IN: &str = "/api/auth/passkey/start";
const SIGNED_IN: &str = "/api/auth/passkey/finish";
/// Somebody was there, and showed a finger, a face or a PIN.
const VERIFIED: u8 = 0b101;

/// What an authenticator keeps for one website.
struct Passkey {
    key: SigningKey,
    id: [u8; 16],
    /// What `prf` returns. Never sent to the server.
    output: [u8; 32],
}

fn encode(bytes: &[u8]) -> String {
    BASE64URL_NOPAD.encode(bytes)
}

fn client_data(kind: &str, options: &Value, origin: &str) -> Vec<u8> {
    let challenge = &options["publicKey"]["challenge"];
    let data = json!({"type": kind, "challenge": challenge, "origin": origin});
    data.to_string().into_bytes()
}

impl Passkey {
    fn new(seed: u8) -> Self {
        Self {
            key: SigningKey::from_slice(&[seed; 32]).unwrap(),
            id: [seed; 16],
            output: [seed ^ 0xff; 32],
        }
    }

    fn data(flags: u8, counter: u8) -> Vec<u8> {
        let mut data = Sha256::digest(b"vault.example.com").to_vec();
        data.extend([flags, 0, 0, 0, counter]);
        data
    }

    /// The answer of `navigator.credentials.create`, without an attestation.
    fn create(&self, options: &Value) -> Value {
        let mut data = Self::data(VERIFIED | 0b100_0000, 0);
        data.extend([0; 16]);
        data.extend([0, 16]);
        data.extend(self.id);
        let point = self.key.verifying_key().to_sec1_point(false);
        // A COSE key: elliptic curve, ES256, P-256, x and y.
        data.extend([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32]);
        data.extend_from_slice(point.x().unwrap());
        data.extend([0x22, 0x58, 32]);
        data.extend_from_slice(point.y().unwrap());

        let mut object = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".to_vec();
        object.push(data.len().try_into().unwrap());
        object.extend(data);
        json!({
            "id": encode(&self.id), "rawId": encode(&self.id), "type": "public-key",
            "response": {
                "clientDataJSON": encode(&client_data("webauthn.create", options, ORIGIN)),
                "attestationObject": encode(&object),
            },
            "clientExtensionResults": {},
        })
    }

    /// The answer of `navigator.credentials.get`.
    fn get(&self, options: &Value, flags: u8, counter: u8, origin: &str) -> Value {
        let client = client_data("webauthn.get", options, origin);
        let data = Self::data(flags, counter);
        let signed = [data.as_slice(), &Sha256::digest(&client)].concat();
        let signature: Signature = self.key.sign(&signed);
        json!({
            "id": encode(&self.id), "rawId": encode(&self.id), "type": "public-key",
            "response": {
                "clientDataJSON": encode(&client),
                "authenticatorData": encode(&data),
                "signature": encode(signature.to_der().as_bytes()),
            },
            "clientExtensionResults": {},
        })
    }

    /// Adds it to the account, to open the vault with it if there is one.
    async fn add(&self, browser: &Browser, vault: Option<&Vault>) -> Reply {
        let unlock = vault.map(|vault| wrap_for_passkey(vault, &self.output).unwrap());
        self.add_with(browser, &json!(unlock)).await
    }

    async fn add_with(&self, browser: &Browser, unlock: &Value) -> Reply {
        let start = browser.post("/api/account/passkeys/start", &()).await;
        let start: PasskeyEnrolment = start.json();
        let body = json!({
            "attempt": start.attempt, "name": "Synthetic", "unlock": unlock,
            "credential": self.create(&start.options),
        });
        browser.post("/api/account/passkeys/finish", &body).await
    }

    async fn answer(&self, browser: &Browser, start: &str, finish: &str, counter: u8) -> Reply {
        let asked: PasskeyChallenge = browser.post(start, &()).await.json();
        let passkey = self.get(&asked.options, VERIFIED, counter, ORIGIN);
        let body = json!({"attempt": asked.attempt, "passkey": passkey});
        browser.post(finish, &body).await
    }
}

async fn owner(browser: &Browser) -> Option<SessionOwner> {
    let reply = browser.call(Method::GET, "/api/auth/session", &()).await;
    reply.json()
}

/// What the client does when it locks.
async fn lock(browser: &Browser) {
    let reply = browser.call(Method::DELETE, "/api/account/confirm", &());
    assert_eq!(reply.await.status, StatusCode::NO_CONTENT);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_passkey_opens_a_locked_vault(pool: PgPool) {
    let app = server(pool).await;
    let mut bob = Browser::new(&app);
    bob.register(BOB, PASSWORD).await;
    let vault = bob.sign_in(BOB, PASSWORD).await.unwrap();

    // One that is only a second factor does not open anything.
    let factor = Passkey::new(1);
    assert_eq!(factor.add(&bob, None).await.status, StatusCode::OK);
    assert!(!owner(&bob).await.unwrap().passkey);
    bob.post(START, &())
        .await
        .fails(StatusCode::NOT_FOUND, "notFound");

    let passkey = Passkey::new(2);
    let reply = passkey.add(&bob, Some(&vault)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.error());
    assert!(owner(&bob).await.unwrap().passkey);
    let security = bob.call(Method::GET, "/api/account/security", &()).await;
    let security: AccountSecurity = security.json();
    let unlocks: Vec<_> = security.passkeys.iter().map(|key| key.unlocks).collect();
    assert_eq!(unlocks, [false, true]);

    lock(&bob).await;
    let before = bob.cookie.borrow().clone();
    let reply = passkey.answer(&bob, START, FINISH, 1).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.error());
    let session: Session = reply.json();
    let opened = open_with_passkey(&passkey.output, &session).unwrap();
    assert_eq!(opened.account(), vault.account());
    // What the server stores is worthless without the passkey.
    let other = open_with_passkey(&factor.output, &session);
    assert_eq!(other.err(), Some(ClientError::UntrustedServer));
    // It counts like the master password, and an old copy of the cookie does not.
    let reply = bob.call(Method::GET, "/api/account/keys", &()).await;
    assert_eq!(reply.status, StatusCode::OK);
    let after = bob.cookie.replace(before);
    bob.post(START, &())
        .await
        .fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    bob.cookie.replace(after);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn wrong_answers_open_nothing(pool: PgPool) {
    let app = server(pool).await;
    let mut bob = Browser::new(&app);
    bob.register(BOB, PASSWORD).await;
    let vault = bob.sign_in(BOB, PASSWORD).await.unwrap();
    let passkey = Passkey::new(1);
    let backup: Value = passkey.add(&bob, Some(&vault)).await.json();
    let factor = Passkey::new(2);
    assert_eq!(factor.add(&bob, None).await.status, StatusCode::OK);
    lock(&bob).await;

    let mut thief = Passkey::new(3);
    thief.id = passkey.id;
    let foreign = "https://evil.example.com";
    for (key, flags, origin) in [
        // Nobody showed a finger, a face or a PIN.
        (&passkey, 0b001, ORIGIN),
        (&passkey, VERIFIED, foreign),
        (&thief, VERIFIED, ORIGIN),
        // Belongs to the account, but was not asked for.
        (&factor, VERIFIED, ORIGIN),
    ] {
        let asked: PasskeyChallenge = bob.post(START, &()).await.json();
        let answer = key.get(&asked.options, flags, 1, origin);
        let body = json!({"attempt": asked.attempt, "passkey": answer});
        let reply = bob.post(FINISH, &body).await;
        reply.fails(StatusCode::FORBIDDEN, "wrongCode");
        // Each question can be answered once.
        let answer = passkey.get(&asked.options, VERIFIED, 1, ORIGIN);
        let body = json!({"attempt": asked.attempt, "passkey": answer});
        let reply = bob.post(FINISH, &body).await;
        reply.fails(StatusCode::GONE, "attemptExpired");
    }
    // Nothing of this confirmed the session.
    let reply = bob.call(Method::GET, "/api/account/session", &()).await;
    reply.fails(StatusCode::FORBIDDEN, "confirmationRequired");

    // An answer counts in the session that was asked, not in another one of the same person.
    let mut second = Browser::new(&app);
    let codes = backup["codes"].as_array().unwrap();
    second.backup_codes = vec![codes[0].as_str().unwrap().into()];
    second.sign_in(BOB, PASSWORD).await.unwrap();
    let asked: PasskeyChallenge = bob.post(START, &()).await.json();
    let answer = passkey.get(&asked.options, VERIFIED, 1, ORIGIN);
    let body = json!({"attempt": asked.attempt, "passkey": answer});
    let reply = second.post(FINISH, &body).await;
    reply.fails(StatusCode::GONE, "attemptExpired");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn the_company_account_and_a_passkey_are_enough(pool: PgPool) {
    let setting = Setting::new(pool).await;
    let app = &setting.app;
    let mut bob = Browser::new(app);
    bob.register(BOB, PASSWORD).await;
    setting.require().await;
    assert!(setting.visit(&bob, &json!({})).await);
    let vault = bob.sign_in(BOB, PASSWORD).await.unwrap();
    let passkey = Passkey::new(1);
    let reply = passkey.add(&bob, Some(&vault)).await;
    assert_eq!(reply.status, StatusCode::OK);

    // Without the company, nobody is asked for a passkey, and with somebody else neither.
    let new = Browser::new(app);
    let reply = new.post(SIGN_IN, &()).await;
    reply.fails(StatusCode::GONE, "attemptExpired");
    let mallory = Browser::new(app);
    let own = json!({"sub": "person-9", "email": "mallory@example.com"});
    assert!(setting.visit(&mallory, &own).await);
    let reply = mallory.post(SIGN_IN, &()).await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
    // An address alone does not lead to the account either.
    let same = json!({"sub": "person-9", "email": BOB});
    assert!(setting.visit(&mallory, &same).await);
    let reply = mallory.post(SIGN_IN, &()).await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");

    assert!(setting.visit(&new, &json!({})).await);
    let found: ProvenIdentity = new.call(Method::GET, "/api/auth/company", &()).await.json();
    assert!(found.passkey);
    // Somebody else cannot use the question that Bob was asked.
    let asked: PasskeyChallenge = new.post(SIGN_IN, &()).await.json();
    let answer = passkey.get(&asked.options, VERIFIED, 1, ORIGIN);
    let body = json!({"attempt": asked.attempt, "passkey": answer});
    let reply = mallory.post(SIGNED_IN, &body).await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");

    let reply = passkey.answer(&new, SIGN_IN, SIGNED_IN, 1).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.error());
    let session = reply.json::<LoginResult>().session.unwrap();
    assert!(!session.enrolment_required);
    open_with_passkey(&passkey.output, &session).unwrap();
    let reply = new.call(Method::GET, "/api/vault", &()).await;
    assert_eq!(reply.status, StatusCode::OK);
    // The proof of the company counts once.
    let reply = new.post(SIGN_IN, &()).await;
    reply.fails(StatusCode::GONE, "attemptExpired");

    // A disabled account stays closed.
    assert!(setting.visit(&new, &json!({})).await);
    let reply = setting.admin.change(vault.account(), false, true).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let asked = new.post(SIGN_IN, &()).await;
    let asked: PasskeyChallenge = asked.json();
    let answer = passkey.get(&asked.options, VERIFIED, 2, ORIGIN);
    let body = json!({"attempt": asked.attempt, "passkey": answer});
    let reply = new.post(SIGNED_IN, &body).await;
    assert_ne!(reply.status, StatusCode::OK);
    assert_eq!(reply.cookie, None);
}

/// Whoever took over the company account must not lock out who knows the master password.
#[sqlx::test(migrator = "MIGRATOR")]
async fn wrong_passkeys_do_not_stop_the_master_password(pool: PgPool) {
    let setting = Setting::new(pool.clone()).await;
    let app = &setting.app;
    let mut bob = Browser::new(app);
    bob.register(BOB, PASSWORD).await;
    assert!(setting.visit(&bob, &json!({})).await);
    let vault = bob.sign_in(BOB, PASSWORD).await.unwrap();
    let passkey = Passkey::new(1);
    let backup: Value = passkey.add(&bob, Some(&vault)).await.json();

    let thief = Browser::new(app);
    assert!(setting.visit(&thief, &json!({})).await);
    let mut wrong = Passkey::new(2);
    wrong.id = passkey.id;
    for _ in 0..10 {
        let reply = wrong.answer(&thief, SIGN_IN, SIGNED_IN, 1).await;
        reply.fails(StatusCode::FORBIDDEN, "wrongCode");
    }
    let reply = wrong.answer(&thief, SIGN_IN, SIGNED_IN, 1).await;
    reply.fails(StatusCode::TOO_MANY_REQUESTS, "tooManyAttempts");

    // Neither another session nor the master password with a second factor is affected.
    let reply = passkey.answer(&bob, START, FINISH, 1).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.error());
    let mut again = Browser::new(app);
    let codes = backup["codes"].as_array().unwrap();
    again.backup_codes = vec![codes[0].as_str().unwrap().into()];
    again.sign_in(BOB, PASSWORD).await.unwrap();
    // The notice must not claim that somebody knows the master password.
    let events = "SELECT count(*) FROM events WHERE kind = $1";
    for (kind, expected) in [("wrongPasskey", 10), ("wrongSecondFactor", 0)] {
        let found = sqlx::query_scalar::<_, i64>(events).bind(kind);
        assert_eq!(found.fetch_one(&pool).await.unwrap(), expected, "{kind}");
    }
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn new_keys_take_the_vault_from_passkeys(pool: PgPool) {
    let app = server(pool).await;
    let mut bob = Browser::new(&app);
    bob.register(BOB, PASSWORD).await;
    let vault = bob.sign_in(BOB, PASSWORD).await.unwrap();
    let passkey = Passkey::new(1);
    let mut unlock = json!(wrap_for_passkey(&vault, &passkey.output).unwrap());
    // A key of another version could never be opened.
    unlock["keyVersion"] = json!(2);
    let reply = passkey.add_with(&bob, &unlock).await;
    reply.fails(StatusCode::CONFLICT, "conflict");
    unlock["wrappedAccountKey"] = json!("AAAA");
    let reply = passkey.add_with(&bob, &unlock).await;
    reply.fails(StatusCode::BAD_REQUEST, "badRequest");
    let backup: Value = passkey.add(&bob, Some(&vault)).await.json();
    assert!(owner(&bob).await.unwrap().passkey);

    let (state, message) = PasswordChange::start(&vault, "another synthetic password").unwrap();
    let challenge = bob.post("/api/account/password/start", &message).await;
    let challenge: RegistrationChallenge = challenge.json();
    let material = bob.call(Method::GET, "/api/account/keys", &()).await;
    let material: KeyMaterial = material.json();
    let made = state.finish_with_new_keys(&vault, &challenge, &material);
    let (finish, _) = made.unwrap();
    let reply = bob.post("/api/account/password/finish", &finish).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.error());

    let codes = backup["codes"].as_array().unwrap();
    bob.backup_codes = vec![codes[0].as_str().unwrap().into()];
    bob.sign_in(BOB, "another synthetic password")
        .await
        .unwrap();
    // It stays a second factor, but would open the old key only.
    assert!(!owner(&bob).await.unwrap().passkey);
    let reply = bob.post(START, &()).await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
}
