//! Restoring access with the help of an organization, and new account keys.

use axum::http::{Method, StatusCode};
use cyphrnex_client::{
    ClientError, ExposeSecret, PasswordChange, Recovery, RecoverySummary,
    protocol::{
        KeyMaterial, RecoverAccount, RecoverChallenge, RecoverFinish, RecoveryKeys,
        RegistrationChallenge, Role,
    },
};
use cyphrnex_server::MIGRATOR;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    Browser, PASSWORD, Reply, draft, server,
    teams::{Person, done},
};

const NEW_PASSWORD: &str = "another master password";

/// An owner who is an officer, a second officer and a member.
struct Team {
    app: axum::Router,
    organization: Uuid,
    alice: Person,
    bob: Person,
    carol: Person,
}

impl Team {
    async fn new(pool: PgPool) -> Self {
        let app = server(pool).await;
        let mut alice = Person::first(&app).await;
        let organization = alice.create_organization("Example Ltd").await;
        let bob = alice.add(organization, "bob@example.com", Role::Member);
        let bob = Box::pin(bob).await;
        let carol = alice.add(organization, "carol@example.com", Role::Member);
        let carol = Box::pin(carol).await;
        Self {
            app,
            organization,
            alice,
            bob,
            carol,
        }
    }

    fn path(&self, rest: &str) -> String {
        format!("/api/organizations/{}/recovery{rest}", self.organization)
    }

    async fn sync(&mut self) {
        for person in [&mut self.alice, &mut self.bob, &mut self.carol] {
            person.sync().await;
        }
    }

    async fn set_up(&mut self) {
        let officers = [self.alice.vault.account(), self.bob.vault.account()];
        let body = self
            .alice
            .vault
            .set_up_recovery(self.organization, &officers);
        let body = serde_json::to_value(body.unwrap()).unwrap();
        done(&self.alice.call(Method::PUT, &self.path(""), &body).await);
        self.sync().await;
    }

    async fn enrol(&mut self) {
        let recovery = summary(&self.carol).unwrap().id;
        let body = self.carol.vault.enrol_recovery(self.organization, recovery);
        let body = serde_json::to_value(body.unwrap()).unwrap();
        let path = self.path("/enrolment");
        done(&self.carol.call(Method::PUT, &path, &body).await);
        self.sync().await;
    }

    /// Bob asks for Carol. Returns the path of the request.
    async fn ask(&mut self) -> String {
        let body = json!({"account": self.carol.vault.account()});
        let path = self.path("/requests");
        done(&self.bob.call(Method::POST, &path, &body).await);
        self.sync().await;
        let id = summary(&self.bob).unwrap().requests[0].id;
        self.path(&format!("/requests/{id}"))
    }

    async fn approve(&self, request: &str) -> Reply {
        self.alice
            .browser
            .post(&format!("{request}/approve"), &())
            .await
    }

    /// Bob makes the code.
    async fn prepare(&self, request: &str) -> String {
        let keys = self.bob.browser.post(&format!("{request}/keys"), &()).await;
        let keys: RecoveryKeys = keys.json();
        let carol = self.carol.vault.account();
        let made = self
            .bob
            .vault
            .recovery_code_for(self.organization, carol, &keys);
        let (credential, code) = made.unwrap();
        let body = serde_json::to_value(&credential).unwrap();
        done(&self.bob.call(Method::PUT, request, &body).await);
        code.expose_secret().to_owned()
    }

    async fn code(&mut self) -> String {
        self.set_up().await;
        self.enrol().await;
        let request = self.ask().await;
        done(&self.approve(&request).await);
        self.prepare(&request).await
    }
}

fn summary(person: &Person) -> Option<RecoverySummary> {
    person.vault.organizations().remove(0).recovery
}

async fn recover_start(browser: &Browser, email: &str, code: &str) -> (Recovery, Reply) {
    let (state, lookup) = Recovery::start(email, code, NEW_PASSWORD).unwrap();
    let reply = browser.post("/api/auth/recover/lookup", &lookup).await;
    let account: RecoverAccount = reply.json();
    let start = state.prove(&account);
    let reply = browser.post("/api/auth/recover/start", &start).await;
    (state, reply)
}

async fn recover(browser: &Browser, email: &str, code: &str) -> (RecoverFinish, String) {
    let (state, reply) = recover_start(browser, email, code).await;
    let (finish, code) = state.finish(&reply.json()).unwrap();
    (finish, code.expose_secret().to_owned())
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn two_officers_restore_access_and_the_account_key_changes(pool: PgPool) {
    let mut team = Team::new(pool.clone()).await;
    let personal = team
        .carol
        .browser
        .save(&mut team.carol.vault, draft(&json!({})));
    let personal = personal.await;
    let collection = team.alice.create_collection(team.organization, None, false);
    let collection = collection.await;
    let grants = [(&team.carol, true, false)];
    team.alice.grant(collection, &grants).await;
    team.carol.sync().await;
    team.carol.write(collection, "Written before").await;
    assert_eq!(summary(&team.carol).map(|known| known.id), None);

    team.set_up().await;
    // Members see who could read their vault before they agree.
    let seen = summary(&team.carol).unwrap();
    let mut officers: Vec<_> = seen.officers.iter().map(|o| o.email.as_str()).collect();
    officers.sort_unstable();
    assert_eq!(officers, ["admin@example.com", "bob@example.com"]);
    assert!(!seen.enrolled && !seen.officer && seen.members.is_empty());
    team.enrol().await;
    assert!(summary(&team.carol).unwrap().enrolled);
    assert_eq!(summary(&team.bob).unwrap().members.len(), 1);

    let request = team.ask().await;
    let seen = summary(&team.alice).unwrap().requests.remove(0);
    assert!(seen.approvable && !seen.own);
    let seen = summary(&team.bob).unwrap().requests.remove(0);
    assert!(!seen.approvable && seen.own);
    // Who is asked about sees it as well.
    assert_eq!(summary(&team.carol).unwrap().requests.len(), 1);
    done(&team.approve(&request).await);
    let code = team.prepare(&request).await;

    // Carol uses the code like her own.
    let mut browser = Browser::new(&team.app);
    let (finish, new_code) = recover(&browser, "carol@example.com", &code).await;
    done(&browser.post("/api/auth/recover/finish", &finish).await);
    let reply = team
        .carol
        .browser
        .call(Method::GET, "/api/vault", &())
        .await;
    reply.fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    let vault = browser.sign_in("carol@example.com", NEW_PASSWORD).await;
    let old_vault = std::mem::replace(
        &mut team.carol,
        Person {
            browser,
            vault: vault.unwrap(),
        },
    );

    // Everything is still there: own records, shared ones, and who wrote them.
    let password = team.carol.vault.reveal_field(personal, 1);
    assert_eq!(password, Ok("synthetic password"));
    assert_eq!(team.carol.titles(), ["Example", "Written before"]);
    team.alice.sync().await;
    assert_eq!(team.alice.titles(), ["Written before"]);
    team.carol.write(collection, "Written after").await;
    team.alice.sync().await;
    assert_eq!(team.alice.titles(), ["Written after", "Written before"]);
    // What the officer could read is listed until it changes.
    let exposed = |person: &Person| {
        let findings = person.vault.check_health(crate::now());
        findings.iter().filter(|finding| finding.exposed).count()
    };
    assert_eq!(exposed(&team.carol), 1);
    let change = draft(&json!({"id": personal, "title": "Changed"}));
    team.carol.browser.save(&mut team.carol.vault, change).await;
    team.carol.sync().await;
    assert_eq!(exposed(&team.carol), 0);

    // The old account key opens nothing that is written from now on.
    let mut old_vault = old_vault.vault;
    let report = old_vault.load(&team.carol.browser.fetch().await);
    assert!(report.rejected > 0 && old_vault.reveal_field(personal, 1).is_err());

    // The agreement ended together with the key, and the code works only once.
    assert!(!summary(&team.carol).unwrap().enrolled);
    let stranger = Browser::new(&team.app);
    let (_, reply) = recover_start(&stranger, "carol@example.com", &code).await;
    reply.fails(StatusCode::FORBIDDEN, "invalidCredentials");
    let (_, reply) = recover_start(&stranger, "carol@example.com", &new_code).await;
    let challenge: RecoverChallenge = reply.json();
    assert!(challenge.key_version == 2);

    // Carol can agree again, and all steps are in the log.
    team.sync().await;
    team.enrol().await;
    let kinds: Vec<String> = sqlx::query_scalar(
        "SELECT kind FROM events WHERE organization_id IS NOT NULL AND kind LIKE 'recovery%'
         ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let expected = [
        "recoverySetUp",
        "recoverySetUp",
        "recoveryAgreed",
        "recoveryRequested",
        "recoveryApproved",
        "recoveryKeysRead",
        "recoveryCompleted",
        "recoveryAgreed",
    ];
    assert_eq!(kinds, expected);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn one_officer_alone_gets_nothing(pool: PgPool) {
    let mut team = Team::new(pool.clone()).await;
    team.set_up().await;
    let recovery = summary(&team.carol).unwrap().id;
    let carol = json!({"account": team.carol.vault.account()});
    let requests = team.path("/requests");
    // Nobody agreed for Carol, so there is nothing to ask for.
    let reply = team.bob.call(Method::POST, &requests, &carol).await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
    team.enrol().await;

    let request = team.ask().await;
    let (approve, keys) = (format!("{request}/approve"), format!("{request}/keys"));
    // Only one at a time.
    let reply = team.alice.call(Method::POST, &requests, &carol).await;
    reply.fails(StatusCode::CONFLICT, "conflict");
    // Neither before the approval, nor by approving it alone.
    let reply = team.bob.browser.post(&keys, &()).await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
    let reply = team.bob.browser.post(&approve, &()).await;
    reply.fails(StatusCode::FORBIDDEN, "forbidden");
    let credential = cyphrnex_client::renew_recovery_code(&team.bob.vault)
        .unwrap()
        .0;
    let credential = serde_json::to_value(credential).unwrap();
    let reply = team.bob.call(Method::PUT, &request, &credential).await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
    // The member is no officer, and cannot approve either.
    let reply = team.carol.browser.post(&approve, &()).await;
    reply.fails(StatusCode::FORBIDDEN, "forbidden");

    done(&team.approve(&request).await);
    team.approve(&request)
        .await
        .fails(StatusCode::CONFLICT, "conflict");
    // Only the officer who asked gets the keys.
    let reply = team.alice.browser.post(&keys, &()).await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
    let reply = team.alice.call(Method::PUT, &request, &credential).await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");

    // The member stops it. That works at any time, also when there is a code.
    let code = team.prepare(&request).await;
    let browser = Browser::new(&team.app);
    let (finish, _) = recover(&browser, "carol@example.com", &code).await;
    done(
        &team
            .carol
            .call(Method::DELETE, &request, &json!(null))
            .await,
    );
    let reply = browser.post("/api/auth/recover/finish", &finish).await;
    reply.fails(StatusCode::GONE, "attemptExpired");
    let (_, reply) = recover_start(&browser, "carol@example.com", &code).await;
    reply.fails(StatusCode::FORBIDDEN, "invalidCredentials");
    // Nothing changed for Carol.
    let mut again = Browser::new(&team.app);
    again.sign_in("carol@example.com", PASSWORD).await.unwrap();

    // Officers cannot ask for themselves.
    let bob = &team.bob;
    let body = bob
        .vault
        .enrol_recovery(team.organization, recovery)
        .unwrap();
    let body = serde_json::to_value(body).unwrap();
    done(&bob.call(Method::PUT, &team.path("/enrolment"), &body).await);
    let body = json!({"account": bob.vault.account()});
    let reply = bob.call(Method::POST, &requests, &body).await;
    reply.fails(StatusCode::FORBIDDEN, "forbidden");
    // Not even the database would accept it.
    let id = bob.vault.account();
    let direct = sqlx::query(
        "INSERT INTO recovery_requests (id, organization_id, account_id, requester_id)
         VALUES ($1, $2, $3, $3)",
    );
    let direct = direct.bind(Uuid::new_v4()).bind(team.organization).bind(id);
    assert!(direct.execute(&pool).await.is_err());
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn codes_and_requests_expire(pool: PgPool) {
    let mut team = Team::new(pool.clone()).await;
    let code = team.code().await;
    let browser = Browser::new(&team.app);
    let (finish, _) = recover(&browser, "carol@example.com", &code).await;
    let expire = || async {
        sqlx::query("UPDATE recovery_requests SET expires_at = now()")
            .execute(&pool)
            .await
            .unwrap();
    };
    expire().await;
    let reply = browser.post("/api/auth/recover/finish", &finish).await;
    reply.fails(StatusCode::GONE, "attemptExpired");
    let (_, reply) = recover_start(&browser, "carol@example.com", &code).await;
    reply.fails(StatusCode::FORBIDDEN, "invalidCredentials");

    // Nobody can continue an expired request, but anyone can start again.
    let request = team.ask().await;
    expire().await;
    team.approve(&request)
        .await
        .fails(StatusCode::NOT_FOUND, "notFound");
    team.sync().await;
    assert!(summary(&team.bob).unwrap().requests.is_empty());
    let request = team.ask().await;
    done(&team.approve(&request).await);
    expire().await;
    let reply = team.bob.browser.post(&format!("{request}/keys"), &()).await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_recovery_with_officers_must_replace_every_key(pool: PgPool) {
    let mut team = Team::new(pool).await;
    let code = team.code().await;
    let browser = Browser::new(&team.app);
    // A client that keeps the key, or loses a part of it, is refused.
    for change in [
        |finish: &mut Value| finish["keys"] = Value::Null,
        |finish: &mut Value| finish["keys"]["personal"] = json!([]),
        |finish: &mut Value| finish["keys"]["pins"] = json!([]),
        |finish: &mut Value| {
            let pin = finish["keys"]["pins"][0].clone();
            finish["keys"]["pins"].as_array_mut().unwrap().push(pin);
        },
        |finish: &mut Value| finish["keys"]["keys"]["keyVersion"] = json!(3),
        |finish: &mut Value| finish["keys"]["personal"][0]["keyVersion"] = json!(3),
        |finish: &mut Value| finish["keys"]["personal"][0]["id"] = json!(Uuid::new_v4()),
        // The key pairs must stay, because certificates name them.
        |finish: &mut Value| {
            finish["keys"]["keys"]["signingPublicKey"] =
                finish["keys"]["keys"]["sealingPublicKey"].clone();
        },
    ] {
        let (finish, _) = recover(&browser, "carol@example.com", &code).await;
        let mut finish = serde_json::to_value(finish).unwrap();
        change(&mut finish);
        let reply = browser.post("/api/auth/recover/finish", &finish).await;
        assert!(
            [
                StatusCode::BAD_REQUEST,
                StatusCode::CONFLICT,
                StatusCode::UNPROCESSABLE_ENTITY
            ]
            .contains(&reply.status),
            "{} {}",
            reply.status,
            reply.error()
        );
    }
    // None of the attempts left a trace.
    let (finish, _) = recover(&browser, "carol@example.com", &code).await;
    done(&browser.post("/api/auth/recover/finish", &finish).await);
    let mut browser = Browser::new(&team.app);
    let signed_in = browser.sign_in("carol@example.com", NEW_PASSWORD).await;
    assert!(signed_in.is_ok());
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn new_officers_need_a_new_agreement(pool: PgPool) {
    let mut team = Team::new(pool.clone()).await;
    team.set_up().await;
    let old = summary(&team.carol).unwrap().id;
    let recovery = team.path("");
    let enrolment = team.path("/enrolment");
    let agreement = team.carol.vault.enrol_recovery(team.organization, old);
    let agreement = serde_json::to_value(agreement.unwrap()).unwrap();

    // Officers change while Carol looks at the old ones.
    let officers = [team.alice.vault.account(), team.carol.vault.account()];
    let body = team
        .alice
        .vault
        .set_up_recovery(team.organization, &officers);
    let body = serde_json::to_value(body.unwrap()).unwrap();
    done(&team.alice.call(Method::PUT, &recovery, &body).await);
    let reply = team.carol.call(Method::PUT, &enrolment, &agreement).await;
    reply.fails(StatusCode::CONFLICT, "conflict");
    team.sync().await;
    let stale = team.carol.vault.enrol_recovery(team.organization, old);
    assert_eq!(stale.err(), Some(ClientError::Outdated));

    // Set up again: agreements of the earlier version are gone.
    team.set_up().await;
    team.enrol().await;
    team.set_up().await;
    assert!(!summary(&team.carol).unwrap().enrolled);

    // One officer is not enough, and only owners decide.
    let one = [team.alice.vault.account(); 2];
    let result = team.alice.vault.set_up_recovery(team.organization, &one);
    assert_eq!(result.err(), Some(ClientError::NotAllowed));
    for person in [&team.bob, &team.carol] {
        let reply = person.call(Method::PUT, &recovery, &body).await;
        reply.fails(StatusCode::FORBIDDEN, "forbidden");
        let reply = person.call(Method::DELETE, &recovery, &json!(null)).await;
        reply.fails(StatusCode::FORBIDDEN, "forbidden");
    }
    let mut single = body.clone();
    single["keys"].as_array_mut().unwrap().pop();
    let reply = team.alice.call(Method::PUT, &recovery, &single).await;
    reply.fails(StatusCode::BAD_REQUEST, "badRequest");

    // Turning it off erases every sealed account key.
    team.enrol().await;
    done(
        &team
            .alice
            .call(Method::DELETE, &recovery, &json!(null))
            .await,
    );
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_enrolments")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn officers_who_left_can_do_nothing(pool: PgPool) {
    let mut team = Team::new(pool.clone()).await;
    team.set_up().await;
    team.enrol().await;
    let request = team.ask().await;
    done(&team.approve(&request).await);
    let (keys, requests) = (format!("{request}/keys"), team.path("/requests"));
    let bob = team.bob.vault.account();
    let member = format!("/api/organizations/{}/members/{bob}", team.organization);
    let suspend =
        |suspended: bool| json!({"role": "member", "suspended": suspended, "confirmed": true});

    done(&team.alice.call(Method::PUT, &member, &suspend(true)).await);
    let reply = team.bob.browser.post(&keys, &()).await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
    done(&team.alice.call(Method::PUT, &member, &suspend(false)).await);
    team.bob
        .browser
        .post(&keys, &())
        .await
        .json::<RecoveryKeys>();

    // Leaving is for good: joining again does not bring the office back.
    done(&team.alice.call(Method::DELETE, &member, &json!(null)).await);
    team.alice.sync().await;
    let known = summary(&team.alice).unwrap();
    let active = |known: &RecoverySummary| known.officers.iter().filter(|o| o.active).count();
    assert_eq!((known.officers.len(), active(&known)), (2, 1));
    let invitation = team
        .alice
        .invite(team.organization, "bob@example.com", Role::Owner);
    let invitation = invitation.await;
    team.bob.accept(&invitation).await;
    team.alice.sync().await;
    team.bob.sync().await;
    assert!(!summary(&team.bob).unwrap().officer);
    let carol = json!({"account": team.carol.vault.account()});
    for reply in [
        team.bob.browser.post(&keys, &()).await,
        team.bob.call(Method::POST, &requests, &carol).await,
    ] {
        reply.fails(StatusCode::FORBIDDEN, "forbidden");
    }

    // A member who left cannot be recovered any more.
    let path = format!(
        "/api/organizations/{}/members/{}",
        team.organization,
        team.carol.vault.account()
    );
    done(&team.alice.call(Method::DELETE, &path, &json!(null)).await);
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM recovery_enrolments) + count(*) FROM recovery_requests",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(left, 0);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn clients_notice_a_server_that_lies_about_recovery(pool: PgPool) {
    let mut team = Team::new(pool).await;
    team.set_up().await;
    let honest = team.carol.browser.fetch().await;
    let mallory = team.carol.vault.account();
    let changes: [fn(&mut cyphrnex_client::protocol::OrganizationRecovery, Uuid); 4] = [
        // Hides an officer, adds one, or replaces the key or the version.
        |recovery, _| {
            recovery.officers.pop();
        },
        |recovery, mallory| recovery.officers.push(mallory),
        |recovery, _| recovery.public_key.0[0] ^= 1,
        |recovery, _| recovery.id = Uuid::new_v4(),
    ];
    for change in changes {
        let mut vault = honest.clone();
        change(vault.organizations[0].recovery.as_mut().unwrap(), mallory);
        assert_eq!(team.carol.vault.load(&vault).rejected, 1);
        assert!(summary(&team.carol).is_none());
        let result = team
            .carol
            .vault
            .enrol_recovery(team.organization, Uuid::nil());
        assert_eq!(result.err(), Some(ClientError::NotAllowed));
    }
    team.carol.sync().await;

    // Officers notice account keys that are not from the member.
    team.enrol().await;
    let request = team.ask().await;
    done(&team.approve(&request).await);
    let keys = team.bob.browser.post(&format!("{request}/keys"), &()).await;
    let keys: RecoveryKeys = keys.json();
    let (organization, carol) = (team.organization, team.carol.vault.account());
    let open = |keys: &RecoveryKeys, member| {
        let made = team.bob.vault.recovery_code_for(organization, member, keys);
        made.map(|_| ()).err()
    };
    assert_eq!(open(&keys, carol), None);
    let untrusted = Some(ClientError::UntrustedServer);
    assert_eq!(open(&keys, team.bob.vault.account()), untrusted);
    let mut changed = keys.clone();
    changed.account_key.0[40] ^= 1;
    assert_eq!(open(&changed, carol), untrusted);
    let mut changed = keys.clone();
    changed.recovery_key.sender = carol;
    assert_eq!(open(&changed, carol), untrusted);
}

async fn change_with_new_keys(person: &Person) -> (Value, String) {
    let (state, message) = PasswordChange::start(&person.vault, NEW_PASSWORD).unwrap();
    let reply = person.browser.post("/api/account/password/start", &message);
    let challenge: RegistrationChallenge = reply.await.json();
    let material: KeyMaterial = person.get("/api/account/keys").await.json();
    let made = state.finish_with_new_keys(&person.vault, &challenge, &material);
    let (finish, code) = made.unwrap();
    let finish = serde_json::to_value(finish).unwrap();
    (finish, code.expose_secret().to_owned())
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_new_password_can_come_with_a_new_account_key(pool: PgPool) {
    let mut team = Team::new(pool).await;
    let record = team
        .carol
        .browser
        .save(&mut team.carol.vault, draft(&json!({})));
    let record = record.await;
    team.set_up().await;
    team.enrol().await;
    let finish_path = "/api/account/password/finish";

    // An organization that still has to confirm the account counts as well.
    let other = team.alice.create_organization("Another").await;
    let invitation = team
        .alice
        .invite(other, "carol@example.com", Role::Member)
        .await;
    let (finish, _) = change_with_new_keys(&team.carol).await;
    team.carol.accept(&invitation).await;
    let reply = team.carol.browser.post(finish_path, &finish).await;
    reply.fails(StatusCode::CONFLICT, "conflict");

    let (finish, code) = change_with_new_keys(&team.carol).await;
    done(&team.carol.browser.post(finish_path, &finish).await);
    // Every session ends, this one as well: all of them know only the old key.
    let reply = team.carol.get("/api/vault").await;
    reply.fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    let mut browser = Browser::new(&team.app);
    let old = browser.sign_in("carol@example.com", PASSWORD).await;
    assert_eq!(old.err(), Some(ClientError::WrongPassword));
    let vault = browser
        .sign_in("carol@example.com", NEW_PASSWORD)
        .await
        .unwrap();
    team.carol = Person { browser, vault };
    let password = team.carol.vault.reveal_field(record, 1);
    assert_eq!(password, Ok("synthetic password"));
    assert!(!summary(&team.carol).unwrap().enrolled);

    // The invitation from before is confirmed, with the pin in its new form.
    team.alice.sync().await;
    team.carol.sync().await;
    assert_eq!(team.carol.vault.organizations().len(), 2);

    // A second time, so that keys of more than two versions work.
    let change = draft(&json!({"id": record, "title": "Changed"}));
    team.carol.browser.save(&mut team.carol.vault, change).await;
    let browser = Browser::new(&team.app);
    let (finish, _) = recover(&browser, "carol@example.com", &code).await;
    done(&browser.post("/api/auth/recover/finish", &finish).await);
    let mut browser = Browser::new(&team.app);
    let vault = browser
        .sign_in("carol@example.com", NEW_PASSWORD)
        .await
        .unwrap();
    team.carol = Person { browser, vault };
    let (finish, _) = change_with_new_keys(&team.carol).await;
    done(&team.carol.browser.post(finish_path, &finish).await);
    let mut browser = Browser::new(&team.app);
    let vault = browser
        .sign_in("carol@example.com", NEW_PASSWORD)
        .await
        .unwrap();
    team.carol = Person { browser, vault };
    let path = format!(
        "{}/history",
        crate::record_path(team.carol.vault.location(record).unwrap().0, record)
    );
    let history = team.carol.get(&path).await.json();
    let view = team.carol.vault.open_history(record, &history).unwrap();
    assert_eq!((view.revisions.len(), view.rejected), (1, 0));
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn opening_an_account_needs_the_master_password_again(pool: PgPool) {
    let mut team = Team::new(pool.clone()).await;
    team.set_up().await;
    team.enrol().await;
    let request = team.ask().await;
    sqlx::query("UPDATE sessions SET confirmed_at = now() - interval '11 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    let bytes = |length: usize| json!(cyphrnex_client::protocol::Bytes(vec![1; length]));
    let id = Uuid::new_v4();
    for (person, method, path, body) in [
        (
            &team.alice,
            Method::PUT,
            team.path(""),
            json!({"id": id, "publicKey": bytes(32), "signature": bytes(64), "keys": []}),
        ),
        (&team.alice, Method::DELETE, team.path(""), json!(null)),
        (
            &team.carol,
            Method::PUT,
            team.path("/enrolment"),
            json!({"recovery": id, "keyVersion": 1, "sealedKey": bytes(145)}),
        ),
        (
            &team.bob,
            Method::POST,
            team.path("/requests"),
            json!({"account": id}),
        ),
        (
            &team.alice,
            Method::POST,
            format!("{request}/approve"),
            json!(null),
        ),
        (
            &team.bob,
            Method::POST,
            format!("{request}/keys"),
            json!(null),
        ),
        (
            &team.bob,
            Method::PUT,
            request.clone(),
            json!({"verifier": bytes(32), "wrappedAccountKey": bytes(73)}),
        ),
        (
            &team.carol,
            Method::GET,
            "/api/account/keys".into(),
            json!(null),
        ),
    ] {
        let reply = person.call(method, &path, &body).await;
        reply.fails(StatusCode::FORBIDDEN, "confirmationRequired");
    }
    // Reducing access does not.
    let path = team.path("/enrolment");
    done(&team.carol.call(Method::DELETE, &path, &json!(null)).await);
}

/// A code or an approval is only as good as both officers and the member are now.
#[sqlx::test(migrator = "MIGRATOR")]
async fn codes_of_dismissed_officers_stop_working(pool: PgPool) {
    let mut team = Team::new(pool.clone()).await;
    let code = team.code().await;
    let browser = Browser::new(&team.app);
    let member =
        |account: Uuid| format!("/api/organizations/{}/members/{account}", team.organization);
    let bob = member(team.bob.vault.account());
    let carol = member(team.carol.vault.account());
    let state =
        |suspended: bool| json!({"role": "member", "suspended": suspended, "confirmed": true});
    let owner = &team.alice;

    let (finish, _) = recover(&browser, "carol@example.com", &code).await;
    for path in [&bob, &carol] {
        done(&owner.call(Method::PUT, path, &state(true)).await);
        let (_, reply) = recover_start(&browser, "carol@example.com", &code).await;
        reply.fails(StatusCode::FORBIDDEN, "invalidCredentials");
        done(&owner.call(Method::PUT, path, &state(false)).await);
    }
    // Also between the two steps.
    done(&owner.call(Method::PUT, &bob, &state(true)).await);
    let reply = browser.post("/api/auth/recover/finish", &finish).await;
    reply.fails(StatusCode::GONE, "attemptExpired");
    done(&owner.call(Method::PUT, &bob, &state(false)).await);
    let (_, reply) = recover_start(&browser, "carol@example.com", &code).await;
    assert_eq!(reply.status, StatusCode::OK);

    // Leaving ends it for good.
    done(&owner.call(Method::DELETE, &bob, &json!(null)).await);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_requests")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn an_approval_ends_with_the_officer_who_gave_it(pool: PgPool) {
    let mut team = Team::new(pool.clone()).await;
    team.set_up().await;
    team.enrol().await;
    let request = team.ask().await;
    done(&team.approve(&request).await);
    let keys = format!("{request}/keys");
    for account in [team.alice.vault.account(), team.carol.vault.account()] {
        let suspend = |suspended: bool| {
            sqlx::query("UPDATE members SET suspended = $2 WHERE account_id = $1")
                .bind(account)
                .bind(suspended)
                .execute(&pool)
        };
        suspend(true).await.unwrap();
        let reply = team.bob.browser.post(&keys, &()).await;
        reply.fails(StatusCode::NOT_FOUND, "notFound");
        suspend(false).await.unwrap();
    }
    team.bob
        .browser
        .post(&keys, &())
        .await
        .json::<RecoveryKeys>();
}

/// The change waits while the session ends, for example because the account key is replaced.
/// It must not write back credentials that contain the old key.
#[sqlx::test(migrator = "MIGRATOR")]
async fn changes_of_credentials_fail_if_their_session_ended_meanwhile(pool: PgPool) {
    let app = server(pool.clone()).await;
    let alice = Person::first(&app).await;
    let id = alice.vault.account();
    let (credential, _) = cyphrnex_client::renew_recovery_code(&alice.vault).unwrap();
    let stored = "SELECT recovery_verifier FROM accounts WHERE id = $1";
    let before: Vec<u8> = sqlx::query_scalar(stored)
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();

    let mut other = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE")
        .bind(id)
        .execute(&mut *other)
        .await
        .unwrap();
    let change = alice
        .browser
        .call(Method::PUT, "/api/account/recovery", &credential);
    let end = async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        sqlx::query("DELETE FROM sessions WHERE account_id = $1")
            .bind(id)
            .execute(&mut *other)
            .await
            .unwrap();
        other.commit().await.unwrap();
    };
    let (reply, ()) = tokio::join!(change, end);
    reply.fails(StatusCode::UNAUTHORIZED, "unauthenticated");
    let after: Vec<u8> = sqlx::query_scalar(stored)
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(before, after);
}
