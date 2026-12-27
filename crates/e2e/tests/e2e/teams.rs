//! Organizations: trust, sharing, rotation and what a dishonest server can do.

use axum::http::{Method, StatusCode};
use cyphrnex_client::{
    ClientError, ExposeSecret, Invitation, LoadReport, Vault,
    protocol::{self, AccessChange, InvitationDetails, Role},
};
use cyphrnex_server::MIGRATOR;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{ADMIN, Browser, PASSWORD, Reply, administrator, draft, record_path, server};

/// Someone with an unlocked vault.
pub(crate) struct Person {
    pub(crate) browser: Browser,
    pub(crate) vault: Vault,
}

pub(crate) fn done(reply: &Reply) {
    assert!(
        reply.status.is_success(),
        "{} {}",
        reply.status,
        reply.error()
    );
}

impl Person {
    /// The administrator of the server.
    pub(crate) async fn first(app: &axum::Router) -> Self {
        let mut browser = administrator(app).await;
        let vault = browser.sign_in(ADMIN, PASSWORD).await.unwrap();
        Self { browser, vault }
    }

    pub(crate) async fn call(&self, method: Method, path: &str, body: &Value) -> Reply {
        self.browser.call(method, path, body).await
    }

    pub(crate) async fn get(&self, path: &str) -> Reply {
        self.call(Method::GET, path, &json!(null)).await
    }

    /// Loads the vault and does everything for others that is possible.
    pub(crate) async fn sync(&mut self) {
        for round in 0.. {
            assert!(round < 5, "the upkeep never ends");
            assert_eq!(
                self.browser.load(&mut self.vault).await,
                LoadReport::default()
            );
            let upkeep = self.vault.upkeep().unwrap();
            assert_eq!(upkeep.suspicious, Vec::<String>::new());
            if upkeep.requests.is_empty() {
                return;
            }
            for request in upkeep.requests {
                let method = request.method.parse().unwrap();
                done(&self.call(method, &request.path, &request.body).await);
            }
        }
    }

    pub(crate) async fn create_organization(&mut self, name: &str) -> Uuid {
        let body = self.vault.create_organization(name).unwrap();
        done(&self.browser.post("/api/organizations", &body).await);
        self.sync().await;
        body.id
    }

    pub(crate) async fn invite(&self, organization: Uuid, email: &str, role: Role) -> Invitation {
        let invitation = self.vault.invite(organization, email, role).unwrap();
        let path = format!("/api/organizations/{organization}/invitations");
        done(&self.browser.post(&path, &invitation.message).await);
        Invitation::parse(invitation.link.expose_secret()).unwrap()
    }

    pub(crate) async fn accept(&self, invitation: &Invitation) {
        let details: InvitationDetails = self
            .browser
            .post("/api/invitations/open", &invitation.open())
            .await
            .json();
        let request = invitation.accept(&self.vault, &details).unwrap();
        done(&self.call(Method::POST, &request.path, &request.body).await);
    }

    /// Brings a new person into the organization, who registers with the link.
    pub(crate) async fn add(&mut self, organization: Uuid, email: &str, role: Role) -> Person {
        let invitation = self.invite(organization, email, role).await;
        let mut browser = Browser::new(&self.browser.app);
        let code = invitation.registration_code();
        browser.register_with(email, &code, PASSWORD).await;
        let vault = browser.sign_in(email, PASSWORD).await.unwrap();
        let mut person = Person { browser, vault };
        person.accept(&invitation).await;
        self.sync().await;
        self.hand_over(organization).await;
        person.sync().await;
        person
    }

    /// Hands the key of the administrators to everyone the server names, as a person
    /// does who has checked the addresses.
    pub(crate) async fn hand_over(&mut self, organization: Uuid) {
        let lacking = self.vault.organizations();
        let lacking = lacking.into_iter().find(|known| known.id == organization);
        for person in lacking.unwrap().lacking {
            let request = self.vault.hand_over(organization, person.account).unwrap();
            done(&self.call(Method::POST, &request.path, &request.body).await);
        }
        self.sync().await;
    }

    pub(crate) async fn create_collection(
        &mut self,
        organization: Uuid,
        parent: Option<Uuid>,
        inherits: bool,
    ) -> Uuid {
        let body = self
            .vault
            .create_collection(organization, parent, inherits, "Servers")
            .unwrap();
        let path = format!("/api/organizations/{organization}/collections");
        done(&self.browser.post(&path, &body).await);
        self.sync().await;
        body.id
    }

    pub(crate) async fn set_access(&self, collection: Uuid, access: Value) -> Reply {
        let path = format!("/api/collections/{collection}/access");
        self.call(Method::PUT, &path, &access).await
    }

    /// Replaces the list of a collection without a parent.
    pub(crate) async fn grant(&mut self, collection: Uuid, grants: &[(&Person, bool, bool)]) {
        let mut list = vec![to_account(self.vault.account(), true, true)];
        for (person, writes, shares) in grants {
            list.push(to_account(person.vault.account(), *writes, *shares));
        }
        let body = json!({"parent": null, "inherits": false, "grants": list, "confirmed": true});
        let change: AccessChange = self.set_access(collection, body).await.json();
        assert!(change.applied);
        self.sync().await;
    }

    pub(crate) async fn write(&mut self, collection: Uuid, title: &str) -> Uuid {
        let draft = draft(&json!({"collection": collection, "title": title, "otps": []}));
        self.browser.save(&mut self.vault, draft).await
    }

    pub(crate) fn titles(&self) -> Vec<String> {
        let mut titles: Vec<_> = self
            .vault
            .summaries()
            .into_iter()
            .map(|s| s.title)
            .collect();
        titles.sort();
        titles
    }
}

pub(crate) fn to_account(account: Uuid, writes: bool, shares: bool) -> Value {
    json!({"account": account, "group": null, "writes": writes, "shares": shares})
}

pub(crate) fn to_group(group: Uuid, writes: bool, shares: bool) -> Value {
    json!({"account": null, "group": group, "writes": writes, "shares": shares})
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn members_share_records_and_lose_access(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Person::first(&app).await;
    let organization = alice.create_organization("Example Ltd").await;
    let mut bob = alice
        .add(organization, "bob@example.com", Role::Member)
        .await;
    let collection = alice.create_collection(organization, None, false).await;
    let record = alice.write(collection, "Router").await;

    // A membership alone gives nothing.
    bob.sync().await;
    assert_eq!(bob.titles(), Vec::<String>::new());

    alice.grant(collection, &[(&bob, true, false)]).await;
    bob.sync().await;
    assert_eq!(bob.titles(), ["Router"]);
    assert_eq!(bob.vault.reveal_field(record, 1), Ok("synthetic password"));
    let collections = bob.vault.collections();
    let shared = collections.iter().find(|c| c.id == collection).unwrap();
    assert_eq!(
        (shared.name.as_str(), shared.writes, shared.shares),
        ("Servers", true, false)
    );
    bob.write(collection, "Switch").await;
    alice.sync().await;
    assert_eq!(alice.titles(), ["Router", "Switch"]);

    // Removed: no access at once, and a new key for everything from now on.
    let path = format!(
        "/api/organizations/{organization}/members/{}",
        bob.vault.account()
    );
    let change: AccessChange = alice.call(Method::DELETE, &path, &json!(null)).await.json();
    assert_eq!((change.gained.len(), change.lost.len()), (0, 1));
    bob.get(&format!("{}/history", record_path(collection, record)))
        .await
        .fails(StatusCode::NOT_FOUND, "notFound");
    bob.sync().await;
    assert_eq!(bob.titles(), Vec::<String>::new());
    alice.sync().await;
    let version: i64 = sqlx::query_scalar("SELECT key_version FROM collections WHERE id = $1")
        .bind(collection)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(version, 2);

    // What Bob knew is listed until it is changed. His signature stays valid.
    let exposed = |person: &Person| {
        let findings = person.vault.check_health(crate::now());
        findings.iter().filter(|finding| finding.exposed).count()
    };
    assert_eq!(exposed(&alice), 2);
    let change = json!({"id": record, "title": "Router", "otps": []});
    alice.browser.save(&mut alice.vault, draft(&change)).await;
    // The password is still the old one.
    assert_eq!(exposed(&alice), 2);
    let change = json!({"id": record, "title": "Router", "otps": [], "fields": [
        {"name": "password", "concealed": true, "value": "another password"}]});
    alice.browser.save(&mut alice.vault, draft(&change)).await;
    alice.sync().await;
    assert_eq!((exposed(&alice), alice.titles().len()), (1, 2));

    // Someone who comes later can read old and new records, and the history.
    let mut carol = alice
        .add(organization, "carol@example.com", Role::ReadOnly)
        .await;
    alice.grant(collection, &[(&carol, true, false)]).await;
    carol.sync().await;
    assert_eq!(carol.titles(), ["Router", "Switch"]);
    let path = format!("{}/history", record_path(collection, record));
    let history = carol.get(&path).await.json();
    let view = carol.vault.open_history(record, &history).unwrap();
    assert_eq!((view.revisions.len(), view.rejected), (2, 0));
    // The role limits what the list grants.
    let draft = draft(&json!({"collection": collection, "otps": []}));
    assert_eq!(
        carol.vault.prepare(draft).err(),
        Some(ClientError::NotAllowed)
    );
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn the_server_sees_no_names_or_secrets_of_teams(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Person::first(&app).await;
    let organization = alice.create_organization("Example Ltd").await;
    let new = alice
        .vault
        .invite(organization, "bob@example.com", Role::Member)
        .unwrap();
    let path = format!("/api/organizations/{organization}/invitations");
    done(&alice.browser.post(&path, &new.message).await);
    let collection = alice.create_collection(organization, None, false).await;
    alice.write(collection, "Router").await;
    let secret = new
        .link
        .expose_secret()
        .split('.')
        .nth(1)
        .unwrap()
        .to_owned();
    let raw = data_encoding(&secret);
    for table in [
        "organizations",
        "organization_invitations",
        "collections",
        "records",
        "events",
        "management_keys",
    ] {
        let query = format!("SELECT coalesce(string_agg(t::text, '|'), '') FROM {table} t");
        let dump: String = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(!dump.is_empty(), "{table}");
        for text in ["Servers", "Router", "synthetic password", &secret] {
            let hex: String = text.bytes().map(|byte| format!("{byte:02x}")).collect();
            assert!(
                !dump.contains(text) && !dump.contains(&hex),
                "{table} {text}"
            );
        }
        assert!(!dump.contains(&raw), "{table}");
    }
}

/// Hexadecimal form of a base64url text, as `PostgreSQL` prints it.
fn data_encoding(text: &str) -> String {
    let bytes: protocol::Bytes = serde_json::from_value(json!(text)).unwrap();
    bytes.0.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_dishonest_server_cannot_introduce_keys(pool: PgPool) {
    let app = server(pool).await;
    let mut alice = Person::first(&app).await;
    let organization = alice.create_organization("Example Ltd").await;
    let mut bob = alice
        .add(organization, "bob@example.com", Role::Member)
        .await;
    let collection = alice.create_collection(organization, None, false).await;
    alice.grant(collection, &[(&bob, true, false)]).await;
    bob.sync().await;

    // Someone the server controls, with real keys, but without the link.
    let invitation = alice
        .invite(organization, "carol@example.com", Role::Member)
        .await;
    let mut browser = Browser::new(&app);
    let code = invitation.registration_code();
    browser
        .register_with("carol@example.com", &code, PASSWORD)
        .await;
    let vault = browser
        .sign_in("carol@example.com", PASSWORD)
        .await
        .unwrap();
    let carol = Person { browser, vault };
    carol.accept(&invitation).await;
    let honest = alice.browser.fetch().await;
    let mallory = bob.browser.fetch().await.organizations[0]
        .certificates
        .iter()
        .find(|c| c.account == bob.vault.account())
        .unwrap()
        .clone();
    let tamper: [fn(&mut protocol::Joining, &protocol::Certificate); 5] = [
        |j, m| j.sealing_public_key = m.sealing_public_key.clone(),
        |j, m| j.signing_public_key = m.signing_public_key.clone(),
        |j, m| j.account = m.account,
        |j, _| j.email = "mallory@example.com".into(),
        |j, _| j.key_version += 1,
    ];
    for change in tamper {
        let mut lie = honest.clone();
        let keys = lie.organizations[0].administration.as_mut().unwrap();
        change(&mut keys.joining[0], &mallory);
        assert_eq!(alice.vault.load(&lie).rejected, 0);
        let upkeep = alice.vault.upkeep().unwrap();
        assert_eq!((upkeep.requests.len(), upkeep.suspicious.len()), (0, 1));
    }

    // Exchanged keys of a member: the certificate does not fit, nothing is sealed.
    let mut lie = honest.clone();
    for certificate in &mut lie.organizations[0].certificates {
        if certificate.account == bob.vault.account() {
            certificate.sealing_public_key = vec![9; 32].into();
        }
    }
    lie.organizations[0]
        .administration
        .as_mut()
        .unwrap()
        .joining
        .clear();
    let shared = &mut lie.shared[0];
    for reader in &mut shared.readers {
        reader.has_key = false;
    }
    assert_eq!(alice.vault.load(&lie).rejected, 1);
    let upkeep = alice.vault.upkeep().unwrap();
    let body = upkeep.requests[0].body.to_string();
    assert!(body.contains(&alice.vault.account().to_string()));
    assert!(!body.contains(&bob.vault.account().to_string()));

    // Another key for the organization, or for the collection.
    let mut lie = honest.clone();
    lie.organizations[0].pin.0[30] ^= 1;
    assert!(alice.vault.load(&lie).rejected > 1);
    assert!(alice.vault.organizations().is_empty());
    let mut lie = honest.clone();
    lie.shared[0].key.sender = bob.vault.account();
    assert!(alice.vault.load(&lie).rejected >= 1);

    // An earlier key version, which a former member may know.
    let path = format!(
        "/api/organizations/{organization}/members/{}",
        bob.vault.account()
    );
    done(&alice.call(Method::DELETE, &path, &json!(null)).await);
    alice.sync().await;
    assert_eq!(alice.vault.load(&honest).rejected, 1);
    assert!(!alice.vault.collections().iter().any(|c| c.id == collection));
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn invitations_are_personal_and_work_once(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Person::first(&app).await;
    let organization = alice.create_organization("Example Ltd").await;
    let mut bob = alice
        .add(organization, "bob@example.com", Role::Member)
        .await;
    let invitation = alice
        .invite(organization, "carol@example.com", Role::Member)
        .await;

    let details: InvitationDetails = bob
        .browser
        .post("/api/invitations/open", &invitation.open())
        .await
        .json();
    assert_eq!(
        (details.name.as_str(), details.registered),
        ("Example Ltd", false)
    );
    let refused = invitation.accept(&bob.vault, &details).err();
    assert_eq!(refused, Some(ClientError::InvalidInvitation));
    // Also refused by the server, if the client is modified.
    let forged = InvitationDetails {
        email: "bob@example.com".into(),
        ..details
    };
    let request = invitation.accept(&bob.vault, &forged).unwrap();
    bob.call(Method::POST, &request.path, &request.body)
        .await
        .fails(StatusCode::FORBIDDEN, "forbidden");

    // A guessed or altered link, and one that is too old.
    let mut open = invitation.open();
    open.access.0[0] ^= 1;
    bob.browser
        .post("/api/invitations/open", &open)
        .await
        .fails(StatusCode::NOT_FOUND, "notFound");
    sqlx::query("UPDATE organization_invitations SET created_at = now() - interval '8 days'")
        .execute(&pool)
        .await
        .unwrap();
    bob.browser
        .post("/api/invitations/open", &invitation.open())
        .await
        .fails(StatusCode::NOT_FOUND, "notFound");
    let (_, start) = cyphrnex_client::Registration::start(
        "carol@example.com",
        &invitation.registration_code(),
        PASSWORD,
    )
    .unwrap();
    Browser::new(&app)
        .post("/api/auth/register/start", &start)
        .await
        .fails(StatusCode::FORBIDDEN, "registrationClosed");
    // The code works for the invited address only.
    let fresh = alice
        .invite(organization, "carol@example.com", Role::Member)
        .await;
    let (_, start) = cyphrnex_client::Registration::start(
        "mallory@example.com",
        &fresh.registration_code(),
        PASSWORD,
    )
    .unwrap();
    Browser::new(&app)
        .post("/api/auth/register/start", &start)
        .await
        .fails(StatusCode::FORBIDDEN, "registrationClosed");
    bob.sync().await;
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_new_administrator_can_invite_others(pool: PgPool) {
    let app = server(pool).await;
    let mut alice = Person::first(&app).await;
    let organization = alice.create_organization("Example Ltd").await;
    let mut bob = alice
        .add(organization, "bob@example.com", Role::Administrator)
        .await;
    // The same key material, handed over by Alice.
    let mut carol = bob
        .add(organization, "carol@example.com", Role::Member)
        .await;
    assert_eq!(carol.vault.organizations()[0].people.len(), 3);
    // Without the shared key, inviting fails on the device already.
    let refused = carol
        .vault
        .invite(organization, "dave@example.com", Role::Member);
    assert_eq!(refused.err(), Some(ClientError::NotAllowed));
    // Degraded: the shared key is no longer handed out.
    let path = format!(
        "/api/organizations/{organization}/members/{}",
        bob.vault.account()
    );
    done(
        &alice
            .call(
                Method::PUT,
                &path,
                &json!({"role": "member", "suspended": false, "confirmed": false}),
            )
            .await,
    );
    bob.sync().await;
    assert!(
        bob.browser.fetch().await.organizations[0]
            .administration
            .is_none()
    );
    carol.sync().await;
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn moving_a_record_leaves_its_history_behind(pool: PgPool) {
    let app = server(pool).await;
    let mut alice = Person::first(&app).await;
    let organization = alice.create_organization("Example Ltd").await;
    let mut bob = alice
        .add(organization, "bob@example.com", Role::Member)
        .await;
    let collection = alice.create_collection(organization, None, false).await;
    alice.grant(collection, &[(&bob, false, false)]).await;
    let id = alice
        .browser
        .save(&mut alice.vault, draft(&json!({"title": "Old"})))
        .await;
    let change = json!({"id": id, "title": "Router", "otps": [{"keep": 0}]});
    alice.browser.save(&mut alice.vault, draft(&change)).await;
    let (personal, _) = alice.vault.location(id).unwrap();

    let message = alice.vault.prepare_move(id, collection).unwrap();
    let path = format!("{}/move", record_path(personal, id));
    done(&alice.browser.post(&path, &message).await);
    // Nothing happens twice.
    alice
        .browser
        .post(&path, &message)
        .await
        .fails(StatusCode::CONFLICT, "conflict");
    alice.sync().await;
    bob.sync().await;
    let copy = &bob.vault.summaries()[0];
    assert_eq!((copy.title.as_str(), copy.otps.len()), ("Router", 1));
    let path = format!("{}/history", record_path(collection, copy.id));
    let history: protocol::History = bob.get(&path).await.json();
    assert_eq!(history.revisions.len(), 0);
    // The original is in the trash of its collection.
    let summaries = alice.vault.summaries();
    let original = summaries.iter().find(|s| s.id == id).unwrap();
    assert!(original.deleted_at.is_some());
    // Whoever only reads can neither move something in nor out.
    let own = bob
        .browser
        .save(&mut bob.vault, draft(&json!({"otps": []})))
        .await;
    let refused = bob.vault.prepare_move(own, collection).err();
    assert_eq!(refused, Some(ClientError::NotAllowed));
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn only_owners_erase_collections_with_records(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut owner = Person::first(&app).await;
    let organization = owner.create_organization("Example").await;
    let bob = owner
        .add(organization, "bob@example.com", Role::Member)
        .await;
    let collection = owner.create_collection(organization, None, false).await;
    owner.write(collection, "Router").await;
    owner.grant(collection, &[(&bob, true, true)]).await;

    let path = format!("/api/organizations/{organization}/collections/{collection}");
    let everything = format!("{path}?withRecords=true");
    let nothing = json!(null);
    for person in [&owner, &bob] {
        person
            .call(Method::DELETE, &path, &nothing)
            .await
            .fails(StatusCode::CONFLICT, "notEmpty");
    }
    bob.call(Method::DELETE, &everything, &nothing)
        .await
        .fails(StatusCode::FORBIDDEN, "forbidden");
    sqlx::query("UPDATE sessions SET confirmed_at = now() - interval '1 hour'")
        .execute(&pool)
        .await
        .unwrap();
    owner
        .call(Method::DELETE, &everything, &nothing)
        .await
        .fails(StatusCode::FORBIDDEN, "confirmationRequired");
    let reply = owner.browser.confirm(crate::ADMIN, PASSWORD).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    done(&owner.call(Method::DELETE, &everything, &nothing).await);
    owner.sync().await;
    assert_eq!(owner.vault.summaries().len(), 0);
}
