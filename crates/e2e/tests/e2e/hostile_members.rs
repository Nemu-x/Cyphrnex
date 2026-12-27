//! What members with some rights can try against others. Each test repeats an attack that
//! worked before the security review of teams, see `docs/architecture/audit-0.3.md`.

use std::time::Duration;

use axum::http::{Method, StatusCode};
use cyphrnex_client::{
    ClientError,
    protocol::{self, AccessChange, Bytes, Events, Role},
};
use cyphrnex_server::MIGRATOR;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    ADMIN, Browser, PASSWORD, based_on, draft, record_path, server,
    teams::{Person, done, to_account, to_group},
};

fn bytes(length: usize) -> Value {
    serde_json::to_value(Bytes(vec![1; length])).unwrap()
}

fn list(grants: &[Value], confirmed: bool) -> Value {
    json!({"parent": null, "inherits": false, "grants": grants, "confirmed": confirmed})
}

fn sees(person: &Person, collection: Uuid) -> bool {
    person
        .vault
        .collections()
        .iter()
        .any(|known| known.id == collection)
}

fn member_path(organization: Uuid, person: &Person) -> String {
    format!(
        "/api/organizations/{organization}/members/{}",
        person.vault.account()
    )
}

async fn count(pool: &PgPool, query: &'static str) -> i64 {
    sqlx::query_scalar(query).fetch_one(pool).await.unwrap()
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_broken_name_hides_no_records(pool: PgPool) {
    let app = server(pool).await;
    let mut owner = Person::first(&app).await;
    let organization = owner.create_organization("Example").await;
    let bob = owner
        .add(organization, "bob@example.com", Role::Member)
        .await;
    let collection = owner.create_collection(organization, None, false).await;
    owner.write(collection, "Router").await;
    owner.grant(collection, &[(&bob, true, true)]).await;
    let path = format!("/api/collections/{collection}/name");
    let garbage = json!({"keyVersion": 1, "name": bytes(1), "nameRevision": 2});
    done(&bob.call(Method::PUT, &path, &garbage).await);

    let report = owner.browser.load(&mut owner.vault).await;
    assert_eq!(
        (report.rejected, owner.titles()),
        (1, vec!["Router".into()])
    );
    // Whoever manages it repairs it.
    let repaired = owner
        .vault
        .rename_collection(collection, "Servers")
        .unwrap();
    let body = serde_json::to_value(&repaired).unwrap();
    done(&owner.call(Method::PUT, &path, &body).await);
    owner.sync().await;
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_broken_chain_hides_only_older_records(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut owner = Person::first(&app).await;
    let organization = owner.create_organization("Example").await;
    let bob = owner
        .add(organization, "bob@example.com", Role::Member)
        .await;
    let collection = owner.create_collection(organization, None, false).await;
    owner.write(collection, "Old").await;
    owner.grant(collection, &[(&bob, true, false)]).await;
    done(
        &owner
            .call(
                Method::DELETE,
                &member_path(organization, &bob),
                &json!(null),
            )
            .await,
    );
    owner.sync().await;
    owner.write(collection, "New").await;
    sqlx::query("UPDATE previous_keys SET wrapped_key = decode(repeat('01', 73), 'hex')")
        .execute(&pool)
        .await
        .unwrap();
    owner.browser.load(&mut owner.vault).await;
    assert_eq!(owner.titles(), ["New"]);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn managing_access_includes_changing_records(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut owner = Person::first(&app).await;
    let organization = owner.create_organization("Example").await;
    let bob = owner
        .add(organization, "bob@example.com", Role::Member)
        .await;
    let collection = owner.create_collection(organization, None, false).await;
    let own = to_account(owner.vault.account(), true, true);
    let half = to_account(bob.vault.account(), false, true);
    owner
        .set_access(collection, list(&[own, half], true))
        .await
        .fails(StatusCode::BAD_REQUEST, "badRequest");
    let forced = sqlx::query("UPDATE grants SET writes = false")
        .execute(&pool)
        .await;
    assert!(forced.is_err());
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_key_that_does_not_open_is_replaced(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut owner = Person::first(&app).await;
    let organization = owner.create_organization("Example").await;
    let mut bob = owner
        .add(organization, "bob@example.com", Role::Member)
        .await;
    let collection = owner.create_collection(organization, None, false).await;
    owner.write(collection, "Router").await;
    let grants = [
        to_account(owner.vault.account(), true, true),
        to_account(bob.vault.account(), true, false),
    ];
    done(&owner.set_access(collection, list(&grants, true)).await);
    let path = format!("/api/collections/{collection}/keys");
    let garbage = json!({"account": bob.vault.account(), "sealedKey": bytes(145)});
    // Repeating the same recipient neither helps nor fills the log.
    let body = json!({"keyVersion": 1, "keys": vec![garbage; 50]});
    done(&owner.call(Method::POST, &path, &body).await);
    let shared = "SELECT count(*) FROM events WHERE kind = 'keyShared'";
    assert_eq!(count(&pool, shared).await, 1);

    // Bob's client notices, and the next manager who comes along seals it again.
    let report = bob.browser.load(&mut bob.vault).await;
    assert!(report.rejected > 0 && !sees(&bob, collection));
    let upkeep = bob.vault.upkeep().unwrap();
    assert_eq!(upkeep.requests.len(), 1);
    let request = &upkeep.requests[0];
    done(&bob.call(Method::POST, &request.path, &request.body).await);
    bob.sync().await;
    assert_eq!(bob.vault.organizations()[0].waiting, 1);
    owner.sync().await;
    bob.sync().await;
    assert_eq!(bob.titles(), ["Router"]);
    // A key that is reported still tells that Bob knew it.
    done(&bob.call(Method::POST, &request.path, &request.body).await);
    done(
        &owner
            .call(
                Method::DELETE,
                &member_path(organization, &bob),
                &json!(null),
            )
            .await,
    );
    owner.sync().await;
    let version = "SELECT max(key_version) FROM collections WHERE organization_id IS NOT NULL";
    assert_eq!(count(&pool, version).await, 2);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_collection_keeps_someone_who_can_hand_over_its_key(pool: PgPool) {
    let app = server(pool).await;
    let mut owner = Person::first(&app).await;
    let organization = owner.create_organization("Example").await;
    let mut maria = owner
        .add(organization, "maria@example.com", Role::Manager)
        .await;
    let mut noah = owner
        .add(organization, "noah@example.com", Role::Member)
        .await;
    let collection = maria.create_collection(organization, None, false).await;
    maria.write(collection, "Router").await;
    let path = member_path(organization, &maria);
    let stays = async |owner: &Person| {
        owner
            .call(Method::DELETE, &path, &json!(null))
            .await
            .fails(StatusCode::CONFLICT, "lastManager");
    };
    stays(&owner).await;

    // Pausing always works, but opens no way around.
    for state in [
        json!({"role": "manager", "suspended": true, "confirmed": false}),
        json!({"role": "readOnly", "suspended": false, "confirmed": false}),
    ] {
        done(&owner.call(Method::PUT, &path, &state).await);
        stays(&owner).await;
    }
    let state = json!({"role": "manager", "suspended": false, "confirmed": true});
    done(&owner.call(Method::PUT, &path, &state).await);

    // Someone else has the right, but not the key yet.
    let group = Uuid::new_v4();
    let group_path = format!("/api/organizations/{organization}/groups/{group}");
    let members =
        |members: Value| json!({"name": "Operators", "members": members, "confirmed": true});
    done(
        &owner
            .call(Method::PUT, &group_path, &members(json!([])))
            .await,
    );
    let grants = [
        to_account(maria.vault.account(), true, true),
        to_group(group, true, true),
    ];
    done(&maria.set_access(collection, list(&grants, false)).await);
    let events: Events = owner
        .get(&format!(
            "/api/organizations/{organization}/events?kind=collectionAccessChanged"
        ))
        .await
        .json();
    assert_eq!(events.events.len(), 1, "also if the group is empty");
    let body = members(json!([noah.vault.account()]));
    done(&owner.call(Method::PUT, &group_path, &body).await);
    stays(&owner).await;
    maria.sync().await;
    noah.sync().await;
    done(&owner.call(Method::DELETE, &path, &json!(null)).await);
    noah.sync().await;
    assert_eq!(noah.titles(), ["Router"]);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn one_bad_certificate_does_not_stop_new_keys(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut owner = Person::first(&app).await;
    let organization = owner.create_organization("Example").await;
    let anna = owner
        .add(organization, "anna@example.com", Role::Administrator)
        .await;
    let bob = owner
        .add(organization, "bob@example.com", Role::Member)
        .await;
    let collection = owner.create_collection(organization, None, false).await;
    let group = Uuid::new_v4();
    let group_path = format!("/api/organizations/{organization}/groups/{group}");
    let members =
        |members: Value| json!({"name": "Operators", "members": members, "confirmed": true});
    done(
        &owner
            .call(Method::PUT, &group_path, &members(json!([])))
            .await,
    );
    let grants = [
        to_account(owner.vault.account(), true, true),
        to_account(bob.vault.account(), true, false),
        to_group(group, false, false),
    ];
    done(&owner.set_access(collection, list(&grants, true)).await);
    owner.sync().await;

    let invitation = anna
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
    let id: Uuid = sqlx::query_scalar("SELECT id FROM organization_invitations")
        .fetch_one(&pool)
        .await
        .unwrap();
    let path = format!("/api/organizations/{organization}/invitations/{id}");
    let body = json!({"keyVersion": 1, "certificate": bytes(64)});
    done(&anna.call(Method::POST, &path, &body).await);
    let body = members(json!([carol.vault.account()]));
    done(&anna.call(Method::PUT, &group_path, &body).await);

    done(
        &owner
            .call(
                Method::DELETE,
                &member_path(organization, &bob),
                &json!(null),
            )
            .await,
    );
    owner.browser.load(&mut owner.vault).await;
    assert!(owner.vault.collections().iter().any(|c| c.outdated));
    for request in owner.vault.upkeep().unwrap().requests {
        let method = request.method.parse().unwrap();
        done(&owner.call(method, &request.path, &request.body).await);
    }
    owner.browser.load(&mut owner.vault).await;
    assert!(!owner.vault.collections().iter().any(|c| c.outdated));
    let version: i64 = sqlx::query_scalar("SELECT key_version FROM collections WHERE id = $1")
        .bind(collection)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(version, 2);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn returning_shows_who_gains_access(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut owner = Person::first(&app).await;
    let organization = owner.create_organization("Example").await;
    let bob = owner
        .add(organization, "bob@example.com", Role::ReadOnly)
        .await;
    let collection = owner.create_collection(organization, None, false).await;
    owner.grant(collection, &[(&bob, true, true)]).await;
    let path = member_path(organization, &bob);
    let state = |role: &str, suspended: bool, confirmed: bool| json!({"role": role, "suspended": suspended, "confirmed": confirmed});
    let change: AccessChange = owner
        .call(Method::PUT, &path, &state("member", false, false))
        .await
        .json();
    assert_eq!((change.gained.len(), change.applied), (1, false));
    let gained = "SELECT count(*) FROM events WHERE kind = 'accessGained'";
    let before = count(&pool, gained).await;
    let change: AccessChange = owner
        .call(Method::PUT, &path, &state("member", false, true))
        .await
        .json();
    assert!(change.applied && change.gained[0].shares);
    assert_eq!(count(&pool, gained).await, before + 1);

    // Taking rights away needs neither a question nor the password, giving them does.
    sqlx::query("UPDATE sessions SET confirmed_at = now() - interval '1 hour'")
        .execute(&pool)
        .await
        .unwrap();
    let change: AccessChange = owner
        .call(Method::PUT, &path, &state("member", true, false))
        .await
        .json();
    assert_eq!((change.lost.len(), change.applied), (1, true));
    for body in [state("member", false, true), state("manager", true, true)] {
        owner
            .call(Method::PUT, &path, &body)
            .await
            .fails(StatusCode::FORBIDDEN, "confirmationRequired");
    }
    // Nor can a stolen session bring in anyone.
    let new = owner
        .vault
        .invite(organization, "mallory@example.com", Role::Owner)
        .unwrap();
    let path = format!("/api/organizations/{organization}/invitations");
    owner
        .browser
        .post(&path, &new.message)
        .await
        .fails(StatusCode::FORBIDDEN, "confirmationRequired");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn invitations_end_with_the_rights_of_the_inviter(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut owner = Person::first(&app).await;
    let organization = owner.create_organization("Example").await;
    let second = owner
        .add(organization, "second@example.com", Role::Owner)
        .await;
    let first = second
        .invite(organization, "mallory@example.com", Role::Owner)
        .await;
    let mut browser = Browser::new(&app);
    let code = first.registration_code();
    browser
        .register_with("mallory@example.com", &code, PASSWORD)
        .await;
    let vault = browser
        .sign_in("mallory@example.com", PASSWORD)
        .await
        .unwrap();
    let mut mallory = Person { browser, vault };
    mallory.accept(&first).await;
    let path = member_path(organization, &second);
    let id: Uuid = sqlx::query_scalar("SELECT id FROM organization_invitations")
        .fetch_one(&pool)
        .await
        .unwrap();
    let confirm = format!("/api/organizations/{organization}/invitations/{id}");
    let certificate = json!({"keyVersion": 1, "certificate": bytes(64)});
    // Administrators may not invite owners, and suspended owners nobody.
    for state in [
        json!({"role": "administrator", "suspended": false, "confirmed": false}),
        json!({"role": "owner", "suspended": true, "confirmed": false}),
    ] {
        done(&owner.call(Method::PUT, &path, &state).await);
        owner
            .call(Method::POST, &confirm, &certificate)
            .await
            .fails(StatusCode::NOT_FOUND, "notFound");
        owner.sync().await;
    }
    done(&owner.call(Method::DELETE, &path, &json!(null)).await);
    mallory.sync().await;
    assert!(mallory.vault.organizations().is_empty() && mallory.vault.joining().is_empty());
    assert_eq!(
        count(&pool, "SELECT count(*) FROM organization_invitations").await,
        0
    );

    // Accepting does not make an invitation valid for ever.
    let again = owner
        .invite(organization, "mallory@example.com", Role::Member)
        .await;
    mallory.accept(&again).await;
    sqlx::query("UPDATE organization_invitations SET created_at = now() - interval '31 days'")
        .execute(&pool)
        .await
        .unwrap();
    owner.sync().await;
    mallory.sync().await;
    assert!(mallory.vault.organizations().is_empty());
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn administrators_cannot_replace_invitations_of_owners(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut owner = Person::first(&app).await;
    let organization = owner.create_organization("Example").await;
    let anna = owner
        .add(organization, "anna@example.com", Role::Administrator)
        .await;
    owner
        .invite(organization, "second@example.com", Role::Owner)
        .await;
    let new = anna
        .vault
        .invite(organization, "second@example.com", Role::Member)
        .unwrap();
    let path = format!("/api/organizations/{organization}/invitations");
    anna.browser
        .post(&path, &new.message)
        .await
        .fails(StatusCode::FORBIDDEN, "forbidden");
    let role: String = sqlx::query_scalar("SELECT role FROM organization_invitations")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(role, "owner");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_server_cannot_have_the_management_key_handed_over(pool: PgPool) {
    let app = server(pool).await;
    let mut owner = Person::first(&app).await;
    let organization = owner.create_organization("Example").await;
    let bob = owner
        .add(organization, "bob@example.com", Role::ReadOnly)
        .await;
    let mut lie = owner.browser.fetch().await;
    let keys = lie.organizations[0].administration.as_mut().unwrap();
    keys.lacking = vec![bob.vault.account(), Uuid::new_v4()];
    owner.vault.load(&lie);
    // Nothing happens by itself. A person sees the certified address and decides.
    assert!(owner.vault.upkeep().unwrap().requests.is_empty());
    let summary = &owner.vault.organizations()[0];
    let lacking: Vec<_> = summary.lacking.iter().map(|p| p.email.as_str()).collect();
    assert_eq!(lacking, ["bob@example.com"]);
    let stranger = owner.vault.hand_over(organization, Uuid::new_v4());
    assert_eq!(stranger.err(), Some(ClientError::NotAllowed));
    // An honest server refuses as well.
    let request = owner
        .vault
        .hand_over(organization, bob.vault.account())
        .unwrap();
    owner
        .call(Method::POST, &request.path, &request.body)
        .await
        .fails(StatusCode::CONFLICT, "conflict");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_broken_management_key_is_handed_over_again(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut owner = Person::first(&app).await;
    let organization = owner.create_organization("Example").await;
    let mut anna = owner
        .add(organization, "anna@example.com", Role::Administrator)
        .await;
    let query = "UPDATE management_keys SET sealed_key = decode(repeat('01', 145), 'hex')
        WHERE account_id = $1";
    sqlx::query(query)
        .bind(anna.vault.account())
        .execute(&pool)
        .await
        .unwrap();
    anna.browser.load(&mut anna.vault).await;
    for request in anna.vault.upkeep().unwrap().requests {
        done(&anna.call(Method::POST, &request.path, &request.body).await);
    }
    anna.sync().await;
    owner.sync().await;
    owner.hand_over(organization).await;
    anna.sync().await;
    anna.invite(organization, "carol@example.com", Role::Member)
        .await;
    let shared = "SELECT count(*) FROM events WHERE kind = 'managementKeyShared'";
    assert_eq!(count(&pool, shared).await, 2);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_new_organization_does_not_reveal_old_events(pool: PgPool) {
    let app = server(pool).await;
    let mut owner = Person::first(&app).await;
    let organization = owner.create_organization("Example").await;
    let mut second = owner
        .add(organization, "second@example.com", Role::Owner)
        .await;
    let path = member_path(organization, &owner);
    done(&second.call(Method::DELETE, &path, &json!(null)).await);
    second.sync().await;
    let path = format!("/api/organizations/{organization}");
    done(&second.call(Method::DELETE, &path, &json!(null)).await);
    let body = json!({
        "id": organization, "name": "Again", "wrappedSigningKey": bytes(73),
        "managementKey": bytes(145), "keyVersion": 1, "pin": bytes(73),
        "certificate": bytes(64),
    });
    owner
        .call(Method::POST, "/api/organizations", &body)
        .await
        .fails(StatusCode::CONFLICT, "conflict");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn moving_to_the_top_needs_the_role(pool: PgPool) {
    let app = server(pool).await;
    let mut owner = Person::first(&app).await;
    let organization = owner.create_organization("Example").await;
    let mut bob = owner
        .add(organization, "bob@example.com", Role::Member)
        .await;
    let parent = owner.create_collection(organization, None, false).await;
    owner.grant(parent, &[(&bob, true, true)]).await;
    bob.sync().await;
    let child = bob
        .create_collection(organization, Some(parent), true)
        .await;
    let own = to_account(bob.vault.account(), true, true);
    bob.set_access(child, list(std::slice::from_ref(&own), true))
        .await
        .fails(StatusCode::FORBIDDEN, "forbidden");
    // One that is there already can be changed as before.
    let owners = to_account(owner.vault.account(), true, true);
    done(&bob.set_access(parent, list(&[owners, own], true)).await);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn removing_someone_waits_for_what_they_are_saving(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut owner = Person::first(&app).await;
    let organization = owner.create_organization("Example").await;
    let mut bob = owner
        .add(organization, "bob@example.com", Role::Member)
        .await;
    let collection = owner.create_collection(organization, None, false).await;
    owner.grant(collection, &[(&bob, true, false)]).await;
    let record = owner.write(collection, "Router").await;
    bob.sync().await;
    let change = json!({"id": record, "title": "Late", "otps": []});
    let save = bob
        .vault
        .prepare(based_on(&bob.vault, draft(&change)))
        .unwrap();
    let body = serde_json::to_value(&save.body).unwrap();

    let mut lock = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM records WHERE id = $1 FOR UPDATE")
        .bind(record)
        .execute(&mut *lock)
        .await
        .unwrap();
    let path = record_path(collection, record);
    let removal = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let path = member_path(organization, &bob);
        let reply = owner.call(Method::DELETE, &path, &json!(null)).await;
        (reply, tokio::time::Instant::now())
    };
    let release = async {
        tokio::time::sleep(Duration::from_millis(900)).await;
        let released = tokio::time::Instant::now();
        lock.commit().await.unwrap();
        released
    };
    let (saved, (removed, at), released) =
        tokio::join!(bob.call(Method::PUT, &path, &body), removal, release);
    done(&saved);
    done(&removed);
    assert!(at > released, "removed while the change was under way");
    bob.call(Method::PUT, &path, &body)
        .await
        .fails(StatusCode::NOT_FOUND, "notFound");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn the_log_of_the_server_does_not_need_a_member(pool: PgPool) {
    let app = server(pool).await;
    let mut owner = Person::first(&app).await;
    let organization = owner.create_organization("Example").await;
    owner.browser.confirm(ADMIN, PASSWORD).await;
    let path = format!("/api/organizations/{organization}");
    done(&owner.call(Method::DELETE, &path, &json!(null)).await);
    let events: Events = owner.get("/api/admin/events").await.json();
    let kinds: Vec<_> = events.events.iter().map(|e| e.kind.as_str()).collect();
    assert!(kinds.contains(&"organizationDeleted"));
    let vault: protocol::Vault = owner.browser.fetch().await;
    assert!(vault.organizations.is_empty());
}

/// Between the preview and the answer, somebody else adds a person to the group.
#[sqlx::test(migrator = "MIGRATOR")]
async fn only_what_was_shown_is_confirmed(pool: PgPool) {
    let app = server(pool).await;
    let mut owner = Person::first(&app).await;
    let organization = owner.create_organization("Example").await;
    let bob = owner
        .add(organization, "bob@example.com", Role::Member)
        .await;
    let carol = owner
        .add(organization, "carol@example.com", Role::Member)
        .await;
    let collection = owner.create_collection(organization, None, false).await;
    let group = format!(
        "/api/organizations/{organization}/groups/{}",
        Uuid::new_v4()
    );
    let members = |people: &[&Person]| {
        let people: Vec<_> = people.iter().map(|p| p.vault.account()).collect();
        json!({"name": "Operators", "members": people, "confirmed": true})
    };
    done(&owner.call(Method::PUT, &group, &members(&[&bob])).await);

    let path = format!("/api/collections/{collection}/access");
    let grant = |confirmed: &Value| {
        json!({"parent": null, "inherits": false, "confirmed": confirmed, "grants": [
            {"account": owner.vault.account(), "group": null, "writes": true, "shares": true},
            {"account": null, "group": group.rsplit('/').next(), "writes": false, "shares": false},
        ]})
    };
    let shown: AccessChange = owner
        .call(Method::PUT, &path, &grant(&json!([])))
        .await
        .json();
    assert_eq!((shown.gained.len(), shown.applied), (1, false));
    done(
        &owner
            .call(Method::PUT, &group, &members(&[&bob, &carol]))
            .await,
    );

    let change: AccessChange = owner
        .call(Method::PUT, &path, &grant(&json!(shown.gained)))
        .await
        .json();
    assert_eq!((change.gained.len(), change.applied), (2, false));
    // More rights than shown count as well.
    let mut less = change.gained.clone();
    less[0].reads = false;
    let again: AccessChange = owner
        .call(Method::PUT, &path, &grant(&json!(less)))
        .await
        .json();
    assert!(!again.applied);
    let change: AccessChange = owner
        .call(Method::PUT, &path, &grant(&json!(change.gained)))
        .await
        .json();
    assert!(change.applied);
}
