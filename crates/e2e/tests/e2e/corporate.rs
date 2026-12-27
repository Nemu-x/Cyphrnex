//! Corporate access recovery, see `docs/adr/0021-ownership-and-corporate-recovery.md`.

use axum::http::{Method, StatusCode};
use cyphrnex_client::{
    ClientError, LoadReport, RecoverySummary,
    protocol::{
        Bytes, CorporateRecovery, OrganizationRules, Reader, RecoveredKeys, RecoveryOverview,
        RecoveryState, Role,
    },
};
use cyphrnex_server::MIGRATOR;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    ADMIN, Browser, PASSWORD, Reply, draft, record_path, server,
    teams::{Person, done, to_account},
};

/// Alice owns the organization and is no trustee. Bob and Dave are. Carol works there.
pub(crate) struct Company {
    pub(crate) app: axum::Router,
    pub(crate) organization: Uuid,
    pub(crate) alice: Person,
    pub(crate) bob: Person,
    pub(crate) dave: Person,
    pub(crate) carol: Person,
}

/// Which rules the company has.
pub(crate) const ENTERPRISE: OrganizationRules = OrganizationRules {
    export_rule: cyphrnex_client::protocol::ExportRule::Everyone,
    workspaces: true,
    personal_vaults: false,
};

impl Company {
    pub(crate) async fn new(pool: &PgPool) -> Self {
        let app = server(pool.clone()).await;
        let mut alice = Person::first(&app).await;
        let organization = alice.create_organization("Example Ltd").await;
        // Boxed, because these futures are large.
        let mut bob = Box::pin(alice.add(organization, "bob@example.com", Role::Member)).await;
        let mut dave = Box::pin(alice.add(organization, "dave@example.com", Role::Member)).await;
        let carol = Box::pin(alice.add(organization, "carol@example.com", Role::Member)).await;
        bob.browser.enrol().await;
        dave.browser.enrol().await;
        let mut company = Self {
            app,
            organization,
            alice,
            bob,
            dave,
            carol,
        };
        company.set_rules(&ENTERPRISE).await;
        company
    }

    /// With trustees, one approval, and a password of Carol in her workspace.
    async fn with_trustees(pool: &PgPool) -> (Self, Uuid, Uuid) {
        let mut company = Self::new(pool).await;
        company.name_trustees(1).await;
        let secret = company
            .carol
            .browser
            .save(&mut company.carol.vault, draft(&json!({})))
            .await;
        let workspace = workspace(&company.carol).unwrap();
        (company, workspace, secret)
    }

    pub(crate) fn path(&self, rest: &str) -> String {
        format!("/api/organizations/{}{rest}", self.organization)
    }

    pub(crate) async fn set_rules(&mut self, rules: &OrganizationRules) {
        let body = serde_json::to_value(rules).unwrap();
        done(
            &self
                .alice
                .call(Method::PUT, &self.path("/rules"), &body)
                .await,
        );
        self.sync().await;
    }

    pub(crate) async fn sync(&mut self) {
        for person in [
            &mut self.alice,
            &mut self.bob,
            &mut self.dave,
            &mut self.carol,
        ] {
            person.sync().await;
        }
    }

    async fn name(&self, trustees: &[&Person], approvals: u8) -> Reply {
        let trustees: Vec<_> = trustees.iter().map(|one| one.vault.account()).collect();
        let vault = &self.alice.vault;
        let body = vault.set_up_recovery(self.organization, &trustees, approvals);
        let body = serde_json::to_value(body.unwrap()).unwrap();
        self.alice
            .call(Method::PUT, &self.path("/recovery"), &body)
            .await
    }

    pub(crate) async fn name_trustees(&mut self, approvals: u8) {
        done(&self.name(&[&self.bob, &self.dave], approvals).await);
        self.sync().await;
    }

    async fn ask(&self, person: &Person, collection: Uuid) -> Reply {
        let body = json!({"collection": collection, "reason": "departure",
            "note": "Synthetic ticket 7", "hours": 2});
        let path = self.path("/recovery/requests");
        person.call(Method::POST, &path, &body).await
    }

    async fn overview(&self, person: &Person) -> RecoveryOverview {
        person.get(&self.path("/recovery/overview")).await.json()
    }

    async fn step(&self, person: &Person, request: Uuid, step: &str) -> Reply {
        let path = self.path(&format!("/recovery/requests/{request}/{step}"));
        person.call(Method::POST, &path, &json!(null)).await
    }

    /// Bob asks, Dave agrees. Returns the request.
    async fn approved(&self, collection: Uuid) -> Uuid {
        done(&self.ask(&self.bob, collection).await);
        let request = self.overview(&self.dave).await.requests[0].id;
        done(&self.step(&self.dave, request, "approve").await);
        request
    }

    /// Bob opens the collection and stores its key for himself.
    async fn open(&mut self, request: Uuid) {
        let keys: RecoveredKeys = self.step(&self.bob, request, "open").await.json();
        self.bob.sync().await;
        let give = self.bob.vault.open_recovered(&keys).unwrap();
        done(&self.bob.call(Method::POST, &give.path, &give.body).await);
        self.bob.sync().await;
    }

    pub(crate) async fn suspend(&self, person: &Person, suspended: bool) {
        let path = self.path(&format!("/members/{}", person.vault.account()));
        let body = json!({"role": "member", "suspended": suspended, "confirmed": true});
        done(&self.alice.call(Method::PUT, &path, &body).await);
    }

    pub(crate) async fn remove(&self, person: &Person) -> Reply {
        let path = self.path(&format!("/members/{}", person.vault.account()));
        self.alice.call(Method::DELETE, &path, &json!(null)).await
    }
}

pub(crate) fn workspace(person: &Person) -> Option<Uuid> {
    let own = Some(person.vault.account());
    let collections = person.vault.collections();
    let found = collections.iter().find(|known| known.workspace_of == own);
    found.map(|known| known.id)
}

fn summary(person: &Person) -> Option<RecoverySummary> {
    person.vault.organizations().remove(0).recovery
}

fn reads(person: &Person, record: Uuid) -> bool {
    person.vault.reveal_field(record, 1) == Ok("synthetic password")
}

async fn kinds(pool: &PgPool, pattern: &str) -> Vec<String> {
    let query = "SELECT kind FROM events WHERE kind ~ $1 ORDER BY id";
    let kinds = sqlx::query_scalar(query).bind(pattern).fetch_all(pool);
    kinds.await.unwrap()
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn trustees_open_the_workspace_of_somebody_who_left(pool: PgPool) {
    let (mut company, workspace, secret) = Company::with_trustees(&pool).await;
    // Everyone can see who the trustees are.
    let seen = summary(&company.carol).unwrap();
    let trustees: Vec<_> = seen.trustees.iter().map(|one| one.email.as_str()).collect();
    assert!(trustees.contains(&"bob@example.com") && trustees.contains(&"dave@example.com"));
    assert!(trustees.len() == 2 && !seen.trustee && seen.approvals == 1);
    assert!(summary(&company.bob).unwrap().trustee);

    done(&company.remove(&company.carol).await);
    let overview = company.overview(&company.bob).await;
    let owned = overview.collections.iter().find(|one| one.id == workspace);
    let owned = owned.unwrap();
    assert!(owned.closed && owned.recoverable && owned.records == 1);

    let request = company.approved(workspace).await;
    company.bob.sync().await;
    assert_eq!(summary(&company.bob).unwrap().waiting, 1);
    assert!(!reads(&company.bob, secret));
    company.open(request).await;
    assert!(reads(&company.bob, secret));
    let open = company.bob.vault.collections();
    let open = open.iter().find(|known| known.id == workspace).unwrap();
    assert!(open.name == "carol@example.com" && open.recovered_until.is_some());
    // Continuing the work is not taking it along, or deciding who else may read.
    assert!(!open.exports && !open.shares && open.writes && !open.default);

    // A successor becomes responsible, and the time of Bob ends.
    let path = company.path(&format!("/recovery/requests/{request}"));
    let to = |person: &Person| json!({"account": person.vault.account()});
    let hand_over = format!("{path}/hand-over");
    let reply = company
        .bob
        .call(Method::POST, &hand_over, &to(&company.bob))
        .await;
    reply.fails(StatusCode::FORBIDDEN, "forbidden");
    let body = to(&company.alice);
    done(&company.bob.call(Method::POST, &hand_over, &body).await);
    company.bob.sync().await;
    company.alice.sync().await;
    assert!(reads(&company.alice, secret));
    done(&company.bob.call(Method::DELETE, &path, &json!(null)).await);
    company.alice.sync().await;
    company.bob.sync().await;
    assert!(!reads(&company.bob, secret));
    let shared = company.alice.vault.collections();
    let shared = shared.iter().find(|known| known.id == workspace).unwrap();
    assert!(shared.shares && shared.workspace_of.is_none() && !shared.outdated);

    // Bob and Carol may know it, until it is changed.
    let findings = company.alice.vault.check_health(crate::now());
    assert!(
        findings
            .iter()
            .any(|one| one.record == secret && one.exposed)
    );
    let version: i64 = sqlx::query_scalar("SELECT key_version FROM collections WHERE id = $1")
        .bind(workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(version > 1);
    assert_eq!(
        kinds(&pool, "^(accessRecovery|ownership|trustee)").await,
        [
            "trusteeNamed",
            "trusteeNamed",
            "accessRecoveryRequested",
            "accessRecoveryApproved",
            "accessRecoveryOpened",
            "ownershipHandedOver",
            "accessRecoveryEnded",
        ]
    );
}

/// The most important one: whatever trustees do, a personal vault stays closed.
#[sqlx::test(migrator = "MIGRATOR")]
async fn a_personal_vault_is_out_of_reach(pool: PgPool) {
    let (mut company, workspace, _) = Company::with_trustees(&pool).await;
    let rules = OrganizationRules {
        personal_vaults: true,
        ..ENTERPRISE
    };
    company.set_rules(&rules).await;
    let own = company.carol.vault.place(None, None).unwrap();
    assert_ne!(own, workspace);
    let diary = draft(&json!({"title": "Private", "otps": []}));
    let diary = company
        .carol
        .browser
        .save(&mut company.carol.vault, diary)
        .await;

    // The server names it nowhere, and refuses it by its identifier.
    for person in [&company.alice, &company.bob] {
        let text = serde_json::to_string(&company.overview(person).await).unwrap();
        assert!(!text.contains(&own.to_string()));
        let reply = company.ask(person, own).await;
        assert!(!reply.status.is_success());
    }
    let reply = company.ask(&company.bob, own).await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
    // The database cannot even store its key for trustees.
    let recovery = summary(&company.bob).unwrap().id;
    for organization in [Some(company.organization), None] {
        let planted = sqlx::query(
            "INSERT INTO collection_escrows
                (organization_id, collection_id, key_version, recovery_id, sender_id, sealed_key)
             VALUES ($1, $2, 1, $3, $4, decode(repeat('00', 145), 'hex'))",
        );
        let planted = planted
            .bind(organization)
            .bind(own)
            .bind(recovery)
            .bind(company.carol.vault.account());
        assert!(planted.execute(&pool).await.is_err());
    }
    // The client of Carol never offers it either.
    let body = json!({"recovery": recovery, "keyVersion": 1,
        "sealedKey": cyphrnex_client::protocol::Bytes(vec![1; 145])});
    let path = format!("/api/collections/{own}/escrow");
    let reply = company.carol.call(Method::PUT, &path, &body).await;
    assert!(!reply.status.is_success());

    // Everything is recovered, and the diary is still only hers.
    let request = company.approved(workspace).await;
    company.open(request).await;
    assert!(company.bob.vault.reveal_field(diary, 1).is_err());
    assert_eq!(company.bob.titles(), ["Example"]);
    let sealed: Vec<Uuid> = sqlx::query_scalar("SELECT collection_id FROM collection_escrows")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(!sealed.is_empty() && !sealed.contains(&own));
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn nobody_recovers_alone_or_without_being_a_trustee(pool: PgPool) {
    let (company, workspace, _) = Company::with_trustees(&pool).await;
    // Owning the organization is not enough, neither is working in it.
    for person in [&company.alice, &company.carol] {
        let reply = company.ask(person, workspace).await;
        reply.fails(StatusCode::FORBIDDEN, "forbidden");
    }
    done(&company.ask(&company.bob, workspace).await);
    let request = company.overview(&company.bob).await.requests[0].clone();
    assert!(request.state == RecoveryState::Pending && request.needed == 1);
    // Only one at a time.
    let reply = company.ask(&company.dave, workspace).await;
    reply.fails(StatusCode::CONFLICT, "conflict");
    let request = request.id;
    let reply = company.step(&company.bob, request, "open").await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
    for person in [&company.bob, &company.alice, &company.carol] {
        let reply = company.step(person, request, "approve").await;
        reply.fails(StatusCode::FORBIDDEN, "forbidden");
    }
    // The person concerned sees that somebody asks, but not the note.
    let seen = company.overview(&company.carol).await;
    assert_eq!(
        (seen.requests.len(), seen.requests[0].note.as_str()),
        (1, "")
    );
    assert_eq!(seen.collections.len(), 1);
    let seen = company.overview(&company.alice).await;
    assert_eq!(seen.requests[0].note, "Synthetic ticket 7");

    done(&company.step(&company.dave, request, "approve").await);
    let reply = company.step(&company.dave, request, "approve").await;
    reply.fails(StatusCode::CONFLICT, "conflict");
    // Who approves does not get in.
    let reply = company.step(&company.dave, request, "open").await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
    // Neither does Bob before he opened it.
    let reply = company.bob.get("/api/vault").await;
    let vault: cyphrnex_client::protocol::Vault = reply.json();
    assert!(vault.shared.iter().all(|known| known.id != workspace));
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn trustees_cannot_recover_their_own_workspace(pool: PgPool) {
    let (mut company, ..) = Company::with_trustees(&pool).await;
    done(
        &company
            .name(&[&company.bob, &company.dave, &company.carol], 1)
            .await,
    );
    company.sync().await;
    let own = workspace(&company.bob).unwrap();
    company
        .ask(&company.bob, own)
        .await
        .fails(StatusCode::FORBIDDEN, "forbidden");
    done(&company.ask(&company.dave, own).await);
    let request = company.overview(&company.dave).await.requests[0].id;
    // Agreeing to it would only pretend that others looked at it.
    let reply = company.step(&company.bob, request, "approve").await;
    reply.fails(StatusCode::FORBIDDEN, "forbidden");
    let direct = sqlx::query(
        "INSERT INTO access_recovery_approvals (request_id, requester_id, approver_id)
         VALUES ($1, $2, $3)",
    );
    let (bob, dave) = (company.bob.vault.account(), company.dave.vault.account());
    direct
        .bind(request)
        .bind(dave)
        .bind(bob)
        .execute(&pool)
        .await
        .unwrap();
    let state = company.overview(&company.dave).await.requests[0].state;
    assert_eq!(state, RecoveryState::Pending);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn requests_and_access_expire(pool: PgPool) {
    let (mut company, workspace, secret) = Company::with_trustees(&pool).await;
    let expire = |column: &'static str| {
        let query = format!(
            "UPDATE access_recoveries SET {column} = now()
            WHERE finished_at IS NULL"
        );
        sqlx::query(sqlx::AssertSqlSafe(query)).execute(&pool)
    };
    done(&company.ask(&company.bob, workspace).await);
    let request = company.overview(&company.bob).await.requests[0].id;
    expire("expires_at").await.unwrap();
    let reply = company.step(&company.dave, request, "approve").await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
    let request = company.approved(workspace).await;
    expire("expires_at").await.unwrap();
    let reply = company.step(&company.bob, request, "open").await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");

    let request = company.approved(workspace).await;
    company.open(request).await;
    // The keys are handed out once.
    let reply = company.step(&company.bob, request, "open").await;
    reply.fails(StatusCode::CONFLICT, "conflict");
    let write = draft(&json!({"collection": workspace, "title": "Late", "otps": []}));
    let write = company.bob.vault.prepare(write).unwrap();
    expire("access_until").await.unwrap();
    let path = record_path(workspace, write.record);
    let reply = company
        .bob
        .browser
        .call(Method::PUT, &path, &write.body)
        .await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
    let history = format!("{}/history", record_path(workspace, secret));
    company
        .bob
        .get(&history)
        .await
        .fails(StatusCode::NOT_FOUND, "notFound");
    company.bob.sync().await;
    assert_eq!(company.bob.titles(), Vec::<String>::new());
    let reply = company.step(&company.bob, request, "open").await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");

    // The client of Carol replaces the key, so that Bob cannot use what he kept.
    company.carol.sync().await;
    let collections = company.carol.vault.collections();
    let own = collections
        .iter()
        .find(|known| known.id == workspace)
        .unwrap();
    assert!(!own.outdated && own.recoverable);
    let findings = company.carol.vault.check_health(crate::now());
    assert!(
        findings
            .iter()
            .any(|one| one.record == secret && one.exposed)
    );
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn trustees_who_left_or_are_paused_do_not_count(pool: PgPool) {
    let (mut company, workspace, _) = Company::with_trustees(&pool).await;
    // The approval ends for good, also if the pause ends.
    let request = company.approved(workspace).await;
    company.suspend(&company.dave, true).await;
    let reply = company.step(&company.bob, request, "open").await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
    company.suspend(&company.dave, false).await;
    let reply = company.step(&company.bob, request, "open").await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
    done(&company.step(&company.dave, request, "approve").await);
    company.open(request).await;

    // Access ends at once with whoever has it, and does not come back.
    company.suspend(&company.bob, true).await;
    company.suspend(&company.bob, false).await;
    company.bob.sync().await;
    assert_eq!(company.bob.titles(), Vec::<String>::new());
    company.carol.sync().await;

    // An account that is disabled on the whole server counts as little.
    let request = company.approved(workspace).await;
    let dave = company.dave.vault.account();
    done(&company.alice.browser.change(dave, false, true).await);
    let reply = company.step(&company.bob, request, "open").await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
    let overview = company.overview(&company.bob).await;
    assert!(overview.collections.iter().all(|one| !one.recoverable));
    done(&company.alice.browser.change(dave, false, false).await);
    // Bob is still there, but alone he could not recover anything any more.
    done(&company.remove(&company.dave).await);
    company.bob.sync().await;
    let trustees = summary(&company.bob).unwrap().trustees;
    assert_eq!(trustees.iter().filter(|one| one.active).count(), 1);

    // Joining again does not bring it back.
    let invitation = company
        .alice
        .invite(company.organization, "dave@example.com", Role::Member);
    let invitation = invitation.await;
    let mut browser = Browser::new(&company.app);
    browser.backup_codes = std::mem::take(&mut company.dave.browser.backup_codes);
    let vault = browser.sign_in("dave@example.com", PASSWORD).await.unwrap();
    company.dave = Person { browser, vault };
    company.dave.accept(&invitation).await;
    company.sync().await;
    assert!(!summary(&company.dave).unwrap().trustee);
    let reply = company.ask(&company.dave, workspace).await;
    reply.fails(StatusCode::FORBIDDEN, "forbidden");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn new_trustees_need_the_old_ones_for_old_records(pool: PgPool) {
    let (mut company, workspace, secret) = Company::with_trustees(&pool).await;
    done(&company.remove(&company.carol).await);
    // Alice names herself and Bob, while Bob does not know about it.
    let old = summary(&company.bob).unwrap().id;
    done(&company.name(&[&company.alice, &company.bob], 0).await);
    company.alice.sync().await;
    let recoverable = |overview: &RecoveryOverview| {
        let mut all = overview.collections.iter();
        all.find(|one| one.id == workspace).unwrap().recoverable
    };
    assert!(!recoverable(&company.overview(&company.alice).await));
    let reply = company.ask(&company.alice, workspace).await;
    reply.fails(StatusCode::CONFLICT, "conflict");
    // She cannot pretend to pass the old key on.
    let present = summary(&company.alice).unwrap();
    assert!(!present.handover);
    let body = json!({"recovery": present.id, "link": {"previous": old,
        "sealedKey": cyphrnex_client::protocol::Bytes(vec![1; 145])}});
    let pass_on = company.path("/recovery/pass-on");
    let reply = company.alice.call(Method::POST, &pass_on, &body).await;
    reply.fails(StatusCode::CONFLICT, "conflict");

    // Bob decides it, knowingly.
    company.bob.sync().await;
    assert!(summary(&company.bob).unwrap().handover);
    let messages = company.bob.vault.pass_on_recovery(company.organization);
    for message in messages.unwrap() {
        let body = serde_json::to_value(message).unwrap();
        done(&company.bob.call(Method::POST, &pass_on, &body).await);
    }
    company.alice.sync().await;
    assert!(recoverable(&company.overview(&company.alice).await));

    // The way leads over several versions.
    done(&company.name(&[&company.alice, &company.dave], 0).await);
    company.alice.sync().await;
    let messages = company.alice.vault.pass_on_recovery(company.organization);
    for message in messages.unwrap() {
        let body = serde_json::to_value(message).unwrap();
        done(&company.alice.call(Method::POST, &pass_on, &body).await);
    }
    company.dave.sync().await;
    done(&company.ask(&company.dave, workspace).await);
    let request = company.overview(&company.dave).await.requests[0].id;
    let keys: RecoveredKeys = company.step(&company.dave, request, "open").await.json();
    assert_eq!((keys.recovery, keys.links.len()), (old, 2));
    let give = company.dave.vault.open_recovered(&keys).unwrap();
    done(
        &company
            .dave
            .call(Method::POST, &give.path, &give.body)
            .await,
    );
    company.dave.sync().await;
    assert!(reads(&company.dave, secret));

    // A chain in another order, or without a link, opens nothing.
    let untrusted = Some(ClientError::UntrustedServer);
    let mut changed = keys.clone();
    changed.links.reverse();
    assert_eq!(company.dave.vault.open_recovered(&changed).err(), untrusted);
    let mut changed = keys.clone();
    changed.links.pop();
    assert_eq!(company.dave.vault.open_recovered(&changed).err(), untrusted);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn organizations_cannot_open_each_other(pool: PgPool) {
    let (mut company, workspace, _) = Company::with_trustees(&pool).await;
    // Bob and Dave are trustees of another organization as well, which Bob owns.
    let other = company.alice.create_organization("Other Ltd").await;
    let invitation = company
        .alice
        .invite(other, "bob@example.com", Role::Owner)
        .await;
    company.bob.accept(&invitation).await;
    let invitation = company
        .alice
        .invite(other, "dave@example.com", Role::Member)
        .await;
    company.dave.accept(&invitation).await;
    company.sync().await;
    let trustees = [company.bob.vault.account(), company.dave.vault.account()];
    let body = company
        .alice
        .vault
        .set_up_recovery(other, &trustees, 1)
        .unwrap();
    let body = serde_json::to_value(body).unwrap();
    let path = format!("/api/organizations/{other}/recovery");
    done(&company.alice.call(Method::PUT, &path, &body).await);
    company.sync().await;

    // The collection of one through the address of the other.
    let body = json!({"collection": workspace, "reason": "other", "note": "x", "hours": 1});
    let requests = format!("{path}/requests");
    let reply = company.bob.call(Method::POST, &requests, &body).await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
    let request = company.approved(workspace).await;
    for step in ["approve", "open"] {
        let address = format!("{requests}/{request}/{step}");
        let reply = company.bob.call(Method::POST, &address, &json!(null)).await;
        reply.fails(StatusCode::NOT_FOUND, "notFound");
    }
    // Even with a server that mixes them up, the keys do not fit.
    let keys: RecoveredKeys = company.step(&company.bob, request, "open").await.json();
    let mut mixed = keys.clone();
    mixed.organization = other;
    let opened = company.bob.vault.open_recovered(&mixed);
    assert_eq!(opened.err(), Some(ClientError::UntrustedServer));
    // A stranger, and somebody who is only a member of the other one, see nothing.
    let eve = company
        .alice
        .add(other, "eve@example.com", Role::Owner)
        .await;
    for rest in ["/recovery/overview", "/rules", "/exposure"] {
        let reply = eve.get(&company.path(rest)).await;
        reply.fails(StatusCode::NOT_FOUND, "notFound");
    }
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn clients_notice_a_server_that_lies(pool: PgPool) {
    let (mut company, workspace, _) = Company::with_trustees(&pool).await;
    let honest = company.carol.browser.fetch().await;
    let mallory = company.carol.vault.account();
    let changes: [fn(&mut CorporateRecovery, Uuid); 6] = [
        // Hides a trustee, adds one, or changes anything else that the owner decided.
        |recovery, _| {
            recovery.trustees.pop();
        },
        |recovery, mallory| recovery.trustees.push(mallory),
        |recovery, _| recovery.public_key.0[0] ^= 1,
        |recovery, _| recovery.id = Uuid::new_v4(),
        |recovery, _| recovery.approvals = 4,
        |recovery, _| recovery.previous = Some(Uuid::new_v4()),
    ];
    for change in changes {
        let mut vault = honest.clone();
        change(vault.organizations[0].recovery.as_mut().unwrap(), mallory);
        for collection in &mut vault.shared {
            collection.sealed_for_recovery = false;
        }
        let carol = &mut company.carol.vault;
        assert_eq!(carol.load(&vault).rejected, 1);
        assert!(carol.organizations()[0].recovery.is_none());
        // Nothing is sealed to a key that the organization did not confirm.
        let upkeep = carol.upkeep().unwrap();
        assert!(upkeep.requests.is_empty(), "{:?}", upkeep.requests);
    }
    company.carol.sync().await;

    let request = company.approved(workspace).await;
    let keys: RecoveredKeys = company.step(&company.bob, request, "open").await.json();
    let bob = &company.bob.vault;
    let changes: [fn(&mut RecoveredKeys); 5] = [
        |keys| keys.escrow.sealed_key.0[40] ^= 1,
        |keys| keys.escrow.sender = Uuid::new_v4(),
        |keys| keys.collection = Uuid::new_v4(),
        |keys| keys.key_version = 2,
        |keys| keys.trustee_key.sealed_key.0[40] ^= 1,
    ];
    for change in changes {
        let mut changed = keys.clone();
        change(&mut changed);
        let error = bob.open_recovered(&changed).err();
        assert_eq!(error, Some(ClientError::UntrustedServer));
    }
    assert!(bob.open_recovered(&keys).is_ok());
    // Only for the trustee it was sealed for.
    assert!(company.dave.vault.open_recovered(&keys).is_err());

    // A damaged key is reported, and sealed again by whoever has the right one.
    done(&company.step(&company.bob, request, "unusable").await);
    company.carol.sync().await;
    // Her client also hands it to Bob directly, because he has access now.
    company.bob.sync().await;
    assert_eq!(company.bob.titles(), ["Example"]);
    let overview = company.overview(&company.bob).await;
    let sealed = overview.collections.iter().find(|one| one.id == workspace);
    assert!(sealed.unwrap().recoverable);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn recovery_needs_a_second_factor_and_the_password(pool: PgPool) {
    let (company, workspace, _) = Company::with_trustees(&pool).await;
    done(&company.ask(&company.bob, workspace).await);
    let request = company.overview(&company.bob).await.requests[0].id;
    sqlx::query("CREATE TABLE kept (secret bytea)")
        .execute(&pool)
        .await
        .unwrap();
    let set_enrolled = |enrolled: bool| {
        // As if it was reset.
        let query = if enrolled {
            "UPDATE accounts SET totp_secret = kept.secret FROM kept WHERE id = $1"
        } else {
            "WITH reset AS (UPDATE accounts SET totp_secret = NULL WHERE id = $1)
             INSERT INTO kept SELECT totp_secret FROM accounts WHERE id = $1"
        };
        sqlx::query(query)
            .bind(company.dave.vault.account())
            .execute(&pool)
    };
    set_enrolled(false).await.unwrap();
    let reply = company.step(&company.dave, request, "approve").await;
    reply.fails(StatusCode::FORBIDDEN, "secondFactorRequired");
    set_enrolled(true).await.unwrap();

    sqlx::query("UPDATE sessions SET confirmed_at = now() - interval '11 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    let bytes = |length: usize| json!(cyphrnex_client::protocol::Bytes(vec![1; length]));
    let id = Uuid::new_v4();
    let recovery = company.path("/recovery");
    let requests = company.path("/recovery/requests");
    let duties = company.path(&format!("/members/{id}/duties"));
    let rules = serde_json::to_value(ENTERPRISE).unwrap();
    for (person, method, path, body) in [
        (
            &company.alice,
            Method::PUT,
            recovery.clone(),
            json!({"id": id, "publicKey": bytes(32),
            "approvals": 1, "previous": null, "signature": bytes(64), "keys": [], "links": []}),
        ),
        (
            &company.alice,
            Method::DELETE,
            recovery.clone(),
            json!(null),
        ),
        (&company.alice, Method::PUT, company.path("/rules"), rules),
        (
            &company.alice,
            Method::PUT,
            duties,
            json!({"securityOfficer": true, "auditor": true}),
        ),
        (
            &company.bob,
            Method::POST,
            format!("{recovery}/pass-on"),
            json!({"recovery": id,
            "link": {"previous": id, "sealedKey": bytes(145)}}),
        ),
        (
            &company.bob,
            Method::POST,
            requests.clone(),
            json!({"collection": workspace,
            "reason": "other", "note": "x", "hours": 1}),
        ),
        (
            &company.dave,
            Method::POST,
            format!("{requests}/{request}/approve"),
            json!(null),
        ),
        (
            &company.bob,
            Method::POST,
            format!("{requests}/{request}/open"),
            json!(null),
        ),
        (
            &company.bob,
            Method::POST,
            format!("{requests}/{request}/hand-over"),
            json!({"account": id}),
        ),
        (
            &company.carol,
            Method::GET,
            "/api/account/keys".into(),
            json!(null),
        ),
    ] {
        let reply = person.call(method, &path, &body).await;
        reply.fails(StatusCode::FORBIDDEN, "confirmationRequired");
    }
    // Taking access away does not.
    let path = format!("{requests}/{request}");
    done(&company.dave.call(Method::DELETE, &path, &json!(null)).await);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn invalid_choices_are_refused(pool: PgPool) {
    let (company, workspace, _) = Company::with_trustees(&pool).await;
    let alice = &company.alice;
    let bob = company.bob.vault.account();
    let not_allowed = Some(ClientError::NotAllowed);
    let set_up = |trustees: &[Uuid], approvals| {
        let vault = &alice.vault;
        vault.set_up_recovery(company.organization, trustees, approvals)
    };
    // One trustee, also twice, or more approvals than others.
    assert_eq!(set_up(&[bob], 0).err(), not_allowed);
    assert_eq!(set_up(&[bob, bob], 0).err(), not_allowed);
    let dave = company.dave.vault.account();
    assert_eq!(set_up(&[bob, dave], 2).err(), not_allowed);
    let right = serde_json::to_value(set_up(&[bob, dave], 1).unwrap()).unwrap();
    let path = company.path("/recovery");
    for change in [
        |body: &mut Value| {
            body["keys"].as_array_mut().unwrap().pop();
        },
        |body: &mut Value| body["approvals"] = json!(2),
        |body: &mut Value| body["keys"][1] = body["keys"][0].clone(),
    ] {
        let mut body = right.clone();
        change(&mut body);
        let reply = alice.call(Method::PUT, &path, &body).await;
        reply.fails(StatusCode::BAD_REQUEST, "badRequest");
    }
    // Somebody else changed it in the meantime.
    let mut stale = right.clone();
    stale["previous"] = json!(null);
    let reply = alice.call(Method::PUT, &path, &stale).await;
    reply.fails(StatusCode::CONFLICT, "conflict");
    for person in [&company.bob, &company.carol] {
        let reply = person.call(Method::PUT, &path, &right).await;
        reply.fails(StatusCode::FORBIDDEN, "forbidden");
        let reply = person.call(Method::DELETE, &path, &json!(null)).await;
        reply.fails(StatusCode::FORBIDDEN, "forbidden");
    }
    let requests = company.path("/recovery/requests");
    for (note, hours) in [("", 1), (" ", 1), ("x", 0), ("x", 73), ("a\u{7}", 1)] {
        let body = json!({"collection": workspace, "reason": "other", "note": note,
            "hours": hours});
        let reply = company.bob.call(Method::POST, &requests, &body).await;
        reply.fails(StatusCode::BAD_REQUEST, "badRequest");
    }
}

/// Two trustees ask, and two approve, at the same moment.
#[sqlx::test(migrator = "MIGRATOR")]
async fn simultaneous_requests_do_not_add_up(pool: PgPool) {
    let (company, workspace, _) = Company::with_trustees(&pool).await;
    let (one, two) = tokio::join!(
        company.ask(&company.bob, workspace),
        company.ask(&company.dave, workspace)
    );
    let mut outcomes = [one.status, two.status];
    outcomes.sort();
    assert_eq!(outcomes, [StatusCode::CREATED, StatusCode::CONFLICT]);
    let request = company.overview(&company.bob).await.requests[0].clone();
    assert_eq!(request.approvals, Vec::<Uuid>::new());
    let other = if request.requester == company.bob.vault.account() {
        &company.dave
    } else {
        &company.bob
    };
    let (one, two) = tokio::join!(
        company.step(other, request.id, "approve"),
        company.step(other, request.id, "approve")
    );
    let mut outcomes = [one.status, two.status];
    outcomes.sort();
    assert_eq!(outcomes, [StatusCode::NO_CONTENT, StatusCode::CONFLICT]);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn shared_collections_without_readers_can_be_recovered(pool: PgPool) {
    let (mut company, ..) = Company::with_trustees(&pool).await;
    let collection = company
        .alice
        .create_collection(company.organization, None, false)
        .await;
    let record = company.alice.write(collection, "Router").await;
    company.alice.sync().await;
    // The only reader loses access, for example because of a mistake in the list.
    let direct = "DELETE FROM grants WHERE collection_id = $1";
    sqlx::query(direct)
        .bind(collection)
        .execute(&pool)
        .await
        .unwrap();
    company.alice.sync().await;
    assert!(!reads(&company.alice, record));
    let request = company.approved(collection).await;
    company.open(request).await;
    assert!(reads(&company.bob, record));
    // Bob cannot simply add himself to the list.
    let list = json!({"parent": null, "inherits": false, "confirmed": true,
        "grants": [to_account(company.bob.vault.account(), true, true)]});
    let reply = company.bob.set_access(collection, list).await;
    reply.fails(StatusCode::FORBIDDEN, "forbidden");
    let path = company.path(&format!("/recovery/requests/{request}/hand-over"));
    let body = json!({"account": company.alice.vault.account()});
    done(&company.bob.call(Method::POST, &path, &body).await);
    company.bob.sync().await;
    company.alice.sync().await;
    assert!(reads(&company.alice, record));
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn records_of_the_organization_are_not_lost_by_accident(pool: PgPool) {
    let mut company = Company::new(&pool).await;
    let carol = &mut company.carol;
    carol
        .browser
        .save(&mut carol.vault, draft(&json!({})))
        .await;
    // Without trustees, nobody could open the workspace afterwards.
    let reply = company.remove(&company.carol).await;
    reply.fails(StatusCode::CONFLICT, "workspaceNotRecoverable");
    company.name_trustees(1).await;
    done(&company.remove(&company.carol).await);

    // Now the trustees are needed.
    let path = company.path("/recovery");
    let reply = company
        .alice
        .call(Method::DELETE, &path, &json!(null))
        .await;
    reply.fails(StatusCode::CONFLICT, "notEmpty");
    let reply = company.remove(&company.dave).await;
    reply.fails(StatusCode::CONFLICT, "workspaceNotRecoverable");
    // An owner can decide it nevertheless, nobody else.
    let losing = |person: &Person| {
        company.path(&format!(
            "/members/{}?losingWorkspace=true",
            person.vault.account()
        ))
    };
    let reply = company
        .dave
        .call(Method::DELETE, &losing(&company.dave), &json!(null))
        .await;
    reply.fails(StatusCode::FORBIDDEN, "forbidden");
    let path = losing(&company.dave);
    done(
        &company
            .alice
            .call(Method::DELETE, &path, &json!(null))
            .await,
    );
    let report = company.alice.browser.load(&mut company.alice.vault).await;
    assert_eq!(report, LoadReport::default());
    assert_eq!(company.alice.vault.email(), ADMIN);
}

/// The recovery of ADR 0019 is over. Its sealed account keys are left for the member to
/// erase.
#[sqlx::test(migrator = "MIGRATOR")]
async fn agreements_of_earlier_versions_can_be_erased(pool: PgPool) {
    let company = Company::new(&pool).await;
    let mut carol = company.carol;
    let recovery = Uuid::new_v4();
    let account = carol.vault.account();
    for query in [
        "INSERT INTO recoveries SELECT $1, $2, decode(repeat('01', 32), 'hex'),
            decode(repeat('02', 64), 'hex') WHERE $3 IS NOT NULL",
        "INSERT INTO recovery_enrolments
         VALUES ($1, $3, $2, 1, decode(repeat('03', 145), 'hex'))",
    ] {
        let query = sqlx::query(query).bind(company.organization).bind(recovery);
        query.bind(account).execute(&pool).await.unwrap();
    }
    carol.sync().await;
    assert!(carol.vault.organizations()[0].old_agreement);
    let path = format!(
        "/api/organizations/{}/recovery/enrolment",
        company.organization
    );
    // Nobody else can, and nobody can agree again.
    let reply = company
        .alice
        .call(Method::DELETE, &path, &json!(null))
        .await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
    let reply = carol.call(Method::PUT, &path, &json!({})).await;
    assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED);
    done(&carol.call(Method::DELETE, &path, &json!(null)).await);
    carol.sync().await;
    assert!(!carol.vault.organizations()[0].old_agreement);
}

/// Whoever holds a key matters, not whoever may act right now. The interface recommends a
/// pause as the first step, so that must not switch the protection off.
#[sqlx::test(migrator = "MIGRATOR")]
async fn paused_trustees_are_not_removed_with_the_last_key(pool: PgPool) {
    let (mut company, workspace, _) = Company::with_trustees(&pool).await;
    done(&company.remove(&company.carol).await);
    company.suspend(&company.bob, true).await;
    company.suspend(&company.dave, true).await;
    // Dave still has a key, so an owner can bring the workspace back.
    done(&company.remove(&company.bob).await);
    let reply = company.remove(&company.dave).await;
    reply.fails(StatusCode::CONFLICT, "workspaceNotRecoverable");

    // Nor does the administrator of the server lose it with the account.
    let account = company.dave.vault.account();
    done(&company.alice.browser.change(account, false, true).await);
    let path = format!("/api/admin/accounts/{account}");
    let alice = &company.alice;
    let reply = alice.call(Method::DELETE, &path, &json!(null)).await;
    reply.fails(StatusCode::CONFLICT, "workspaceNotRecoverable");

    done(&alice.browser.change(account, false, false).await);
    company.suspend(&company.dave, false).await;
    let mut erin = Box::pin(company.alice.add(
        company.organization,
        "erin@example.com",
        Role::Member,
    ))
    .await;
    erin.browser.enrol().await;
    done(&company.name(&[&company.dave, &erin], 1).await);
    let dave = &mut company.dave;
    dave.vault = dave
        .browser
        .sign_in("dave@example.com", PASSWORD)
        .await
        .unwrap();
    for body in company
        .dave
        .vault
        .pass_on_recovery(company.organization)
        .unwrap()
    {
        let path = company.path("/recovery/pass-on");
        let body = serde_json::to_value(body).unwrap();
        done(&company.dave.call(Method::POST, &path, &body).await);
    }
    let overview = company.overview(&company.dave).await;
    let kept = overview.collections.iter().find(|one| one.id == workspace);
    assert!(kept.unwrap().recoverable);
}

/// New trustees cannot open anything old before one of the earlier ones helped.
#[sqlx::test(migrator = "MIGRATOR")]
async fn earlier_trustees_stay_until_they_passed_their_key_on(pool: PgPool) {
    let (mut company, ..) = Company::with_trustees(&pool).await;
    done(&company.remove(&company.carol).await);
    let erin = Box::pin(
        company
            .alice
            .add(company.organization, "erin@example.com", Role::Member),
    )
    .await;
    done(&company.name(&[&company.alice, &erin], 1).await);
    done(&company.remove(&company.bob).await);
    let reply = company.remove(&company.dave).await;
    reply.fails(StatusCode::CONFLICT, "workspaceNotRecoverable");
    company.dave.browser.load(&mut company.dave.vault).await;
    let messages = company.dave.vault.pass_on_recovery(company.organization);
    for body in messages.unwrap() {
        let path = company.path("/recovery/pass-on");
        let body = serde_json::to_value(body).unwrap();
        done(&company.dave.call(Method::POST, &path, &body).await);
    }
    done(&company.remove(&company.dave).await);
}

/// A trustee continues the work of somebody for some hours. They neither keep the records
/// nor make them disappear.
#[sqlx::test(migrator = "MIGRATOR")]
async fn trustees_neither_keep_nor_destroy_records(pool: PgPool) {
    let (mut company, workspace, secret) = Company::with_trustees(&pool).await;
    let shared = company
        .alice
        .create_collection(company.organization, None, false)
        .await;
    company
        .alice
        .grant(shared, &[(&company.bob, true, false)])
        .await;
    done(&company.remove(&company.carol).await);
    let request = company.approved(workspace).await;
    company.open(request).await;

    // Into the own workspace, where nobody else sees them.
    let own = crate::corporate::workspace(&company.bob).unwrap();
    let error = company.bob.vault.prepare_move(secret, own).err();
    assert_eq!(error, Some(ClientError::NotAllowed));
    let body = company.bob.vault.prepare_move(secret, shared).unwrap();
    let mut forged = serde_json::to_value(&body).unwrap();
    forged["collection"] = json!(own);
    let path = format!("{}/move", record_path(workspace, secret));
    let reply = company.bob.call(Method::POST, &path, &forged).await;
    reply.fails(StatusCode::FORBIDDEN, "forbidden");

    // Without an escrow, nobody could open the workspace when the time is over.
    let bob = &company.bob;
    let versions = "SELECT key_version, name_revision FROM collections WHERE id = $1";
    let (version, revision): (i64, i64) = sqlx::query_as(versions)
        .bind(workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
    let bytes = |length: usize| Bytes(vec![1; length]);
    let body = json!({"keyVersion": version + 1, "previous": bytes(73), "name": bytes(60),
        "nameRevision": revision + 1, "escrow": null,
        "keys": [{"account": bob.vault.account(), "sealedKey": bytes(145)}]});
    let path = format!("/api/collections/{workspace}/keys");
    let reply = bob.call(Method::PUT, &path, &body).await;
    reply.fails(StatusCode::CONFLICT, "conflict");

    // The trash keeps what a trustee removes.
    let path = record_path(workspace, secret);
    let revision = 1;
    let trash = format!("{path}?revision={revision}");
    done(&bob.call(Method::DELETE, &trash, &json!(null)).await);
    let path = format!("{path}/trash");
    let reply = bob.call(Method::DELETE, &path, &json!(null)).await;
    reply.fails(StatusCode::FORBIDDEN, "forbidden");
}

/// Trustees name a successor only where nobody is responsible any more.
#[sqlx::test(migrator = "MIGRATOR")]
async fn collections_with_a_manager_get_no_successor(pool: PgPool) {
    let (mut company, ..) = Company::with_trustees(&pool).await;
    let collection = company
        .alice
        .create_collection(company.organization, None, false)
        .await;
    company.alice.write(collection, "Router").await;
    company.alice.sync().await;
    let request = company.approved(collection).await;
    company.open(request).await;
    let path = company.path(&format!("/recovery/requests/{request}/hand-over"));
    let body = json!({"account": company.dave.vault.account()});
    let reply = company.bob.call(Method::POST, &path, &body).await;
    reply.fails(StatusCode::CONFLICT, "conflict");
}

/// The server says whose workspace something is. The client believes it only as far as the
/// readers fit, and hands the key to nobody else.
#[sqlx::test(migrator = "MIGRATOR")]
async fn keys_of_a_workspace_go_to_nobody_else(pool: PgPool) {
    let (company, workspace, _) = Company::with_trustees(&pool).await;
    let mut vault = company.carol.browser.fetch().await;
    let own = vault.shared.iter_mut().find(|one| one.id == workspace);
    let own = own.unwrap();
    own.readers.push(Reader {
        account: company.alice.vault.account(),
        has_key: false,
    });
    let mut carol = company.carol;
    carol.vault.load(&vault);
    let upkeep = carol.vault.upkeep().unwrap();
    assert!(upkeep.requests.is_empty(), "{:?}", upkeep.requests);
    assert_eq!(crate::corporate::workspace(&carol), None);
}
