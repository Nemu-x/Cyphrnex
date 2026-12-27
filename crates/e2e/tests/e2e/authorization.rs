//! Who may do what: every role and right against every request, attempts across
//! organizations, and the definition of access against an independent model.

use std::collections::{HashMap, HashSet};

use axum::http::{Method, StatusCode};
use cyphrnex_client::protocol::{
    AccessChange, Events, OrganizationDetails, RecoveryOverview, Role,
};
use cyphrnex_server::MIGRATOR;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    company::Company,
    record_path, server,
    teams::{Person, done, to_account, to_group},
};

struct Fixture {
    organization: Uuid,
    collection: Uuid,
    record: Uuid,
    /// Another one, in the trash.
    trashed: Uuid,
    /// A second collection, where everyone who asks may write.
    open: Uuid,
    open_record: Uuid,
    /// Belongs to the first record.
    file: Uuid,
    group: Uuid,
    provider: Uuid,
    victim: Uuid,
    invitation: Uuid,
    recovery: Uuid,
    /// The victim is a trustee and asks for the second collection.
    recovery_request: Uuid,
    owner: Uuid,
}

impl Fixture {
    /// Every request that changes or shows something of an organization. All of them
    /// are well-formed, so that only the rights decide.
    fn requests(&self) -> Vec<(&'static str, Method, String, Value)> {
        let organization = format!("/api/organizations/{}", self.organization);
        let collection = format!("/api/collections/{}", self.collection);
        let record = record_path(self.collection, self.record);
        let bytes = |length: usize| {
            serde_json::to_value(cyphrnex_client::protocol::Bytes(vec![1; length])).unwrap()
        };
        let sealed = json!({"account": self.victim, "sealedKey": bytes(145)});
        let request = format!("{organization}/recovery/requests/{}", self.recovery_request);
        let new = Uuid::new_v4();
        let nothing = json!(null);
        let save = json!({"keyVersion": 1, "revision": 1, "data": bytes(100),
            "secretsKeyVersion": null});
        vec![
            (
                "details",
                Method::GET,
                organization.clone(),
                nothing.clone(),
            ),
            (
                "events",
                Method::GET,
                format!("{organization}/events"),
                nothing.clone(),
            ),
            (
                "rename",
                Method::PUT,
                organization.clone(),
                json!({"name": "New"}),
            ),
            (
                "read rules",
                Method::GET,
                format!("{organization}/rules"),
                nothing.clone(),
            ),
            (
                "set rules",
                Method::PUT,
                format!("{organization}/rules"),
                json!({"exportRule": "nobody", "workspaces": true, "personalVaults": false}),
            ),
            (
                "count personal vaults",
                Method::GET,
                format!("{organization}/personal-vaults"),
                nothing.clone(),
            ),
            (
                "create workspace",
                Method::POST,
                format!("{organization}/workspace"),
                json!({"id": new, "name": bytes(50), "sealedKey": bytes(145)}),
            ),
            (
                "read exposure",
                Method::GET,
                format!("{organization}/exposure"),
                nothing.clone(),
            ),
            (
                "read offboarding",
                Method::GET,
                format!("{organization}/members/{}/offboarding", self.victim),
                nothing.clone(),
            ),
            (
                "set duties",
                Method::PUT,
                format!("{organization}/members/{}/duties", self.victim),
                json!({"securityOfficer": true, "auditor": true}),
            ),
            (
                "name trustees",
                Method::PUT,
                format!("{organization}/recovery"),
                json!({
                    "id": new, "publicKey": bytes(32), "approvals": 1,
                    "previous": self.recovery, "signature": bytes(64), "links": [], "keys": [
                        {"account": self.victim, "sealedKey": bytes(145)},
                        {"account": self.owner, "sealedKey": bytes(145)},
                    ],
                }),
            ),
            (
                "turn off recovery",
                Method::DELETE,
                format!("{organization}/recovery"),
                nothing.clone(),
            ),
            (
                "read recovery",
                Method::GET,
                format!("{organization}/recovery/overview"),
                nothing.clone(),
            ),
            (
                "ask for recovery",
                Method::POST,
                format!("{organization}/recovery/requests"),
                json!({"collection": self.open, "reason": "other", "note": "x", "hours": 1}),
            ),
            (
                "approve recovery",
                Method::POST,
                format!("{request}/approve"),
                nothing.clone(),
            ),
            (
                "open recovery",
                Method::POST,
                format!("{request}/open"),
                nothing.clone(),
            ),
            (
                "report recovery",
                Method::POST,
                format!("{request}/unusable"),
                nothing.clone(),
            ),
            (
                "hand over workspace",
                Method::POST,
                format!("{request}/hand-over"),
                json!({"account": self.owner}),
            ),
            (
                "end recovery",
                Method::DELETE,
                request.clone(),
                nothing.clone(),
            ),
            (
                "seal for trustees",
                Method::PUT,
                format!("{collection}/escrow"),
                json!({"recovery": self.recovery, "keyVersion": 1, "sealedKey": bytes(145)}),
            ),
            (
                "invite",
                Method::POST,
                format!("{organization}/invitations"),
                json!({
                    "id": new, "email": "new@example.com", "role": "member",
                    "accessHash": bytes(32), "wrappedSecret": bytes(73),
                }),
            ),
            (
                "invite owner",
                Method::POST,
                format!("{organization}/invitations"),
                json!({
                    "id": new, "email": "new@example.com", "role": "owner",
                    "accessHash": bytes(32), "wrappedSecret": bytes(73),
                }),
            ),
            (
                "withdraw",
                Method::DELETE,
                format!("{organization}/invitations/{}", self.invitation),
                nothing.clone(),
            ),
            (
                "change member",
                Method::PUT,
                format!("{organization}/members/{}", self.victim),
                json!({"role": "readOnly", "suspended": true, "confirmed": true}),
            ),
            (
                "promote",
                Method::PUT,
                format!("{organization}/members/{}", self.victim),
                json!({"role": "administrator", "suspended": false, "confirmed": true}),
            ),
            (
                "remove member",
                Method::DELETE,
                format!("{organization}/members/{}", self.victim),
                nothing.clone(),
            ),
            (
                "save group",
                Method::PUT,
                format!("{organization}/groups/{}", self.group),
                json!({"name": "New", "members": [], "confirmed": true}),
            ),
            (
                "delete group",
                Method::DELETE,
                format!("{organization}/groups/{}", self.group),
                nothing.clone(),
            ),
            (
                "read group links",
                Method::GET,
                format!("{organization}/group-links"),
                nothing.clone(),
            ),
            (
                "link group",
                Method::PUT,
                format!("{organization}/groups/{}/link", self.group),
                json!({"provider": self.provider, "external": "other", "automatic": true}),
            ),
            (
                "unlink group",
                Method::DELETE,
                format!("{organization}/groups/{}/link", self.group),
                nothing.clone(),
            ),
            (
                "create collection",
                Method::POST,
                format!("{organization}/collections"),
                json!({
                    "id": new, "parent": null, "inherits": false, "name": bytes(50),
                    "sealedKey": bytes(145),
                }),
            ),
            (
                "create below",
                Method::POST,
                format!("{organization}/collections"),
                json!({
                    "id": new, "parent": self.collection, "inherits": true, "name": bytes(50),
                    "sealedKey": bytes(145),
                }),
            ),
            (
                "rename collection",
                Method::PUT,
                format!("{collection}/name"),
                json!({"keyVersion": 1, "name": bytes(50), "nameRevision": 2}),
            ),
            (
                "change access",
                Method::PUT,
                format!("{collection}/access"),
                json!({
                    "parent": null, "inherits": false, "confirmed": true,
                    "grants": [to_account(self.victim, true, true)],
                }),
            ),
            (
                "give key",
                Method::POST,
                format!("{collection}/keys"),
                json!({"keyVersion": 1, "keys": [sealed]}),
            ),
            (
                "replace key",
                Method::PUT,
                format!("{collection}/keys"),
                json!({
                    "keyVersion": 2, "previous": bytes(73), "name": bytes(50),
                    "nameRevision": 2, "keys": [sealed],
                }),
            ),
            (
                "hand over management",
                Method::POST,
                format!("{organization}/management-key"),
                sealed.clone(),
            ),
            (
                "report management key",
                Method::POST,
                format!("{organization}/management-key/unusable"),
                nothing.clone(),
            ),
            (
                "report key",
                Method::POST,
                format!("{collection}/keys/unusable"),
                json!({"keyVersion": 1}),
            ),
            (
                "read history",
                Method::GET,
                format!("{record}/history"),
                nothing.clone(),
            ),
            (
                "download file",
                Method::GET,
                format!("{collection}/attachments/{}", self.file),
                nothing.clone(),
            ),
            (
                "upload file",
                Method::PUT,
                format!("{collection}/attachments/{new}"),
                json!({"data": bytes(300)}),
            ),
            (
                "create record",
                Method::PUT,
                record_path(self.collection, new),
                save.clone(),
            ),
            (
                "add records",
                Method::POST,
                format!("{collection}/records"),
                json!({"records": [{"record": new, "body": save}]}),
            ),
            (
                "change records",
                Method::PUT,
                format!("{collection}/records"),
                json!({"records": [{"record": self.record, "body": {
                    "keyVersion": 1, "revision": 2, "data": bytes(100), "secretsKeyVersion": 1,
                }}]}),
            ),
            (
                "restore record",
                Method::POST,
                format!("{}/trash", record_path(self.collection, self.trashed)),
                nothing.clone(),
            ),
            (
                "erase record",
                Method::DELETE,
                format!("{}/trash", record_path(self.collection, self.trashed)),
                nothing.clone(),
            ),
            (
                "restore records",
                Method::POST,
                format!("{collection}/records/restore"),
                json!({"records": [self.trashed]}),
            ),
            (
                "erase records",
                Method::POST,
                format!("{collection}/records/erase"),
                json!({"records": [self.trashed]}),
            ),
            (
                "move records",
                Method::POST,
                format!("{collection}/records/move"),
                json!({"moves": [{"original": self.record, "to": {
                    "collection": self.open, "record": new, "revision": 1, "copy": save,
                }}]}),
            ),
            (
                "move records here",
                Method::POST,
                format!("/api/collections/{}/records/move", self.open),
                json!({"moves": [{"original": self.open_record, "to": {
                    "collection": self.collection, "record": new, "revision": 1, "copy": save,
                }}]}),
            ),
            (
                "trash records",
                Method::POST,
                format!("{collection}/records/trash"),
                json!({"records": [{"record": self.record, "revision": 1}]}),
            ),
            (
                "move record",
                Method::POST,
                format!("{record}/move"),
                json!({
                    "collection": self.open, "record": new, "revision": 1, "copy": save,
                }),
            ),
            (
                "move record here",
                Method::POST,
                format!("{}/move", record_path(self.open, self.open_record)),
                json!({
                    "collection": self.collection, "record": new, "revision": 1, "copy": save,
                }),
            ),
            (
                "delete record",
                Method::DELETE,
                format!("{record}?revision=1"),
                nothing,
            ),
        ]
    }
}

/// The owner and the victim are trustees, and the victim asks for a collection.
async fn recovery(
    owner: &mut Person,
    victim: &mut Person,
    organization: Uuid,
    collection: Uuid,
) -> (Uuid, Uuid) {
    let path = format!("/api/organizations/{organization}/recovery");
    let trustees = [owner.vault.account(), victim.vault.account()];
    let body = owner.vault.set_up_recovery(organization, &trustees, 1);
    let body = body.unwrap();
    let recovery = body.id;
    let body = serde_json::to_value(body).unwrap();
    done(&owner.call(Method::PUT, &path, &body).await);
    owner.sync().await;
    victim.browser.enrol().await;
    let body = json!({"collection": collection, "reason": "other", "note": "x", "hours": 1});
    let requests = format!("{path}/requests");
    done(&victim.call(Method::POST, &requests, &body).await);
    victim.sync().await;
    let overview: RecoveryOverview = victim.get(&format!("{path}/overview")).await.json();
    (recovery, overview.requests[0].id)
}

async fn fixture(owner: &mut Person, name: &str, domain: &str) -> (Fixture, Person) {
    let organization = owner.create_organization(name).await;
    let email = format!("victim@{domain}");
    let mut victim = owner.add(organization, &email, Role::Member).await;
    let collection = owner.create_collection(organization, None, false).await;
    owner.grant(collection, &[(&victim, true, true)]).await;
    let (record, file) = owner.write_with_file(collection, "Router").await;
    let trashed = owner.write(collection, "Old router").await;
    let path = format!("{}?revision=1", record_path(collection, trashed));
    done(&owner.call(Method::DELETE, &path, &json!(null)).await);
    owner.sync().await;
    let open = owner.create_collection(organization, None, false).await;
    let open_record = owner.write(open, "Printer").await;
    let group = Uuid::new_v4();
    let path = format!("/api/organizations/{organization}/groups/{group}");
    let body = json!({"name": "Group", "members": [victim.vault.account()], "confirmed": true});
    done(&owner.call(Method::PUT, &path, &body).await);
    let provider = Uuid::new_v4();
    let company = Company::open().await;
    let body = json!({
        "name": name, "issuer": company.issuer, "clientId": "x", "clientSecret": "x",
        "domains": [domain], "trustsEmail": false, "registers": false, "enabled": true,
    });
    let path = format!("/api/admin/identity-providers/{provider}");
    done(&owner.call(Method::PUT, &path, &body).await);
    let path = format!("/api/organizations/{organization}/groups/{group}/link");
    let body = json!({"provider": provider, "external": "staff", "automatic": false});
    done(&owner.call(Method::PUT, &path, &body).await);
    let email = format!("invited@{domain}");
    let new = owner
        .vault
        .invite(organization, &email, Role::Member)
        .unwrap();
    let path = format!("/api/organizations/{organization}/invitations");
    done(&owner.browser.post(&path, &new.message).await);
    let (recovery, recovery_request) = recovery(owner, &mut victim, organization, open).await;
    let fixture = Fixture {
        recovery,
        recovery_request,
        owner: owner.vault.account(),
        organization,
        collection,
        record,
        trashed,
        open,
        open_record,
        file,
        group,
        provider,
        victim: victim.vault.account(),
        invitation: new.message.id,
    };
    (fixture, victim)
}

async fn outcome(person: &Person, request: (Method, &str, &Value)) -> StatusCode {
    let (method, path, body) = request;
    person.call(method, path, body).await.status
}

/// Every table whose content somebody without rights must not change.
async fn state(pool: &PgPool) -> String {
    let mut state = String::new();
    for table in [
        "organizations",
        "members",
        "certificates",
        "organization_invitations",
        "groups",
        "group_members",
        "group_links",
        "invitation_groups",
        "collections",
        "collection_keys",
        "previous_keys",
        "grants",
        "records",
        "record_revisions",
        "attachments",
        "record_attachments",
        "management_keys",
        "corporate_recoveries",
        "trustees",
        "recovery_links",
        "collection_escrows",
        "access_recoveries",
        "access_recovery_approvals",
    ] {
        let query = format!(
            "SELECT coalesce(string_agg(t::text, '|' ORDER BY t::text), '') FROM {table} t"
        );
        let dump: String = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
            .fetch_one(pool)
            .await
            .unwrap();
        state.push_str(&dump);
    }
    state
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn every_role_is_denied_what_it_must_not_do(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut owner = Person::first(&app).await;
    let (fixture, _) = fixture(&mut owner, "First", "first.example.com").await;
    let organization = fixture.organization;

    // Name, role, and rights in the collection: none, or whether they write and share.
    let people = [
        ("administrator", Role::Administrator, None),
        ("manager", Role::Manager, None),
        ("member", Role::Member, None),
        ("readonly", Role::ReadOnly, Some((true, true))),
        ("reader", Role::Member, Some((false, false))),
        ("writer", Role::Member, Some((true, false))),
        ("sharer", Role::Member, Some((true, true))),
        ("officer", Role::Member, None),
        ("auditor", Role::Member, None),
        ("suspended", Role::Owner, Some((true, true))),
    ];
    // What each may do. Everything that is not listed must be denied.
    let allowed: HashMap<&str, HashSet<&str>> = [
        (
            "administrator",
            vec![
                "details",
                "read exposure",
                "read offboarding",
                "invite",
                "withdraw",
                "report management key",
                "change member",
                "remove member",
                "save group",
                "delete group",
                "read group links",
                "link group",
                "unlink group",
                "create collection",
            ],
        ),
        ("manager", vec!["create collection"]),
        ("member", vec![]),
        (
            "readonly",
            vec!["read history", "download file", "report key"],
        ),
        (
            "reader",
            vec!["read history", "download file", "report key"],
        ),
        (
            "writer",
            vec![
                "read history",
                "download file",
                "upload file",
                "report key",
                "create record",
                "add records",
                "change records",
                "restore record",
                "erase record",
                "restore records",
                "erase records",
                "move records",
                "move records here",
                "trash records",
                "delete record",
                "move record",
                "move record here",
            ],
        ),
        (
            "sharer",
            vec![
                "details",
                "read history",
                "download file",
                "upload file",
                "report key",
                "create record",
                "add records",
                "change records",
                "restore record",
                "erase record",
                "restore records",
                "erase records",
                "move records",
                "move records here",
                "trash records",
                "delete record",
                "move record",
                "move record here",
                "create below",
                "rename collection",
                "change access",
                "give key",
            ],
        ),
        (
            "officer",
            vec![
                "details",
                "events",
                "set rules",
                "count personal vaults",
                "read exposure",
            ],
        ),
        ("auditor", vec!["details", "events", "read exposure"]),
        ("suspended", vec![]),
        ("stranger", vec![]),
    ]
    .map(|(name, actions)| {
        let mut actions: HashSet<_> = actions.into_iter().collect();
        // What everyone in the organization may do.
        if !["suspended", "stranger"].contains(&name) {
            actions.extend(["read rules", "read recovery"]);
            if name != "readonly" {
                actions.insert("create workspace");
            }
        }
        (name, actions)
    })
    .into();

    let mut askers = HashMap::new();
    let mut open_grants = vec![to_account(owner.vault.account(), true, true)];
    let mut grants = vec![
        to_account(owner.vault.account(), true, true),
        to_account(fixture.victim, true, true),
    ];
    for (name, role, rights) in people {
        let email = format!("{name}@first.example.com");
        let person = owner.add(organization, &email, role).await;
        if let Some((writes, shares)) = rights {
            grants.push(to_account(person.vault.account(), writes, shares));
        }
        open_grants.push(to_account(person.vault.account(), true, false));
        askers.insert(name, person);
    }
    let access =
        json!({"parent": null, "inherits": false, "grants": open_grants, "confirmed": true});
    done(&owner.set_access(fixture.open, access).await);
    let access = json!({"parent": null, "inherits": false, "grants": grants, "confirmed": true});
    done(&owner.set_access(fixture.collection, access).await);
    owner.sync().await;
    let path = format!(
        "/api/organizations/{organization}/members/{}",
        askers["suspended"].vault.account()
    );
    let body = json!({"role": "owner", "suspended": true, "confirmed": true});
    done(&owner.call(Method::PUT, &path, &body).await);
    for (name, security_officer) in [("officer", true), ("auditor", false)] {
        let account = askers[name].vault.account();
        let path = format!("/api/organizations/{organization}/members/{account}/duties");
        let body = json!({"securityOfficer": security_officer, "auditor": !security_officer});
        done(&owner.call(Method::PUT, &path, &body).await);
    }
    // After everybody was online, so that nobody has a workspace yet.
    sqlx::query("UPDATE organizations SET workspaces = true")
        .execute(&pool)
        .await
        .unwrap();
    let code = owner.browser.invite("stranger@example.com", false).await;
    let mut browser = crate::Browser::new(&app);
    browser
        .register_with("stranger@example.com", &code, crate::PASSWORD)
        .await;
    let vault = browser
        .sign_in("stranger@example.com", crate::PASSWORD)
        .await
        .unwrap();
    askers.insert("stranger", Person { browser, vault });

    // First everything that must fail: it may not leave any trace.
    let before = state(&pool).await;
    let mut denied = 0;
    for (name, person) in &askers {
        for (action, method, path, body) in fixture.requests() {
            if allowed[name].contains(action) {
                continue;
            }
            let status = outcome(person, (method, &path, &body)).await;
            // They have the right, but the request does not fit: the recipient is not an
            // administrator, the sender would lose the key, or it is sealed already. Other
            // tests cover success.
            let unfit = [
                ("administrator", "hand over management"),
                ("sharer", "replace key"),
                ("sharer", "seal for trustees"),
            ];
            if unfit.contains(&(*name, action)) {
                assert_eq!(status, StatusCode::CONFLICT, "{name}: {action}");
                continue;
            }
            let expected = [StatusCode::FORBIDDEN, StatusCode::NOT_FOUND];
            assert!(
                expected.contains(&status),
                "{name}: {action} returned {status}"
            );
            denied += 1;
        }
    }
    assert!(denied > 400, "{denied}");
    assert_eq!(state(&pool).await, before);

    // Then what must work, each on its own copy of the data.
    for (name, person) in &askers {
        for action in &allowed[name] {
            let mut requests = fixture.requests().into_iter();
            let (_, method, path, body) = requests.find(|request| request.0 == *action).unwrap();
            let snapshot = Snapshot::take(&pool).await;
            let reply = person.call(method, &path, &body).await;
            assert!(
                reply.status.is_success(),
                "{name}: {action} returned {} {}",
                reply.status,
                reply.error()
            );
            snapshot.restore(&pool).await;
        }
    }
}

/// Copies of all tables within the same database, so that each allowed request starts
/// from the same state.
struct Snapshot;

const TABLES: [&str; 23] = [
    "organizations",
    "members",
    "certificates",
    "organization_invitations",
    "management_keys",
    "corporate_recoveries",
    "trustees",
    "recovery_links",
    "groups",
    "group_members",
    "group_links",
    "invitation_groups",
    "collections",
    "collection_keys",
    "previous_keys",
    "grants",
    "records",
    "record_revisions",
    "attachments",
    "record_attachments",
    "collection_escrows",
    "access_recoveries",
    "access_recovery_approvals",
];

impl Snapshot {
    async fn take(pool: &PgPool) -> Self {
        for table in TABLES {
            let query = format!(
                "DROP TABLE IF EXISTS copy_{table}; CREATE TABLE copy_{table} AS TABLE {table}"
            );
            sqlx::raw_sql(sqlx::AssertSqlSafe(query))
                .execute(pool)
                .await
                .unwrap();
        }
        Self
    }

    async fn restore(self, pool: &PgPool) {
        let mut script = String::from("SET session_replication_role = replica;");
        for table in TABLES.iter().rev() {
            script += &format!("DELETE FROM {table};");
        }
        for table in TABLES {
            script += &format!("INSERT INTO {table} SELECT * FROM copy_{table};");
        }
        script += "SET session_replication_role = DEFAULT;";
        sqlx::raw_sql(sqlx::AssertSqlSafe(script))
            .execute(pool)
            .await
            .unwrap();
    }
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn organizations_cannot_reach_each_other(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut first = Person::first(&app).await;
    let (one, mut attacker) = fixture(&mut first, "First", "first.example.com").await;
    // The attacker owns another organization, with every right there.
    let account = first.browser.people().await;
    let id = account
        .accounts
        .iter()
        .find(|a| a.email == "victim@first.example.com")
        .unwrap()
        .id;
    done(&first.browser.change(id, true, false).await);
    attacker.browser = {
        let mut browser = crate::Browser::new(&app);
        browser.backup_codes = std::mem::take(&mut attacker.browser.backup_codes);
        browser
            .open("victim@first.example.com", crate::PASSWORD)
            .await
            .unwrap();
        browser
    };
    let path = format!("/api/organizations/{}/members/{id}", one.organization);
    done(&first.call(Method::DELETE, &path, &json!(null)).await);
    attacker.sync().await;
    let two = attacker.create_organization("Second").await;
    let own = attacker.create_collection(two, None, false).await;
    let own_group = Uuid::new_v4();
    let path = format!("/api/organizations/{two}/groups/{own_group}");
    let body = json!({"name": "Mine", "members": [], "confirmed": true});
    done(&attacker.call(Method::PUT, &path, &body).await);

    let before = state(&pool).await;
    for (action, method, path, body) in one.requests() {
        let status = outcome(&attacker, (method, &path, &body)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{action}");
    }
    // Own organization in the path, foreign things in the path or body.
    let victim = first.vault.account();
    let base = format!("/api/organizations/{two}");
    let own_access = |grants: Value, parent: Value| json!({"parent": parent, "inherits": false, "grants": grants, "confirmed": true});
    let mine = to_account(id, true, true);
    let attempts = [
        (
            Method::DELETE,
            format!("{base}/collections/{}", one.collection),
            json!(null),
        ),
        (
            Method::DELETE,
            format!("{base}/groups/{}", one.group),
            json!(null),
        ),
        (
            Method::PUT,
            format!("{base}/groups/{}/link", one.group),
            json!({"provider": one.provider, "external": "mine", "automatic": true}),
        ),
        (
            Method::DELETE,
            format!("{base}/groups/{}/link", one.group),
            json!(null),
        ),
        (
            Method::PUT,
            format!("{base}/groups/{}", one.group),
            json!({"name": "Stolen", "members": [], "confirmed": true}),
        ),
        (
            Method::PUT,
            format!("{base}/groups/{own_group}"),
            json!({"name": "Mine", "members": [victim], "confirmed": true}),
        ),
        (
            Method::DELETE,
            format!("{base}/members/{victim}"),
            json!(null),
        ),
        (
            Method::PUT,
            format!("{base}/members/{victim}"),
            json!({"role": "member", "suspended": false, "confirmed": true}),
        ),
        (
            Method::DELETE,
            format!("{base}/invitations/{}", one.invitation),
            json!(null),
        ),
        (
            Method::PUT,
            format!("/api/collections/{own}/access"),
            own_access(json!([mine, to_account(victim, true, true)]), json!(null)),
        ),
        (
            Method::PUT,
            format!("/api/collections/{own}/access"),
            own_access(json!([mine, to_group(one.group, true, true)]), json!(null)),
        ),
        (
            Method::PUT,
            format!("/api/collections/{own}/access"),
            own_access(json!([mine]), json!(one.collection)),
        ),
        // A record of another collection, addressed through the own one.
        (
            Method::DELETE,
            format!("{}?revision=1", record_path(own, one.record)),
            json!(null),
        ),
        (
            Method::DELETE,
            format!("{}/trash", record_path(own, one.record)),
            json!(null),
        ),
    ];
    for (method, path, body) in attempts {
        let status = outcome(&attacker, (method, &path, &body)).await;
        assert!(status.is_client_error(), "{path} {body} returned {status}");
    }
    let history = attacker
        .get(&format!("{}/history", record_path(own, one.record)))
        .await;
    assert_eq!(history.json::<Value>(), json!({"revisions": []}));
    assert_eq!(state(&pool).await, before);
    let seen = attacker.browser.fetch().await;
    assert!(seen.records.is_empty() && seen.organizations.len() == 1);

    // The database refuses it as well, if the code above it ever fails.
    let grant = "INSERT INTO grants VALUES ($1, $2, $3, NULL, true, true)";
    for (organization, collection, account) in [
        (two, one.collection, id),
        (one.organization, own, victim),
        (two, own, victim),
    ] {
        let result = sqlx::query(grant)
            .bind(organization)
            .bind(collection)
            .bind(account)
            .execute(&pool)
            .await;
        assert!(result.is_err());
    }
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn changes_show_who_gains_access_before_they_happen(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Person::first(&app).await;
    let organization = alice.create_organization("Example Ltd").await;
    let bob = alice
        .add(organization, "bob@example.com", Role::Administrator)
        .await;
    let carol = alice
        .add(organization, "carol@example.com", Role::Member)
        .await;
    let (a, b, c) = (
        alice.vault.account(),
        bob.vault.account(),
        carol.vault.account(),
    );
    let parent = alice.create_collection(organization, None, false).await;
    let child = alice
        .create_collection(organization, Some(parent), true)
        .await;
    let access = |parent: Value, inherits: bool, grants: Value, confirmed: bool| json!({"parent": parent, "inherits": inherits, "grants": grants, "confirmed": confirmed});
    let own = to_account(a, true, true);

    // The child inherits, so both are affected.
    let list = json!([own, to_account(c, true, false)]);
    let body = access(json!(null), false, list.clone(), false);
    let change: AccessChange = alice.set_access(parent, body).await.json();
    assert_eq!(
        (change.gained.len(), change.lost.len(), change.applied),
        (2, 0, false)
    );
    let before = state(&pool).await;
    assert!(!before.contains(&format!("{c},,t,f")));
    let body = access(json!(null), false, list.clone(), true);
    let change: AccessChange = alice.set_access(parent, body).await.json();
    assert!(change.applied);

    // An own list replaces everything from above. Nobody gains, so it needs no question.
    let body = access(json!(parent), false, json!([own]), false);
    let change: AccessChange = alice.set_access(child, body).await.json();
    assert_eq!(
        (change.gained.len(), change.lost.len(), change.applied),
        (0, 1, true)
    );

    // Groups: an administrator adds others, but not themselves.
    let group = Uuid::new_v4();
    let path = format!("/api/organizations/{organization}/groups/{group}");
    let members = |members: Value, confirmed: bool| json!({"name": "Operators", "members": members, "confirmed": confirmed});
    done(
        &bob.call(Method::PUT, &path, &members(json!([]), false))
            .await,
    );
    let body = access(
        json!(parent),
        false,
        json!([own, to_group(group, false, false)]),
        false,
    );
    let change: AccessChange = alice.set_access(child, body).await.json();
    assert!(change.applied, "an empty group gives nobody access");
    bob.call(Method::PUT, &path, &members(json!([b]), true))
        .await
        .fails(StatusCode::FORBIDDEN, "forbidden");
    let change: AccessChange = bob
        .call(Method::PUT, &path, &members(json!([c]), false))
        .await
        .json();
    assert_eq!((change.gained.len(), change.applied), (1, false));
    let change: AccessChange = bob
        .call(Method::PUT, &path, &members(json!([c]), true))
        .await
        .json();
    assert!(change.applied);
    let details: OrganizationDetails = bob
        .get(&format!("/api/organizations/{organization}"))
        .await
        .json();
    let reason = details
        .reasons
        .iter()
        .find(|r| r.collection == child && r.account == c)
        .unwrap();
    assert_eq!((reason.group, reason.source), (Some(group), child));

    // Whoever only changes records passes on nothing.
    let list = json!([own, to_account(c, true, false), to_account(b, false, false)]);
    carol
        .set_access(parent, access(json!(null), false, list, true))
        .await
        .fails(StatusCode::FORBIDDEN, "forbidden");

    // A collection keeps someone who can share it, and is never below itself.
    let list = json!([to_account(a, true, false)]);
    alice
        .set_access(child, access(json!(parent), false, list, true))
        .await
        .fails(StatusCode::CONFLICT, "lastManager");
    for target in [parent, child] {
        alice
            .set_access(parent, access(json!(target), true, json!([]), true))
            .await
            .fails(StatusCode::BAD_REQUEST, "badRequest");
    }
    // The last owner stays.
    let me = format!("/api/organizations/{organization}/members/{a}");
    for body in [
        json!({"role": "member", "suspended": false, "confirmed": true}),
        json!({"role": "owner", "suspended": true, "confirmed": true}),
    ] {
        alice
            .call(Method::PUT, &me, &body)
            .await
            .fails(StatusCode::CONFLICT, "lastOwner");
    }
    alice
        .call(Method::DELETE, &me, &json!(null))
        .await
        .fails(StatusCode::CONFLICT, "lastOwner");
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn events_are_complete_and_only_for_administrators(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Person::first(&app).await;
    let organization = alice.create_organization("Example Ltd").await;
    let mut bob = alice
        .add(organization, "bob@example.com", Role::Member)
        .await;
    let collection = alice.create_collection(organization, None, false).await;
    alice.grant(collection, &[(&bob, true, false)]).await;
    bob.sync().await;
    bob.write(collection, "Router").await;
    let path = format!("/api/organizations/{organization}/events");
    let kinds = |events: &Events| -> Vec<String> {
        events
            .events
            .iter()
            .map(|event| event.kind.clone())
            .collect()
    };
    let events: Events = alice.get(&path).await.json();
    assert_eq!(
        kinds(&events),
        [
            "recordCreated",
            "keyShared",
            "collectionAccessChanged",
            "accessGained",
            "collectionCreated",
            "memberConfirmed",
            "invitationAccepted",
            "memberInvited",
        ]
    );
    assert_eq!(events.events[0].actor, "bob@example.com");
    let filtered = |query: &'static str| {
        let (alice, path) = (&alice, &path);
        async move { alice.get(&format!("{path}?{query}")).await.json::<Events>() }
    };
    assert_eq!(
        kinds(&filtered("person=BOB&kind=keyShared").await),
        ["keyShared"]
    );
    assert_eq!(filtered("to=1").await.events.len(), 0);
    let page = filtered("limit=2").await;
    assert!(page.more && page.events.len() == 2);
    let older = alice
        .get(&format!("{path}?before={}", page.events[1].id))
        .await;
    assert_eq!(older.json::<Events>().events.len(), 6);
    bob.get(&path)
        .await
        .fails(StatusCode::FORBIDDEN, "forbidden");
    bob.get("/api/admin/events")
        .await
        .fails(StatusCode::NOT_FOUND, "notFound");

    // The log of the server says nothing about records, not even personal ones.
    bob.browser
        .save(&mut bob.vault, crate::draft(&json!({"otps": []})))
        .await;
    let events: Events = alice.get("/api/admin/events").await.json();
    assert!(kinds(&events).contains(&"organizationCreated".to_owned()));
    assert!(!kinds(&events).iter().any(|kind| kind.starts_with("record")));

    sqlx::query("UPDATE events SET at = now() - interval '366 days'")
        .execute(&pool)
        .await
        .unwrap();
    cyphrnex_server::maintenance::clean_up(&pool).await.unwrap();
    assert_eq!(alice.get(&path).await.json::<Events>().events.len(), 0);
}

/// Small deterministic generator, so that failures can be repeated.
struct Random(u64);

impl Random {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % limit
    }
}

/// Computes access in the simplest possible way and compares it with the view.
#[sqlx::test(migrator = "MIGRATOR")]
async fn the_view_agrees_with_a_simple_model(pool: PgPool) {
    let mut random = Random(7);
    for round in 0..40 {
        let organization = Uuid::new_v4();
        let mut script = format!(
            "INSERT INTO organizations VALUES ('{organization}', 'x', now(), decode(repeat('00', 73), 'hex'));"
        );
        let mut people = Vec::new();
        for index in 0..5 {
            let (id, role) = (Uuid::new_v4(), ["owner", "member", "readOnly"][index % 3]);
            let (suspended, disabled) = (random.below(6) == 0, random.below(8) == 0);
            script += &format!(
                "INSERT INTO accounts SELECT '{id}', '{id}@example.com', now(), '', 1, 1, 1, '',
                    decode(repeat('00', 32), 'hex'), '', 1, decode(repeat('00', 32), 'hex'), '',
                    decode(repeat('00', 32), 'hex'), '', false, {disabled};
                 INSERT INTO members VALUES ('{organization}', '{id}', '{role}', {suspended},
                    decode(repeat('00', 73), 'hex'));"
            );
            people.push((id, role, suspended || disabled));
        }
        let mut groups = Vec::new();
        for index in 0..3 {
            let group = Uuid::new_v4();
            script +=
                &format!("INSERT INTO groups VALUES ('{group}', '{organization}', '{index}');");
            let members: Vec<Uuid> = people
                .iter()
                .filter(|_| random.below(2) == 0)
                .map(|p| p.0)
                .collect();
            for member in &members {
                script += &format!(
                    "INSERT INTO group_members VALUES ('{organization}', '{group}', '{member}');"
                );
            }
            groups.push((group, members));
        }
        // Collections with their parent, whether they inherit, and their own list.
        type Line = (Option<Uuid>, Option<usize>, bool, bool);
        let mut collections: Vec<(Uuid, Option<usize>, bool, Vec<Line>)> = Vec::new();
        for index in 0..8u64 {
            let id = Uuid::new_v4();
            let parent = (index > 0 && random.below(4) > 0)
                .then(|| usize::try_from(random.below(index)).unwrap());
            let inherits = parent.is_some() && random.below(2) == 0;
            let parent_id = parent.map_or("NULL".into(), |p| format!("'{}'", collections[p].0));
            script += &format!(
                "INSERT INTO collections (id, organization_id, parent_id, inherits, key_version,
                    name, name_revision)
                 VALUES ('{id}', '{organization}', {parent_id}, {inherits}, 1, '', 1);"
            );
            let mut list: Vec<Line> = Vec::new();
            if !inherits {
                for person in &people {
                    if random.below(4) == 0 {
                        let writes = random.below(2) == 0;
                        list.push((Some(person.0), None, writes, writes && random.below(2) == 0));
                    }
                }
                for group in 0..groups.len() {
                    if random.below(3) == 0 {
                        let writes = random.below(2) == 0;
                        list.push((None, Some(group), writes, writes && random.below(2) == 0));
                    }
                }
            }
            for (account, group, writes, shares) in &list {
                let quote = |id: Option<Uuid>| id.map_or("NULL".into(), |id| format!("'{id}'"));
                let (account, group) = (quote(*account), quote(group.map(|g| groups[g].0)));
                script += &format!(
                    "INSERT INTO grants VALUES
                        ('{organization}', '{id}', {account}, {group}, {writes}, {shares});"
                );
            }
            collections.push((id, parent, inherits, list));
        }
        sqlx::raw_sql(sqlx::AssertSqlSafe(script))
            .execute(&pool)
            .await
            .unwrap();

        let mut expected = Vec::new();
        for (index, collection) in collections.iter().enumerate() {
            let mut source = index;
            while collections[source].2 {
                source = collections[source].1.unwrap();
            }
            for (person, role, inactive) in &people {
                let lines: Vec<_> = collections[source]
                    .3
                    .iter()
                    .filter(|(account, group, ..)| {
                        *account == Some(*person)
                            || group.is_some_and(|group| groups[group].1.contains(person))
                    })
                    .collect();
                if *inactive || lines.is_empty() {
                    continue;
                }
                let limited = *role == "readOnly";
                let writes = !limited && lines.iter().any(|line| line.2);
                let shares = !limited && lines.iter().any(|line| line.3);
                expected.push((collection.0, *person, writes, shares));
            }
        }
        expected.sort();
        let mut actual: Vec<(Uuid, Uuid, bool, bool)> = sqlx::query_as(
            "SELECT collection_id, account_id, writes, shares FROM effective_access
             WHERE organization_id = $1",
        )
        .bind(organization)
        .fetch_all(&pool)
        .await
        .unwrap();
        actual.sort();
        assert_eq!(actual, expected, "round {round}");
    }
}
