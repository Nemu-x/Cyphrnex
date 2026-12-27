//! Who owns a record: a person or the organization. See ADR 0021.

use axum::http::{Method, StatusCode};
use cyphrnex_client::{
    Change, ClientError, SecretString,
    protocol::{
        ExposureReport, MoveRecord, Offboarding, OrganizationRules, PersonalVaultUse, Policies,
        Role,
    },
};
use cyphrnex_server::MIGRATOR;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    Browser, PASSWORD, administrator, based_on,
    corporate::{Company, ENTERPRISE, workspace},
    draft, record_path, server,
    teams::{Person, done, to_account},
};

fn default_place(person: &Person) -> Result<Uuid, ClientError> {
    person.vault.place(None, None)
}

fn personal(person: &Person) -> Uuid {
    let collections = person.vault.collections();
    let own = collections
        .iter()
        .find(|known| known.organization.is_none());
    own.unwrap().id
}

fn exposed(person: &Person) -> Vec<Uuid> {
    let findings = person.vault.check_health(crate::now());
    let exposed = findings.iter().filter(|finding| finding.exposed);
    exposed.map(|finding| finding.record).collect()
}

async fn send_all(person: &Person, requests: Vec<cyphrnex_client::Request>) {
    for request in requests {
        let method = request.method.parse().unwrap();
        done(&person.call(method, &request.path, &request.body).await);
    }
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_workspace_belongs_to_the_organization_and_one_person(pool: PgPool) {
    let mut company = Company::new(&pool).await;
    let organization = company.organization;
    let own = workspace(&company.carol).unwrap();
    assert_eq!(default_place(&company.carol), Ok(own));
    let carol = &mut company.carol;
    let record = carol
        .browser
        .save(&mut carol.vault, draft(&json!({})))
        .await;
    assert_eq!(carol.vault.location(record).unwrap().0, own);
    let collections = carol.vault.collections();
    let summary = collections.iter().find(|known| known.id == own).unwrap();
    assert!(summary.default && summary.accepts && summary.writes);
    assert!(!summary.shares && !summary.recoverable);
    assert_eq!(collections.iter().filter(|known| known.default).count(), 1);

    // Owners see that it exists, but get neither content nor key.
    company.alice.sync().await;
    assert_eq!(company.alice.titles(), Vec::<String>::new());
    let vault = company.alice.browser.fetch().await;
    assert!(vault.shared.iter().all(|known| known.id != own));
    let to_all = json!({"parent": null, "inherits": false, "confirmed": true,
        "grants": [to_account(company.alice.vault.account(), true, true)]});
    let history = format!("{}/history", record_path(own, record));
    let reply = company.alice.get(&history).await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
    // Nobody can share it, not even Carol.
    let reply = company.alice.set_access(own, to_all.clone()).await;
    assert!(!reply.status.is_success(), "{}", reply.status);
    let reply = company.carol.set_access(own, to_all).await;
    reply.fails(StatusCode::FORBIDDEN, "forbidden");
    let granted = sqlx::query(
        "INSERT INTO grants (organization_id, collection_id, account_id, writes, shares)
         VALUES ($1, $2, $3, true, true)",
    );
    let alice = company.alice.vault.account();
    let granted = granted.bind(organization).bind(own).bind(alice);
    assert!(granted.execute(&pool).await.is_err());
    // Nothing hangs below it.
    let child = company.carol.vault;
    let child = child
        .create_collection(organization, Some(own), true, "Below")
        .unwrap();
    let path = format!("/api/organizations/{organization}/collections");
    let reply = company.carol.browser.post(&path, &child).await;
    reply.fails(StatusCode::FORBIDDEN, "forbidden");
    // There is only one, and nobody deletes it while it is in use.
    let again = json!({"id": Uuid::new_v4(), "name": child.name, "sealedKey": child.sealed_key});
    let path = format!("/api/organizations/{organization}/workspace");
    let reply = company.carol.browser.post(&path, &again).await;
    reply.fails(StatusCode::CONFLICT, "conflict");
    let path = format!("/api/collections/{own}?withRecords=true");
    let reply = company
        .alice
        .call(Method::DELETE, &path, &json!(null))
        .await;
    assert!(!reply.status.is_success(), "{}", reply.status);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn records_of_the_organization_do_not_become_personal(pool: PgPool) {
    let mut company = Company::new(&pool).await;
    let rules = OrganizationRules {
        personal_vaults: true,
        ..ENTERPRISE
    };
    company.set_rules(&rules).await;
    let own = workspace(&company.carol).unwrap();
    let private = personal(&company.carol);
    // Both exist: private is the default, because it cannot surprise anybody.
    assert_eq!(default_place(&company.carol), Ok(private));
    let shared = company
        .alice
        .create_collection(company.organization, None, false)
        .await;
    company
        .alice
        .grant(shared, &[(&company.carol, true, false)])
        .await;
    company.carol.sync().await;

    let work = company.carol.write(own, "Work").await;
    let team = company.carol.write(shared, "Team").await;
    let diary = company.carol.write(private, "Private").await;
    let fake = company
        .carol
        .vault
        .prepare(draft(&json!({"collection": private, "otps": []})));
    let fake = fake.unwrap().body;
    for (record, from) in [(work, own), (team, shared)] {
        let refused = company.carol.vault.prepare_move(record, private);
        assert_eq!(refused.err(), Some(ClientError::NotAllowed));
        // Neither with a client that does not care.
        let body = MoveRecord {
            collection: private,
            record: Uuid::new_v4(),
            revision: 1,
            copy: fake.clone(),
        };
        let path = format!("{}/move", record_path(from, record));
        let reply = company.carol.browser.post(&path, &body).await;
        reply.fails(StatusCode::FORBIDDEN, "forbidden");
    }
    // Sharing with colleagues, and giving something private to the organization, works.
    for (record, from) in [(work, own), (diary, private)] {
        let body = company.carol.vault.prepare_move(record, shared).unwrap();
        let path = format!("{}/move", record_path(from, record));
        done(&company.carol.browser.post(&path, &body).await);
    }
    company.alice.sync().await;
    assert_eq!(company.alice.titles(), ["Private", "Team", "Work"]);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn switching_personal_vaults_off_converts_nothing(pool: PgPool) {
    let mut company = Company::new(&pool).await;
    let open = OrganizationRules {
        personal_vaults: true,
        ..ENTERPRISE
    };
    company.set_rules(&open).await;
    let private = personal(&company.carol);
    let first = company.carol.write(private, "Diary").await;
    let second = company.carol.write(private, "Bank").await;
    let change = draft(&json!({"id": first, "title": "Changed"}));
    let change = company
        .carol
        .vault
        .prepare(based_on(&company.carol.vault, change));
    let change = change.unwrap();
    // The security officer is told before.
    let vaults = company.path("/personal-vaults");
    let used: PersonalVaultUse = company.alice.get(&vaults).await.json();
    assert_eq!(used.accounts, 1);
    let reply = company.carol.get(&vaults).await;
    reply.fails(StatusCode::FORBIDDEN, "forbidden");

    company.set_rules(&ENTERPRISE).await;
    // Still there, still hers, and still in the same place.
    let carol = &mut company.carol;
    assert_eq!(carol.titles(), ["Bank", "Diary"]);
    assert_eq!(carol.vault.location(first).unwrap().0, private);
    assert_eq!(carol.vault.reveal_field(first, 1), Ok("synthetic password"));
    let owner: Option<Uuid> =
        sqlx::query_scalar("SELECT owner_account_id FROM collections WHERE id = $1")
            .bind(private)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(owner, Some(carol.vault.account()));
    let passphrase = SecretString::from("correct horse battery staple".to_owned());
    assert!(carol.vault.export(&[private], &passphrase).is_ok());

    // Nothing new, nothing changed, whatever the client thinks.
    let disabled = Some(ClientError::PersonalVaultDisabled);
    let new = draft(&json!({"collection": private}));
    assert_eq!(carol.vault.prepare(new).err(), disabled);
    let edited = based_on(&carol.vault, draft(&json!({"id": first})));
    assert_eq!(carol.vault.prepare(edited).err(), disabled);
    let path = record_path(private, first);
    let reply = carol.browser.call(Method::PUT, &path, &change.body).await;
    reply.fails(StatusCode::FORBIDDEN, "personalVaultDisabled");
    let own = workspace(carol).unwrap();
    assert_eq!(default_place(carol), Ok(own));

    // The person decides: into the workspace, or away.
    let body = carol.vault.prepare_move(first, own).unwrap();
    done(&carol.browser.post(&format!("{path}/move"), &body).await);
    let trash = format!("{}?revision=1", record_path(private, second));
    done(&carol.call(Method::DELETE, &trash, &json!(null)).await);
    carol.sync().await;
    let active = |known: &cyphrnex_client::Summary| known.deleted_at.is_none();
    let active: Vec<_> = carol.vault.summaries().into_iter().filter(active).collect();
    assert_eq!((active.len(), active[0].collection), (1, own));

    // A pause must not be a way around the rule.
    company.suspend(&company.carol, true).await;
    company.carol.sync().await;
    assert_eq!(default_place(&company.carol), Err(ClientError::NoPlace));
    company.suspend(&company.carol, false).await;
    // Who left is free again.
    let path = company.path(&format!(
        "/members/{}?losingWorkspace=true",
        company.carol.vault.account()
    ));
    done(
        &company
            .alice
            .call(Method::DELETE, &path, &json!(null))
            .await,
    );
    company.carol.sync().await;
    assert_eq!(default_place(&company.carol), Ok(private));
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn the_profile_of_the_server_sets_the_start(pool: PgPool) {
    let app = server(pool).await;
    let mut alice = Person::first(&app).await;
    let first = alice.create_organization("Before").await;
    assert_eq!(workspace(&alice), None);
    let policies: Policies = alice.get("/api/admin/policies").await.json();
    let mut body = serde_json::to_value(policies).unwrap();
    body["profile"] = json!("enterprise");
    done(&alice.call(Method::PUT, "/api/admin/policies", &body).await);
    alice.create_organization("After").await;
    alice.sync().await;
    let organizations = alice.vault.organizations();
    for known in &organizations {
        let enterprise = known.id != first;
        assert_eq!(
            (known.workspaces, known.personal_vaults),
            (enterprise, !enterprise)
        );
    }
    // One of two is enough: the strictest rule wins.
    assert_eq!(default_place(&alice).ok(), workspace(&alice));
    assert!(workspace(&alice).is_some());

    // Also for people without an organization, who then have no place at all.
    body["personalVaults"] = json!(false);
    done(&alice.call(Method::PUT, "/api/admin/policies", &body).await);
    let mut bob = Browser::new(&app);
    bob.register("bob@example.com", PASSWORD).await;
    let mut vault = bob.sign_in("bob@example.com", PASSWORD).await.unwrap();
    let error = vault.prepare(draft(&json!({}))).err();
    assert_eq!(error, Some(ClientError::NoPlace));
    let reply = bob
        .call(Method::GET, "/api/admin/personal-vaults", &())
        .await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
    let used = administrator(&app).await;
    let used = used
        .call(Method::GET, "/api/admin/personal-vaults", &())
        .await;
    assert_eq!(used.json::<PersonalVaultUse>().accounts, 0);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn duties_are_separate(pool: PgPool) {
    let mut company = Company::new(&pool).await;
    let organization = company.organization;
    let admin = company
        .alice
        .add(organization, "eve@example.com", Role::Administrator)
        .await;
    let account = admin.vault.account();
    let (events, rules) = (company.path("/events"), company.path("/rules"));
    let exposure = company.path("/exposure");
    let duties = |account: Uuid| company.path(&format!("/members/{account}/duties"));
    let offboarding = company.path(&format!(
        "/members/{}/offboarding",
        company.carol.vault.account()
    ));
    let new_rules = serde_json::to_value(ENTERPRISE).unwrap();
    let set = |security_officer: bool, auditor: bool| json!({"securityOfficer": security_officer, "auditor": auditor});
    let forbidden = |reply: crate::Reply| reply.fails(StatusCode::FORBIDDEN, "forbidden");

    // Administrators manage people, and nothing else.
    done(&admin.get(&offboarding).await);
    forbidden(admin.get(&events).await);
    forbidden(admin.call(Method::PUT, &rules, &new_rules).await);
    forbidden(
        admin
            .call(Method::PUT, &duties(account), &set(true, true))
            .await,
    );
    let rename = json!({"name": "Renamed"});
    forbidden(admin.call(Method::PUT, &company.path(""), &rename).await);

    // A member with a duty gets exactly that.
    let carol = &company.carol;
    let own = duties(carol.vault.account());
    forbidden(carol.get(&events).await);
    forbidden(carol.get(&exposure).await);
    forbidden(carol.call(Method::PUT, &own, &set(true, true)).await);
    done(
        &company
            .alice
            .call(Method::PUT, &own, &set(false, true))
            .await,
    );
    done(&carol.get(&events).await);
    done(&carol.get(&exposure).await);
    done(&carol.get(&company.path("/recovery/overview")).await);
    forbidden(carol.call(Method::PUT, &rules, &new_rules).await);
    forbidden(carol.get(&offboarding).await);
    let invitation = carol
        .vault
        .invite(organization, "new@example.com", Role::Member);
    assert_eq!(invitation.err(), Some(ClientError::NotAllowed));

    done(
        &company
            .alice
            .call(Method::PUT, &own, &set(true, false))
            .await,
    );
    done(&carol.get(&events).await);
    done(&carol.call(Method::PUT, &rules, &new_rules).await);
    forbidden(carol.call(Method::PUT, &company.path(""), &rename).await);
    // Neither opens anything.
    assert_eq!(carol.browser.fetch().await.shared.len(), 1);
    done(
        &company
            .alice
            .call(Method::PUT, &own, &set(false, false))
            .await,
    );
    forbidden(carol.get(&events).await);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn offboarding_shows_what_depends_on_a_person(pool: PgPool) {
    let mut company = Company::new(&pool).await;
    company.name_trustees(1).await;
    let collection = company
        .alice
        .create_collection(company.organization, None, false)
        .await;
    company
        .alice
        .grant(collection, &[(&company.bob, true, true)])
        .await;
    company.bob.sync().await;
    company.bob.write(collection, "Router").await;
    let bob = &mut company.bob;
    bob.browser.save(&mut bob.vault, draft(&json!({}))).await;
    let read = async |person: &Person| -> Offboarding {
        let path = company.path(&format!("/members/{}/offboarding", person.vault.account()));
        company.alice.get(&path).await.json()
    };
    let seen = read(&company.bob).await;
    assert_eq!((seen.records, seen.collections), (2, vec![collection]));
    assert!(seen.trustee && !seen.last_owner && seen.only_manager.is_empty());
    assert!(seen.sessions >= 1 && !seen.suspended);
    let own = seen.workspace.unwrap();
    assert!(!own.closed && own.records == 1);
    // Dave would need somebody else to approve, and there is nobody.
    assert!(!own.recoverable);
    assert!(read(&company.carol).await.workspace.unwrap().recoverable);

    // Also while the person is paused, which is when somebody looks.
    company.suspend(&company.bob, true).await;
    let seen = read(&company.bob).await;
    assert!(seen.suspended && !seen.trustee && seen.collections == [collection]);
    let seen = read(&company.alice).await;
    assert!(seen.last_owner && seen.only_manager == [collection]);
}

/// Every change of a record has to keep the warning, except a new secret.
#[sqlx::test(migrator = "MIGRATOR")]
async fn only_new_secrets_end_an_exposure(pool: PgPool) {
    let mut company = Company::new(&pool).await;
    let collection = company
        .alice
        .create_collection(company.organization, None, false)
        .await;
    company
        .alice
        .grant(collection, &[(&company.carol, true, false)])
        .await;
    let new = |change: Value| {
        let mut all = json!({"collection": collection});
        all.as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        draft(&all)
    };
    let alice = &mut company.alice;
    let login = alice.browser.save(&mut alice.vault, new(json!({}))).await;
    // No password, but something else that others know.
    let note = json!({"kind": "secureNote", "fields": [], "otps": [], "notes": "door code"});
    let note = alice.browser.save(&mut alice.vault, new(note)).await;
    let otp = json!({"kind": "authenticator", "fields": [], "notes": "",
        "otps": [{"secret": "JBSWY3DPEHPK3PXP"}]});
    let otp = alice.browser.save(&mut alice.vault, new(otp)).await;
    let empty = json!({"fields": [{"name": "username", "concealed": false, "value": "alice"}],
        "otps": [], "notes": ""});
    let empty = alice.browser.save(&mut alice.vault, new(empty)).await;
    assert_eq!(exposed(alice), Vec::<Uuid>::new());

    // Carol leaves.
    done(&company.remove(&company.carol).await);
    let alice = &mut company.alice;
    alice.sync().await;
    let sorted = |mut list: Vec<Uuid>| {
        list.sort();
        list
    };
    let all = sorted(vec![login, note, otp]);
    assert_eq!(exposed(alice), all);
    let path = format!("/api/organizations/{}/exposure", company.organization);
    let report: ExposureReport = alice.get(&path).await.json();
    assert_eq!(
        (report.collections.len(), report.collections[0].records),
        (1, 3)
    );
    assert_eq!(report.people[0].email, "carol@example.com");

    // Title, tags, favorite, notes, address, user name, name of a field, order of fields.
    let keep = |change: Value| {
        let mut all = json!({"id": login, "notes": null, "otps": [{"keep": 0}], "fields": [
            {"name": "username", "concealed": false, "keep": 0},
            {"name": "password", "concealed": true, "keep": 1}]});
        all.as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        draft(&all)
    };
    for change in [
        json!({"title": "Renamed"}),
        json!({"tags": ["work"]}),
        json!({"favorite": true}),
        json!({"notes": "another note"}),
        json!({"urls": ["https://other.example"]}),
        json!({"fields": [{"name": "secret", "concealed": true, "keep": 1},
            {"name": "username", "concealed": false, "value": "bob"}]}),
    ] {
        alice
            .browser
            .save(&mut alice.vault, keep(change.clone()))
            .await;
        assert_eq!(exposed(alice), all, "{change}");
        alice.sync().await;
        assert_eq!(exposed(alice), all, "{change}");
    }
    // Several at once.
    let change: Change = serde_json::from_value(json!({"addTags": ["bulk"]})).unwrap();
    let records = [login, note, otp, empty];
    let requests = alice.vault.change_requests(&records, &change).unwrap();
    send_all(alice, requests).await;
    alice.sync().await;
    assert_eq!(exposed(alice), all);

    // Another collection, where Carol never was.
    let other = alice
        .create_collection(company.organization, None, false)
        .await;
    let body = alice.vault.prepare_move(otp, other).unwrap();
    let path = format!("{}/move", record_path(collection, otp));
    let moved = body.record;
    done(&alice.browser.post(&path, &body).await);
    alice.sync().await;
    assert_eq!(exposed(alice), sorted(vec![login, note, moved]));

    // A new password alone does not replace the one-time code.
    let fields = json!([{"name": "password", "concealed": true, "value": "new password"}]);
    let change = keep(json!({"fields": fields}));
    alice.browser.save(&mut alice.vault, change).await;
    assert!(exposed(alice).contains(&login));
    let change = keep(
        json!({"fields": [{"name": "password", "concealed": true, "keep": 0}],
        "otps": [{"secret": "MFRGGZDFMZTWQ2LK"}]}),
    );
    alice.browser.save(&mut alice.vault, change).await;
    alice.sync().await;
    assert_eq!(exposed(alice), sorted(vec![note, moved]));

    // The old password comes back, and with it the warning.
    let path = format!("{}/history", record_path(collection, login));
    let history = alice.get(&path).await.json();
    alice.vault.open_history(login, &history).unwrap();
    let save = alice.vault.prepare_old(1).unwrap();
    let path = record_path(save.collection, save.record);
    done(&alice.browser.call(Method::PUT, &path, &save.body).await);
    alice.vault.commit(login, crate::now()).unwrap();
    assert!(exposed(alice).contains(&login));

    // Dealt with by a person, which is logged.
    let handled =
        |how: &str| -> Change { serde_json::from_value(json!({"handled": how})).unwrap() };
    let requests = alice
        .vault
        .change_requests(&[note, empty], &handled("accepted"));
    let requests = requests.unwrap();
    assert_eq!(requests[0].body["records"].as_array().unwrap().len(), 1);
    send_all(alice, requests).await;
    let requests = alice
        .vault
        .change_requests(&[login, moved], &handled("rotated"));
    send_all(alice, requests.unwrap()).await;
    alice.sync().await;
    assert_eq!(exposed(alice), Vec::<Uuid>::new());
    let path = format!("/api/organizations/{}/exposure", company.organization);
    let report: ExposureReport = alice.get(&path).await.json();
    assert_eq!(
        (report.collections.len(), report.rotated, report.accepted),
        (0, 2, 1)
    );
}

/// The key is not replaced yet when somebody moves a record.
#[sqlx::test(migrator = "MIGRATOR")]
async fn moving_right_after_somebody_left_hides_nothing(pool: PgPool) {
    let mut company = Company::new(&pool).await;
    let from = company
        .alice
        .create_collection(company.organization, None, false)
        .await;
    let to = company
        .alice
        .create_collection(company.organization, None, false)
        .await;
    company
        .alice
        .grant(from, &[(&company.carol, true, false)])
        .await;
    let record = company.alice.write(from, "Router").await;
    done(&company.remove(&company.carol).await);
    let alice = &mut company.alice;
    alice.browser.load(&mut alice.vault).await;
    let body = alice.vault.prepare_move(record, to).unwrap();
    let path = format!("{}/move", record_path(from, record));
    done(&alice.browser.post(&path, &body).await);
    alice.sync().await;
    assert_eq!(exposed(alice), [body.record]);
}

/// Whoever may only write moves records as well, and has to know that the key is outdated.
#[sqlx::test(migrator = "MIGRATOR")]
async fn moves_of_writers_hide_nothing(pool: PgPool) {
    let mut company = Company::new(&pool).await;
    let mut places = Vec::new();
    for _ in 0..2 {
        let collection = company
            .alice
            .create_collection(company.organization, None, false)
            .await;
        let grants = [(&company.bob, true, false), (&company.carol, true, false)];
        let grants = &grants[..if places.is_empty() { 2 } else { 1 }];
        company.alice.grant(collection, grants).await;
        places.push(collection);
    }
    let record = company.alice.write(places[0], "Router").await;
    done(&company.remove(&company.carol).await);
    // Before a client of Alice replaces the key.
    let bob = &mut company.bob;
    bob.browser.load(&mut bob.vault).await;
    let body = bob.vault.prepare_move(record, places[1]).unwrap();
    let path = format!("{}/move", record_path(places[0], record));
    done(&bob.browser.post(&path, &body).await);
    bob.sync().await;
    assert_eq!(exposed(bob), [body.record]);
    let path = company.path("/exposure");
    let report: ExposureReport = company.alice.get(&path).await.json();
    assert_eq!(
        report
            .collections
            .iter()
            .filter(|one| one.records > 0)
            .map(|one| (one.id, one.records))
            .collect::<Vec<_>>(),
        [(places[1], 1)]
    );
}

/// "Lost access" must not name people who still read the collection.
#[sqlx::test(migrator = "MIGRATOR")]
async fn the_exposure_names_only_people_without_access(pool: PgPool) {
    let mut company = Company::new(&pool).await;
    let collection = company
        .alice
        .create_collection(company.organization, None, false)
        .await;
    let (bob, carol) = (&company.bob, &company.carol);
    company
        .alice
        .grant(collection, &[(bob, true, false), (carol, true, false)])
        .await;
    company.alice.write(collection, "Router").await;
    // Bob only loses the right to write.
    company
        .alice
        .grant(collection, &[(&company.bob, false, false)])
        .await;
    company.alice.sync().await;
    let path = company.path("/exposure");
    let report: ExposureReport = company.alice.get(&path).await.json();
    let names: Vec<_> = report.people.iter().map(|one| one.email.as_str()).collect();
    assert_eq!(names, ["carol@example.com"]);
}

/// Duties belonged to the role. Whoever loses it does not silently keep the event log.
#[sqlx::test(migrator = "MIGRATOR")]
async fn duties_end_with_a_lower_role(pool: PgPool) {
    let company = Company::new(&pool).await;
    let member = company.path(&format!("/members/{}", company.bob.vault.account()));
    let state = |role: &str| json!({"role": role, "suspended": false, "confirmed": []});
    let alice = &company.alice;
    done(
        &alice
            .call(Method::PUT, &member, &state("administrator"))
            .await,
    );
    let duties = json!({"securityOfficer": true, "auditor": true});
    let path = format!("{member}/duties");
    done(&alice.call(Method::PUT, &path, &duties).await);
    done(&alice.call(Method::PUT, &member, &state("member")).await);
    let reply = company.bob.get(&company.path("/events")).await;
    reply.fails(StatusCode::FORBIDDEN, "forbidden");
}

/// Clients of earlier versions would hide exposed secrets, so they cannot save.
#[sqlx::test(migrator = "MIGRATOR")]
async fn saving_needs_the_age_of_the_secrets(pool: PgPool) {
    let app = server(pool).await;
    let mut alice = Person::first(&app).await;
    let save = alice.vault.prepare(draft(&json!({}))).unwrap();
    let path = record_path(save.collection, save.record);
    let mut body = serde_json::to_value(&save.body).unwrap();
    body["secretsKeyVersion"] = json!(2);
    let reply = alice.call(Method::PUT, &path, &body).await;
    reply.fails(StatusCode::BAD_REQUEST, "badRequest");
    body.as_object_mut().unwrap().remove("secretsKeyVersion");
    let reply = alice.call(Method::PUT, &path, &body).await;
    assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY);
    done(&alice.browser.call(Method::PUT, &path, &save.body).await);
}
