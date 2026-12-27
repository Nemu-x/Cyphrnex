//! Measures how the server and the client core behave with many people and records.
//!
//! Not part of the ordinary tests, because it takes minutes and only makes sense in an
//! optimized build: see "Load" in `docs/TESTING.md`. Everything is real: accounts, keys,
//! permissions and encryption. Only Nginx and the network are missing.

#![expect(clippy::print_stdout, reason = "the result is for whoever runs it")]

use std::{
    future::Future,
    time::{Duration, Instant},
};

use axum::{Router, http::Method};
use cyphrnex_client::{Import, Invitation, Vault, protocol::Role};
use cyphrnex_server::MIGRATOR;
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tokio::{runtime::Handle, task::spawn_blocking};
use uuid::Uuid;

use crate::{
    Browser, PASSWORD, draft, now, record_path, server,
    teams::{Person, done, to_group},
};

/// People, top-level collections and records of an organization that grows.
const STEPS: [(usize, usize, usize); 4] = [
    (10, 5, 500),
    (100, 20, 2_000),
    (500, 50, 5_000),
    (1_000, 100, 10_000),
];
/// People who work at the same time.
const BUSY: usize = 50;

struct Times(Vec<Duration>);

impl Times {
    fn at(&self, percent: usize) -> f64 {
        let index = (self.0.len() * percent).div_ceil(100).max(1) - 1;
        self.0[index].as_secs_f64() * 1000.0
    }

    fn show(mut self, what: &str) {
        self.0.sort_unstable();
        println!(
            "  {what:<44} p50 {:>8.1} ms   p95 {:>8.1} ms   max {:>8.1} ms",
            self.at(50),
            self.at(95),
            self.at(100)
        );
    }
}

async fn repeat<F: Future>(times: usize, mut action: impl FnMut(usize) -> F) -> Times {
    let mut result = Vec::with_capacity(times);
    for index in 0..times {
        let start = Instant::now();
        action(index).await;
        result.push(start.elapsed());
    }
    Times(result)
}

fn once<T>(what: &str, action: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let result = action();
    Times(vec![start.elapsed()]).show(what);
    result
}

/// Runs the same for many people, each in a thread of its own.
async fn together<T: Send + 'static, R: Send + 'static, F: Future<Output = R>>(
    people: Vec<T>,
    action: impl Fn(T) -> F + Copy + Send + 'static,
) -> Vec<R> {
    let running: Vec<_> = people
        .into_iter()
        .map(|person| spawn_blocking(move || Handle::current().block_on(action(person))))
        .collect();
    let mut results = Vec::with_capacity(running.len());
    for task in running {
        results.push(task.await.unwrap());
    }
    results
}

/// A new person creates the account and accepts the invitation.
async fn join((app, email, invitation): (Router, String, Invitation)) -> Person {
    let mut browser = Browser::new(&app);
    let code = invitation.registration_code();
    browser.register_with(&email, &code, PASSWORD).await;
    let vault = browser.sign_in(&email, PASSWORD).await.unwrap();
    let person = Person { browser, vault };
    person.accept(&invitation).await;
    person
}

/// Adds records in batches, like an import.
async fn fill(owner: &mut Person, collections: &[Uuid], from: usize, to: usize) {
    let numbers: Vec<_> = (from..to).collect();
    for (batch, numbers) in numbers.chunks(100).enumerate() {
        let collection = collections[batch % collections.len()];
        let mut records = Vec::new();
        for number in numbers {
            let draft = draft(&json!({
                "collection": collection, "title": format!("Service {number}"),
                "urls": [format!("https://service-{number}.example.com")],
                "tags": ["synthetic", format!("group-{}", number % 20)], "otps": [],
            }));
            let save = owner.vault.prepare(draft).unwrap();
            records.push(json!({"record": save.record, "body": save.body}));
            owner.vault.commit(save.record, now()).unwrap();
        }
        let path = format!("/api/collections/{collection}/records");
        done(
            &owner
                .browser
                .post(&path, &json!({"records": records}))
                .await,
        );
    }
}

struct Company {
    id: Uuid,
    owner: Person,
    people: Vec<Person>,
    groups: Vec<(Uuid, Vec<Uuid>)>,
    collections: Vec<Uuid>,
    records: usize,
}

impl Company {
    fn path(&self) -> String {
        format!("/api/organizations/{}", self.id)
    }

    async fn hire(&mut self, app: &Router, total: usize) {
        let mut invited = Vec::new();
        for number in self.people.len() + 1..total {
            let email = format!("person-{number}@example.com");
            let invitation = self.owner.invite(self.id, &email, Role::Member).await;
            invited.push((app.clone(), email, invitation));
        }
        // Not more at once than a computer has cores, password hashing needs memory.
        while !invited.is_empty() {
            let rest = invited.split_off(invited.len().min(16));
            self.people.extend(together(invited, join).await);
            invited = rest;
        }
        self.owner.sync().await;
    }

    /// One group for each top-level collection. Everyone is in up to three.
    async fn arrange(&mut self, top: usize) {
        while self.groups.len() < top {
            self.groups.push((Uuid::new_v4(), Vec::new()));
        }
        for (index, (group, members)) in self.groups.iter_mut().enumerate() {
            *members = (self.people.iter().enumerate())
                .filter(|(person, _)| {
                    [person * 7, person * 7 + 1, person * 7 + 3]
                        .iter()
                        .any(|slot| slot % top == index)
                })
                .map(|(_, person)| person.vault.account())
                .collect();
            let path = format!("/api/organizations/{}/groups/{group}", self.id);
            let body =
                json!({"name": format!("Group {index}"), "members": members, "confirmed": true});
            done(&self.owner.call(Method::PUT, &path, &body).await);
        }
        let known = self.collections.len() / 3;
        // Three levels; the lower ones take over who has access.
        let mut parents = vec![None; top - known];
        let mut levels = Vec::new();
        for level in 0..3 {
            for parent in &mut parents {
                let vault = &mut self.owner.vault;
                let body = vault
                    .create_collection(self.id, *parent, level > 0, "Servers")
                    .unwrap();
                let path = format!("/api/organizations/{}/collections", self.id);
                done(&self.owner.browser.post(&path, &body).await);
                *parent = Some(body.id);
            }
            levels.push(parents.clone());
            // Its keys are needed for what comes below.
            self.owner.sync().await;
        }
        for index in 0..parents.len() {
            self.collections
                .extend(levels.iter().filter_map(|level| level[index]));
        }
        for index in known..top {
            let id = self.collections[index * 3];
            let account = self.owner.vault.account();
            let body = json!({"parent": null, "inherits": false, "confirmed": true, "grants": [
                {"account": account, "group": null, "writes": true, "shares": true},
                to_group(self.groups[index].0, true, false),
            ]});
            done(&self.owner.set_access(id, body).await);
        }
        self.owner.sync().await;
    }
}

async fn measure(company: &mut Company, app: &Router, pool: &PgPool) {
    let path = company.path();
    let owner = &mut company.owner;
    let get = |browser: &Browser, path: String| {
        let browser = browser.clone();
        async move {
            let reply = browser.call(Method::GET, &path, &()).await;
            done(&reply);
            reply.body.len()
        }
    };
    let size = get(&owner.browser, "/api/vault".into()).await;
    println!("  vault of the owner: {} KiB", size / 1024);
    let size = get(&company.people[0].browser, "/api/vault".into()).await;
    println!("  vault of a member: {} KiB", size / 1024);

    repeat(20, |_| get(&owner.browser, "/api/vault".into()))
        .await
        .show("server: vault of the owner");
    repeat(20, |_| get(&company.people[0].browser, "/api/vault".into()))
        .await
        .show("server: vault of a member");
    repeat(20, |_| get(&owner.browser, path.clone()))
        .await
        .show("server: page of the organization");
    repeat(20, |_| get(&owner.browser, format!("{path}/events")))
        .await
        .show("server: log of the organization");

    let fetched = owner.browser.fetch().await;
    once("client: opens the vault of the owner", || {
        owner.vault.load(&fetched)
    });
    once("client: upkeep", || owner.vault.upkeep().unwrap());
    let member = &mut company.people[0];
    let fetched = member.browser.fetch().await;
    once("client: opens the vault of a member", || {
        member.vault.load(&fetched)
    });

    let (group, members) = &company.groups[0];
    let everyone = json!({"name": "Group 0", "members": members, "confirmed": []});
    let group = format!("{path}/groups/{group}");
    repeat(10, |_| async {
        done(&company.owner.call(Method::PUT, &group, &everyone).await);
    })
    .await
    .show("server: checking and saving a group");

    let record = company.owner.vault.summaries()[0].id;
    let (collection, _) = company.owner.vault.location(record).unwrap();
    let owner = &mut company.owner;
    let mut times = Vec::new();
    for round in 0..20 {
        let draft = draft(&json!({"id": record, "collection": collection,
            "title": format!("Round {round}"), "otps": []}));
        let start = Instant::now();
        owner.browser.save(&mut owner.vault, draft).await;
        times.push(start.elapsed());
    }
    Times(times).show("both: saving a record");

    let mut times = Vec::new();
    for number in 0..5 {
        let email = format!("person-{}@example.com", number + 1);
        let start = Instant::now();
        Browser::new(app).sign_in(&email, PASSWORD).await.unwrap();
        times.push(start.elapsed());
    }
    Times(times).show("both: signing in and opening the vault");

    crowd(company).await;
    sqlx::query("ANALYZE").execute(pool).await.unwrap();
}

/// Many people load their vaults and save something at the same moment.
async fn crowd(company: &mut Company) {
    let count = BUSY.min(company.people.len());
    let start = Instant::now();
    let browsers = company.people[..count].iter();
    let browsers: Vec<_> = browsers.map(|person| person.browser.clone()).collect();
    let times = together(browsers, async |browser: Browser| {
        repeat(4, |_| async {
            done(&browser.call(Method::GET, "/api/vault", &()).await);
        })
        .await
        .0
    })
    .await;
    let took = start.elapsed();
    let times: Vec<_> = times.into_iter().flatten().collect();
    let rate = f64::from(u32::try_from(times.len()).unwrap()) / took.as_secs_f64();
    Times(times).show(&format!("{count} at once: loading, {rate:.0} per second"));

    let owner = &mut company.owner;
    let saves: Vec<_> = (0..count)
        .map(|number| {
            let collection = company.collections[number % company.collections.len()];
            let draft = draft(&json!({"collection": collection, "title": "At once", "otps": []}));
            let save = owner.vault.prepare(draft).unwrap();
            owner.vault.remove(save.record);
            let path = record_path(save.collection, save.record);
            (owner.browser.clone(), path, save.body)
        })
        .collect();
    let times = together(saves, async |(browser, path, body)| {
        let start = Instant::now();
        done(&browser.call(Method::PUT, &path, &body).await);
        start.elapsed()
    })
    .await;
    Times(times).show(&format!("{count} at once: saving"));
}

#[ignore = "takes minutes, see docs/TESTING.md"]
#[sqlx::test(migrator = "MIGRATOR")]
async fn an_organization_grows(small: PgPool) {
    // As many connections as the server uses.
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect_with((*small.connect_options()).clone())
        .await
        .unwrap();
    let app = server(pool.clone()).await;
    let mut owner = Person::first(&app).await;
    let id = owner.create_organization("Example Ltd").await;
    let mut company = Company {
        id,
        owner,
        people: Vec::new(),
        groups: Vec::new(),
        collections: Vec::new(),
        records: 0,
    };
    for (people, top, records) in STEPS {
        println!(
            "{people} people, {} collections, {records} records",
            top * 3
        );
        let start = Instant::now();
        company.hire(&app, people).await;
        println!("  (hired after {:.0?})", start.elapsed());
        company.arrange(top).await;
        println!("  (arranged after {:.0?})", start.elapsed());
        fill(
            &mut company.owner,
            &company.collections,
            company.records,
            records,
        )
        .await;
        company.records = records;
        sqlx::query("ANALYZE").execute(&pool).await.unwrap();
        println!("  (prepared after {:.0?})", start.elapsed());
        measure(&mut company, &app, &pool).await;
    }
    pool.close().await;
}

fn file(records: usize) -> Vec<u8> {
    let items: Vec<Value> = (0..records)
        .map(|number| {
            json!({"type": 1, "name": format!("Service {number}"), "folderId": null, "login": {
                "username": format!("user-{number}"), "password": format!("synthetic {number}"),
                "uris": [{"uri": format!("https://service-{number}.example.com")}]}})
        })
        .collect();
    serde_json::to_vec(&json!({"encrypted": false, "folders": [], "items": items})).unwrap()
}

#[ignore = "takes minutes, see docs/TESTING.md"]
#[sqlx::test(migrator = "MIGRATOR")]
async fn a_large_personal_vault(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Browser::new(&app);
    alice.register("alice@example.com", PASSWORD).await;
    let mut vault: Vault = alice.sign_in("alice@example.com", PASSWORD).await.unwrap();
    let personal = vault.collections()[0].id;
    for records in [1_000, 10_000] {
        println!("personal vault, importing {records} records");
        let file = file(records);
        let import = once("client: reads the file", || {
            Import::open(&file, None).unwrap()
        });
        let targets = vec![Some(personal); import.view().folders.len()];
        once("client: compares with the vault", || {
            vault.compare_import(&import, &targets).unwrap()
        });
        let start = Instant::now();
        let numbers: Vec<_> = (0..records).collect();
        for batch in numbers.chunks(100) {
            let saves: Vec<_> = (batch.iter())
                .map(|index| vault.prepare_import(&import, *index, personal).unwrap())
                .collect();
            let body: Vec<_> = (saves.iter())
                .map(|save| json!({"record": save.record, "body": save.body}))
                .collect();
            let path = format!("/api/collections/{personal}/records");
            done(&alice.post(&path, &json!({"records": body})).await);
            for save in saves {
                vault.commit(save.record, now()).unwrap();
            }
        }
        Times(vec![start.elapsed()]).show("both: imports everything");
        repeat(5, |_| alice.fetch()).await.show("server: vault");
        let fetched = alice.fetch().await;
        once("client: opens the vault", || vault.load(&fetched));
        once("client: health check", || vault.check_health(now()));
        once("client: list without secrets", || vault.summaries());
        let passphrase = "correct horse battery staple synthetic".to_owned().into();
        once("client: export", || {
            vault.export(&[personal], &passphrase).unwrap()
        });
    }
}
