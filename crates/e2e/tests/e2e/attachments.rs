//! Encrypted files: who may use them, limits, moves, and what remains afterwards.

use axum::http::{Method, StatusCode};
use cyphrnex_client::{
    ClientError, SealedFile,
    protocol::{AttachmentData, Role},
};
use cyphrnex_server::{MIGRATOR, maintenance::clean_up};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    Reply, administrator, draft, server,
    teams::{Person, done},
};

const CONTENT: &[u8] = b"-----BEGIN SYNTHETIC KEY-----";

fn path(collection: Uuid, file: Uuid) -> String {
    format!("/api/collections/{collection}/attachments/{file}")
}

impl Person {
    async fn upload(&self, collection: Uuid, file: &SealedFile) -> Reply {
        let body = serde_json::to_value(&file.body).unwrap();
        self.call(Method::PUT, &path(collection, file.id), &body)
            .await
    }

    pub(crate) async fn write_with_file(&mut self, collection: Uuid, title: &str) -> (Uuid, Uuid) {
        let file = self.vault.seal_file("server.key", CONTENT).unwrap();
        done(&self.upload(collection, &file).await);
        let draft = draft(&json!({
            "collection": collection, "title": title, "otps": [],
            "attachments": [{"add": file.id}],
        }));
        let record = self.browser.save(&mut self.vault, draft).await;
        self.vault.forget_file(file.id);
        (record, file.id)
    }

    async fn download(&self, collection: Uuid, file: Uuid) -> Result<AttachmentData, StatusCode> {
        let reply = self.get(&path(collection, file)).await;
        if reply.status.is_success() {
            Ok(reply.json())
        } else {
            Err(reply.status)
        }
    }

    async fn change(&mut self, record: Uuid, change: Value) {
        let mut all = json!({"id": record, "otps": []});
        for (key, value) in change.as_object().unwrap() {
            all[key] = value.clone();
        }
        self.browser.save(&mut self.vault, draft(&all)).await;
    }

    fn files(&self, record: Uuid) -> Vec<(Uuid, String, u64)> {
        let summaries = self.vault.summaries();
        let summary = summaries.into_iter().find(|s| s.id == record).unwrap();
        let files = summary.attachments.into_iter();
        files.map(|file| (file.id, file.name, file.size)).collect()
    }
}

async fn count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM attachments")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Two days later.
async fn age(pool: &PgPool) {
    sqlx::query("UPDATE attachments SET created_at = created_at - interval '2 days'")
        .execute(pool)
        .await
        .unwrap();
    clean_up(pool).await.unwrap();
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn files_are_shared_with_their_record(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Person::first(&app).await;
    let organization = alice.create_organization("Example Ltd").await;
    let shared = alice.create_collection(organization, None, false).await;
    let mut bob = alice
        .add(organization, "bob@example.com", Role::Member)
        .await;
    let (record, file) = alice.write_with_file(shared, "Router").await;

    // Bob has no access, neither here nor by asking in his own vault.
    let own = bob.write_with_file(bob.personal(), "Own").await;
    let not_found = StatusCode::NOT_FOUND;
    assert_eq!(bob.download(shared, file).await.unwrap_err(), not_found);
    let personal = bob.personal();
    assert_eq!(bob.download(personal, file).await.unwrap_err(), not_found);
    // Administrators of the organization and the server have no way to his file either.
    assert_eq!(
        alice.download(personal, own.1).await.unwrap_err(),
        not_found
    );
    assert_eq!(alice.download(shared, own.1).await.unwrap_err(), not_found);

    alice.grant(shared, &[(&bob, false, false)]).await;
    bob.sync().await;
    assert_eq!(bob.files(record), [(file, "server.key".into(), 29)]);
    let stored = bob.download(shared, file).await.unwrap();
    // The server sees neither the content nor the name.
    let sent: String = sqlx::query_scalar("SELECT encode(data, 'escape') FROM attachments LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(sent.starts_with("age-encryption.org/v1") && !sent.contains("SYNTHETIC"));
    let opened = bob.vault.open_file(record, None, file, &stored).unwrap();
    assert_eq!(*opened, CONTENT);

    // Readers cannot add files.
    let new = bob.vault.seal_file("a.txt", b"a").unwrap();
    let reply = bob.upload(shared, &new).await;
    reply.fails(StatusCode::FORBIDDEN, "forbidden");

    // A file belongs to one record, and a dishonest server cannot exchange it.
    let (other, second) = alice.write_with_file(shared, "Switch").await;
    let wrong = alice.download(shared, second).await.unwrap();
    let open = |record, file, data| alice.vault.open_file(record, None, file, data).err();
    assert_eq!(
        open(record, file, &wrong),
        Some(ClientError::UntrustedServer)
    );
    assert_eq!(open(other, file, &stored), Some(ClientError::UnknownRecord));

    // Without access, there are no files any more.
    alice.grant(shared, &[]).await;
    assert_eq!(bob.download(shared, file).await.unwrap_err(), not_found);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn files_follow_changes_history_and_erasing(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Person::first(&app).await;
    let personal = alice.personal();
    let (record, file) = alice.write_with_file(personal, "Router").await;

    // An editor that knows nothing about files, like the one of the extension, keeps them.
    alice.change(record, json!({"title": "Router 2"})).await;
    assert_eq!(alice.files(record).len(), 1);
    alice.change(record, json!({"attachments": []})).await;
    assert!(alice.files(record).is_empty());
    age(&pool).await;
    assert_eq!(count(&pool).await, 1, "the history still needs it");
    let stored = alice.download(personal, file).await.unwrap();
    let history = alice
        .get(&format!("{}/history", crate::record_path(personal, record)))
        .await
        .json();
    let view = alice.vault.open_history(record, &history).unwrap();
    assert_eq!(view.revisions[0].content.attachments[0].name, "server.key");
    let old = view.revisions[0].revision;
    let opened = alice.vault.open_file(record, Some(old), file, &stored);
    assert_eq!(*opened.unwrap(), CONTENT);
    let restored = alice.vault.prepare_old(old).unwrap();
    let body = serde_json::to_value(&restored.body).unwrap();
    let to = crate::record_path(personal, record);
    done(&alice.call(Method::PUT, &to, &body).await);
    alice.vault.commit(record, crate::now()).unwrap();
    assert_eq!(alice.files(record).len(), 1);

    // Once the history is gone, so is the file.
    alice.change(record, json!({"attachments": []})).await;
    sqlx::query("UPDATE policies SET history_limit = 0")
        .execute(&pool)
        .await
        .unwrap();
    age(&pool).await;
    assert_eq!(count(&pool).await, 0);
    assert!(alice.download(personal, file).await.is_err());

    // In the trash it stays, erased records take it along.
    let (record, file) = alice.write_with_file(personal, "Switch").await;
    let to = crate::record_path(personal, record);
    let nothing = json!(null);
    done(
        &alice
            .call(Method::DELETE, &format!("{to}?revision=1"), &nothing)
            .await,
    );
    age(&pool).await;
    assert!(alice.download(personal, file).await.is_ok());
    done(
        &alice
            .call(Method::DELETE, &format!("{to}/trash"), &nothing)
            .await,
    );
    assert!(alice.download(personal, file).await.is_err());
    age(&pool).await;
    assert_eq!(count(&pool).await, 0);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn interrupted_and_foreign_uploads_lead_nowhere(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Person::first(&app).await;
    let personal = alice.personal();
    let organization = alice.create_organization("Example Ltd").await;
    let shared = alice.create_collection(organization, None, false).await;
    let bob = alice
        .add(organization, "bob@example.com", Role::Member)
        .await;
    alice.grant(shared, &[(&bob, true, false)]).await;

    let file = alice.vault.seal_file("a.txt", b"synthetic").unwrap();
    done(&alice.upload(shared, &file).await);
    // Nobody gets a file that no record uses, and nobody can replace it.
    assert!(alice.download(shared, file.id).await.is_err());
    alice
        .upload(shared, &file)
        .await
        .fails(StatusCode::CONFLICT, "conflict");
    alice
        .upload(personal, &file)
        .await
        .fails(StatusCode::CONFLICT, "conflict");

    // A record cannot use files of another collection, or invented ones.
    for file in [file.id, Uuid::new_v4()] {
        let save = json!({"keyVersion": 1, "revision": 1, "data": "AAAA", "secretsKeyVersion": null, "attachments": [file]});
        let to = crate::record_path(personal, Uuid::new_v4());
        let reply = alice.call(Method::PUT, &to, &save).await;
        reply.fails(StatusCode::CONFLICT, "conflict");
    }
    let many: Vec<_> = (0..21).map(|_| Uuid::new_v4()).collect();
    let save = json!({"keyVersion": 1, "revision": 1, "data": "AAAA", "secretsKeyVersion": null, "attachments": many});
    let to = crate::record_path(personal, Uuid::new_v4());
    let reply = alice.call(Method::PUT, &to, &save).await;
    reply.fails(StatusCode::BAD_REQUEST, "badRequest");
    let records = alice.browser.fetch().await.records;
    assert!(records.is_empty(), "nothing is stored halfway");

    // Only who uploaded a file can take it back, and only while it is not used.
    let nothing = json!(null);
    let to = path(shared, file.id);
    let reply = bob.call(Method::DELETE, &to, &nothing).await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");
    done(&alice.call(Method::DELETE, &to, &nothing).await);
    assert_eq!(count(&pool).await, 0);
    let (_, used) = alice.write_with_file(shared, "Router").await;
    let reply = alice
        .call(Method::DELETE, &path(shared, used), &nothing)
        .await;
    reply.fails(StatusCode::NOT_FOUND, "notFound");

    // What an interruption leaves behind disappears later, not before.
    let file = alice.vault.seal_file("b.txt", b"synthetic").unwrap();
    done(&alice.upload(shared, &file).await);
    clean_up(&pool).await.unwrap();
    assert_eq!(count(&pool).await, 2);
    age(&pool).await;
    assert_eq!(count(&pool).await, 1);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn moving_a_record_encrypts_its_files_again(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Person::first(&app).await;
    let personal = alice.personal();
    let organization = alice.create_organization("Example Ltd").await;
    let shared = alice.create_collection(organization, None, false).await;
    let (record, file) = alice.write_with_file(personal, "Router").await;

    // Forgetting the files must not lose them.
    let missing = alice.vault.prepare_move(record, shared).err();
    assert_eq!(missing, Some(ClientError::UnknownRecord));

    let stored = alice.download(personal, file).await.unwrap();
    let copy = alice.vault.copy_file(record, file, &stored).unwrap();
    assert_ne!(copy.id, file);
    assert_ne!(copy.body.data, stored.data);
    done(&alice.upload(shared, &copy).await);
    let requests = alice.vault.move_requests(&[record], shared).unwrap();
    for request in requests {
        done(&alice.call(Method::POST, &request.path, &request.body).await);
    }
    alice.vault.forget_file(copy.id);
    alice.sync().await;
    let summaries = alice.vault.summaries();
    let moved = summaries
        .iter()
        .find(|s| s.collection == shared)
        .unwrap()
        .id;
    assert_eq!(alice.files(moved), [(copy.id, "server.key".into(), 29)]);
    let stored = alice.download(shared, copy.id).await.unwrap();
    let opened = alice.vault.open_file(moved, None, copy.id, &stored);
    assert_eq!(*opened.unwrap(), CONTENT);
    // The original waits in the trash with its own file.
    assert!(alice.download(personal, file).await.is_ok());
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn limits_hold_also_for_parallel_uploads(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Person::first(&app).await;
    let personal = alice.personal();
    let limit = async |file: u32, space: u32| {
        let admin = administrator(&app).await;
        let reply = admin.call(Method::GET, "/api/admin/policies", &());
        let mut policies: Value = reply.await.json();
        policies["attachmentMib"] = json!(file);
        policies["attachmentSpaceMib"] = json!(space);
        done(
            &admin
                .call(Method::PUT, "/api/admin/policies", &policies)
                .await,
        );
    };
    limit(1, 2).await;
    // Exactly the allowed length fits, although encrypted files are longer.
    let largest = vec![7; 1 << 20];
    let file = alice.vault.seal_file("a.bin", &largest).unwrap();
    done(&alice.upload(personal, &file).await);
    let file = alice.vault.seal_file("b.bin", &vec![7; (1 << 20) + 4096]);
    let reply = alice.upload(personal, &file.unwrap()).await;
    reply.fails(StatusCode::PAYLOAD_TOO_LARGE, "fileTooLarge");

    let files: Vec<_> = (0..4)
        .map(|_| alice.vault.seal_file("c.bin", &largest[..400_000]).unwrap())
        .collect();
    // Whoever holds this lock makes all uploads into the collection wait.
    let mut gate = pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))")
        .bind(personal)
        .execute(&mut *gate)
        .await
        .unwrap();
    let fourth = async {
        let waiting = "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted
            AND database = (SELECT oid FROM pg_database WHERE datname = current_database())";
        while sqlx::query_scalar::<_, i64>(waiting)
            .fetch_one(&pool)
            .await
            .unwrap()
            < 3
        {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let reply = alice.upload(personal, &files[3]).await;
        gate.commit().await.unwrap();
        reply
    };
    let (a, b, c, d) = tokio::join!(
        alice.upload(personal, &files[0]),
        alice.upload(personal, &files[1]),
        alice.upload(personal, &files[2]),
        fourth,
    );
    // Nobody may send more than three files at the same time.
    assert_eq!(d.error(), "tooManyAttempts");
    let (stored, refused): (Vec<_>, Vec<_>) = [&a, &b, &c]
        .into_iter()
        .partition(|reply| reply.status.is_success());
    assert_eq!(stored.len(), 2);
    assert_eq!(refused[0].error(), "storageFull");
    // Each collection has space of its own, and 0 allows no files at all.
    let organization = alice.create_organization("Example Ltd").await;
    let shared = alice.create_collection(organization, None, false).await;
    let small = alice.vault.seal_file("d.txt", b"d").unwrap();
    limit(0, 2).await;
    let reply = alice.upload(shared, &small).await;
    reply.fails(StatusCode::PAYLOAD_TOO_LARGE, "fileTooLarge");
    limit(1, 2).await;
    done(&alice.upload(shared, &small).await);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn exports_leave_files_out(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Person::first(&app).await;
    let personal = alice.personal();
    alice.write_with_file(personal, "Router").await;
    let passphrase = "correct horse battery staple synthetic".to_owned().into();
    let file = alice.vault.export(&[personal], &passphrase).unwrap();
    let import = cyphrnex_client::Import::open(&file, Some(&passphrase)).unwrap();
    // The same record, although only the vault has the file.
    let states = alice.vault.compare_import(&import, &[Some(personal)]);
    assert_eq!(states.unwrap(), [cyphrnex_client::ImportState::Present]);
    let prepared = alice.vault.prepare_import(&import, 0, personal).unwrap();
    assert!(prepared.body.attachments.is_empty());
}
