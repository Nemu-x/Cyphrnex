//! Deleting accounts.

use axum::http::{Method, StatusCode};
use cyphrnex_client::protocol::{Events, Role};
use cyphrnex_server::MIGRATOR;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    PASSWORD, Reply, draft, server,
    teams::{Person, done},
};

impl Person {
    async fn delete(&self, account: Uuid) -> Reply {
        let path = format!("/api/admin/accounts/{account}");
        self.call(Method::DELETE, &path, &json!(null)).await
    }

    async fn disable(&self, account: Uuid) {
        done(&self.browser.change(account, false, true).await);
    }
}

async fn count(pool: &PgPool, query: &'static str, account: Uuid) -> i64 {
    sqlx::query_scalar(query)
        .bind(account)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn a_deleted_account_is_gone_but_its_shared_records_stay(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Person::first(&app).await;
    let organization = alice.create_organization("Example Ltd").await;
    let mut bob = alice
        .add(organization, "bob@example.com", Role::Member)
        .await;
    let collection = alice.create_collection(organization, None, false).await;
    alice.grant(collection, &[(&bob, true, false)]).await;
    bob.sync().await;
    bob.write(collection, "Written by Bob").await;
    let saving = bob.browser.save(&mut bob.vault, draft(&json!({})));
    saving.await;
    let id = bob.vault.account();

    let elsewhere = alice.create_organization("Other Ltd").await;
    alice
        .invite(elsewhere, "bob@example.com", Role::Member)
        .await;

    // Only after disabling, so that one wrong click never destroys a vault.
    alice
        .delete(id)
        .await
        .fails(StatusCode::CONFLICT, "conflict");
    alice.disable(id).await;
    done(&alice.delete(id).await);
    alice
        .delete(id)
        .await
        .fails(StatusCode::NOT_FOUND, "notFound");

    for query in [
        "SELECT count(*) FROM accounts WHERE id = $1",
        "SELECT count(*) FROM collections WHERE owner_account_id = $1",
        "SELECT count(*) FROM records r WHERE author_id = $1 AND NOT EXISTS (
            SELECT 1 FROM collections c WHERE c.id = r.collection_id AND organization_id IS NOT NULL)",
        "SELECT count(*) FROM members WHERE account_id = $1",
        "SELECT count(*) FROM sessions WHERE account_id = $1",
    ] {
        assert_eq!(count(&pool, query, id).await, 0, "{query}");
    }
    // A client replaces the key that the person knew, and still verifies what they wrote.
    let held = "SELECT count(*) FROM collection_keys WHERE account_id = $1";
    assert_eq!(count(&pool, held, id).await, 1);
    alice.sync().await;
    assert_eq!(count(&pool, held, id).await, 0);
    assert_eq!(alice.titles(), ["Written by Bob"]);

    let path = format!("/api/organizations/{organization}/events?kind=memberRemoved");
    let log = alice.get(&path);
    assert_eq!(
        log.await.json::<Events>().events[0].subject,
        "bob@example.com"
    );

    // A link that was never used would lead past the decision to delete the account.
    let open = "SELECT count(*) FROM organization_invitations WHERE account_id IS NULL
         AND email = 'bob@example.com' AND $1 IS NOT NULL";
    assert_eq!(count(&pool, open, id).await, 0);

    // The address is free, but whoever uses it next is somebody else.
    let mut bob = alice
        .add(organization, "bob@example.com", Role::Member)
        .await;
    assert_ne!(bob.vault.account(), id);
    bob.sync().await;
    assert_eq!(bob.titles(), Vec::<String>::new());
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn deletion_never_leaves_an_organization_without_an_owner(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Person::first(&app).await;
    let shared = alice.create_organization("Shared Ltd").await;
    let bob = alice.add(shared, "bob@example.com", Role::Owner).await;
    let id = bob.vault.account();
    let own = alice.vault.account();
    // Bob is an owner beside Alice until she leaves.
    let path = format!("/api/organizations/{shared}/members/{own}");
    let carol = alice.add(shared, "carol@example.com", Role::Member).await;
    alice.browser.confirm(crate::ADMIN, PASSWORD).await;
    done(&alice.call(Method::DELETE, &path, &json!(null)).await);
    alice.disable(id).await;
    alice
        .delete(id)
        .await
        .fails(StatusCode::CONFLICT, "lastOwner");
    let members = "SELECT count(*) FROM members WHERE account_id = $1";
    assert_eq!(count(&pool, members, id).await, 1);

    // Once nobody else is left, the organization goes too: only Bob could read it.
    alice.disable(carol.vault.account()).await;
    done(&alice.delete(carol.vault.account()).await);
    done(&alice.delete(id).await);
    let left = "SELECT count(*) FROM organizations WHERE id = $1";
    assert_eq!(count(&pool, left, shared).await, 0);
}

#[sqlx::test(migrator = "MIGRATOR")]
async fn only_administrators_delete_accounts_and_never_their_own(pool: PgPool) {
    let app = server(pool.clone()).await;
    let mut alice = Person::first(&app).await;
    let organization = alice.create_organization("Example Ltd").await;
    // Managing an organization gives no power over accounts.
    let bob = alice
        .add(organization, "bob@example.com", Role::Owner)
        .await;
    let carol = alice
        .add(organization, "carol@example.com", Role::Member)
        .await;
    let id = carol.vault.account();
    alice.disable(id).await;
    bob.delete(id)
        .await
        .fails(StatusCode::NOT_FOUND, "notFound");
    alice
        .delete(alice.vault.account())
        .await
        .fails(StatusCode::BAD_REQUEST, "badRequest");
    // A stolen session is not enough.
    sqlx::query("UPDATE sessions SET confirmed_at = now() - interval '1 hour'")
        .execute(&pool)
        .await
        .unwrap();
    alice
        .delete(id)
        .await
        .fails(StatusCode::FORBIDDEN, "confirmationRequired");
    let kept = "SELECT count(*) FROM accounts WHERE id = $1";
    assert_eq!(count(&pool, kept, id).await, 1);
}
