//! Updating a server that already has data.

use cyphrnex_server::MIGRATOR;
use sqlx::PgPool;

/// Milestone 0.1 with the administrators, before the account security of 0.2.
#[sqlx::test(migrations = false)]
async fn accounts_and_records_of_older_versions_survive(pool: PgPool) {
    MIGRATOR.run_to(2, &pool).await.unwrap();
    for statement in [
        "INSERT INTO accounts VALUES (
            '00000000-0000-0000-0000-000000000001', 'alice@example.com', now(),
            'record', 65536, 3, 1, 'wrapped', decode(repeat('01', 32), 'hex'), 'wrapped', 1,
            decode(repeat('02', 32), 'hex'), 'wrapped', decode(repeat('03', 32), 'hex'),
            'wrapped', true, false)",
        "INSERT INTO sessions VALUES (
            decode(repeat('04', 32), 'hex'), '00000000-0000-0000-0000-000000000001',
            now() - interval '1 hour', now())",
        "INSERT INTO collections VALUES (
            '00000000-0000-0000-0000-000000000002', '00000000-0000-0000-0000-000000000001',
            1, 'key', 'name', 1)",
        "INSERT INTO records VALUES (
            '00000000-0000-0000-0000-000000000003', '00000000-0000-0000-0000-000000000002',
            1, 7, '00000000-0000-0000-0000-000000000001', 'data')",
    ] {
        sqlx::query(statement).execute(&pool).await.unwrap();
    }
    MIGRATOR.run(&pool).await.unwrap();

    let kept: bool = sqlx::query_scalar(
        "SELECT a.password_record = 'record' AND a.administrator AND r.data = 'data'
            AND r.revision = 7 AND r.deleted_at IS NULL
         FROM accounts a
         JOIN collections c ON c.owner_account_id = a.id
         JOIN records r ON r.collection_id = c.id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(kept);
    // Administrators have to set up a second factor now, and prove their password first.
    let (enrolled, required, confirmed): (bool, bool, bool) = sqlx::query_as(
        "SELECT enrolled, required, confirmed_at > now() - interval '10 minutes'
         FROM second_factors JOIN sessions USING (account_id)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!enrolled && required && !confirmed);
}
