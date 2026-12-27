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

/// Version 0.8 before the ownership of ADR 0021. Nothing may be erased or converted.
#[sqlx::test(migrations = false)]
async fn ownership_and_old_recovery_material_survive(pool: PgPool) {
    MIGRATOR.run_to(14, &pool).await.unwrap();
    let bytes = |length: u32| format!("decode(repeat('05', {length}), 'hex')");
    let account = |number: u32| format!("'00000000-0000-0000-0000-00000000000{number}'");
    let organization = account(7);
    let mut script = String::new();
    for number in [1, 2] {
        script += &format!(
            "INSERT INTO accounts (id, email, password_record, kdf_memory_kib, kdf_passes,
                kdf_lanes, password_wrapped_key, recovery_verifier, recovery_wrapped_key,
                key_version, sealing_public_key, wrapped_sealing_key, signing_public_key,
                wrapped_signing_key)
             VALUES ({}, 'person{number}@example.com', 'record', 65536, 3, 1, 'wrapped', {hash},
                'wrapped', 1, {hash}, 'wrapped', {hash}, 'wrapped');",
            account(number),
            hash = bytes(32),
        );
    }
    script += &format!(
        "INSERT INTO organizations (id, name, wrapped_signing_key)
            VALUES ({organization}, 'Example Ltd', {pin});
         INSERT INTO members (organization_id, account_id, role, pin) VALUES
            ({organization}, {owner}, 'owner', {pin}),
            ({organization}, {administrator}, 'administrator', {pin});
         INSERT INTO recoveries VALUES ({organization}, {recovery}, {key}, {signature});
         INSERT INTO recovery_enrolments
            VALUES ({organization}, {administrator}, {recovery}, 1, {sealed});
         INSERT INTO collections (id, owner_account_id, key_version, wrapped_key, name,
                name_revision)
            VALUES ({personal}, {owner}, 2, 'key', 'name', 1);
         INSERT INTO records (id, collection_id, key_version, revision, author_id, data)
            VALUES ({record}, {personal}, 1, 1, {owner}, 'data');",
        owner = account(1),
        administrator = account(2),
        personal = account(3),
        record = account(4),
        recovery = account(5),
        pin = bytes(73),
        key = bytes(32),
        signature = bytes(64),
        sealed = bytes(145),
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(script))
        .execute(&pool)
        .await
        .unwrap();
    MIGRATOR.run(&pool).await.unwrap();

    for (what, query) in [
        (
            "the sealed account key stays",
            "SELECT count(*) = 1 FROM recovery_enrolments",
        ),
        (
            "nothing is sealed for new trustees",
            "SELECT NOT EXISTS (SELECT 1 FROM corporate_recoveries)
                AND NOT EXISTS (SELECT 1 FROM collection_escrows)",
        ),
        (
            "records stay personal and usable",
            "SELECT owner_account_id IS NOT NULL AND workspace_of IS NULL
                AND personal_vault_allowed(owner_account_id) FROM collections",
        ),
        (
            "an exposed record stays exposed",
            "SELECT secrets_key_version = 1 FROM records",
        ),
        (
            "rules stay as they were",
            "SELECT NOT o.workspaces AND o.personal_vaults AND p.personal_vaults
                AND p.profile = 'personal' FROM organizations o, policies p",
        ),
        (
            "administrators keep what they could do",
            "SELECT bool_and(security_officer = (role = 'administrator')
                AND auditor = (role = 'administrator')) FROM members",
        ),
    ] {
        let kept: bool = sqlx::query_scalar(query).fetch_one(&pool).await.unwrap();
        assert!(kept, "{what}");
    }
}
