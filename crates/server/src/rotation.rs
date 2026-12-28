//! New account keys. Everything the old one protected is replaced at once, or nothing: a
//! forgotten part could never be opened again.

use std::collections::BTreeSet;

use axum::{Json, extract::State};
use cyphrnex_protocol::{
    AccountKeys, Bytes, Collection, KeyMaterial, KeyRotation, OrganizationPin,
};
use sqlx::{PgConnection, Row, postgres::PgRow};
use uuid::Uuid;

use crate::{
    AppState, auth, collections::check_encrypted_name, error::ApiError,
    organizations::check_lengths, session::ConfirmedAccount, teams::previous_keys, vault::unsigned,
};

pub(crate) fn account_keys(row: &PgRow) -> Result<AccountKeys, ApiError> {
    Ok(AccountKeys {
        key_version: unsigned(row.try_get("key_version")?)?,
        sealing_public_key: Bytes(row.try_get("sealing_public_key")?),
        wrapped_sealing_key: Bytes(row.try_get("wrapped_sealing_key")?),
        signing_public_key: Bytes(row.try_get("signing_public_key")?),
        wrapped_signing_key: Bytes(row.try_get("wrapped_signing_key")?),
    })
}

/// The personal vault without its records.
pub(crate) async fn personal(
    connection: &mut PgConnection,
    account: Uuid,
) -> Result<Vec<Collection>, ApiError> {
    let rows = sqlx::query(
        "SELECT id, key_version, wrapped_key, name, name_revision
         FROM collections WHERE owner_account_id = $1 ORDER BY id",
    )
    .bind(account)
    .fetch_all(&mut *connection)
    .await?;
    let ids = rows.iter().map(|row| row.try_get("id"));
    let ids: Vec<Uuid> = ids.collect::<Result<_, _>>()?;
    let mut previous = previous_keys(connection, &ids).await?;
    let mut collections = Vec::with_capacity(rows.len());
    for (id, row) in ids.into_iter().zip(&rows) {
        collections.push(Collection {
            id,
            key_version: unsigned(row.try_get("key_version")?)?,
            wrapped_key: Bytes(row.try_get("wrapped_key")?),
            previous: previous.remove(&id).unwrap_or_default(),
            name: Bytes(row.try_get("name")?),
            name_revision: unsigned(row.try_get("name_revision")?)?,
        });
    }
    Ok(collections)
}

/// Every organization that the account remembers, also where it is suspended.
async fn pins(
    connection: &mut PgConnection,
    account: Uuid,
) -> Result<Vec<OrganizationPin>, ApiError> {
    sqlx::query(
        "SELECT organization_id, pin FROM members WHERE account_id = $1
         UNION ALL
         SELECT organization_id, pin FROM organization_invitations i WHERE account_id = $1
            AND NOT EXISTS (SELECT 1 FROM members m
                WHERE m.organization_id = i.organization_id AND m.account_id = $1)
         ORDER BY organization_id",
    )
    .bind(account)
    .fetch_all(connection)
    .await?
    .iter()
    .map(|row| {
        Ok(OrganizationPin {
            organization: row.try_get("organization_id")?,
            pin: Bytes(row.try_get("pin")?),
        })
    })
    .collect()
}

pub(crate) async fn material(
    connection: &mut PgConnection,
    account: Uuid,
) -> Result<KeyMaterial, ApiError> {
    let row = sqlx::query(
        "SELECT key_version, sealing_public_key, wrapped_sealing_key, signing_public_key,
            wrapped_signing_key FROM accounts WHERE id = $1",
    )
    .bind(account)
    .fetch_one(&mut *connection)
    .await?;
    Ok(KeyMaterial {
        keys: account_keys(&row)?,
        personal: personal(connection, account).await?,
        pins: pins(connection, account).await?,
    })
}

pub(crate) async fn read(
    State(state): State<AppState>,
    account: ConfirmedAccount,
) -> Result<Json<KeyMaterial>, ApiError> {
    let mut transaction = state.pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *transaction)
        .await?;
    let material = material(&mut transaction, account.id).await?;
    transaction.commit().await?;
    Ok(Json(material))
}

/// Makes changes to the organizations of the account wait. Everything locks organizations
/// before accounts, so that nobody waits for each other. Belongs before [`replace`].
pub(crate) async fn lock_memberships(
    connection: &mut PgConnection,
    account: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT 1 FROM organizations
         WHERE id IN (SELECT organization_id FROM members WHERE account_id = $1)
         ORDER BY id FOR SHARE",
    )
    .bind(account)
    .execute(connection)
    .await?;
    Ok(())
}

/// Replaces the account key. The caller replaces both credentials in the same transaction,
/// because they still contain the old key. Ends all sessions.
pub(crate) async fn replace(
    connection: &mut PgConnection,
    account: Uuid,
    rotation: KeyRotation,
) -> Result<(), ApiError> {
    let keys = rotation.keys;
    auth::check_wrapped(&[&keys.wrapped_sealing_key, &keys.wrapped_signing_key])?;
    for new in &rotation.personal {
        auth::check_wrapped(&[&new.wrapped_key, &new.previous])?;
        check_encrypted_name(&new.name.0)?;
    }
    for pin in &rotation.pins {
        check_lengths(&[(&pin.pin.0, 73)])?;
    }

    // The pairs themselves must stay: certificates and signatures depend on them.
    let changed = sqlx::query(
        "UPDATE accounts SET key_version = $2, wrapped_sealing_key = $3, wrapped_signing_key = $4
         WHERE id = $1 AND key_version = $2 - 1
            AND sealing_public_key = $5 AND signing_public_key = $6",
    )
    .bind(account)
    .bind(i64::from(keys.key_version))
    .bind(keys.wrapped_sealing_key.0)
    .bind(keys.wrapped_signing_key.0)
    .bind(keys.sealing_public_key.0)
    .bind(keys.signing_public_key.0)
    .execute(&mut *connection)
    .await?;
    if changed.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    // They would open the old key. The passkeys stay as second factors.
    sqlx::query("UPDATE passkeys SET wrapped_account_key = NULL WHERE account_id = $1")
        .bind(account)
        .execute(&mut *connection)
        .await?;

    let present = material(connection, account).await?;
    let same = |present: Vec<Uuid>, new: Vec<Uuid>| {
        let unique: BTreeSet<_> = new.iter().copied().collect();
        unique.len() == new.len() && unique == present.into_iter().collect()
    };
    let complete = same(
        present.personal.iter().map(|old| old.id).collect(),
        rotation.personal.iter().map(|new| new.id).collect(),
    ) && same(
        present.pins.iter().map(|old| old.organization).collect(),
        rotation.pins.iter().map(|new| new.organization).collect(),
    );
    if !complete {
        return Err(ApiError::Conflict);
    }

    for new in rotation.personal {
        let version = i64::from(new.key_version);
        let revision = i64::try_from(new.name_revision).map_err(|_| ApiError::BadRequest)?;
        let changed = sqlx::query(
            "UPDATE collections SET key_version = $3, wrapped_key = $4, name = $5,
                name_revision = $6
             WHERE id = $1 AND owner_account_id = $2 AND key_version = $3 - 1
                AND name_revision = $6 - 1",
        )
        .bind(new.id)
        .bind(account)
        .bind(version)
        .bind(new.wrapped_key.0)
        .bind(new.name.0)
        .bind(revision)
        .execute(&mut *connection)
        .await?;
        if changed.rows_affected() == 0 {
            return Err(ApiError::Conflict);
        }
        sqlx::query(
            "INSERT INTO previous_keys (collection_id, key_version, wrapped_key)
             VALUES ($1, $2, $3)",
        )
        .bind(new.id)
        .bind(version - 1)
        .bind(new.previous.0)
        .execute(&mut *connection)
        .await?;
    }
    for new in rotation.pins {
        let mut changed = 0;
        for query in [
            "UPDATE organization_invitations SET pin = $3
             WHERE organization_id = $1 AND account_id = $2",
            "UPDATE members SET pin = $3 WHERE organization_id = $1 AND account_id = $2",
        ] {
            changed += sqlx::query(query)
                .bind(new.organization)
                .bind(account)
                .bind(&new.pin.0)
                .execute(&mut *connection)
                .await?
                .rows_affected();
        }
        // Somebody confirmed or removed the account in the meantime.
        if changed == 0 {
            return Err(ApiError::Conflict);
        }
    }
    for query in [
        // From the recovery of ADR 0019. They contain the old key, which nobody needs now.
        "DELETE FROM recovery_enrolments WHERE account_id = $1",
        "DELETE FROM sessions WHERE account_id = $1",
    ] {
        sqlx::query(query)
            .bind(account)
            .execute(&mut *connection)
            .await?;
    }
    Ok(())
}
