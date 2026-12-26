//! Reading and changing encrypted records.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use cyphrnex_protocol::{Bytes, Collection, History, Record, SaveRecord, Vault};
use serde::Deserialize;
use sqlx::{
    Row,
    postgres::{PgQueryResult, PgRow},
};
use uuid::Uuid;

use crate::{
    AppState,
    access::{Member, WritableCollection},
    error::ApiError,
};

const MAX_DATA_LEN: usize = 300 * 1024;

pub(crate) fn unsigned<T: TryFrom<i64>>(value: i64) -> Result<T, ApiError> {
    T::try_from(value).map_err(|_| ApiError::Internal)
}

fn record_from(row: &PgRow) -> Result<Record, ApiError> {
    Ok(Record {
        id: row.try_get("id")?,
        collection: row.try_get("collection_id")?,
        key_version: unsigned(row.try_get("key_version")?)?,
        revision: unsigned(row.try_get("revision")?)?,
        author: row.try_get("author_id")?,
        data: Bytes(row.try_get("data")?),
        updated_at: row.try_get("updated_at")?,
        deleted_at: row.try_get("deleted_at")?,
    })
}

pub(crate) async fn read(
    State(state): State<AppState>,
    account: Member,
) -> Result<Json<Vault>, ApiError> {
    // One snapshot, so that records never refer to a missing collection.
    let mut transaction = state.pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *transaction)
        .await?;
    let collections = sqlx::query(
        "SELECT id, key_version, wrapped_key, name, name_revision
         FROM collections WHERE owner_account_id = $1 ORDER BY id",
    )
    .bind(account.id)
    .fetch_all(&mut *transaction)
    .await?;
    let records = sqlx::query(
        "SELECT r.id, r.collection_id, r.key_version, r.revision, r.author_id, r.data,
            extract(epoch FROM r.updated_at)::bigint AS updated_at,
            extract(epoch FROM r.deleted_at)::bigint AS deleted_at
         FROM records r JOIN collections c ON c.id = r.collection_id
         WHERE c.owner_account_id = $1 ORDER BY r.id",
    )
    .bind(account.id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(Json(Vault {
        collections: collections
            .iter()
            .map(|row| {
                Ok(Collection {
                    id: row.try_get("id")?,
                    key_version: unsigned(row.try_get("key_version")?)?,
                    wrapped_key: Bytes(row.try_get("wrapped_key")?),
                    name: Bytes(row.try_get("name")?),
                    name_revision: unsigned(row.try_get("name_revision")?)?,
                })
            })
            .collect::<Result<_, ApiError>>()?,
        records: records
            .iter()
            .map(record_from)
            .collect::<Result<_, ApiError>>()?,
    }))
}

pub(crate) async fn save(
    State(state): State<AppState>,
    account: Member,
    Path((collection, record)): Path<(Uuid, Uuid)>,
    Json(body): Json<SaveRecord>,
) -> Result<StatusCode, ApiError> {
    let collection = WritableCollection::authorize(&state.pool, &account, collection).await?;
    let revision = i64::try_from(body.revision).map_err(|_| ApiError::BadRequest)?;
    if revision < 1 || body.data.0.is_empty() || body.data.0.len() > MAX_DATA_LEN {
        return Err(ApiError::BadRequest);
    }
    if i64::from(body.key_version) != collection.key_version() {
        return Err(ApiError::Conflict);
    }
    let mut transaction = state.pool.begin().await?;
    if revision > 1 {
        // Kept exactly as it is: the signature covers all of it.
        sqlx::query(
            "INSERT INTO record_revisions
                (record_id, revision, key_version, author_id, data, saved_at)
             SELECT id, revision, key_version, author_id, data, updated_at FROM records
             WHERE id = $1 AND collection_id = $2 AND revision = $3 - 1 AND deleted_at IS NULL
             FOR UPDATE
             ON CONFLICT DO NOTHING",
        )
        .bind(record)
        .bind(collection.id())
        .bind(revision)
        .execute(&mut *transaction)
        .await?;
    }
    let query = if revision == 1 {
        "INSERT INTO records (id, collection_id, key_version, revision, author_id, data)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (id) DO NOTHING"
    } else {
        // Someone else's change in the meantime makes the revision differ.
        "UPDATE records
         SET key_version = $3, revision = $4, author_id = $5, data = $6, updated_at = now()
         WHERE id = $1 AND collection_id = $2 AND revision = $4 - 1
            AND deleted_at IS NULL"
    };
    let result = sqlx::query(query)
        .bind(record)
        .bind(collection.id())
        .bind(collection.key_version())
        .bind(revision)
        .bind(account.id)
        .bind(body.data.0)
        .execute(&mut *transaction)
        .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    sqlx::query(
        "DELETE FROM record_revisions
         WHERE record_id = $1 AND revision < $2 - (SELECT history_limit FROM policies)",
    )
    .bind(record)
    .bind(revision)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn history(
    State(state): State<AppState>,
    account: Member,
    Path((collection, record)): Path<(Uuid, Uuid)>,
) -> Result<Json<History>, ApiError> {
    let collection = WritableCollection::authorize(&state.pool, &account, collection).await?;
    let revisions = sqlx::query(
        "SELECT r.id, r.collection_id, old.key_version, old.revision, old.author_id, old.data,
            extract(epoch FROM old.saved_at)::bigint AS updated_at,
            NULL::bigint AS deleted_at
         FROM record_revisions old JOIN records r ON r.id = old.record_id
         WHERE r.id = $1 AND r.collection_id = $2 ORDER BY old.revision DESC",
    )
    .bind(record)
    .bind(collection.id())
    .fetch_all(&state.pool)
    .await?
    .iter()
    .map(record_from)
    .collect::<Result<_, _>>()?;
    Ok(Json(History { revisions }))
}

#[derive(Deserialize)]
pub(crate) struct DeleteQuery {
    revision: i64,
}

fn changed(result: &PgQueryResult) -> Result<StatusCode, ApiError> {
    if result.rows_affected() == 1 {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::Conflict)
    }
}

/// Takes a record out of the trash.
pub(crate) async fn restore(
    State(state): State<AppState>,
    account: Member,
    Path((collection, record)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let collection = WritableCollection::authorize(&state.pool, &account, collection).await?;
    let result = sqlx::query(
        "UPDATE records SET deleted_at = NULL
         WHERE id = $1 AND collection_id = $2 AND deleted_at IS NOT NULL",
    )
    .bind(record)
    .bind(collection.id())
    .execute(&state.pool)
    .await?;
    changed(&result)
}

/// Erases a record that is in the trash, with its history.
pub(crate) async fn erase(
    State(state): State<AppState>,
    account: Member,
    Path((collection, record)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let collection = WritableCollection::authorize(&state.pool, &account, collection).await?;
    let result = sqlx::query(
        "DELETE FROM records WHERE id = $1 AND collection_id = $2 AND deleted_at IS NOT NULL",
    )
    .bind(record)
    .bind(collection.id())
    .execute(&state.pool)
    .await?;
    changed(&result)
}

/// Moves a record to the trash.
pub(crate) async fn delete(
    State(state): State<AppState>,
    account: Member,
    Path((collection, record)): Path<(Uuid, Uuid)>,
    Query(query): Query<DeleteQuery>,
) -> Result<StatusCode, ApiError> {
    let collection = WritableCollection::authorize(&state.pool, &account, collection).await?;
    let result = sqlx::query(
        "UPDATE records SET deleted_at = now()
         WHERE id = $1 AND collection_id = $2 AND revision = $3 AND deleted_at IS NULL",
    )
    .bind(record)
    .bind(collection.id())
    .bind(query.revision)
    .execute(&state.pool)
    .await?;
    changed(&result)
}
