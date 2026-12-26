//! Reading and changing encrypted records.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use cyphrnex_protocol::{Bytes, Collection, Record, SaveRecord, Vault};
use serde::Deserialize;
use sqlx::Row;
use uuid::Uuid;

use crate::{AppState, access::WritableCollection, error::ApiError, session::CurrentAccount};

const MAX_DATA_LEN: usize = 300 * 1024;

pub(crate) fn unsigned<T: TryFrom<i64>>(value: i64) -> Result<T, ApiError> {
    T::try_from(value).map_err(|_| ApiError::Internal)
}

pub(crate) async fn read(
    State(state): State<AppState>,
    account: CurrentAccount,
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
        "SELECT r.id, r.collection_id, r.key_version, r.revision, r.author_id, r.data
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
            .map(|row| {
                Ok(Record {
                    id: row.try_get("id")?,
                    collection: row.try_get("collection_id")?,
                    key_version: unsigned(row.try_get("key_version")?)?,
                    revision: unsigned(row.try_get("revision")?)?,
                    author: row.try_get("author_id")?,
                    data: Bytes(row.try_get("data")?),
                })
            })
            .collect::<Result<_, ApiError>>()?,
    }))
}

pub(crate) async fn save(
    State(state): State<AppState>,
    account: CurrentAccount,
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
    let query = if revision == 1 {
        "INSERT INTO records (id, collection_id, key_version, revision, author_id, data)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (id) DO NOTHING"
    } else {
        // Someone else's change in the meantime makes the revision differ.
        "UPDATE records
         SET key_version = $3, revision = $4, author_id = $5, data = $6, updated_at = now()
         WHERE id = $1 AND collection_id = $2 AND revision = $4 - 1"
    };
    let result = sqlx::query(query)
        .bind(record)
        .bind(collection.id())
        .bind(collection.key_version())
        .bind(revision)
        .bind(account.id)
        .bind(body.data.0)
        .execute(&state.pool)
        .await?;
    if result.rows_affected() == 1 {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::Conflict)
    }
}

#[derive(Deserialize)]
pub(crate) struct DeleteQuery {
    revision: i64,
}

pub(crate) async fn delete(
    State(state): State<AppState>,
    account: CurrentAccount,
    Path((collection, record)): Path<(Uuid, Uuid)>,
    Query(query): Query<DeleteQuery>,
) -> Result<StatusCode, ApiError> {
    let collection = WritableCollection::authorize(&state.pool, &account, collection).await?;
    let result =
        sqlx::query("DELETE FROM records WHERE id = $1 AND collection_id = $2 AND revision = $3")
            .bind(record)
            .bind(collection.id())
            .bind(query.revision)
            .execute(&state.pool)
            .await?;
    if result.rows_affected() == 1 {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::Conflict)
    }
}
