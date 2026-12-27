//! Reading and changing encrypted records.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use cyphrnex_protocol::{
    AddRecords, Bytes, Handled, History, MAX_BATCH, MoveOne, MoveRecord, MoveRecords, Record,
    SaveRecord, TrashRecords, TrashedRecords, Vault,
};
use serde::Deserialize;
use sqlx::{
    PgConnection, Row,
    postgres::{PgQueryResult, PgRow},
};
use uuid::Uuid;

use crate::{
    AppState,
    access::{Collection as Access, Member},
    attachments,
    error::ApiError,
    events::{Event, Kind},
    rotation, teams,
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

fn collect<T>(
    rows: &[PgRow],
    read: impl Fn(&PgRow) -> Result<T, ApiError>,
) -> Result<Vec<T>, ApiError> {
    rows.iter().map(read).collect()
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
    let collections = rotation::personal(&mut transaction, account.id).await?;
    let shared = teams::shared_collections(&mut transaction, account.id).await?;
    let organizations = teams::organizations(&mut transaction, account.id).await?;
    let joining = sqlx::query_scalar(
        "SELECT o.name FROM valid_invitations i
         JOIN organizations o ON o.id = i.organization_id WHERE i.account_id = $1 ORDER BY o.name",
    )
    .bind(account.id)
    .fetch_all(&mut *transaction)
    .await?;
    // Exactly the records of the collections above, so there is one place that decides.
    let readable: Vec<Uuid> = collections
        .iter()
        .map(|collection| collection.id)
        .chain(shared.iter().map(|collection| collection.id))
        .collect();
    let records = sqlx::query(
        "SELECT id, collection_id, key_version, revision, author_id, data,
            extract(epoch FROM updated_at)::bigint AS updated_at,
            extract(epoch FROM deleted_at)::bigint AS deleted_at
         FROM records WHERE collection_id = ANY($1) ORDER BY records.id",
    )
    .bind(readable)
    .fetch_all(&mut *transaction)
    .await?;
    let personal_vault_allowed = sqlx::query_scalar("SELECT personal_vault_allowed($1)")
        .bind(account.id)
        .fetch_one(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(Json(Vault {
        personal_vault_allowed,
        collections,
        organizations,
        shared,
        records: collect(&records, record_from)?,
        joining,
    }))
}

/// Changes in personal vaults are private: administrators of the server see the log.
async fn log(
    connection: &mut PgConnection,
    account: &Member,
    kind: Kind,
    collection: &Access,
    record: Uuid,
) -> Result<(), ApiError> {
    if let Some(organization) = collection.organization() {
        Event::by(account.id, kind)
            .organization(organization)
            .collection(collection.id())
            .subject(record)
            .record(connection)
            .await?;
    }
    Ok(())
}

pub(crate) async fn save(
    State(state): State<AppState>,
    account: Member,
    Path((collection, record)): Path<(Uuid, Uuid)>,
    Json(body): Json<SaveRecord>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    let collection = Access::to_write(&mut transaction, &account, collection).await?;
    store(&mut transaction, &account, &collection, record, body).await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

const fn check_batch(length: usize) -> Result<(), ApiError> {
    if length == 0 || length > MAX_BATCH {
        return Err(ApiError::BadRequest);
    }
    Ok(())
}

/// Adds several new records, for example of an import.
pub(crate) async fn add(
    State(state): State<AppState>,
    account: Member,
    Path(collection): Path<Uuid>,
    Json(body): Json<AddRecords>,
) -> Result<StatusCode, ApiError> {
    if body.records.iter().any(|new| new.body.revision != 1) {
        return Err(ApiError::BadRequest);
    }
    store_several(&state, &account, collection, body).await
}

/// Changes several records, each based on its present revision.
pub(crate) async fn change_several(
    State(state): State<AppState>,
    account: Member,
    Path(collection): Path<Uuid>,
    Json(body): Json<AddRecords>,
) -> Result<StatusCode, ApiError> {
    if body.records.iter().any(|old| old.body.revision < 2) {
        return Err(ApiError::BadRequest);
    }
    store_several(&state, &account, collection, body).await
}

async fn store_several(
    state: &AppState,
    account: &Member,
    collection: Uuid,
    mut body: AddRecords,
) -> Result<StatusCode, ApiError> {
    check_batch(body.records.len())?;
    // Always the same order, so that two requests never wait for each other.
    body.records.sort_unstable_by_key(|one| one.record);
    let mut transaction = state.pool.begin().await?;
    let collection = Access::to_write(&mut transaction, account, collection).await?;
    for one in body.records {
        store(&mut transaction, account, &collection, one.record, one.body).await?;
    }
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Moves several records to the trash.
pub(crate) async fn delete_several(
    State(state): State<AppState>,
    account: Member,
    Path(collection): Path<Uuid>,
    Json(mut body): Json<TrashRecords>,
) -> Result<StatusCode, ApiError> {
    check_batch(body.records.len())?;
    // Always the same order, so that two requests never wait for each other.
    body.records.sort_unstable_by_key(|old| old.record);
    let mut transaction = state.pool.begin().await?;
    let collection = Access::to_write(&mut transaction, &account, collection).await?;
    for old in body.records {
        let revision = i64::try_from(old.revision).map_err(|_| ApiError::BadRequest)?;
        trash(&mut transaction, &collection, old.record, revision).await?;
        let kind = Kind::RecordDeleted;
        log(&mut transaction, &account, kind, &collection, old.record).await?;
    }
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn store(
    transaction: &mut PgConnection,
    account: &Member,
    collection: &Access,
    record: Uuid,
    body: SaveRecord,
) -> Result<(), ApiError> {
    let revision = i64::try_from(body.revision).map_err(|_| ApiError::BadRequest)?;
    if revision < 1 || body.data.0.is_empty() || body.data.0.len() > MAX_DATA_LEN {
        return Err(ApiError::BadRequest);
    }
    if i64::from(body.key_version) != collection.key_version() {
        return Err(ApiError::Conflict);
    }
    if body.secrets_key_version > Some(body.key_version) {
        return Err(ApiError::BadRequest);
    }
    collection
        .accepts_records(&mut *transaction, account)
        .await?;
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
        "INSERT INTO records
            (id, collection_id, key_version, revision, author_id, data, secrets_key_version)
         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (id) DO NOTHING"
    } else {
        // Someone else's change in the meantime makes the revision differ.
        "UPDATE records
         SET key_version = $3, revision = $4, author_id = $5, data = $6,
            secrets_key_version = $7, updated_at = now()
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
        .bind(body.secrets_key_version.map(i64::from))
        .execute(&mut *transaction)
        .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    let files = body.attachments;
    attachments::attach(&mut *transaction, collection, record, revision, files).await?;
    for query in [
        "DELETE FROM record_revisions
         WHERE record_id = $1 AND revision < $2 - (SELECT history_limit FROM policies)",
        "DELETE FROM record_attachments
         WHERE record_id = $1 AND revision < $2 - (SELECT history_limit FROM policies)",
    ] {
        sqlx::query(query)
            .bind(record)
            .bind(revision)
            .execute(&mut *transaction)
            .await?;
    }
    let kind = if revision == 1 {
        Kind::RecordCreated
    } else {
        Kind::RecordChanged
    };
    log(transaction, account, kind, collection, record).await?;
    match body.handled {
        Some(Handled::Rotated) => {
            log(
                transaction,
                account,
                Kind::SecretsRotated,
                collection,
                record,
            )
            .await
        }
        Some(Handled::Accepted) => {
            let kind = Kind::ExposureAccepted;
            log(transaction, account, kind, collection, record).await
        }
        None => Ok(()),
    }
}

/// Copies a record into another collection and moves the original to the trash. Its
/// history stays behind: it may contain what the new readers must not see.
pub(crate) async fn relocate(
    State(state): State<AppState>,
    account: Member,
    Path((collection, record)): Path<(Uuid, Uuid)>,
    Json(to): Json<MoveRecord>,
) -> Result<StatusCode, ApiError> {
    let one = MoveOne {
        original: record,
        to,
    };
    relocate_all(&state, &account, collection, vec![one]).await
}

pub(crate) async fn relocate_several(
    State(state): State<AppState>,
    account: Member,
    Path(collection): Path<Uuid>,
    Json(body): Json<MoveRecords>,
) -> Result<StatusCode, ApiError> {
    relocate_all(&state, &account, collection, body.moves).await
}

async fn relocate_all(
    state: &AppState,
    account: &Member,
    collection: Uuid,
    mut moves: Vec<MoveOne>,
) -> Result<StatusCode, ApiError> {
    check_batch(moves.len())?;
    let target = moves[0].to.collection;
    let valid = target != collection
        && moves
            .iter()
            .all(|one| one.to.copy.revision == 1 && one.to.collection == target);
    if !valid {
        return Err(ApiError::BadRequest);
    }
    // Always the same order, so that two requests never wait for each other.
    moves.sort_unstable_by_key(|one| one.original);
    let mut transaction = state.pool.begin().await?;
    let source = Access::to_write(&mut transaction, account, collection).await?;
    let target = Access::to_write(&mut transaction, account, target).await?;
    // The records get another owner. Only who manages the collection decides that, which
    // nobody does for a workspace.
    let leaves = source.organization().is_some() && source.organization() != target.organization();
    // Trustees do not make their own access permanent.
    let keeps = source.recovered() && target.is_workspace();
    if keeps || (leaves && !source.manages()) {
        return Err(ApiError::Forbidden);
    }
    for MoveOne { original, to } in moves {
        let revision = i64::try_from(to.revision).map_err(|_| ApiError::BadRequest)?;
        trash(&mut transaction, &source, original, revision).await?;
        let kind = Kind::RecordMoved;
        log(&mut transaction, account, kind, &source, original).await?;
        store(&mut transaction, account, &target, to.record, to.copy).await?;
    }
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn trash(
    connection: &mut PgConnection,
    collection: &Access,
    record: Uuid,
    revision: i64,
) -> Result<(), ApiError> {
    let result = sqlx::query(
        "UPDATE records SET deleted_at = now()
         WHERE id = $1 AND collection_id = $2 AND revision = $3 AND deleted_at IS NULL",
    )
    .bind(record)
    .bind(collection.id())
    .bind(revision)
    .execute(connection)
    .await?;
    changed(&result)
}

pub(crate) async fn history(
    State(state): State<AppState>,
    account: Member,
    Path((collection, record)): Path<(Uuid, Uuid)>,
) -> Result<Json<History>, ApiError> {
    let mut connection = state.pool.acquire().await?;
    let collection = Access::to_read(&mut connection, &account, collection).await?;
    let revisions = sqlx::query(
        "SELECT r.id, r.collection_id, old.key_version, old.revision, old.author_id, old.data,
            extract(epoch FROM old.saved_at)::bigint AS updated_at,
            NULL::bigint AS deleted_at
         FROM record_revisions old JOIN records r ON r.id = old.record_id
         WHERE r.id = $1 AND r.collection_id = $2 ORDER BY old.revision DESC",
    )
    .bind(record)
    .bind(collection.id())
    .fetch_all(&mut *connection)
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

fn changed(result: &PgQueryResult) -> Result<(), ApiError> {
    if result.rows_affected() == 1 {
        Ok(())
    } else {
        Err(ApiError::Conflict)
    }
}

/// What can happen to a record in the trash.
#[derive(Clone, Copy)]
enum Trashed {
    Restore,
    /// With its history.
    Erase,
}

async fn empty_trash(
    state: &AppState,
    account: &Member,
    collection: Uuid,
    mut records: Vec<Uuid>,
    action: Trashed,
) -> Result<StatusCode, ApiError> {
    check_batch(records.len())?;
    // Always the same order, so that two requests never wait for each other.
    records.sort_unstable();
    let mut transaction = state.pool.begin().await?;
    let collection = Access::to_write(&mut transaction, account, collection).await?;
    // The successor decides what is erased, not the trustee.
    if collection.recovered() && matches!(action, Trashed::Erase) {
        return Err(ApiError::Forbidden);
    }
    let (query, kind) = match action {
        Trashed::Restore => (
            "UPDATE records SET deleted_at = NULL
             WHERE id = $1 AND collection_id = $2 AND deleted_at IS NOT NULL",
            Kind::RecordRestored,
        ),
        Trashed::Erase => (
            "DELETE FROM records
             WHERE id = $1 AND collection_id = $2 AND deleted_at IS NOT NULL",
            Kind::RecordErased,
        ),
    };
    for record in records {
        let result = sqlx::query(query)
            .bind(record)
            .bind(collection.id())
            .execute(&mut *transaction)
            .await?;
        changed(&result)?;
        log(&mut transaction, account, kind, &collection, record).await?;
    }
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Takes a record out of the trash.
pub(crate) async fn restore(
    State(state): State<AppState>,
    account: Member,
    Path((collection, record)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    empty_trash(&state, &account, collection, vec![record], Trashed::Restore).await
}

pub(crate) async fn restore_several(
    State(state): State<AppState>,
    account: Member,
    Path(collection): Path<Uuid>,
    Json(body): Json<TrashedRecords>,
) -> Result<StatusCode, ApiError> {
    empty_trash(&state, &account, collection, body.records, Trashed::Restore).await
}

/// Erases a record that is in the trash, with its history.
pub(crate) async fn erase(
    State(state): State<AppState>,
    account: Member,
    Path((collection, record)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    empty_trash(&state, &account, collection, vec![record], Trashed::Erase).await
}

pub(crate) async fn erase_several(
    State(state): State<AppState>,
    account: Member,
    Path(collection): Path<Uuid>,
    Json(body): Json<TrashedRecords>,
) -> Result<StatusCode, ApiError> {
    empty_trash(&state, &account, collection, body.records, Trashed::Erase).await
}

/// Moves a record to the trash.
pub(crate) async fn delete(
    State(state): State<AppState>,
    account: Member,
    Path((collection, record)): Path<(Uuid, Uuid)>,
    Query(query): Query<DeleteQuery>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    let collection = Access::to_write(&mut transaction, &account, collection).await?;
    trash(&mut transaction, &collection, record, query.revision).await?;
    log(
        &mut transaction,
        &account,
        Kind::RecordDeleted,
        &collection,
        record,
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
