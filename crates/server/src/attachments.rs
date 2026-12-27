//! Encrypted files that belong to records, see ADR 0018.
//!
//! A file is uploaded first and used by a record afterwards. What no revision uses is
//! erased by the regular cleaning, so an interruption at any point leaves nothing behind.

use std::{
    convert::Infallible,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use axum::{
    Json,
    body::{Body, Bytes},
    extract::{FromRequest, Path, Request, State},
    http::{StatusCode, header},
    response::Response,
};
use cyphrnex_protocol::{AttachmentData, MAX_ATTACHMENTS, encrypted_length};
use futures_util::stream::unfold;
use sqlx::{PgConnection, PgPool};
use tokio::{sync::mpsc, time::timeout};
use uuid::Uuid;

use crate::{
    AppState,
    access::{Collection as Access, Member},
    error::ApiError,
    policies,
    vault::unsigned,
};

/// Files in memory at the same time. Each needs several times its length.
const PARALLEL: usize = 16;
/// Of them for one person, so that nobody can keep everybody else waiting.
const PARALLEL_EACH: usize = 3;
/// How long a transfer may take, also if the client reads or writes very slowly.
pub(crate) const PATIENCE: Duration = Duration::from_secs(10 * 60);
const MIB: u64 = 1024 * 1024;
/// Parts of an answer that wait for the client.
const PART: usize = 64 * 1024;

/// Who transfers files at the moment, with one entry for each transfer.
#[derive(Default)]
pub(crate) struct Slots(Mutex<Vec<Uuid>>);

/// Permission to hold a file in memory, until it is dropped.
struct Slot {
    slots: Arc<Slots>,
    account: Uuid,
}

impl Slots {
    /// Nobody waits here: clients try again after a moment.
    fn take(self: &Arc<Self>, account: Uuid) -> Result<Slot, ApiError> {
        let mut busy = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let own = busy.iter().filter(|other| **other == account).count();
        if busy.len() >= PARALLEL || own >= PARALLEL_EACH {
            return Err(ApiError::TooManyAttempts);
        }
        busy.push(account);
        Ok(Slot {
            slots: Arc::clone(self),
            account,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut busy = self.slots.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(own) = busy.iter().position(|other| *other == self.account) {
            busy.swap_remove(own);
        }
    }
}

/// Answers with a file and keeps its slot until the client has read it. If that takes too
/// long, the rest is dropped, and the client notices that the answer is incomplete.
fn stream(file: &AttachmentData, slot: Slot, patience: Duration) -> Result<Response, ApiError> {
    let text = Bytes::from(serde_json::to_vec(file).map_err(|_| ApiError::Internal)?);
    let length = text.len();
    let (sender, receiver) = mpsc::channel::<Result<Bytes, Infallible>>(1);
    tokio::spawn(async move {
        let _slot = slot;
        let mut rest = text;
        let sending = async {
            while !rest.is_empty() {
                let part = Bytes::copy_from_slice(&rest.split_to(rest.len().min(PART)));
                if sender.send(Ok(part)).await.is_err() {
                    break;
                }
            }
        };
        if timeout(patience, sending).await.is_err() {
            tracing::info!("gave up on a client that reads a file too slowly");
        }
    });
    let parts = unfold(receiver, |mut receiver| async {
        receiver.recv().await.map(|part| (part, receiver))
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, length)
        .body(Body::from_stream(parts))
        .map_err(|_| ApiError::Internal)
}

pub(crate) async fn upload(
    State(state): State<AppState>,
    account: Member,
    Path((collection, file)): Path<(Uuid, Uuid)>,
    request: Request,
) -> Result<StatusCode, ApiError> {
    let _slot = state.slots.take(account.id)?;
    // Strangers are refused before anything is read. The rights count again afterwards.
    let mut connection = state.pool.acquire().await?;
    Access::to_write(&mut connection, &account, collection).await?;
    drop(connection);
    let Json(body) = Json::<AttachmentData>::from_request(request, &state)
        .await
        .map_err(|error| match error.status() {
            StatusCode::PAYLOAD_TOO_LARGE => ApiError::FileTooLarge,
            _ => ApiError::BadRequest,
        })?;
    let data = body.data.0;
    let size = i32::try_from(data.len()).map_err(|_| ApiError::FileTooLarge)?;
    let mut transaction = state.pool.begin().await?;
    // One upload for each collection at a time, so that together they stay below the limit.
    // First of all locks, so that nobody waits for each other.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))")
        .bind(collection)
        .execute(&mut *transaction)
        .await?;
    let collection = Access::to_write(&mut transaction, &account, collection).await?;
    collection
        .accepts_records(&mut transaction, &account)
        .await?;
    let policies = policies::load(&mut transaction).await?;
    let largest = u64::from(policies.attachment_mib) * MIB;
    if data.is_empty() {
        return Err(ApiError::BadRequest);
    }
    if largest == 0 || data.len() as u64 > encrypted_length(largest) {
        return Err(ApiError::FileTooLarge);
    }
    let used: i64 = sqlx::query_scalar(
        "SELECT coalesce(sum(size), 0)::bigint FROM attachments WHERE collection_id = $1",
    )
    .bind(collection.id())
    .fetch_one(&mut *transaction)
    .await?;
    let used: u64 = unsigned(used)?;
    if used + data.len() as u64 > u64::from(policies.attachment_space_mib) * MIB {
        return Err(ApiError::StorageFull);
    }
    let result = sqlx::query(
        "INSERT INTO attachments (id, collection_id, uploader_id, size, data)
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
    )
    .bind(file)
    .bind(collection.id())
    .bind(account.id)
    .bind(size)
    .bind(data)
    .execute(&mut *transaction)
    .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Only files that a record of the collection uses, also an earlier revision.
pub(crate) async fn download(
    State(state): State<AppState>,
    account: Member,
    Path((collection, file)): Path<(Uuid, Uuid)>,
) -> Result<Response, ApiError> {
    let slot = state.slots.take(account.id)?;
    let mut connection = state.pool.acquire().await?;
    let collection = Access::to_read(&mut connection, &account, collection).await?;
    let data: Vec<u8> = sqlx::query_scalar(
        "SELECT data FROM attachments f WHERE id = $1 AND collection_id = $2 AND EXISTS (
            SELECT 1 FROM record_attachments u JOIN records r ON r.id = u.record_id
            WHERE u.attachment_id = f.id AND r.collection_id = f.collection_id)",
    )
    .bind(file)
    .bind(collection.id())
    .fetch_optional(&mut *connection)
    .await?
    .ok_or(ApiError::NotFound)?;
    drop(connection);
    stream(&AttachmentData { data: data.into() }, slot, PATIENCE)
}

/// Takes back an upload whose record was not stored. Never a file that is in use.
pub(crate) async fn withdraw(
    State(state): State<AppState>,
    account: Member,
    Path((collection, file)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    let collection = Access::to_write(&mut transaction, &account, collection).await?;
    let own: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM attachments
         WHERE id = $1 AND collection_id = $2 AND uploader_id = $3 FOR UPDATE",
    )
    .bind(file)
    .bind(collection.id())
    .bind(account.id)
    .fetch_all(&mut *transaction)
    .await?;
    if erase_unused(&mut transaction, &own).await? == 0 {
        return Err(ApiError::NotFound);
    }
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Notes which files a new revision uses.
pub(crate) async fn attach(
    connection: &mut PgConnection,
    collection: &Access,
    record: Uuid,
    revision: i64,
    mut files: Vec<Uuid>,
) -> Result<(), ApiError> {
    if files.is_empty() {
        return Ok(());
    }
    if files.len() > MAX_ATTACHMENTS {
        return Err(ApiError::BadRequest);
    }
    files.sort_unstable();
    files.dedup();
    // Locked, so that the cleaning cannot erase them at the same moment.
    let known = sqlx::query(
        "SELECT 1 FROM attachments WHERE id = ANY($1) AND collection_id = $2
         ORDER BY id FOR KEY SHARE",
    )
    .bind(&files)
    .bind(collection.id())
    .fetch_all(&mut *connection)
    .await?;
    if known.len() != files.len() {
        return Err(ApiError::Conflict);
    }
    sqlx::query(
        "INSERT INTO record_attachments (record_id, revision, attachment_id)
         SELECT $1, $2, unnest($3::uuid[])",
    )
    .bind(record)
    .bind(revision)
    .bind(&files)
    .execute(connection)
    .await?;
    Ok(())
}

/// The rows must be locked. A statement of its own sees uses that were added before.
async fn erase_unused(connection: &mut PgConnection, files: &[Uuid]) -> Result<u64, sqlx::Error> {
    let result = sqlx::query(
        "DELETE FROM attachments f WHERE id = ANY($1)
            AND NOT EXISTS (SELECT 1 FROM record_attachments u WHERE u.attachment_id = f.id)",
    )
    .bind(files)
    .execute(connection)
    .await?;
    Ok(result.rows_affected())
}

/// Erases files that nothing uses any more. Fresh ones may still wait for their record.
pub(crate) async fn clean_up(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let mut transaction = pool.begin().await?;
    let unused: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM attachments f WHERE created_at < now() - interval '3 hours'
            AND NOT EXISTS (SELECT 1 FROM record_attachments u WHERE u.attachment_id = f.id)
         ORDER BY id FOR UPDATE SKIP LOCKED",
    )
    .fetch_all(&mut *transaction)
    .await?;
    let erased = erase_unused(&mut transaction, &unused).await?;
    transaction.commit().await?;
    Ok(erased)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn nobody_can_take_every_slot() {
        let slots = Arc::new(Slots::default());
        let greedy = Uuid::from_u128(1);
        let mut taken: Vec<_> = (0..PARALLEL_EACH)
            .map(|_| slots.take(greedy).unwrap())
            .collect();
        assert!(slots.take(greedy).is_err());
        for other in 2.. {
            match slots.take(Uuid::from_u128(other)) {
                Ok(slot) => taken.push(slot),
                Err(_) => break,
            }
        }
        assert_eq!(taken.len(), PARALLEL);
        taken.clear();
        assert!(slots.take(greedy).is_ok());
    }

    /// A client that reads one part and then stops keeps the slot, but not for ever.
    #[tokio::test]
    async fn a_download_holds_its_slot_until_it_is_read_or_too_slow() {
        let slots = Arc::new(Slots::default());
        let file = AttachmentData {
            data: vec![0; 10 * PART].into(),
        };
        let busy = || slots.0.lock().unwrap().len();
        let account = Uuid::from_u128(1);
        let patience = Duration::from_millis(300);

        let slow = stream(&file, slots.take(account).unwrap(), patience).unwrap();
        tokio::time::sleep(patience / 3).await;
        assert_eq!(busy(), 1, "still in memory");
        tokio::time::sleep(patience).await;
        assert_eq!(busy(), 0, "given up");
        let length = slow.headers()[header::CONTENT_LENGTH].to_str().unwrap();
        let length: usize = length.parse().unwrap();
        let rest = axum::body::to_bytes(slow.into_body(), usize::MAX).await;
        assert!(rest.unwrap().len() < length, "recognizably incomplete");

        let read = stream(&file, slots.take(account).unwrap(), patience).unwrap();
        let text = axum::body::to_bytes(read.into_body(), usize::MAX).await;
        assert_eq!(text.unwrap().len(), length);
    }
}
