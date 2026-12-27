//! Shared collections: where they are, who may use them, and their encrypted keys.

use std::collections::BTreeSet;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use cyphrnex_protocol::{
    AccessChange, ChangeAccess, CreateCollection, CreateWorkspace, GiveKeys, Grant, KeyFor,
    RenameCollection, ReplaceKey, ReportKey, Role,
};
use serde::Deserialize;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    AppState,
    access::{Approval, Change, Collection, Member, Membership, Seen, lock_organization},
    corporate,
    error::ApiError,
    events::{Event, Kind},
    organizations::{SEALED_KEY_LEN, check_lengths},
    session::ConfirmedAccount,
};

const MAX_NAME_LEN: usize = 1024;
/// Deeper trees only confuse people, and keep looking up access slow.
const MAX_DEPTH: usize = 10;

pub(crate) fn check_encrypted_name(name: &[u8]) -> Result<(), ApiError> {
    if (1..=MAX_NAME_LEN).contains(&name.len()) {
        Ok(())
    } else {
        Err(ApiError::BadRequest)
    }
}

pub(crate) async fn create(
    State(state): State<AppState>,
    member: Member,
    Path(organization): Path<Uuid>,
    Json(body): Json<CreateCollection>,
) -> Result<StatusCode, ApiError> {
    check_encrypted_name(&body.name.0)?;
    check_lengths(&[(&body.sealed_key.0, SEALED_KEY_LEN)])?;
    if body.id == organization || (body.inherits && body.parent.is_none()) {
        return Err(ApiError::BadRequest);
    }
    let mut transaction = state.pool.begin().await?;
    lock_organization(&mut transaction, organization).await?;
    let membership = Membership::load(&mut transaction, &member, organization).await?;
    if let Some(parent) = body.parent {
        let (_, owner) = Collection::to_manage(&mut transaction, &member, parent).await?;
        if owner != organization {
            return Err(ApiError::NotFound);
        }
    } else {
        membership.at_least(Role::Manager)?;
    }
    let created = sqlx::query(
        "INSERT INTO collections
            (id, organization_id, parent_id, inherits, key_version, name, name_revision)
         VALUES ($1, $2, $3, $4, 1, $5, 1) ON CONFLICT (id) DO NOTHING",
    )
    .bind(body.id)
    .bind(organization)
    .bind(body.parent)
    .bind(body.inherits)
    .bind(body.name.0)
    .execute(&mut *transaction)
    .await?;
    if created.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    check_tree(&mut transaction, body.id).await?;
    if !body.inherits {
        let own = Grant {
            account: Some(member.id),
            group: None,
            writes: true,
            shares: true,
        };
        insert_grants(&mut transaction, organization, body.id, &[own]).await?;
    }
    let key = KeyFor {
        account: member.id,
        sealed_key: body.sealed_key,
    };
    insert_keys(&mut transaction, body.id, member.id, &[key]).await?;
    Event::by(member.id, Kind::CollectionCreated)
        .organization(organization)
        .collection(body.id)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::CREATED)
}

/// The own workspace. It belongs to the organization, and nobody else gets a key, except
/// trustees if the organization has any.
pub(crate) async fn create_workspace(
    State(state): State<AppState>,
    member: Member,
    Path(organization): Path<Uuid>,
    Json(body): Json<CreateWorkspace>,
) -> Result<StatusCode, ApiError> {
    check_encrypted_name(&body.name.0)?;
    check_lengths(&[(&body.sealed_key.0, SEALED_KEY_LEN)])?;
    if body.id == organization {
        return Err(ApiError::BadRequest);
    }
    let mut transaction = state.pool.begin().await?;
    lock_organization(&mut transaction, organization).await?;
    Membership::load(&mut transaction, &member, organization)
        .await?
        .at_least(Role::Member)?;
    let created = sqlx::query(
        "INSERT INTO collections (id, organization_id, workspace_of, workspace_open, inherits,
            key_version, name, name_revision)
         SELECT $1, id, $3, true, false, 1, $4, 1 FROM organizations WHERE id = $2 AND workspaces
         ON CONFLICT DO NOTHING",
    )
    .bind(body.id)
    .bind(organization)
    .bind(member.id)
    .bind(body.name.0)
    .execute(&mut *transaction)
    .await?;
    if created.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    let key = KeyFor {
        account: member.id,
        sealed_key: body.sealed_key,
    };
    insert_keys(&mut transaction, body.id, member.id, &[key]).await?;
    Event::by(member.id, Kind::WorkspaceCreated)
        .organization(organization)
        .collection(body.id)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::CREATED)
}

/// Fails if the collection is below itself, or too deep, also with what is below it.
async fn check_tree(connection: &mut PgConnection, collection: Uuid) -> Result<(), ApiError> {
    let limit = i32::try_from(MAX_DEPTH).map_err(|_| ApiError::Internal)?;
    let valid: bool = sqlx::query_scalar(
        "WITH RECURSIVE
            up AS (
                SELECT parent_id, 1 AS depth FROM collections WHERE id = $1
                UNION ALL
                SELECT c.parent_id, depth + 1 FROM up JOIN collections c ON c.id = up.parent_id
                WHERE depth <= $2),
            down AS (
                SELECT id, 0 AS depth FROM collections WHERE id = $1
                UNION ALL
                SELECT c.id, depth + 1 FROM down JOIN collections c ON c.parent_id = down.id
                WHERE depth <= $2)
         SELECT (SELECT max(depth) FROM up) + (SELECT max(depth) FROM down) <= $2",
    )
    .bind(collection)
    .bind(limit)
    .fetch_one(connection)
    .await?;
    if valid {
        Ok(())
    } else {
        Err(ApiError::BadRequest)
    }
}

async fn insert_grants(
    connection: &mut PgConnection,
    organization: Uuid,
    collection: Uuid,
    grants: &[Grant],
) -> Result<(), ApiError> {
    if grants.iter().any(|grant| grant.shares && !grant.writes) {
        return Err(ApiError::BadRequest);
    }
    for grant in grants {
        // Members and groups are looked up, so that strangers are an error instead of
        // a violated constraint.
        let inserted = sqlx::query(
            "INSERT INTO grants (organization_id, collection_id, account_id, group_id, writes, shares)
             SELECT $1, $2, $3, $4, $5, $6
             WHERE ($3 IS NULL) <> ($4 IS NULL)
               AND ($3 IS NULL OR EXISTS (SELECT 1 FROM members
                    WHERE organization_id = $1 AND account_id = $3))
               AND ($4 IS NULL OR EXISTS (SELECT 1 FROM groups
                    WHERE organization_id = $1 AND id = $4))
             ON CONFLICT DO NOTHING",
        )
        .bind(organization)
        .bind(collection)
        .bind(grant.account)
        .bind(grant.group)
        .bind(grant.writes)
        .bind(grant.shares)
        .execute(&mut *connection)
        .await?;
        if inserted.rows_affected() == 0 {
            return Err(ApiError::BadRequest);
        }
    }
    Ok(())
}

/// Returns who received a key that they did not have.
async fn insert_keys(
    connection: &mut PgConnection,
    collection: Uuid,
    sender: Uuid,
    keys: &[KeyFor],
) -> Result<Vec<Uuid>, ApiError> {
    let mut recipients = Vec::new();
    for key in keys {
        check_lengths(&[(&key.sealed_key.0, SEALED_KEY_LEN)])?;
        // Only replaces a key if the recipient could not open it.
        let stored = sqlx::query(
            "INSERT INTO collection_keys AS k (collection_id, account_id, sender_id, sealed_key)
             VALUES ($1, $2, $3, $4)
             ON CONFLICT (collection_id, account_id) DO UPDATE
                SET sender_id = excluded.sender_id, sealed_key = excluded.sealed_key,
                    unusable = false
                WHERE k.unusable",
        )
        .bind(collection)
        .bind(key.account)
        .bind(sender)
        .bind(&key.sealed_key.0)
        .execute(&mut *connection)
        .await?;
        if stored.rows_affected() == 1 {
            recipients.push(key.account);
        }
    }
    Ok(recipients)
}

/// Moves a collection and replaces its list. Without a confirmation, nothing changes if
/// anyone would gain access.
pub(crate) async fn change_access(
    State(state): State<AppState>,
    member: Member,
    Path(collection): Path<Uuid>,
    Json(body): Json<ChangeAccess>,
) -> Result<Json<AccessChange>, ApiError> {
    if body.inherits && (body.parent.is_none() || !body.grants.is_empty()) {
        return Err(ApiError::BadRequest);
    }
    let mut transaction = state.pool.begin().await?;
    let (_, organization) = Collection::to_manage(&mut transaction, &member, collection).await?;
    let change = Change::begin(&mut transaction, organization).await?;
    // Again, because the rights may have changed while waiting for the lock.
    Collection::to_manage(&mut transaction, &member, collection).await?;
    let present: Option<Uuid> =
        sqlx::query_scalar("SELECT parent_id FROM collections WHERE id = $1")
            .bind(collection)
            .fetch_one(&mut *transaction)
            .await?;
    if let Some(parent) = body.parent.filter(|_| body.parent != present) {
        let (_, owner) = Collection::to_manage(&mut transaction, &member, parent).await?;
        if owner != organization {
            return Err(ApiError::NotFound);
        }
    }
    // The same role as for creating one there.
    if body.parent.is_none() && present.is_some() {
        Membership::load(&mut transaction, &member, organization)
            .await?
            .at_least(Role::Manager)?;
    }
    sqlx::query("UPDATE collections SET parent_id = $2, inherits = $3 WHERE id = $1")
        .bind(collection)
        .bind(body.parent)
        .bind(body.inherits)
        .execute(&mut *transaction)
        .await?;
    check_tree(&mut transaction, collection).await?;
    sqlx::query("DELETE FROM grants WHERE collection_id = $1")
        .bind(collection)
        .execute(&mut *transaction)
        .await?;
    insert_grants(&mut transaction, organization, collection, &body.grants).await?;
    let result = change
        .finish(
            &mut transaction,
            Approval::Sharing(member.id),
            Seen::Entries(body.confirmed),
        )
        .await?;
    if result.applied {
        // Also if nobody is affected yet, for example because a group is empty.
        Event::by(member.id, Kind::CollectionAccessChanged)
            .organization(organization)
            .collection(collection)
            .record(&mut transaction)
            .await?;
        transaction.commit().await?;
    }
    Ok(Json(result))
}

pub(crate) async fn rename(
    State(state): State<AppState>,
    member: Member,
    Path(collection): Path<Uuid>,
    Json(body): Json<RenameCollection>,
) -> Result<StatusCode, ApiError> {
    check_encrypted_name(&body.name.0)?;
    let mut transaction = state.pool.begin().await?;
    let (_, organization) = Collection::to_share(&mut transaction, &member, collection).await?;
    let revision = i64::try_from(body.name_revision).map_err(|_| ApiError::BadRequest)?;
    let renamed = sqlx::query(
        "UPDATE collections SET name = $2, name_revision = $3
         WHERE id = $1 AND name_revision = $3 - 1 AND key_version = $4",
    )
    .bind(collection)
    .bind(body.name.0)
    .bind(revision)
    .bind(i64::from(body.key_version))
    .execute(&mut *transaction)
    .await?;
    if renamed.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    Event::by(member.id, Kind::CollectionRenamed)
        .organization(organization)
        .collection(collection)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DeleteOptions {
    /// Also erases records, which only owners may do.
    #[serde(default)]
    with_records: bool,
}

/// Erases an empty collection. Owners can erase one with records after confirming
/// their password, also if nobody has its key any more.
pub(crate) async fn delete(
    State(state): State<AppState>,
    member: Member,
    confirmed: Result<ConfirmedAccount, ApiError>,
    Path((organization, collection)): Path<(Uuid, Uuid)>,
    Query(options): Query<DeleteOptions>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    lock_organization(&mut transaction, organization).await?;
    let membership = Membership::load(&mut transaction, &member, organization).await?;
    let owns = membership.at_least(Role::Owner);
    let in_use: bool = sqlx::query_scalar(
        "SELECT workspace_open FROM collections WHERE id = $1 AND organization_id = $2",
    )
    .bind(collection)
    .bind(organization)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(ApiError::NotFound)?;
    // Not even by an owner, as long as somebody works in it.
    if in_use {
        return Err(ApiError::Forbidden);
    }
    if options.with_records {
        owns?;
        confirmed?;
    } else if owns.is_err() {
        Collection::to_manage(&mut transaction, &member, collection).await?;
    }
    let occupied: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM collections WHERE parent_id = $1)
            OR (NOT $2 AND EXISTS (SELECT 1 FROM records WHERE collection_id = $1))",
    )
    .bind(collection)
    .bind(options.with_records)
    .fetch_one(&mut *transaction)
    .await?;
    if occupied {
        return Err(ApiError::NotEmpty);
    }
    sqlx::query("DELETE FROM collections WHERE id = $1")
        .bind(collection)
        .execute(&mut *transaction)
        .await?;
    Event::by(member.id, Kind::CollectionDeleted)
        .organization(organization)
        .collection(collection)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn readers(
    connection: &mut PgConnection,
    collection: Uuid,
) -> Result<BTreeSet<Uuid>, ApiError> {
    let readers: Vec<Uuid> =
        sqlx::query_scalar("SELECT account_id FROM effective_access WHERE collection_id = $1")
            .bind(collection)
            .fetch_all(connection)
            .await?;
    Ok(readers.into_iter().collect())
}

/// Stores keys that a member sealed for others who may read the collection.
pub(crate) async fn give_keys(
    State(state): State<AppState>,
    member: Member,
    Path(collection): Path<Uuid>,
    Json(body): Json<GiveKeys>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    let (_, organization) = Collection::to_share(&mut transaction, &member, collection).await?;
    lock_organization(&mut transaction, organization).await?;
    let (access, _) = Collection::to_share(&mut transaction, &member, collection).await?;
    let readers = readers(&mut transaction, collection).await?;
    let allowed = body.keys.iter().all(|key| readers.contains(&key.account));
    if !allowed || i64::from(body.key_version) != access.key_version() {
        return Err(ApiError::Conflict);
    }
    for recipient in insert_keys(&mut transaction, collection, member.id, &body.keys).await? {
        Event::by(member.id, Kind::KeyShared)
            .organization(organization)
            .collection(collection)
            .subject(recipient)
            .record(&mut transaction)
            .await?;
    }
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Lets a reader who cannot open their key wait for another one. The row stays, because
/// it also tells who had the key.
pub(crate) async fn report_key(
    State(state): State<AppState>,
    member: Member,
    Path(collection): Path<Uuid>,
    Json(body): Json<ReportKey>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    let access = Collection::to_read(&mut transaction, &member, collection).await?;
    let organization = access.organization().ok_or(ApiError::NotFound)?;
    let reported = sqlx::query(
        "UPDATE collection_keys k SET unusable = true FROM collections c
         WHERE c.id = k.collection_id AND c.id = $1 AND c.key_version = $2
            AND k.account_id = $3 AND NOT k.unusable",
    )
    .bind(collection)
    .bind(i64::from(body.key_version))
    .bind(member.id)
    .execute(&mut *transaction)
    .await?;
    if reported.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    Event::by(member.id, Kind::KeyUnusable)
        .organization(organization)
        .collection(collection)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Replaces the key, so that people without access cannot read what is written from
/// now on, even if they obtained the encrypted data.
pub(crate) async fn replace_key(
    State(state): State<AppState>,
    member: Member,
    Path(collection): Path<Uuid>,
    Json(body): Json<ReplaceKey>,
) -> Result<StatusCode, ApiError> {
    check_encrypted_name(&body.name.0)?;
    check_lengths(&[(&body.previous.0, 73)])?;
    let mut transaction = state.pool.begin().await?;
    let (_, organization) = Collection::to_share(&mut transaction, &member, collection).await?;
    lock_organization(&mut transaction, organization).await?;
    let (access, _) = Collection::to_share(&mut transaction, &member, collection).await?;
    let recipients: BTreeSet<_> = body.keys.iter().map(|key| key.account).collect();
    // Readers whose keys are not certified must not keep the others from getting a new
    // key. They wait, as after gaining access.
    let valid = recipients.len() == body.keys.len()
        && recipients.contains(&member.id)
        && recipients.is_subset(&readers(&mut transaction, collection).await?);
    let version = i64::from(body.key_version);
    let revision = i64::try_from(body.name_revision).map_err(|_| ApiError::BadRequest)?;
    // Otherwise nobody could open a workspace any more when the time of the trustee ends.
    let unsafe_end = access.recovered() && body.escrow.is_none();
    if !valid || unsafe_end || version != access.key_version() + 1 {
        return Err(ApiError::Conflict);
    }
    let changed = sqlx::query(
        "UPDATE collections SET key_version = $2, name = $3, name_revision = $4
         WHERE id = $1 AND key_version = $2 - 1 AND name_revision = $4 - 1",
    )
    .bind(collection)
    .bind(version)
    .bind(body.name.0)
    .bind(revision)
    .execute(&mut *transaction)
    .await?;
    if changed.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    sqlx::query(
        "INSERT INTO previous_keys (collection_id, key_version, wrapped_key) VALUES ($1, $2, $3)",
    )
    .bind(collection)
    .bind(version - 1)
    .bind(body.previous.0)
    .execute(&mut *transaction)
    .await?;
    sqlx::query("DELETE FROM collection_keys WHERE collection_id = $1")
        .bind(collection)
        .execute(&mut *transaction)
        .await?;
    insert_keys(&mut transaction, collection, member.id, &body.keys).await?;
    // Together, so that the new key can be recovered from the start.
    if let Some(escrow) = body.escrow {
        corporate::store_escrow(&mut transaction, member.id, collection, escrow).await?;
    }
    Event::by(member.id, Kind::KeyReplaced)
        .organization(organization)
        .collection(collection)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
