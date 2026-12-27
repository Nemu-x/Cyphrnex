//! Groups. Whoever manages them passes on the rights that others granted to them, so
//! every change shows who gains access.

use axum::{
    Json,
    extract::{Path, State},
};
use cyphrnex_protocol::{AccessChange, SaveGroup};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::{
    AppState,
    access::{Approval, Change, Member, Membership, Seen},
    error::ApiError,
    events::{Event, Kind},
    links,
    organizations::check_name,
};

/// Creates the group if it does not exist.
pub(crate) async fn save(
    State(state): State<AppState>,
    member: Member,
    Path((organization, group)): Path<(Uuid, Uuid)>,
    Json(body): Json<SaveGroup>,
) -> Result<Json<AccessChange>, ApiError> {
    let name = check_name(&body.name)?;
    let mut transaction = state.pool.begin().await?;
    let change = Change::begin(&mut transaction, organization).await?;
    Membership::load(&mut transaction, &member, organization)
        .await?
        .administers()?;
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM groups
         WHERE organization_id = $1 AND name = $2 AND id <> $3)",
    )
    .bind(organization)
    .bind(name)
    .bind(group)
    .fetch_one(&mut *transaction)
    .await?;
    if taken {
        return Err(ApiError::Conflict);
    }
    // `xmax` is zero for rows that did not exist before.
    let row = sqlx::query(
        "INSERT INTO groups (id, organization_id, name) VALUES ($1, $2, $3)
         ON CONFLICT (id) DO UPDATE SET name = excluded.name
            WHERE groups.organization_id = excluded.organization_id
         RETURNING xmax = 0 AS created",
    )
    .bind(group)
    .bind(organization)
    .bind(name)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(ApiError::NotFound)?;
    let kind = if row.try_get("created")? {
        Kind::GroupCreated
    } else {
        Kind::GroupChanged
    };
    let before: Vec<Uuid> =
        sqlx::query_scalar("SELECT account_id FROM group_members WHERE group_id = $1")
            .bind(group)
            .fetch_all(&mut *transaction)
            .await?;
    set_members(&mut transaction, organization, group, body.members).await?;
    links::check_members(&mut transaction, group, &before).await?;
    let result = change
        .finish(
            &mut transaction,
            Approval::ManagingPeople(member.id),
            Seen::Entries(body.confirmed),
        )
        .await?;
    if result.applied {
        Event::by(member.id, kind)
            .organization(organization)
            .subject(group)
            .name(name)
            .record(&mut transaction)
            .await?;
        transaction.commit().await?;
    }
    Ok(Json(result))
}

async fn set_members(
    connection: &mut PgConnection,
    organization: Uuid,
    group: Uuid,
    mut members: Vec<Uuid>,
) -> Result<(), ApiError> {
    members.sort_unstable();
    members.dedup();
    sqlx::query("DELETE FROM group_members WHERE group_id = $1")
        .bind(group)
        .execute(&mut *connection)
        .await?;
    let added = sqlx::query(
        "INSERT INTO group_members (organization_id, group_id, account_id)
         SELECT organization_id, $2, account_id FROM members
         WHERE organization_id = $1 AND account_id = ANY($3)",
    )
    .bind(organization)
    .bind(group)
    .bind(&members)
    .execute(connection)
    .await?;
    // Someone who does not belong to the organization is a mistake, not a detail.
    if usize::try_from(added.rows_affected()) == Ok(members.len()) {
        Ok(())
    } else {
        Err(ApiError::BadRequest)
    }
}

pub(crate) async fn delete(
    State(state): State<AppState>,
    member: Member,
    Path((organization, group)): Path<(Uuid, Uuid)>,
) -> Result<Json<AccessChange>, ApiError> {
    let mut transaction = state.pool.begin().await?;
    let change = Change::begin(&mut transaction, organization).await?;
    Membership::load(&mut transaction, &member, organization)
        .await?
        .administers()?;
    let name: String = sqlx::query_scalar(
        "DELETE FROM groups WHERE id = $1 AND organization_id = $2 RETURNING name",
    )
    .bind(group)
    .bind(organization)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(ApiError::NotFound)?;
    let result = change
        .finish(
            &mut transaction,
            Approval::ManagingPeople(member.id),
            Seen::NotNeeded,
        )
        .await?;
    Event::by(member.id, Kind::GroupDeleted)
        .organization(organization)
        .subject(group)
        .name(&name)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(Json(result))
}
