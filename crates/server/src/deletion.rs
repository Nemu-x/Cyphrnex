//! Deleting accounts for good.

use axum::{
    extract::{Path, State},
    http::StatusCode,
};
use cyphrnex_protocol::Role;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    AppState,
    access::{Approval, Change, ConfirmedAdministrator, Seen, role_from},
    admin::lock_administration,
    error::ApiError,
    events::{Event, Kind},
    organizations::{Workspaces, keep_owner},
};

/// Erases a disabled account with its personal vault. What the person wrote for
/// organizations stays there, and so do the certificates that make it verifiable.
pub(crate) async fn delete_account(
    State(state): State<AppState>,
    administrator: ConfirmedAdministrator,
    Path(account): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    if account == administrator.id() {
        return Err(ApiError::BadRequest);
    }
    let mut transaction = state.pool.begin().await?;
    lock_administration(&mut transaction).await?;
    let disabled: bool = sqlx::query_scalar("SELECT disabled FROM accounts WHERE id = $1")
        .bind(account)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(ApiError::NotFound)?;
    // Disabling comes first. It can be undone, so a mistake shows before anything is lost.
    if !disabled {
        return Err(ApiError::Conflict);
    }
    for organization in organizations(&mut transaction, account).await? {
        leave(&mut transaction, administrator.id(), organization, account).await?;
    }
    // From here on, nobody can add the account to an organization.
    sqlx::query("SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE")
        .bind(account)
        .execute(&mut *transaction)
        .await?;
    if !organizations(&mut transaction, account).await?.is_empty() {
        return Err(ApiError::Conflict);
    }
    // An unused link would lead past the decision to delete the account.
    sqlx::query(
        "DELETE FROM organization_invitations
         WHERE email = (SELECT email FROM accounts WHERE id = $1)",
    )
    .bind(account)
    .execute(&mut *transaction)
    .await?;
    Event::by(administrator.id(), Kind::AccountDeleted)
        .subject(account)
        .record(&mut transaction)
        .await?;
    sqlx::query("DELETE FROM accounts WHERE id = $1")
        .bind(account)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    tracing::warn!(by = %administrator.id(), %account, "deleted an account");
    Ok(StatusCode::NO_CONTENT)
}

/// Always in the same order, so that two deletions never wait for each other.
async fn organizations(
    connection: &mut PgConnection,
    account: Uuid,
) -> Result<Vec<Uuid>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT organization_id FROM members WHERE account_id = $1 ORDER BY organization_id",
    )
    .bind(account)
    .fetch_all(connection)
    .await
}

/// Like removing the member, so that the keys of their collections are replaced.
async fn leave(
    connection: &mut PgConnection,
    administrator: Uuid,
    organization: Uuid,
    account: Uuid,
) -> Result<(), ApiError> {
    let change = Change::begin(connection, organization).await?;
    let alone: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (
            SELECT 1 FROM members WHERE organization_id = $1 AND account_id <> $2)",
    )
    .bind(organization)
    .bind(account)
    .fetch_one(&mut *connection)
    .await?;
    if alone {
        // Nobody else has any of its keys, so it is as personal as their own vault.
        let name: String =
            sqlx::query_scalar("DELETE FROM organizations WHERE id = $1 RETURNING name")
                .bind(organization)
                .fetch_one(&mut *connection)
                .await?;
        Event::by(administrator, Kind::OrganizationDeleted)
            .subject(organization)
            .name(&name)
            .record(connection)
            .await?;
        return Ok(());
    }
    let workspaces = Workspaces::before(connection, organization, account).await?;
    let role: String = sqlx::query_scalar(
        "DELETE FROM members WHERE organization_id = $1 AND account_id = $2 RETURNING role",
    )
    .bind(organization)
    .bind(account)
    .fetch_one(&mut *connection)
    .await?;
    // An administrator of the server does not decide that an organization loses records. An
    // owner can, by removing the member.
    workspaces.keep(connection).await?;
    // If the owner is disabled as well, that is no reason to keep everybody else.
    if role_from(&role)? == Role::Owner {
        keep_owner(connection, organization).await?;
    }
    change
        .finish(
            connection,
            Approval::ManagingPeople(administrator),
            Seen::NotNeeded,
        )
        .await?;
    Event::by(administrator, Kind::MemberRemoved)
        .organization(organization)
        .subject(account)
        .record(connection)
        .await?;
    Ok(())
}
