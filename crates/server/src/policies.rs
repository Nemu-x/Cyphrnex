//! Rules that administrators set for the whole server.

use axum::{Json, extract::State, http::StatusCode};
use cyphrnex_protocol::{MAX_ATTACHMENT_MIB, PersonalVaultUse, Policies, Profile};
use sqlx::{PgConnection, Row};

use crate::{
    AppState,
    access::{Administrator, ConfirmedAdministrator},
    error::ApiError,
    events::{Event, Kind},
    vault,
};

fn unsigned(value: i32) -> Result<u32, ApiError> {
    u32::try_from(value).map_err(|_| ApiError::Internal)
}

pub(crate) async fn load(connection: &mut PgConnection) -> Result<Policies, ApiError> {
    let row = sqlx::query("SELECT * FROM policies")
        .fetch_one(connection)
        .await?;
    Ok(Policies {
        second_factor_required: row.try_get("second_factor_required")?,
        min_password_length: unsigned(row.try_get("min_password_length")?)?,
        max_lock_minutes: unsigned(row.try_get("max_lock_minutes")?)?,
        trash_days: unsigned(row.try_get("trash_days")?)?,
        history_limit: unsigned(row.try_get("history_limit")?)?,
        event_days: unsigned(row.try_get("event_days")?)?,
        company_sign_in_required: row.try_get("company_sign_in_required")?,
        attachment_mib: unsigned(row.try_get("attachment_mib")?)?,
        attachment_space_mib: unsigned(row.try_get("attachment_space_mib")?)?,
        profile: match row.try_get("profile")? {
            "enterprise" => Profile::Enterprise,
            _ => Profile::Personal,
        },
        personal_vaults: row.try_get("personal_vaults")?,
    })
}

/// How many people keep records in their personal vault, on the whole server or among the
/// members of an organization. Shown before a rule prohibits it.
pub(crate) async fn personal_vaults(
    connection: &mut PgConnection,
    organization: Option<uuid::Uuid>,
) -> Result<PersonalVaultUse, ApiError> {
    let row = sqlx::query(
        "SELECT count(DISTINCT c.owner_account_id) AS accounts, count(*) AS records
         FROM records r JOIN collections c ON c.id = r.collection_id
         WHERE c.owner_account_id IS NOT NULL AND r.deleted_at IS NULL
            AND ($1::uuid IS NULL OR c.owner_account_id IN (
                SELECT account_id FROM members WHERE organization_id = $1))",
    )
    .bind(organization)
    .fetch_one(connection)
    .await?;
    Ok(PersonalVaultUse {
        accounts: vault::unsigned(row.try_get("accounts")?)?,
        records: vault::unsigned(row.try_get("records")?)?,
    })
}

pub(crate) async fn read_personal_vaults(
    State(state): State<AppState>,
    _: Administrator,
) -> Result<Json<PersonalVaultUse>, ApiError> {
    let mut connection = state.pool.acquire().await?;
    personal_vaults(&mut connection, None).await.map(Json)
}

pub(crate) async fn read(
    State(state): State<AppState>,
    _: Administrator,
) -> Result<Json<Policies>, ApiError> {
    let mut connection = state.pool.acquire().await?;
    load(&mut connection).await.map(Json)
}

pub(crate) async fn change(
    State(state): State<AppState>,
    administrator: ConfirmedAdministrator,
    Json(body): Json<Policies>,
) -> Result<StatusCode, ApiError> {
    // The same limits as in the schema, which would report them as an internal error.
    let valid = (12..=128).contains(&body.min_password_length)
        && (1..=480).contains(&body.max_lock_minutes)
        && (1..=3650).contains(&body.trash_days)
        && body.history_limit <= 100
        && (1..=3650).contains(&body.event_days)
        && body.attachment_mib <= MAX_ATTACHMENT_MIB
        && (1..=102_400).contains(&body.attachment_space_mib);
    if !valid {
        return Err(ApiError::BadRequest);
    }
    let number = |value: u32| i32::try_from(value).map_err(|_| ApiError::BadRequest);
    let mut transaction = state.pool.begin().await?;
    sqlx::query(
        "UPDATE policies SET second_factor_required = $1, min_password_length = $2,
            max_lock_minutes = $3, trash_days = $4, history_limit = $5, event_days = $6,
            company_sign_in_required = $7, attachment_mib = $8, attachment_space_mib = $9,
            profile = $10, personal_vaults = $11",
    )
    .bind(body.second_factor_required)
    .bind(number(body.min_password_length)?)
    .bind(number(body.max_lock_minutes)?)
    .bind(number(body.trash_days)?)
    .bind(number(body.history_limit)?)
    .bind(number(body.event_days)?)
    .bind(body.company_sign_in_required)
    .bind(number(body.attachment_mib)?)
    .bind(number(body.attachment_space_mib)?)
    .bind(match body.profile {
        Profile::Personal => "personal",
        Profile::Enterprise => "enterprise",
    })
    .bind(body.personal_vaults)
    .execute(&mut *transaction)
    .await?;
    Event::by(administrator.id(), Kind::PoliciesChanged)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    tracing::warn!(by = %administrator.id(), policies = ?body, "changed the policies");
    Ok(StatusCode::NO_CONTENT)
}
