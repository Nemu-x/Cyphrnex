//! Restoring access with the help of an organization, for members who agreed.
//!
//! The server enforces that two officers are needed, and that the member learns of it. It
//! holds no key that opens anything: see `docs/adr/0019-organization-recovery.md`.

use std::collections::BTreeSet;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use cyphrnex_protocol::{
    Bytes, EnrolRecovery, OrganizationRecovery, RecoveryCredential, RecoveryKeys, RecoveryRequest,
    Role, SealedKey, SetUpRecovery, StartRecovery,
};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::{
    AppState,
    access::{Member, Membership, lock_organization},
    auth,
    error::ApiError,
    events::{Event, Kind},
    organizations::{SEALED_KEY_LEN, check_lengths},
    session::ConfirmedAccount,
    vault::unsigned,
};

/// One officer alone must not be enough.
const MIN_OFFICERS: usize = 2;

/// Proof that the account may act as an officer of an organization right now.
struct Officer {
    id: Uuid,
}

impl Officer {
    async fn load(
        connection: &mut PgConnection,
        member: &Member,
        organization: Uuid,
    ) -> Result<Self, ApiError> {
        Membership::load(connection, member, organization).await?;
        sqlx::query_scalar(
            "SELECT account_id FROM active_officers
             WHERE organization_id = $1 AND account_id = $2",
        )
        .bind(organization)
        .bind(member.id)
        .fetch_optional(connection)
        .await?
        .map(|id| Self { id })
        .ok_or(ApiError::Forbidden)
    }
}

/// What a member may know about the recovery of an organization.
pub(crate) async fn describe(
    connection: &mut PgConnection,
    organization: Uuid,
    account: Uuid,
    role: Role,
) -> Result<Option<OrganizationRecovery>, ApiError> {
    let row = sqlx::query(
        "SELECT id, public_key, signature,
            ARRAY(SELECT account_id FROM recovery_officers WHERE recovery_id = r.id
                ORDER BY account_id) AS officers,
            ARRAY(SELECT account_id FROM recovery_officers o WHERE recovery_id = r.id
                AND NOT EXISTS (SELECT 1 FROM active_officers a
                    WHERE a.recovery_id = r.id AND a.account_id = o.account_id)
                ORDER BY account_id) AS inactive,
            ARRAY(SELECT account_id FROM recovery_enrolments WHERE recovery_id = r.id
                ORDER BY account_id) AS members
         FROM recoveries r WHERE organization_id = $1",
    )
    .bind(organization)
    .fetch_optional(&mut *connection)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let officers: Vec<Uuid> = row.try_get("officers")?;
    let inactive: Vec<Uuid> = row.try_get("inactive")?;
    let members: Vec<Uuid> = row.try_get("members")?;
    let officer = officers.contains(&account) && !inactive.contains(&account);
    let requests = sqlx::query(
        "SELECT id, account_id, requester_id, approver_id, verifier IS NOT NULL AS prepared,
            extract(epoch FROM expires_at)::bigint AS expires_at
         FROM valid_requests
         WHERE organization_id = $1 AND ($2 OR account_id = $3)
         ORDER BY valid_requests.expires_at, id",
    )
    .bind(organization)
    .bind(officer)
    .bind(account)
    .fetch_all(connection)
    .await?
    .iter()
    .map(|row| {
        Ok(RecoveryRequest {
            id: row.try_get("id")?,
            account: row.try_get("account_id")?,
            requester: row.try_get("requester_id")?,
            approver: row.try_get("approver_id")?,
            prepared: row.try_get("prepared")?,
            expires_at: row.try_get("expires_at")?,
        })
    })
    .collect::<Result<_, sqlx::Error>>()?;
    Ok(Some(OrganizationRecovery {
        id: row.try_get("id")?,
        public_key: Bytes(row.try_get("public_key")?),
        signature: Bytes(row.try_get("signature")?),
        enrolled: members.contains(&account),
        members: if officer || role == Role::Owner {
            members
        } else {
            Vec::new()
        },
        officers,
        inactive,
        requests,
    }))
}

/// Replaces the key and the officers. Everyone's agreement ends: it was for others.
pub(crate) async fn set_up(
    State(state): State<AppState>,
    member: Member,
    _: ConfirmedAccount,
    Path(organization): Path<Uuid>,
    Json(body): Json<SetUpRecovery>,
) -> Result<StatusCode, ApiError> {
    check_lengths(&[(&body.public_key.0, 32), (&body.signature.0, 64)])?;
    for key in &body.keys {
        check_lengths(&[(&key.sealed_key.0, SEALED_KEY_LEN)])?;
    }
    let officers: BTreeSet<_> = body.keys.iter().map(|key| key.account).collect();
    if officers.len() < MIN_OFFICERS || officers.len() != body.keys.len() {
        return Err(ApiError::BadRequest);
    }
    let mut transaction = state.pool.begin().await?;
    lock_organization(&mut transaction, organization).await?;
    Membership::load(&mut transaction, &member, organization)
        .await?
        .at_least(Role::Owner)?;
    remove(&mut transaction, organization).await?;
    let created = sqlx::query(
        "INSERT INTO recoveries (organization_id, id, public_key, signature)
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(organization)
    .bind(body.id)
    .bind(body.public_key.0)
    .bind(body.signature.0)
    .execute(&mut *transaction)
    .await?;
    if created.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    for key in &body.keys {
        sqlx::query(
            "INSERT INTO recovery_officers (recovery_id, account_id, sender_id, sealed_key)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(body.id)
        .bind(key.account)
        .bind(member.id)
        .bind(&key.sealed_key.0)
        .execute(&mut *transaction)
        .await?;
    }
    let able: i64 =
        sqlx::query_scalar("SELECT count(*) FROM active_officers WHERE recovery_id = $1")
            .bind(body.id)
            .fetch_one(&mut *transaction)
            .await?;
    if usize::try_from(able).ok() != Some(officers.len()) {
        return Err(ApiError::Conflict);
    }
    for officer in officers {
        Event::by(member.id, Kind::RecoverySetUp)
            .organization(organization)
            .subject(officer)
            .record(&mut transaction)
            .await?;
    }
    transaction.commit().await?;
    tracing::warn!(by = %member.id, %organization, "set up organization recovery");
    Ok(StatusCode::NO_CONTENT)
}

async fn remove(connection: &mut PgConnection, organization: Uuid) -> Result<bool, sqlx::Error> {
    let removed = sqlx::query("DELETE FROM recoveries WHERE organization_id = $1")
        .bind(organization)
        .execute(connection)
        .await?;
    Ok(removed.rows_affected() > 0)
}

/// Erases every sealed account key.
pub(crate) async fn turn_off(
    State(state): State<AppState>,
    member: Member,
    _: ConfirmedAccount,
    Path(organization): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    lock_organization(&mut transaction, organization).await?;
    Membership::load(&mut transaction, &member, organization)
        .await?
        .at_least(Role::Owner)?;
    if !remove(&mut transaction, organization).await? {
        return Err(ApiError::NotFound);
    }
    Event::by(member.id, Kind::RecoveryTurnedOff)
        .organization(organization)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A member agrees. Nobody can do it for them: it needs their account key.
pub(crate) async fn enrol(
    State(state): State<AppState>,
    member: Member,
    _: ConfirmedAccount,
    Path(organization): Path<Uuid>,
    Json(body): Json<EnrolRecovery>,
) -> Result<StatusCode, ApiError> {
    check_lengths(&[(&body.sealed_key.0, SEALED_KEY_LEN)])?;
    let mut transaction = state.pool.begin().await?;
    // Waits for new officers and for a new account key.
    sqlx::query("SELECT 1 FROM organizations WHERE id = $1 FOR SHARE")
        .bind(organization)
        .execute(&mut *transaction)
        .await?;
    sqlx::query("SELECT 1 FROM accounts WHERE id = $1 FOR SHARE")
        .bind(member.id)
        .execute(&mut *transaction)
        .await?;
    Membership::load(&mut transaction, &member, organization).await?;
    let stored = sqlx::query(
        "INSERT INTO recovery_enrolments
            (organization_id, account_id, recovery_id, key_version, sealed_key)
         SELECT $1, a.id, r.id, a.key_version, $5 FROM accounts a, recoveries r
         WHERE a.id = $2 AND a.key_version = $4 AND r.organization_id = $1 AND r.id = $3
         ON CONFLICT DO NOTHING",
    )
    .bind(organization)
    .bind(member.id)
    .bind(body.recovery)
    .bind(i64::from(body.key_version))
    .bind(body.sealed_key.0)
    .execute(&mut *transaction)
    .await?;
    if stored.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    Event::by(member.id, Kind::RecoveryAgreed)
        .organization(organization)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Works at any time and needs no confirmation: it only reduces access.
pub(crate) async fn withdraw(
    State(state): State<AppState>,
    member: Member,
    Path(organization): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    // Waits for a recovery that is being completed.
    sqlx::query("SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE")
        .bind(member.id)
        .execute(&mut *transaction)
        .await?;
    Membership::load(&mut transaction, &member, organization).await?;
    let removed = sqlx::query(
        "DELETE FROM recovery_enrolments WHERE organization_id = $1 AND account_id = $2",
    )
    .bind(organization)
    .bind(member.id)
    .execute(&mut *transaction)
    .await?;
    if removed.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    Event::by(member.id, Kind::RecoveryAgreementWithdrawn)
        .organization(organization)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The first officer asks. The member is told by email, if the server can send any.
pub(crate) async fn start(
    State(state): State<AppState>,
    member: Member,
    _: ConfirmedAccount,
    Path(organization): Path<Uuid>,
    Json(body): Json<StartRecovery>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    lock_organization(&mut transaction, organization).await?;
    let officer = Officer::load(&mut transaction, &member, organization).await?;
    if body.account == officer.id {
        return Err(ApiError::Forbidden);
    }
    sqlx::query(
        "DELETE FROM recovery_requests
         WHERE organization_id = $1 AND account_id = $2
            AND id NOT IN (SELECT id FROM valid_requests)",
    )
    .bind(organization)
    .bind(body.account)
    .execute(&mut *transaction)
    .await?;
    let able: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM recovery_enrolments e
            JOIN members m USING (organization_id, account_id)
            JOIN accounts a ON a.id = e.account_id
         WHERE e.organization_id = $1 AND e.account_id = $2
            AND NOT m.suspended AND NOT a.disabled)",
    )
    .bind(organization)
    .bind(body.account)
    .fetch_one(&mut *transaction)
    .await?;
    if !able {
        return Err(ApiError::NotFound);
    }
    let created = sqlx::query(
        "INSERT INTO recovery_requests (id, organization_id, account_id, requester_id)
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(organization)
    .bind(body.account)
    .bind(officer.id)
    .execute(&mut *transaction)
    .await?;
    if created.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    Event::by(officer.id, Kind::RecoveryRequested)
        .organization(organization)
        .subject(body.account)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    tracing::warn!(by = %officer.id, account = %body.account, "asked to recover an account");
    Ok(StatusCode::CREATED)
}

/// The second officer agrees.
pub(crate) async fn approve(
    State(state): State<AppState>,
    member: Member,
    _: ConfirmedAccount,
    Path((organization, request)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    lock_organization(&mut transaction, organization).await?;
    let officer = Officer::load(&mut transaction, &member, organization).await?;
    let row = sqlx::query(
        "SELECT account_id, requester_id, approver_id FROM recovery_requests
         WHERE id = $1 AND organization_id = $2 AND id IN (SELECT id FROM valid_requests)
         FOR UPDATE",
    )
    .bind(request)
    .bind(organization)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(ApiError::NotFound)?;
    let account: Uuid = row.try_get("account_id")?;
    let requester: Uuid = row.try_get("requester_id")?;
    if officer.id == requester || officer.id == account {
        return Err(ApiError::Forbidden);
    }
    if row.try_get::<Option<Uuid>, _>("approver_id")?.is_some() {
        return Err(ApiError::Conflict);
    }
    sqlx::query(
        "UPDATE recovery_requests
         SET approver_id = $2, expires_at = now() + interval '1 day' WHERE id = $1",
    )
    .bind(request)
    .bind(officer.id)
    .execute(&mut *transaction)
    .await?;
    Event::by(officer.id, Kind::RecoveryApproved)
        .organization(organization)
        .subject(account)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    tracing::warn!(by = %officer.id, %account, "approved recovering an account");
    Ok(StatusCode::NO_CONTENT)
}

/// Finds an approved request that this officer carries out and that has no code yet.
async fn own_approved(
    connection: &mut PgConnection,
    member: &Member,
    organization: Uuid,
    request: Uuid,
) -> Result<Uuid, ApiError> {
    let officer = Officer::load(connection, member, organization).await?;
    sqlx::query_scalar(
        "SELECT account_id FROM recovery_requests
         WHERE id = $1 AND organization_id = $2 AND requester_id = $3
            AND approver_id IS NOT NULL AND verifier IS NULL
            AND id IN (SELECT id FROM valid_requests)
         FOR UPDATE",
    )
    .bind(request)
    .bind(organization)
    .bind(officer.id)
    .fetch_optional(connection)
    .await?
    .ok_or(ApiError::NotFound)
}

/// Gives the sealed keys to the first officer, only after the second one agreed.
pub(crate) async fn keys(
    State(state): State<AppState>,
    member: Member,
    _: ConfirmedAccount,
    Path((organization, request)): Path<(Uuid, Uuid)>,
) -> Result<Json<RecoveryKeys>, ApiError> {
    let mut transaction = state.pool.begin().await?;
    let account = own_approved(&mut transaction, &member, organization, request).await?;
    let row = sqlx::query(
        "SELECT e.key_version, e.sealed_key AS account_key, o.sender_id,
            o.sealed_key AS recovery_key
         FROM recovery_enrolments e JOIN active_officers o USING (recovery_id)
         WHERE e.organization_id = $1 AND e.account_id = $2 AND o.account_id = $3",
    )
    .bind(organization)
    .bind(account)
    .bind(member.id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(ApiError::NotFound)?;
    // From here on, the officer can read the vault.
    Event::by(member.id, Kind::RecoveryKeysRead)
        .organization(organization)
        .subject(account)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    tracing::warn!(by = %member.id, %account, "handed out the sealed account key");
    Ok(Json(RecoveryKeys {
        key_version: unsigned(row.try_get("key_version")?)?,
        account_key: Bytes(row.try_get("account_key")?),
        recovery_key: SealedKey {
            sender: row.try_get("sender_id")?,
            sealed_key: Bytes(row.try_get("recovery_key")?),
        },
    }))
}

/// Stores the code that the officer gives to the member.
pub(crate) async fn prepare(
    State(state): State<AppState>,
    member: Member,
    _: ConfirmedAccount,
    Path((organization, request)): Path<(Uuid, Uuid)>,
    Json(body): Json<RecoveryCredential>,
) -> Result<StatusCode, ApiError> {
    auth::check_recovery(&body)?;
    let mut transaction = state.pool.begin().await?;
    own_approved(&mut transaction, &member, organization, request).await?;
    sqlx::query(
        "UPDATE recovery_requests
         SET verifier = $2, wrapped_key = $3, expires_at = now() + interval '1 day'
         WHERE id = $1",
    )
    .bind(request)
    .bind(body.verifier.0)
    .bind(body.wrapped_account_key.0)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Every officer can stop it, and the member as well. A code that exists stops working.
pub(crate) async fn cancel(
    State(state): State<AppState>,
    member: Member,
    Path((organization, request)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    Membership::load(&mut transaction, &member, organization).await?;
    let officer = match Officer::load(&mut transaction, &member, organization).await {
        Ok(_) => true,
        Err(ApiError::Forbidden) => false,
        Err(error) => return Err(error),
    };
    let account: Uuid = sqlx::query_scalar(
        "DELETE FROM recovery_requests
         WHERE id = $1 AND organization_id = $2 AND ($3 OR account_id = $4)
         RETURNING account_id",
    )
    .bind(request)
    .bind(organization)
    .bind(officer)
    .bind(member.id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(ApiError::NotFound)?;
    Event::by(member.id, Kind::RecoveryCancelled)
        .organization(organization)
        .subject(account)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Ends all attempts to restore access for someone who has it.
pub(crate) async fn cancel_all(
    connection: &mut PgConnection,
    account: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM recovery_requests WHERE account_id = $1")
        .bind(account)
        .execute(connection)
        .await?;
    Ok(())
}
