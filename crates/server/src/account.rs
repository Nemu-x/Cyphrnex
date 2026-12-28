//! What people manage about their own sign-in: master password, recovery code and
//! sessions. The server never learns a password, neither the old nor the new one.

use std::time::Duration;

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
};
use cyphrnex_protocol::{
    AccountSecurity, LoginChallenge, LoginFinish, LoginStart, PasskeyEntry, PasswordChangeFinish,
    PasswordChangeStart, RecoveryCredential, RegistrationChallenge, SessionEntry,
};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::{
    AppState, auth, connection,
    error::ApiError,
    events::{Event, Kind},
    factors,
    limits::Attempts,
    rotation,
    session::{ConfirmedAccount, CurrentAccount, NewToken},
    vault::unsigned,
};

/// Long enough to write down a recovery code, which new account keys come with.
const CHANGE_TTL: Duration = Duration::from_secs(30 * 60);

pub(crate) struct AccountState {
    password_changes: Attempts<Uuid>,
}

impl Default for AccountState {
    fn default() -> Self {
        Self {
            password_changes: Attempts::new(CHANGE_TTL),
        }
    }
}

/// Confirms the master password within a session, with the exchange of a sign-in.
pub(crate) async fn confirm_start(
    State(state): State<AppState>,
    account: CurrentAccount,
    headers: HeaderMap,
    Json(body): Json<LoginStart>,
) -> Result<Json<LoginChallenge>, ApiError> {
    // Not the address from the message: only the own password counts.
    let email: String = sqlx::query_scalar("SELECT email FROM accounts WHERE id = $1")
        .bind(account.id)
        .fetch_one(&state.pool)
        .await?;
    auth::challenge(&state, &email, &body.request, &headers)
        .await
        .map(Json)
}

pub(crate) async fn confirm_finish(
    State(state): State<AppState>,
    account: CurrentAccount,
    Json(body): Json<LoginFinish>,
) -> Result<(NewToken, StatusCode), ApiError> {
    if body.connection_code.is_some() {
        return Err(ApiError::BadRequest);
    }
    let login = state
        .auth
        .logins
        .take(body.attempt)
        .ok_or(ApiError::AttemptExpired)?;
    let credentials = login.finish(&body.finalization, &state.auth)?;
    if credentials.account != account.id {
        return Err(ApiError::InvalidCredentials);
    }
    let mut transaction = state.pool.begin().await?;
    let confirmed = sqlx::query(
        "UPDATE sessions SET confirmed_at = now()
         WHERE id = $1
           AND (SELECT credentials_version FROM accounts WHERE id = $2) = $3",
    )
    .bind(account.session)
    .bind(account.id)
    .bind(credentials.version)
    .execute(&mut *transaction)
    .await?;
    if confirmed.rows_affected() == 0 {
        return Err(ApiError::AttemptExpired);
    }
    let token = account.replace_token(&mut transaction).await?;
    transaction.commit().await?;
    Ok((token, StatusCode::NO_CONTENT))
}

/// Forgets the confirmation, for a client that locks but keeps its session. Whoever finds
/// the token then cannot change how the account is opened.
pub(crate) async fn confirm_end(
    State(state): State<AppState>,
    account: CurrentAccount,
) -> Result<StatusCode, ApiError> {
    sqlx::query("UPDATE sessions SET confirmed_at = '-infinity' WHERE id = $1")
        .bind(account.session)
        .execute(&state.pool)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn password_start(
    State(state): State<AppState>,
    account: ConfirmedAccount,
    Json(body): Json<PasswordChangeStart>,
) -> Result<Json<RegistrationChallenge>, ApiError> {
    let response = state
        .secret
        .password
        .register(body.request.as_ref(), account.id.as_bytes())?;
    Ok(Json(RegistrationChallenge {
        attempt: state.account.password_changes.insert(account.id),
        account: account.id,
        response: response.into(),
    }))
}

/// Replaces the password in one step: if the connection breaks, either the old or the
/// new password works, never none. Usually the account key stays the same, so all records
/// and the recovery code keep working. With a renewal, it is replaced as well.
pub(crate) async fn password_finish(
    State(state): State<AppState>,
    account: ConfirmedAccount,
    Json(body): Json<PasswordChangeFinish>,
) -> Result<(Option<NewToken>, StatusCode), ApiError> {
    state
        .account
        .password_changes
        .take(body.attempt)
        .filter(|owner| *owner == account.id)
        .ok_or(ApiError::AttemptExpired)?;
    let password = auth::check_password(body.password)?;
    if let Some(renewal) = &body.renewal {
        auth::check_recovery(&renewal.recovery)?;
    }
    let mut transaction = state.pool.begin().await?;
    if body.renewal.is_some() {
        rotation::lock_memberships(&mut transaction, account.id).await?;
    }
    sqlx::query(
        "UPDATE accounts SET password_record = $2, kdf_memory_kib = $3, kdf_passes = $4,
            kdf_lanes = $5, password_wrapped_key = $6
         WHERE id = $1",
    )
    .bind(account.id)
    .bind(password.record)
    .bind(i64::from(password.kdf.memory_kib))
    .bind(i64::from(password.kdf.passes))
    .bind(i64::from(password.kdf.lanes))
    .bind(password.wrapped_key)
    .execute(&mut *transaction)
    .await?;
    let token = factors::credentials_changed(&mut transaction, &account).await?;
    // Every client still has the old account key in memory, so all of them must sign in.
    let token = if let Some(renewal) = body.renewal {
        store_recovery(&mut transaction, account.id, renewal.recovery).await?;
        rotation::replace(&mut transaction, account.id, renewal.keys).await?;
        Event::by(account.id, Kind::AccountKeyReplaced)
            .record(&mut transaction)
            .await?;
        None
    } else {
        Some(token)
    };
    Event::by(account.id, Kind::PasswordChanged)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    tracing::warn!(account = %account.id, "changed the master password");
    Ok((token, StatusCode::NO_CONTENT))
}

async fn store_recovery(
    connection: &mut PgConnection,
    account: Uuid,
    credential: RecoveryCredential,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE accounts SET recovery_verifier = $2, recovery_wrapped_key = $3 WHERE id = $1",
    )
    .bind(account)
    .bind(credential.verifier.0)
    .bind(credential.wrapped_account_key.0)
    .execute(connection)
    .await?;
    Ok(())
}

/// Replaces the recovery code. The old one stops working at once.
pub(crate) async fn renew_recovery(
    State(state): State<AppState>,
    account: ConfirmedAccount,
    Json(body): Json<RecoveryCredential>,
) -> Result<(NewToken, StatusCode), ApiError> {
    auth::check_recovery(&body)?;
    let mut transaction = state.pool.begin().await?;
    store_recovery(&mut transaction, account.id, body).await?;
    let token = factors::credentials_changed(&mut transaction, &account).await?;
    Event::by(account.id, Kind::RecoveryCodeRenewed)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    tracing::warn!(account = %account.id, "renewed the recovery code");
    Ok((token, StatusCode::NO_CONTENT))
}

pub(crate) async fn security(
    State(state): State<AppState>,
    account: CurrentAccount,
) -> Result<Json<AccountSecurity>, ApiError> {
    let summary = sqlx::query(
        "SELECT totp_secret IS NOT NULL AS totp,
            (SELECT count(*) FROM backup_codes WHERE account_id = id) AS backup_codes
         FROM accounts WHERE id = $1",
    )
    .bind(account.id)
    .fetch_one(&state.pool)
    .await?;
    let passkeys = sqlx::query(
        "SELECT id, name, extract(epoch FROM created_at)::bigint AS created_at,
            extract(epoch FROM last_used_at)::bigint AS last_used_at,
            wrapped_account_key IS NOT NULL AS unlocks
         FROM passkeys WHERE account_id = $1 ORDER BY passkeys.created_at, id",
    )
    .bind(account.id)
    .fetch_all(&state.pool)
    .await?
    .iter()
    .map(|row| {
        Ok(PasskeyEntry {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            created_at: row.try_get("created_at")?,
            last_used_at: row.try_get("last_used_at")?,
            unlocks: row.try_get("unlocks")?,
        })
    })
    .collect::<Result<_, sqlx::Error>>()?;
    let sessions = sqlx::query(
        "SELECT id, client, extract(epoch FROM created_at)::bigint AS created_at,
            extract(epoch FROM last_used_at)::bigint AS last_used_at
         FROM sessions
         WHERE account_id = $1 AND created_at > now() - interval '12 hours'
           AND last_used_at > now() - make_interval(mins =>
               (SELECT greatest(60, max_lock_minutes) FROM policies))
         ORDER BY sessions.last_used_at DESC, id",
    )
    .bind(account.id)
    .fetch_all(&state.pool)
    .await?
    .iter()
    .map(|row| {
        let id = row.try_get("id")?;
        Ok(SessionEntry {
            id,
            client: row.try_get("client")?,
            created_at: row.try_get("created_at")?,
            last_used_at: row.try_get("last_used_at")?,
            current: id == account.session,
        })
    })
    .collect::<Result<_, sqlx::Error>>()?;
    Ok(Json(AccountSecurity {
        totp: summary.try_get("totp")?,
        passkeys,
        backup_codes: unsigned(summary.try_get("backup_codes")?)?,
        sessions,
    }))
}

/// Ending a session needs no confirmation: it can only reduce access.
pub(crate) async fn end_session(
    State(state): State<AppState>,
    account: CurrentAccount,
    Path(session): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let ended = sqlx::query("DELETE FROM sessions WHERE id = $1 AND account_id = $2")
        .bind(session)
        .bind(account.id)
        .execute(&state.pool)
        .await?;
    if ended.rows_affected() == 1 {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound)
    }
}

pub(crate) async fn end_other_sessions(
    State(state): State<AppState>,
    account: CurrentAccount,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    sqlx::query("DELETE FROM sessions WHERE account_id = $1 AND id <> $2")
        .bind(account.id)
        .bind(account.session)
        .execute(&mut *transaction)
        .await?;
    connection::withdraw(&mut transaction, account.id).await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
