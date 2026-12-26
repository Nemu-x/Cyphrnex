//! Codes for connecting another client, see ADR 0016.
//!
//! Somebody who is signed in to the web vault gets a code there, and enters it in the
//! browser extension together with the master password. The code replaces the second factor
//! and the company account, because the session in the web vault already proved what the
//! server asked for. It never replaces the master password.

use axum::{Json, extract::State, http::StatusCode};
use cyphrnex_protocol::ConnectionCode;
use sqlx::PgConnection;
use uuid::Uuid;

use crate::{
    AppState,
    error::ApiError,
    events::{Event, Kind},
    factors::{code_hash, random_code},
    session::ConfirmedAccount,
};

/// Creates a code and invalidates the previous one.
pub(crate) async fn create(
    State(state): State<AppState>,
    account: ConfirmedAccount,
) -> Result<(StatusCode, Json<ConnectionCode>), ApiError> {
    let code = random_code()?;
    let mut transaction = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO connection_codes (account_id, code_hash, session_id) VALUES ($1, $2, $3)
         ON CONFLICT (account_id) DO UPDATE SET code_hash = excluded.code_hash,
            session_id = excluded.session_id, created_at = now()",
    )
    .bind(account.id)
    .bind(code_hash(&code))
    .bind(account.session)
    .execute(&mut *transaction)
    .await?;
    Event::by(account.id, Kind::ConnectionCodeCreated)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok((StatusCode::CREATED, Json(ConnectionCode { code })))
}

/// Withdraws an unused code. Whoever ends all other sessions does not expect a new one.
pub(crate) async fn withdraw(
    connection: &mut PgConnection,
    account: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM connection_codes WHERE account_id = $1")
        .bind(account)
        .execute(connection)
        .await?;
    Ok(())
}

/// Uses a code up. Returns when the session began that asked for it: the new one must not
/// last longer, or people could pass on a session for ever without the company account.
pub(crate) async fn redeem(
    connection: &mut PgConnection,
    account: Uuid,
    code: &str,
) -> Result<Option<i64>, ApiError> {
    let since = sqlx::query_scalar(
        "DELETE FROM connection_codes c USING sessions s
         WHERE c.account_id = $1 AND c.code_hash = $2 AND s.id = c.session_id
           AND c.created_at > now() - interval '5 minutes'
           AND s.created_at > now() - interval '12 hours'
         RETURNING floor(extract(epoch FROM s.created_at))::bigint",
    )
    .bind(account)
    .bind(code_hash(code))
    .fetch_optional(connection)
    .await?;
    Ok(since)
}
