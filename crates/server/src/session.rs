//! Sessions of signed-in clients.

use axum::{
    extract::{FromRequestParts, Request, State},
    http::{HeaderMap, HeaderValue, Method, header, request::Parts},
    middleware::Next,
    response::Response,
};
use data_encoding::BASE64URL_NOPAD;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{AppState, error::ApiError};

/// The prefix makes browsers insist on HTTPS and on this exact host.
const COOKIE: &str = "__Host-cyphrnex";
/// Sent by clients that cannot use cookies. Other websites cannot set it without
/// permission, which this server never gives.
const CLIENT_HEADER: &str = "x-cyphrnex-client";

/// Proof that a request belongs to a signed-in account.
pub(crate) struct CurrentAccount {
    pub(crate) id: Uuid,
    token_hash: Vec<u8>,
}

fn hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

fn cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(name, value)| (name == COOKIE).then_some(value))
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

pub(crate) fn wants_token(headers: &HeaderMap) -> bool {
    headers.contains_key(CLIENT_HEADER)
}

/// Creates a session and returns its token, which is not stored.
pub(crate) async fn create(pool: &PgPool, account: Uuid) -> Result<String, ApiError> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| ApiError::Internal)?;
    let token = BASE64URL_NOPAD.encode(&bytes);
    sqlx::query(
        "DELETE FROM sessions
         WHERE last_used_at < now() - interval '1 hour' OR created_at < now() - interval '12 hours'",
    )
    .execute(pool)
    .await?;
    sqlx::query("INSERT INTO sessions (token_hash, account_id) VALUES ($1, $2)")
        .bind(hash(&token))
        .bind(account)
        .execute(pool)
        .await?;
    Ok(token)
}

/// A cookie that ends with the browser session.
pub(crate) fn set_cookie(token: &str) -> Result<HeaderValue, ApiError> {
    HeaderValue::from_str(&format!(
        "{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict"
    ))
    .map_err(|_| ApiError::Internal)
}

pub(crate) fn clear_cookie() -> HeaderValue {
    HeaderValue::from_static(
        "__Host-cyphrnex=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
    )
}

impl CurrentAccount {
    pub(crate) async fn end_session(&self, pool: &PgPool) -> Result<(), ApiError> {
        sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
            .bind(&self.token_hash)
            .execute(pool)
            .await?;
        Ok(())
    }
}

impl FromRequestParts<AppState> for CurrentAccount {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = bearer(&parts.headers)
            .or_else(|| cookie(&parts.headers))
            .ok_or(ApiError::Unauthenticated)?;
        let token_hash = hash(token);
        let id = sqlx::query_scalar(
            "UPDATE sessions SET last_used_at = now()
             WHERE token_hash = $1
               AND last_used_at > now() - interval '1 hour'
               AND created_at > now() - interval '12 hours'
               AND NOT (SELECT disabled FROM accounts WHERE id = account_id)
             RETURNING account_id",
        )
        .bind(&token_hash)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(ApiError::Unauthenticated)?;
        Ok(Self { id, token_hash })
    }
}

/// Rejects changes that another website triggers in the browser of a signed-in
/// person. Cookies alone never authorize a change.
pub(crate) async fn check_origin(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let headers = request.headers();
    let reads = matches!(*request.method(), Method::GET | Method::HEAD);
    let same_origin = headers
        .get(header::ORIGIN)
        .is_some_and(|origin| origin.as_bytes() == state.origin.as_bytes());
    if reads || same_origin || wants_token(headers) {
        Ok(next.run(request).await)
    } else {
        Err(ApiError::ForeignOrigin)
    }
}
