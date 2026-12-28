//! Sessions of signed-in clients.

use axum::{
    extract::{FromRequestParts, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, header, request::Parts},
    middleware::Next,
    response::{IntoResponseParts, Response, ResponseParts},
};
use data_encoding::BASE64URL_NOPAD;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

use crate::{AppState, error::ApiError};

/// The prefix makes browsers insist on HTTPS and on this exact host.
const COOKIE: &str = "__Host-cyphrnex";
/// Sent by clients that cannot use cookies. Other websites cannot set it without
/// permission, which this server never gives.
const CLIENT_HEADER: &str = "x-cyphrnex-client";
/// The account a client has unlocked. Tabs share their cookie, so without it a tab
/// could change an account that somebody else signed in to in the meantime.
const ACCOUNT_HEADER: &str = "x-cyphrnex-account";
/// Carries a replaced token to clients that cannot use cookies.
const TOKEN_HEADER: HeaderName = HeaderName::from_static("x-cyphrnex-token");

/// Proof that a request belongs to a signed-in account.
pub(crate) struct CurrentAccount {
    pub(crate) id: Uuid,
    /// Identifies the session. Not its token.
    pub(crate) session: Uuid,
    wants_token: bool,
}

/// The account also proved recently that it knows the master password, or has a passkey
/// that opens the vault. Needed for every change of how the account is opened.
pub(crate) struct ConfirmedAccount {
    pub(crate) id: Uuid,
    pub(crate) session: Uuid,
    wants_token: bool,
}

/// A replaced session token, to be added to the response.
pub(crate) struct NewToken {
    token: String,
    wants_token: bool,
}

impl IntoResponseParts for NewToken {
    type Error = ApiError;

    fn into_response_parts(self, mut parts: ResponseParts) -> Result<ResponseParts, ApiError> {
        let (name, value) = if self.wants_token {
            let token = HeaderValue::from_str(&self.token).map_err(|_| ApiError::Internal)?;
            (TOKEN_HEADER, token)
        } else {
            (header::SET_COOKIE, set_cookie(&self.token)?)
        };
        parts.headers_mut().insert(name, value);
        Ok(parts)
    }
}

fn hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

pub(crate) fn cookie<'a>(headers: &'a HeaderMap, wanted: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(name, value)| (name == wanted).then_some(value))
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

/// Recognizes the browser roughly, so that people can tell their sessions apart.
/// The header itself is not kept: it would identify a device rather precisely.
pub(crate) fn describe(headers: &HeaderMap) -> String {
    let agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let find = |known: &[(&str, &'static str)]| {
        known
            .iter()
            .find(|(mark, _)| agent.contains(mark))
            .map(|(_, name)| *name)
    };
    // Order matters: most browsers also claim to be older ones.
    let browser = find(&[
        ("Edg", "Edge"),
        ("OPR/", "Opera"),
        ("Firefox/", "Firefox"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
    ]);
    let system = find(&[
        ("Android", "Android"),
        ("iPhone", "iOS"),
        ("iPad", "iPadOS"),
        ("Windows", "Windows"),
        ("Mac OS X", "macOS"),
        ("Linux", "Linux"),
    ]);
    let client = headers
        .get(CLIENT_HEADER)
        .map(|name| match name.as_bytes() {
            b"desktop" => "Desktop",
            _ => "Extension",
        });
    let parts: Vec<_> = [client, browser, system].into_iter().flatten().collect();
    parts.join(", ")
}

fn random_token() -> Result<String, ApiError> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| ApiError::Internal)?;
    Ok(BASE64URL_NOPAD.encode(&bytes))
}

/// Replaces the token of a session, so that a stolen copy never gains the rights that
/// the session is about to get. Fails if the session ended in the meantime: then nothing
/// that was done with it may be stored any more.
async fn replace_token(
    connection: &mut PgConnection,
    session: Uuid,
    wants_token: bool,
) -> Result<NewToken, ApiError> {
    let token = random_token()?;
    let replaced = sqlx::query("UPDATE sessions SET token_hash = $2 WHERE id = $1")
        .bind(session)
        .bind(hash(&token))
        .execute(connection)
        .await?;
    if replaced.rows_affected() == 0 {
        return Err(ApiError::Unauthenticated);
    }
    Ok(NewToken { token, wants_token })
}

/// Creates a session and returns its token, which is not stored. A session that began
/// with another one, at the time `since`, also ends with it.
pub(crate) async fn create(
    connection: &mut PgConnection,
    account: Uuid,
    headers: &HeaderMap,
    since: Option<i64>,
) -> Result<String, ApiError> {
    let token = random_token()?;
    sqlx::query(
        "INSERT INTO sessions (token_hash, account_id, client, created_at)
         VALUES ($1, $2, $3, coalesce(to_timestamp($4::bigint), now()))",
    )
    .bind(hash(&token))
    .bind(account)
    .bind(describe(headers))
    .bind(since)
    .execute(connection)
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

impl ConfirmedAccount {
    /// See [`replace_token`].
    pub(crate) async fn replace_token(
        &self,
        connection: &mut PgConnection,
    ) -> Result<NewToken, ApiError> {
        replace_token(connection, self.session, self.wants_token).await
    }
}

impl CurrentAccount {
    /// See [`replace_token`].
    pub(crate) async fn replace_token(
        &self,
        connection: &mut PgConnection,
    ) -> Result<NewToken, ApiError> {
        replace_token(connection, self.session, self.wants_token).await
    }

    pub(crate) async fn end_session(&self, pool: &PgPool) -> Result<(), ApiError> {
        sqlx::query("DELETE FROM sessions WHERE id = $1")
            .bind(self.session)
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
            .or_else(|| cookie(&parts.headers, COOKIE))
            .ok_or(ApiError::Unauthenticated)?;
        let token_hash = hash(token);
        // Clients that may stay open longer than an hour need a session as long.
        let row = sqlx::query(
            "UPDATE sessions SET last_used_at = now()
             WHERE token_hash = $1
               AND last_used_at > now() - make_interval(mins =>
                   (SELECT greatest(60, max_lock_minutes) FROM policies))
               AND created_at > now() - interval '12 hours'
               AND NOT (SELECT disabled FROM accounts WHERE id = account_id)
             RETURNING account_id, id",
        )
        .bind(&token_hash)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(ApiError::Unauthenticated)?;
        let id: Uuid = row.try_get("account_id")?;
        if let Some(expected) = parts.headers.get(ACCOUNT_HEADER)
            && expected.as_bytes() != id.to_string().as_bytes()
        {
            return Err(ApiError::Unauthenticated);
        }
        Ok(Self {
            id,
            session: row.try_get("id")?,
            wants_token: wants_token(&parts.headers),
        })
    }
}

impl FromRequestParts<AppState> for ConfirmedAccount {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let CurrentAccount {
            id,
            session,
            wants_token,
        } = CurrentAccount::from_request_parts(parts, state).await?;
        let recent: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM sessions
             WHERE id = $1 AND confirmed_at > now() - interval '10 minutes')",
        )
        .bind(session)
        .fetch_one(&state.pool)
        .await?;
        if recent {
            Ok(Self {
                id,
                session,
                wants_token,
            })
        } else {
            Err(ApiError::ConfirmationRequired)
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describes_browsers_without_details() {
        let describe = |agent: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::USER_AGENT, HeaderValue::from_static(agent));
            describe(&headers)
        };
        for (agent, expected) in [
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
                 Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0",
                "Edge, Windows",
            ),
            (
                "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
                "Firefox, Linux",
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 \
                 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
                "Safari, iOS",
            ),
            ("<script>", ""),
        ] {
            assert_eq!(describe(agent), expected);
        }
        let mut headers = HeaderMap::new();
        let agent = HeaderValue::from_static("Cyphrnex/0.1.0 (Windows)");
        headers.insert(header::USER_AGENT, agent);
        for (client, expected) in [
            ("desktop", "Desktop, Windows"),
            ("<script>", "Extension, Windows"),
        ] {
            headers.insert(CLIENT_HEADER, HeaderValue::from_static(client));
            assert_eq!(super::describe(&headers), expected);
        }
    }
}
