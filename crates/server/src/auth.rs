//! Registration, sign-in and recovery.

use std::time::Duration;

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use cyphrnex_protocol::{
    AccountKeys, Bytes, LoginChallenge, LoginFinish, LoginStart, PasswordCredential,
    RecoverAccount, RecoverChallenge, RecoverFinish, RecoverLookup, RecoverStart,
    RecoveryCredential, RegisterFinish, RegisterStart, RegistrationChallenge, Session,
    normalize_email,
    password::{KdfParams, ServerSignIn, registration_record},
};
use sha2::{Digest, Sha256};
use sqlx::{Row, postgres::PgRow};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::{
    AppState,
    admin::{self, Admission},
    error::ApiError,
    limits::{Attempts, Limiter},
    session::{self, CurrentAccount},
    vault::unsigned,
};

/// Attempts within [`WINDOW`] for one account from one address.
const MAX_PER_CLIENT: u32 = 10;
/// Attempts within [`WINDOW`] for one account from anywhere. Higher, because this
/// limit lets strangers lock someone out for a while.
const MAX_PER_ACCOUNT: u32 = 50;
const WINDOW: Duration = Duration::from_secs(15 * 60);
/// An encrypted key: format, nonce, key and tag.
const WRAPPED_KEY_LEN: usize = 73;

pub(crate) struct AuthState {
    /// Long enough to write down a recovery code.
    registrations: Attempts<PendingRegistration>,
    recoveries: Attempts<Uuid>,
    logins: Attempts<PendingLogin>,
    limiter: Limiter,
}

struct PendingRegistration {
    account: Uuid,
    email: String,
    admission: Admission,
}

struct PendingLogin {
    exchange: ServerSignIn,
    account: Option<Uuid>,
    limit_keys: [String; 2],
}

impl Default for AuthState {
    fn default() -> Self {
        Self {
            registrations: Attempts::new(Duration::from_secs(30 * 60)),
            recoveries: Attempts::new(Duration::from_secs(30 * 60)),
            logins: Attempts::new(Duration::from_secs(2 * 60)),
            limiter: Limiter::new(WINDOW),
        }
    }
}

impl AuthState {
    /// The server only learns of failed sign-ins if the client reports them, so
    /// every start counts and success resets the counters.
    fn limit(
        &self,
        action: &str,
        subject: &str,
        headers: &HeaderMap,
    ) -> Result<[String; 2], ApiError> {
        let keys = [
            format!("{action}:{subject}:{}", client_address(headers)),
            format!("{action}:{subject}"),
        ];
        let allowed = self.limiter.allow(&keys[0], MAX_PER_CLIENT)
            && self.limiter.allow(&keys[1], MAX_PER_ACCOUNT);
        if allowed {
            Ok(keys)
        } else {
            tracing::warn!(action, "too many attempts");
            Err(ApiError::TooManyAttempts)
        }
    }

    fn succeeded(&self, keys: &[String; 2]) {
        for key in keys {
            self.limiter.reset(key);
        }
    }
}

/// Set by Nginx, which overwrites whatever the client sent.
fn client_address(headers: &HeaderMap) -> &str {
    headers
        .get("x-real-ip")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
}

fn check_wrapped(keys: &[&Bytes]) -> Result<(), ApiError> {
    let valid = keys.iter().all(|key| key.0.len() == WRAPPED_KEY_LEN);
    valid.then_some(()).ok_or(ApiError::BadRequest)
}

struct CheckedPassword {
    record: Vec<u8>,
    kdf: KdfParams,
    wrapped_key: Vec<u8>,
}

fn check_password(credential: PasswordCredential) -> Result<CheckedPassword, ApiError> {
    check_wrapped(&[&credential.wrapped_account_key])?;
    if !credential.kdf.is_acceptable() {
        return Err(ApiError::BadRequest);
    }
    Ok(CheckedPassword {
        record: registration_record(credential.upload.as_ref())?,
        kdf: credential.kdf,
        wrapped_key: credential.wrapped_account_key.0,
    })
}

fn check_recovery(credential: &RecoveryCredential) -> Result<(), ApiError> {
    check_wrapped(&[&credential.wrapped_account_key])?;
    if credential.verifier.0.len() == 32 {
        Ok(())
    } else {
        Err(ApiError::BadRequest)
    }
}

pub(crate) async fn register_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RegisterStart>,
) -> Result<Json<RegistrationChallenge>, ApiError> {
    let email = normalize_email(&body.email).ok_or(ApiError::BadRequest)?;
    let keys = state.auth.limit("register", "", &headers)?;
    let admission = admin::check_code(&state, &email, &body.registration_code).await?;
    state.auth.succeeded(&keys);
    // Chosen here: a client must not get answers for someone else's account.
    let account = Uuid::new_v4();
    let response = state
        .secret
        .password
        .register(body.request.as_ref(), account.as_bytes())?;
    Ok(Json(RegistrationChallenge {
        attempt: state.auth.registrations.insert(PendingRegistration {
            account,
            email,
            admission,
        }),
        account,
        response: response.into(),
    }))
}

pub(crate) async fn register_finish(
    State(state): State<AppState>,
    Json(body): Json<RegisterFinish>,
) -> Result<StatusCode, ApiError> {
    let PendingRegistration {
        account,
        email,
        admission,
    } = state
        .auth
        .registrations
        .take(body.attempt)
        .ok_or(ApiError::AttemptExpired)?;
    let password = check_password(body.password)?;
    check_recovery(&body.recovery)?;
    let AccountKeys {
        key_version,
        sealing_public_key,
        wrapped_sealing_key,
        signing_public_key,
        wrapped_signing_key,
    } = body.keys;
    check_wrapped(&[
        &wrapped_sealing_key,
        &wrapped_signing_key,
        &body.personal.wrapped_key,
    ])?;
    let name_len = body.personal.name.0.len();
    let valid = key_version == 1
        && sealing_public_key.0.len() == 32
        && signing_public_key.0.len() == 32
        && body.personal.key_version == 1
        && body.personal.name_revision == 1
        && (1..=1024).contains(&name_len);
    if !valid {
        return Err(ApiError::BadRequest);
    }

    let mut transaction = state.pool.begin().await?;
    let administrator = admin::admit(&mut transaction, admission).await?;
    let created = sqlx::query(
        "INSERT INTO accounts (id, email, password_record, kdf_memory_kib, kdf_passes, kdf_lanes,
            password_wrapped_key, recovery_verifier, recovery_wrapped_key, key_version,
            sealing_public_key, wrapped_sealing_key, signing_public_key, wrapped_signing_key,
            administrator)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 1, $10, $11, $12, $13, $14)
         ON CONFLICT (email) DO NOTHING",
    )
    .bind(account)
    .bind(email)
    .bind(password.record)
    .bind(i64::from(password.kdf.memory_kib))
    .bind(i64::from(password.kdf.passes))
    .bind(i64::from(password.kdf.lanes))
    .bind(password.wrapped_key)
    .bind(body.recovery.verifier.0)
    .bind(body.recovery.wrapped_account_key.0)
    .bind(sealing_public_key.0)
    .bind(wrapped_sealing_key.0)
    .bind(signing_public_key.0)
    .bind(wrapped_signing_key.0)
    .bind(administrator)
    .execute(&mut *transaction)
    .await?;
    if created.rows_affected() == 0 {
        return Err(ApiError::EmailTaken);
    }
    let created = sqlx::query(
        "INSERT INTO collections (id, owner_account_id, key_version, wrapped_key, name, name_revision)
         VALUES ($1, $2, 1, $3, $4, 1) ON CONFLICT (id) DO NOTHING",
    )
    .bind(body.personal.id)
    .bind(account)
    .bind(body.personal.wrapped_key.0)
    .bind(body.personal.name.0)
    .execute(&mut *transaction)
    .await?;
    if created.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    transaction.commit().await?;
    tracing::info!(%account, administrator, "account registered");
    Ok(StatusCode::CREATED)
}

fn kdf_from(row: &PgRow) -> Result<KdfParams, ApiError> {
    Ok(KdfParams {
        memory_kib: unsigned(row.try_get("kdf_memory_kib")?)?,
        passes: unsigned(row.try_get("kdf_passes")?)?,
        lanes: unsigned(row.try_get("kdf_lanes")?)?,
    })
}

pub(crate) async fn login_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<LoginStart>,
) -> Result<Json<LoginChallenge>, ApiError> {
    let email = normalize_email(&body.email).ok_or(ApiError::BadRequest)?;
    let limit_keys = state.auth.limit("login", &email, &headers)?;
    let row = sqlx::query(
        "SELECT id, password_record, kdf_memory_kib, kdf_passes, kdf_lanes
         FROM accounts WHERE email = $1",
    )
    .bind(&email)
    .fetch_optional(&state.pool)
    .await?;
    let (account, record, kdf) = match &row {
        Some(row) => (
            Some(row.try_get("id")?),
            Some(row.try_get::<Vec<u8>, _>("password_record")?),
            kdf_from(row)?,
        ),
        None => (None, None, KdfParams::MINIMUM),
    };
    let id = account.unwrap_or_else(|| state.secret.invented_account(&email));
    let (exchange, response) =
        state
            .secret
            .password
            .sign_in(body.request.as_ref(), id.as_bytes(), record.as_deref())?;
    Ok(Json(LoginChallenge {
        attempt: state.auth.logins.insert(PendingLogin {
            exchange,
            account,
            limit_keys,
        }),
        response: response.into(),
        kdf,
    }))
}

pub(crate) async fn login_finish(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<LoginFinish>,
) -> Result<Response, ApiError> {
    let login = state
        .auth
        .logins
        .take(body.attempt)
        .ok_or(ApiError::AttemptExpired)?;
    login.exchange.finish(body.finalization.as_ref())?;
    let account = login.account.ok_or(ApiError::InvalidCredentials)?;
    state.auth.succeeded(&login.limit_keys);

    let row = sqlx::query(
        "SELECT email, password_wrapped_key, key_version, sealing_public_key, wrapped_sealing_key,
            signing_public_key, wrapped_signing_key, administrator, disabled
         FROM accounts WHERE id = $1",
    )
    .bind(account)
    .fetch_one(&state.pool)
    .await?;
    if row.try_get("disabled")? {
        return Err(ApiError::AccountDisabled);
    }
    let token = session::create(&state.pool, account).await?;
    let wants_token = session::wants_token(&headers);
    let body = Json(Session {
        administrator: row.try_get("administrator")?,
        account,
        email: row.try_get("email")?,
        wrapped_account_key: Bytes(row.try_get("password_wrapped_key")?),
        keys: AccountKeys {
            key_version: unsigned(row.try_get("key_version")?)?,
            sealing_public_key: Bytes(row.try_get("sealing_public_key")?),
            wrapped_sealing_key: Bytes(row.try_get("wrapped_sealing_key")?),
            signing_public_key: Bytes(row.try_get("signing_public_key")?),
            wrapped_signing_key: Bytes(row.try_get("wrapped_signing_key")?),
        },
        token: wants_token.then(|| token.clone()),
    });
    tracing::info!(%account, "signed in");
    if wants_token {
        Ok(body.into_response())
    } else {
        let cookie = session::set_cookie(&token)?;
        Ok(([(header::SET_COOKIE, cookie)], body).into_response())
    }
}

pub(crate) async fn logout(
    State(state): State<AppState>,
    account: CurrentAccount,
) -> Result<Response, ApiError> {
    account.end_session(&state.pool).await?;
    let clear = [(header::SET_COOKIE, session::clear_cookie())];
    Ok((StatusCode::NO_CONTENT, clear).into_response())
}

pub(crate) async fn recover_lookup(
    State(state): State<AppState>,
    Json(body): Json<RecoverLookup>,
) -> Result<Json<RecoverAccount>, ApiError> {
    let email = normalize_email(&body.email).ok_or(ApiError::BadRequest)?;
    let account = sqlx::query_scalar("SELECT id FROM accounts WHERE email = $1")
        .bind(&email)
        .fetch_optional(&state.pool)
        .await?
        .unwrap_or_else(|| state.secret.invented_account(&email));
    Ok(Json(RecoverAccount { account }))
}

pub(crate) async fn recover_start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RecoverStart>,
) -> Result<Json<RecoverChallenge>, ApiError> {
    let account = body.account;
    let keys = state
        .auth
        .limit("recover", &account.to_string(), &headers)?;
    let row = sqlx::query(
        "SELECT recovery_verifier, recovery_wrapped_key, key_version FROM accounts WHERE id = $1",
    )
    .bind(account)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(ApiError::InvalidCredentials)?;
    let verifier: Vec<u8> = row.try_get("recovery_verifier")?;
    if !bool::from(Sha256::digest(&body.proof.0).ct_eq(&verifier)) {
        return Err(ApiError::InvalidCredentials);
    }
    state.auth.succeeded(&keys);
    let response = state
        .secret
        .password
        .register(body.request.as_ref(), account.as_bytes())?;
    Ok(Json(RecoverChallenge {
        registration: RegistrationChallenge {
            attempt: state.auth.recoveries.insert(account),
            account,
            response: response.into(),
        },
        wrapped_account_key: Bytes(row.try_get("recovery_wrapped_key")?),
        key_version: unsigned(row.try_get("key_version")?)?,
    }))
}

pub(crate) async fn recover_finish(
    State(state): State<AppState>,
    Json(body): Json<RecoverFinish>,
) -> Result<StatusCode, ApiError> {
    let account = state
        .auth
        .recoveries
        .take(body.attempt)
        .ok_or(ApiError::AttemptExpired)?;
    let password = check_password(body.password)?;
    check_recovery(&body.recovery)?;
    let mut transaction = state.pool.begin().await?;
    sqlx::query(
        "UPDATE accounts SET password_record = $2, kdf_memory_kib = $3, kdf_passes = $4,
            kdf_lanes = $5, password_wrapped_key = $6, recovery_verifier = $7,
            recovery_wrapped_key = $8
         WHERE id = $1",
    )
    .bind(account)
    .bind(password.record)
    .bind(i64::from(password.kdf.memory_kib))
    .bind(i64::from(password.kdf.passes))
    .bind(i64::from(password.kdf.lanes))
    .bind(password.wrapped_key)
    .bind(body.recovery.verifier.0)
    .bind(body.recovery.wrapped_account_key.0)
    .execute(&mut *transaction)
    .await?;
    sqlx::query("DELETE FROM sessions WHERE account_id = $1")
        .bind(account)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    tracing::warn!(%account, "account recovered, all sessions ended");
    Ok(StatusCode::NO_CONTENT)
}
