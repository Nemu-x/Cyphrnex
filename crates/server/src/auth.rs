//! Registration, sign-in and recovery.

use std::time::Duration;

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use cyphrnex_protocol::{
    AccountKeys, Bytes, LoginChallenge, LoginFinish, LoginResult, LoginStart, PasswordCredential,
    RecoverAccount, RecoverChallenge, RecoverFinish, RecoverLookup, RecoverStart,
    RecoveryCredential, RegisterFinish, RegisterStart, RegistrationChallenge, SecondFactorFinish,
    Session, normalize_email,
    password::{KdfParams, ServerSignIn, registration_record},
};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row, postgres::PgRow};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::{
    AppState,
    admin::{self, Admission},
    company, connection,
    error::ApiError,
    events::{Event, Kind},
    factors::{self, PendingFactor},
    limits::{Attempts, Limiter},
    policies, recovery, rotation,
    session::{self, CurrentAccount},
    vault::unsigned,
};

/// Attempts within [`WINDOW`] for one account from one address.
const MAX_PER_CLIENT: u32 = 10;
/// Attempts within [`WINDOW`] for one account from anywhere. Higher, because this
/// limit lets strangers lock someone out for a while.
const MAX_PER_ACCOUNT: u32 = 50;
/// Wrong second factors within [`WINDOW`] for one account from anywhere. Only someone
/// who knows the password can cause them.
const MAX_SECOND_FACTORS: u32 = 10;
const WINDOW: Duration = Duration::from_secs(15 * 60);
/// An encrypted key: format, nonce, key and tag.
const WRAPPED_KEY_LEN: usize = 73;

pub(crate) struct AuthState {
    /// Long enough to write down a recovery code.
    registrations: Attempts<PendingRegistration>,
    recoveries: Attempts<PendingRecovery>,
    pub(crate) logins: Attempts<PendingLogin>,
    second_factors: Attempts<PendingFactor>,
    limiter: Limiter,
    /// Separate, so that strangers can never fill it.
    second_factor_limiter: Limiter,
}

struct PendingRegistration {
    account: Uuid,
    email: String,
    admission: Admission,
}

/// An account and the state of its credentials when an attempt started.
#[derive(Clone, Copy)]
pub(crate) struct Credentials {
    pub(crate) account: Uuid,
    pub(crate) version: i64,
}

struct PendingRecovery {
    credentials: Credentials,
    /// Set if officers of an organization made the code.
    request: Option<Uuid>,
}

pub(crate) struct PendingLogin {
    exchange: ServerSignIn,
    credentials: Option<Credentials>,
    limit_keys: [String; 2],
}

impl PendingLogin {
    /// Returns whose master password was proven.
    pub(crate) fn finish(
        self,
        finalization: &Bytes,
        auth: &AuthState,
    ) -> Result<Credentials, ApiError> {
        self.exchange.finish(finalization.as_ref())?;
        let credentials = self.credentials.ok_or(ApiError::InvalidCredentials)?;
        auth.succeeded(&self.limit_keys);
        Ok(credentials)
    }
}

impl Default for AuthState {
    fn default() -> Self {
        Self {
            registrations: Attempts::new(Duration::from_secs(30 * 60)),
            recoveries: Attempts::new(Duration::from_secs(30 * 60)),
            logins: Attempts::new(Duration::from_secs(2 * 60)),
            second_factors: Attempts::new(Duration::from_secs(5 * 60)),
            limiter: Limiter::new(WINDOW),
            second_factor_limiter: Limiter::new(WINDOW),
        }
    }
}

impl AuthState {
    /// The server only learns of failed sign-ins if the client reports them, so
    /// every start counts and success resets the counters.
    pub(crate) fn limit(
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

    pub(crate) fn succeeded(&self, keys: &[String; 2]) {
        for key in keys {
            self.limiter.reset(key);
        }
    }
}

/// Set by Nginx, which overwrites whatever the client sent.
pub(crate) fn client_address(headers: &HeaderMap) -> &str {
    headers
        .get("x-real-ip")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
}

pub(crate) fn check_wrapped(keys: &[&Bytes]) -> Result<(), ApiError> {
    let valid = keys.iter().all(|key| key.0.len() == WRAPPED_KEY_LEN);
    valid.then_some(()).ok_or(ApiError::BadRequest)
}

pub(crate) struct CheckedPassword {
    pub(crate) record: Vec<u8>,
    pub(crate) kdf: KdfParams,
    pub(crate) wrapped_key: Vec<u8>,
}

pub(crate) fn check_password(credential: PasswordCredential) -> Result<CheckedPassword, ApiError> {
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

pub(crate) fn check_recovery(credential: &RecoveryCredential) -> Result<(), ApiError> {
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
    // A person chose the setup code, so all guesses count together. Invitations have long
    // random codes. There, strangers must not use up the attempts of others.
    let needs_setup = admin::needs_setup(&state).await?;
    let subject = if needs_setup { "" } else { email.as_str() };
    let keys = state.auth.limit("register", subject, &headers)?;
    let proven = company::proven(&state, &headers);
    let admission = admin::check_code(&state, &email, &body.registration_code, proven).await?;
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
    let administrator = admin::admit(&mut transaction, admission.clone()).await?;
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
    if let Admission::Company(proven) = &admission {
        company::link_new(&mut transaction, proven, account).await?;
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
    Event::by(account, Kind::AccountCreated)
        .detail(if administrator { "administrator" } else { "" })
        .record(&mut transaction)
        .await?;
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
    challenge(&state, &email, &body.request, &headers)
        .await
        .map(Json)
}

/// Asks for proof of the master password.
pub(crate) async fn challenge(
    state: &AppState,
    email: &str,
    request: &Bytes,
    headers: &HeaderMap,
) -> Result<LoginChallenge, ApiError> {
    let limit_keys = state.auth.limit("login", email, headers)?;
    let row = sqlx::query(
        "SELECT id, credentials_version, password_record, kdf_memory_kib, kdf_passes, kdf_lanes
         FROM accounts WHERE email = $1",
    )
    .bind(email)
    .fetch_optional(&state.pool)
    .await?;
    let (credentials, record, kdf) = match &row {
        Some(row) => (
            Some(Credentials {
                account: row.try_get("id")?,
                version: row.try_get("credentials_version")?,
            }),
            Some(row.try_get::<Vec<u8>, _>("password_record")?),
            kdf_from(row)?,
        ),
        None => (None, None, KdfParams::MINIMUM),
    };
    let id = credentials.map_or_else(
        || state.secret.invented_account(email),
        |credentials| credentials.account,
    );
    let (exchange, response) =
        state
            .secret
            .password
            .sign_in(request.as_ref(), id.as_bytes(), record.as_deref())?;
    Ok(LoginChallenge {
        attempt: state.auth.logins.insert(PendingLogin {
            exchange,
            credentials,
            limit_keys,
        }),
        response: response.into(),
        kdf,
    })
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
    let credentials = login.finish(&body.finalization, &state.auth)?;

    let mut transaction = state.pool.begin().await?;
    // Checked before the second factor, so that nobody is asked for it in vain.
    check_credentials(&mut transaction, credentials).await?;
    let account = credentials.account;
    if let Some(code) = &body.connection_code {
        return connect(&state, transaction, account, code, &headers).await;
    }
    let proven = company::proven(&state, &headers);
    if let Err(error) = company::check(&mut transaction, proven.as_ref(), account).await {
        return Err(refused_by_company(&state, transaction, account, error).await);
    }
    if let Some((pending, mut challenge)) =
        PendingFactor::required(&state, &mut transaction, credentials).await?
    {
        // Nothing is linked before the second factor is proven as well.
        transaction.rollback().await?;
        challenge.attempt = state.auth.second_factors.insert(pending);
        let result = LoginResult {
            session: None,
            second_factor: Some(challenge),
        };
        return Ok(Json(result).into_response());
    }
    let response = open_session(&mut transaction, credentials.account, &headers, None).await?;
    transaction.commit().await?;
    company::used(&state, &headers);
    Ok(response)
}

/// Completes a sign-in with a code from the web vault, see [`connection`].
async fn connect(
    state: &AppState,
    mut transaction: sqlx::Transaction<'static, sqlx::Postgres>,
    account: Uuid,
    code: &str,
    headers: &HeaderMap,
) -> Result<Response, ApiError> {
    let subject = account.to_string();
    let limiter = &state.auth.second_factor_limiter;
    if !limiter.allow(&subject, MAX_SECOND_FACTORS) {
        tracing::warn!(%account, "too many second factors");
        return Err(ApiError::TooManyAttempts);
    }
    let since = connection::redeem(&mut transaction, account, code).await?;
    if since.is_none() {
        tracing::warn!(%account, "wrong connection code");
        Event::by(account, Kind::WrongSecondFactor)
            .record(&mut transaction)
            .await?;
        transaction.commit().await?;
        return Err(ApiError::WrongCode);
    }
    Event::by(account, Kind::ConnectionCodeUsed)
        .detail(&session::describe(headers))
        .record(&mut transaction)
        .await?;
    let response = open_session(&mut transaction, account, headers, since).await?;
    transaction.commit().await?;
    limiter.forgive(&subject);
    Ok(response)
}

pub(crate) async fn second_factor(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SecondFactorFinish>,
) -> Result<Response, ApiError> {
    let mut pending = state
        .auth
        .second_factors
        .take(body.attempt)
        .ok_or(ApiError::AttemptExpired)?;
    let credentials = pending.credentials;
    let subject = credentials.account.to_string();
    let limiter = &state.auth.second_factor_limiter;
    if !limiter.allow(&subject, MAX_SECOND_FACTORS) {
        tracing::warn!(account = %credentials.account, "too many second factors");
        return Err(ApiError::TooManyAttempts);
    }

    let mut transaction = state.pool.begin().await?;
    check_credentials(&mut transaction, credentials).await?;
    if !factors::verify(&state, &mut transaction, &mut pending, &body).await? {
        tracing::warn!(account = %credentials.account, "wrong second factor");
        Event::by(credentials.account, Kind::WrongSecondFactor)
            .record(&mut transaction)
            .await?;
        transaction.commit().await?;
        if pending.may_try_again() {
            state.auth.second_factors.put_back(body.attempt, pending);
        }
        return Err(ApiError::WrongCode);
    }
    let proven = company::proven(&state, &headers);
    let account = credentials.account;
    if let Err(error) = company::check(&mut transaction, proven.as_ref(), account).await {
        return Err(refused_by_company(&state, transaction, account, error).await);
    }
    let response = open_session(&mut transaction, credentials.account, &headers, None).await?;
    transaction.commit().await?;
    company::used(&state, &headers);
    // Not reset: the owner signing in must not give an attacker more attempts.
    limiter.forgive(&subject);
    Ok(response)
}

/// Takes back what the sign-in changed, such as a used backup code. That somebody knew the
/// master password stays in the log.
async fn refused_by_company(
    state: &AppState,
    transaction: sqlx::Transaction<'static, sqlx::Postgres>,
    account: Uuid,
    error: ApiError,
) -> ApiError {
    if !matches!(error, ApiError::CompanySignInRequired) {
        return error;
    }
    let recorded = async {
        transaction.rollback().await?;
        company::record_missing(&mut *state.pool.acquire().await?, account).await
    };
    recorded.await.err().unwrap_or(error)
}

/// Fails if the credentials changed since the attempt started. Holds changes back
/// until the transaction ends, so that they also end the session it creates.
async fn check_credentials(
    connection: &mut PgConnection,
    credentials: Credentials,
) -> Result<(), ApiError> {
    let disabled: bool = sqlx::query_scalar(
        "SELECT disabled FROM accounts WHERE id = $1 AND credentials_version = $2 FOR SHARE",
    )
    .bind(credentials.account)
    .bind(credentials.version)
    .fetch_optional(connection)
    .await?
    .ok_or(ApiError::AttemptExpired)?;
    if disabled {
        Err(ApiError::AccountDisabled)
    } else {
        Ok(())
    }
}

async fn open_session(
    connection: &mut PgConnection,
    account: Uuid,
    headers: &HeaderMap,
    since: Option<i64>,
) -> Result<Response, ApiError> {
    let row = sqlx::query(
        "SELECT email, password_wrapped_key, key_version, sealing_public_key, wrapped_sealing_key,
            signing_public_key, wrapped_signing_key, administrator,
            required AND NOT enrolled AS enrolment_required
         FROM accounts JOIN second_factors ON account_id = id WHERE id = $1",
    )
    .bind(account)
    .fetch_one(&mut *connection)
    .await?;
    let policies = policies::load(&mut *connection).await?;
    let token = session::create(&mut *connection, account, headers, since).await?;
    Event::by(account, Kind::SignedIn)
        .detail(&session::describe(headers))
        .record(connection)
        .await?;
    let wants_token = session::wants_token(headers);
    let session = Session {
        administrator: row.try_get("administrator")?,
        account,
        email: row.try_get("email")?,
        wrapped_account_key: Bytes(row.try_get("password_wrapped_key")?),
        keys: rotation::account_keys(&row)?,
        policies,
        enrolment_required: row.try_get("enrolment_required")?,
        token: wants_token.then(|| token.clone()),
    };
    let body = Json(LoginResult {
        session: Some(session),
        second_factor: None,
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
        "SELECT recovery_verifier, recovery_wrapped_key, key_version, credentials_version
         FROM accounts WHERE id = $1",
    )
    .bind(account)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(ApiError::InvalidCredentials)?;
    let proof = Sha256::digest(&body.proof.0);
    let matches = |verifier: Vec<u8>| bool::from(proof.as_slice().ct_eq(&verifier));
    let (request, wrapped_key) = if matches(row.try_get("recovery_verifier")?) {
        (None, row.try_get("recovery_wrapped_key")?)
    } else {
        // Or the code that officers of an organization made.
        let rows = sqlx::query(
            "SELECT id, verifier, wrapped_key FROM recovery_requests
             WHERE account_id = $1 AND verifier IS NOT NULL AND expires_at > now()",
        )
        .bind(account)
        .fetch_all(&state.pool)
        .await?;
        let mut found = None;
        for row in &rows {
            if matches(row.try_get("verifier")?) {
                found = Some((Some(row.try_get("id")?), row.try_get("wrapped_key")?));
            }
        }
        found.ok_or(ApiError::InvalidCredentials)?
    };
    let material = if request.is_some() {
        let mut connection = state.pool.acquire().await?;
        Some(rotation::material(&mut connection, account).await?)
    } else {
        None
    };
    state.auth.succeeded(&keys);
    let response = state
        .secret
        .password
        .register(body.request.as_ref(), account.as_bytes())?;
    Ok(Json(RecoverChallenge {
        registration: RegistrationChallenge {
            attempt: state.auth.recoveries.insert(PendingRecovery {
                credentials: Credentials {
                    account,
                    version: row.try_get("credentials_version")?,
                },
                request,
            }),
            account,
            response: response.into(),
        },
        wrapped_account_key: Bytes(wrapped_key),
        key_version: unsigned(row.try_get("key_version")?)?,
        material,
    }))
}

pub(crate) async fn recover_finish(
    State(state): State<AppState>,
    Json(body): Json<RecoverFinish>,
) -> Result<StatusCode, ApiError> {
    let PendingRecovery {
        credentials: Credentials { account, version },
        request,
    } = state
        .auth
        .recoveries
        .take(body.attempt)
        .ok_or(ApiError::AttemptExpired)?;
    // Officers could read the account key, so keeping it is not an option.
    if request.is_some() != body.keys.is_some() {
        return Err(ApiError::BadRequest);
    }
    let password = check_password(body.password)?;
    check_recovery(&body.recovery)?;
    let mut transaction = state.pool.begin().await?;
    // The second factor stays: a recovery code must not become a way around it.
    let changed = sqlx::query(
        "UPDATE accounts SET password_record = $2, kdf_memory_kib = $3, kdf_passes = $4,
            kdf_lanes = $5, password_wrapped_key = $6, recovery_verifier = $7,
            recovery_wrapped_key = $8, credentials_version = credentials_version + 1
         WHERE id = $1 AND credentials_version = $9",
    )
    .bind(account)
    .bind(password.record)
    .bind(i64::from(password.kdf.memory_kib))
    .bind(i64::from(password.kdf.passes))
    .bind(i64::from(password.kdf.lanes))
    .bind(password.wrapped_key)
    .bind(body.recovery.verifier.0)
    .bind(body.recovery.wrapped_account_key.0)
    .bind(version)
    .execute(&mut *transaction)
    .await?;
    if changed.rows_affected() == 0 {
        return Err(ApiError::AttemptExpired);
    }
    if let Some(request) = request {
        // It may have expired or been cancelled in the meantime.
        let organization: Uuid = sqlx::query_scalar(
            "DELETE FROM recovery_requests WHERE id = $1 AND expires_at > now()
             RETURNING organization_id",
        )
        .bind(request)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(ApiError::AttemptExpired)?;
        Event::by(account, Kind::RecoveryCompleted)
            .organization(organization)
            .record(&mut transaction)
            .await?;
    }
    recovery::cancel_all(&mut transaction, account).await?;
    if let Some(keys) = body.keys {
        rotation::replace(&mut transaction, account, keys).await?;
    }
    sqlx::query("DELETE FROM sessions WHERE account_id = $1")
        .bind(account)
        .execute(&mut *transaction)
        .await?;
    Event::by(account, Kind::AccountRecovered)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    tracing::warn!(%account, "account recovered, all sessions ended");
    Ok(StatusCode::NO_CONTENT)
}
