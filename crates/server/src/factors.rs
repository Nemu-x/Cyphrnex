//! Second factors for signing in: authenticator app, passkeys and backup codes.
//!
//! They protect the sign-in to this server. They have nothing to do with the
//! authenticator entries people keep in their vaults, which the server cannot read.
//! A passkey can do more: it can keep a copy of the account key that only it opens, and
//! replace the master password. See ADR 0024.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use cyphrnex_protocol::{
    BackupCodes, Bytes, PasskeyAnswer, PasskeyChallenge, PasskeyConfirm, PasskeyEnrolment,
    SecondFactorChallenge, SecondFactorFinish, TotpConfirm, TotpEnrolment,
};
use data_encoding::BASE32_NOPAD;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Webauthn, WebauthnBuilder,
};
use zeroize::Zeroizing;

use crate::{
    AppState,
    auth::{self, Credentials},
    connection,
    error::ApiError,
    events::{Event, Kind},
    limits::Attempts,
    secret::Purpose,
    session::{ConfirmedAccount, NewToken},
};

const TOTP_SECRET_LEN: usize = 20;
const BACKUP_CODES: usize = 10;
/// 80 random bits.
const CODE_LEN: usize = 10;
/// Wrong answers within one sign-in.
const MAX_TRIES: u8 = 5;
const MAX_PASSKEYS: i64 = 20;

type TotpSecret = Zeroizing<[u8; TOTP_SECRET_LEN]>;

pub(crate) struct FactorState {
    /// None if the server is reached through an IP address, which passkeys do not support.
    webauthn: Option<Webauthn>,
    totp_enrolments: Attempts<(Uuid, TotpSecret)>,
    passkey_enrolments: Attempts<(Uuid, PasskeyRegistration)>,
    pub(crate) unlocks: Attempts<PendingUnlock>,
}

impl FactorState {
    pub(crate) fn new(origin: &str) -> Self {
        let webauthn = Url::parse(origin).ok().and_then(|origin| {
            WebauthnBuilder::new(origin.domain()?, &origin)
                .and_then(|builder| builder.rp_name("Cyphrnex").build())
                .ok()
        });
        if webauthn.is_none() {
            tracing::warn!("passkeys are not available, because the origin has no domain name");
        }
        Self {
            webauthn,
            totp_enrolments: Attempts::new(Duration::from_secs(15 * 60)),
            passkey_enrolments: Attempts::new(Duration::from_secs(5 * 60)),
            unlocks: Attempts::new(Duration::from_secs(5 * 60)),
        }
    }
}

/// A vault that waits for the passkey that opens it.
pub(crate) struct PendingUnlock {
    pub(crate) credentials: Credentials,
    /// The locked session, or none if somebody signs in after proving a company account.
    pub(crate) session: Option<Uuid>,
    challenge: PasskeyAuthentication,
}

/// A sign-in that waits for the second factor.
pub(crate) struct PendingFactor {
    pub(crate) credentials: Credentials,
    passkey: Option<PasskeyAuthentication>,
    tries: u8,
}

impl PendingFactor {
    /// None if the account has no second factor.
    pub(crate) async fn required(
        state: &AppState,
        connection: &mut PgConnection,
        credentials: Credentials,
    ) -> Result<Option<(Self, SecondFactorChallenge)>, ApiError> {
        let account = credentials.account;
        let totp: bool =
            sqlx::query_scalar("SELECT totp_secret IS NOT NULL FROM accounts WHERE id = $1")
                .bind(account)
                .fetch_one(&mut *connection)
                .await?;
        let passkeys = passkeys(connection, account).await?;
        if !totp && passkeys.is_empty() {
            return Ok(None);
        }
        let passkeys: Vec<_> = passkeys.into_iter().map(|(_, passkey)| passkey).collect();
        let (options, passkey) = match &state.factors.webauthn {
            Some(webauthn) if !passkeys.is_empty() => {
                let (options, passkey) = webauthn
                    .start_passkey_authentication(&passkeys)
                    .map_err(|_| ApiError::Internal)?;
                (Some(to_json(&options)?), Some(passkey))
            }
            _ => (None, None),
        };
        let pending = Self {
            credentials,
            passkey,
            tries: 0,
        };
        let challenge = SecondFactorChallenge {
            // Known once the attempt is stored.
            attempt: Uuid::nil(),
            totp,
            passkey: options,
        };
        Ok(Some((pending, challenge)))
    }

    pub(crate) fn may_try_again(&self) -> bool {
        self.tries < MAX_TRIES
    }
}

fn to_json(value: &impl serde::Serialize) -> Result<Value, ApiError> {
    serde_json::to_value(value).map_err(|_| ApiError::Internal)
}

async fn passkeys(
    connection: &mut PgConnection,
    account: Uuid,
) -> Result<Vec<(Uuid, Passkey)>, ApiError> {
    sqlx::query("SELECT id, credential FROM passkeys WHERE account_id = $1 ORDER BY created_at, id")
        .bind(account)
        .fetch_all(connection)
        .await?
        .iter()
        .map(|row| {
            let credential: &str = row.try_get("credential")?;
            let passkey = serde_json::from_str(credential).map_err(|_| ApiError::Internal)?;
            Ok((row.try_get("id")?, passkey))
        })
        .collect()
}

/// Checks one answer and uses it up.
pub(crate) async fn verify(
    state: &AppState,
    connection: &mut PgConnection,
    pending: &mut PendingFactor,
    answer: &SecondFactorFinish,
) -> Result<bool, ApiError> {
    pending.tries += 1;
    let account = pending.credentials.account;
    match (&answer.code, &answer.passkey) {
        (Some(code), None) => {
            let code: Zeroizing<String> = code
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '-')
                .collect::<String>()
                .into();
            if code.len() == 6 && code.bytes().all(|byte| byte.is_ascii_digit()) {
                verify_totp(state, connection, account, &code).await
            } else {
                use_backup_code(connection, account, &code).await
            }
        }
        // A challenge is answered once.
        (None, Some(credential)) => match (&state.factors.webauthn, pending.passkey.take()) {
            (Some(webauthn), Some(challenge)) => {
                verify_passkey(webauthn, connection, account, &challenge, credential)
                    .await
                    .map(|used| used.is_some())
            }
            _ => Ok(false),
        },
        _ => Err(ApiError::BadRequest),
    }
}

/// Returns the time step a code belongs to, one step early or late at most.
fn totp_step(secret: &TotpSecret, code: &str) -> Option<i64> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let totp = totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_step_duration(30)
        .with_skew(1)
        .with_secret(secret.as_slice())
        .build()
        .ok()?;
    i64::try_from(totp.check(code, now)?).ok()
}

async fn verify_totp(
    state: &AppState,
    connection: &mut PgConnection,
    account: Uuid,
    code: &str,
) -> Result<bool, ApiError> {
    let sealed: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT totp_secret FROM accounts WHERE id = $1")
            .bind(account)
            .fetch_one(&mut *connection)
            .await?;
    let Some(sealed) = sealed else {
        return Ok(false);
    };
    let secret = state.secret.open(Purpose::SecondFactor, &sealed, account)?;
    let secret = TotpSecret::new(
        secret
            .as_slice()
            .try_into()
            .map_err(|_| ApiError::Internal)?,
    );
    let Some(step) = totp_step(&secret, code) else {
        return Ok(false);
    };
    // Someone who watched the code being typed cannot use it again.
    let used = sqlx::query(
        "UPDATE accounts SET totp_last_step = $2 WHERE id = $1 AND totp_last_step < $2",
    )
    .bind(account)
    .bind(step)
    .execute(connection)
    .await?;
    Ok(used.rows_affected() == 1)
}

/// Ignores separators and case, as people type codes in different ways.
pub(crate) fn code_hash(code: &str) -> Vec<u8> {
    let mut code: String = code.chars().filter(char::is_ascii_alphanumeric).collect();
    code.make_ascii_uppercase();
    Sha256::digest(code.as_bytes()).to_vec()
}

async fn use_backup_code(
    connection: &mut PgConnection,
    account: Uuid,
    code: &str,
) -> Result<bool, ApiError> {
    let used = sqlx::query("DELETE FROM backup_codes WHERE account_id = $1 AND code_hash = $2")
        .bind(account)
        .bind(code_hash(code))
        .execute(&mut *connection)
        .await?;
    let used = used.rows_affected() == 1;
    if used {
        Event::by(account, Kind::BackupCodeUsed)
            .record(connection)
            .await?;
        tracing::warn!(%account, "used a backup code");
    }
    Ok(used)
}

async fn verify_passkey(
    webauthn: &Webauthn,
    connection: &mut PgConnection,
    account: Uuid,
    challenge: &PasskeyAuthentication,
    credential: &Value,
) -> Result<Option<Uuid>, ApiError> {
    let Ok(credential) = serde_json::from_value::<PublicKeyCredential>(credential.clone()) else {
        return Err(ApiError::BadRequest);
    };
    let Ok(result) = webauthn.finish_passkey_authentication(&credential, challenge) else {
        return Ok(None);
    };
    // It may have been removed since the challenge.
    for (id, mut passkey) in passkeys(connection, account).await? {
        if passkey.update_credential(&result).is_some() {
            let credential = serde_json::to_string(&passkey).map_err(|_| ApiError::Internal)?;
            sqlx::query("UPDATE passkeys SET credential = $2, last_used_at = now() WHERE id = $1")
                .bind(id)
                .bind(credential)
                .execute(connection)
                .await?;
            return Ok(Some(id));
        }
    }
    Ok(None)
}

/// Asks for one of the passkeys that open the vault. Fails if there is none.
pub(crate) async fn ask_to_unlock(
    state: &AppState,
    connection: &mut PgConnection,
    credentials: Credentials,
    session: Option<Uuid>,
) -> Result<PasskeyChallenge, ApiError> {
    let webauthn = state
        .factors
        .webauthn
        .as_ref()
        .ok_or(ApiError::PasskeysUnavailable)?;
    let opening: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM passkeys WHERE account_id = $1 AND wrapped_account_key IS NOT NULL",
    )
    .bind(credentials.account)
    .fetch_all(&mut *connection)
    .await?;
    let mut allowed = passkeys(connection, credentials.account).await?;
    allowed.retain(|(id, _)| opening.contains(id));
    if allowed.is_empty() {
        return Err(ApiError::NotFound);
    }
    let allowed: Vec<_> = allowed.into_iter().map(|(_, passkey)| passkey).collect();
    let (options, challenge) = webauthn
        .start_passkey_authentication(&allowed)
        .map_err(|_| ApiError::Internal)?;
    let options = to_json(&options)?;
    let attempt = state.factors.unlocks.insert(PendingUnlock {
        credentials,
        session,
        challenge,
    });
    Ok(PasskeyChallenge { attempt, options })
}

/// Checks the answer to [`ask_to_unlock`]. Returns the account key that only this passkey
/// opens, or nothing for a wrong answer.
pub(crate) async fn unlocked(
    state: &AppState,
    connection: &mut PgConnection,
    pending: &PendingUnlock,
    answer: &PasskeyAnswer,
) -> Result<Option<Bytes>, ApiError> {
    let webauthn = state.factors.webauthn.as_ref();
    let webauthn = webauthn.ok_or(ApiError::PasskeysUnavailable)?;
    let account = pending.credentials.account;
    let used = verify_passkey(
        webauthn,
        connection,
        account,
        &pending.challenge,
        &answer.passkey,
    );
    let Some(used) = used.await? else {
        return Ok(None);
    };
    let wrapped: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT wrapped_account_key FROM passkeys WHERE id = $1")
            .bind(used)
            .fetch_one(connection)
            .await?;
    Ok(wrapped.map(Bytes))
}

pub(crate) async fn start_totp(
    State(state): State<AppState>,
    account: ConfirmedAccount,
) -> Result<Json<TotpEnrolment>, ApiError> {
    let email: String = sqlx::query_scalar("SELECT email FROM accounts WHERE id = $1")
        .bind(account.id)
        .fetch_one(&state.pool)
        .await?;
    let mut secret = TotpSecret::default();
    getrandom::fill(&mut *secret).map_err(|_| ApiError::Internal)?;
    let text = BASE32_NOPAD.encode(&*secret);
    let mut uri = Url::parse("otpauth://totp/").map_err(|_| ApiError::Internal)?;
    uri.set_path(&format!("Cyphrnex:{email}"));
    uri.query_pairs_mut()
        .append_pair("secret", &text)
        .append_pair("issuer", "Cyphrnex");
    let attempt = state.factors.totp_enrolments.insert((account.id, secret));
    Ok(Json(TotpEnrolment {
        attempt,
        secret: text,
        uri: uri.into(),
    }))
}

pub(crate) async fn finish_totp(
    State(state): State<AppState>,
    account: ConfirmedAccount,
    Json(body): Json<TotpConfirm>,
) -> Result<(NewToken, Json<BackupCodes>), ApiError> {
    let (owner, secret) = state
        .factors
        .totp_enrolments
        .take(body.attempt)
        .filter(|(owner, _)| *owner == account.id)
        .ok_or(ApiError::AttemptExpired)?;
    let code: String = body.code.chars().filter(char::is_ascii_digit).collect();
    let Some(step) = totp_step(&secret, &code) else {
        // A typing mistake must not require scanning the QR code again.
        state
            .factors
            .totp_enrolments
            .put_back(body.attempt, (owner, secret));
        return Err(ApiError::WrongCode);
    };
    let sealed = state
        .secret
        .seal(Purpose::SecondFactor, secret.as_slice(), account.id)?;
    let mut transaction = state.pool.begin().await?;
    sqlx::query("UPDATE accounts SET totp_secret = $2, totp_last_step = $3 WHERE id = $1")
        .bind(account.id)
        .bind(sealed)
        .bind(step)
        .execute(&mut *transaction)
        .await?;
    let (token, codes) = factors_changed(&mut transaction, &account).await?;
    transaction.commit().await?;
    tracing::warn!(account = %account.id, "set up an authenticator app");
    Ok((token, Json(BackupCodes { codes })))
}

pub(crate) async fn remove_totp(
    State(state): State<AppState>,
    account: ConfirmedAccount,
) -> Result<(NewToken, StatusCode), ApiError> {
    let mut transaction = state.pool.begin().await?;
    sqlx::query("UPDATE accounts SET totp_secret = NULL WHERE id = $1")
        .bind(account.id)
        .execute(&mut *transaction)
        .await?;
    let (token, _) = factors_changed(&mut transaction, &account).await?;
    transaction.commit().await?;
    tracing::warn!(account = %account.id, "removed the authenticator app");
    Ok((token, StatusCode::NO_CONTENT))
}

pub(crate) async fn start_passkey(
    State(state): State<AppState>,
    account: ConfirmedAccount,
) -> Result<Json<PasskeyEnrolment>, ApiError> {
    let webauthn = state
        .factors
        .webauthn
        .as_ref()
        .ok_or(ApiError::PasskeysUnavailable)?;
    let mut connection = state.pool.acquire().await?;
    let email: String = sqlx::query_scalar("SELECT email FROM accounts WHERE id = $1")
        .bind(account.id)
        .fetch_one(&mut *connection)
        .await?;
    let known = passkeys(&mut connection, account.id)
        .await?
        .iter()
        .map(|(_, passkey)| passkey.cred_id().clone())
        .collect();
    let (options, registration) = webauthn
        .start_passkey_registration(account.id, &email, &email, Some(known))
        .map_err(|_| ApiError::Internal)?;
    let options = to_json(&options)?;
    Ok(Json(PasskeyEnrolment {
        attempt: state
            .factors
            .passkey_enrolments
            .insert((account.id, registration)),
        options,
    }))
}

pub(crate) async fn finish_passkey(
    State(state): State<AppState>,
    account: ConfirmedAccount,
    Json(body): Json<PasskeyConfirm>,
) -> Result<(NewToken, Json<BackupCodes>), ApiError> {
    let (_, registration) = state
        .factors
        .passkey_enrolments
        .take(body.attempt)
        .filter(|(owner, _)| *owner == account.id)
        .ok_or(ApiError::AttemptExpired)?;
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::BadRequest);
    }
    let credential: RegisterPublicKeyCredential =
        serde_json::from_value(body.credential).map_err(|_| ApiError::BadRequest)?;
    let passkey = state
        .factors
        .webauthn
        .as_ref()
        .ok_or(ApiError::PasskeysUnavailable)?
        .finish_passkey_registration(&credential, &registration)
        .map_err(|_| ApiError::WrongCode)?;
    if let Some(unlock) = &body.unlock {
        auth::check_wrapped(&[&unlock.wrapped_account_key])?;
    }
    let mut transaction = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO passkeys (id, account_id, name, credential, wrapped_account_key)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(account.id)
    .bind(name)
    .bind(serde_json::to_string(&passkey).map_err(|_| ApiError::Internal)?)
    .bind(
        body.unlock
            .as_ref()
            .map(|unlock| &unlock.wrapped_account_key.0),
    )
    .execute(&mut *transaction)
    .await?;
    // Locks the account, so that its key cannot be replaced in between.
    let (token, codes) = factors_changed(&mut transaction, &account).await?;
    if let Some(unlock) = &body.unlock {
        let version: i64 =
            sqlx::query_scalar("SELECT key_version::bigint FROM accounts WHERE id = $1")
                .bind(account.id)
                .fetch_one(&mut *transaction)
                .await?;
        if version != i64::from(unlock.key_version) {
            return Err(ApiError::Conflict);
        }
    }
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM passkeys WHERE account_id = $1")
        .bind(account.id)
        .fetch_one(&mut *transaction)
        .await?;
    if count > MAX_PASSKEYS {
        return Err(ApiError::BadRequest);
    }
    transaction.commit().await?;
    tracing::warn!(account = %account.id, "added a passkey");
    Ok((token, Json(BackupCodes { codes })))
}

pub(crate) async fn remove_passkey(
    State(state): State<AppState>,
    account: ConfirmedAccount,
    Path(passkey): Path<Uuid>,
) -> Result<(NewToken, StatusCode), ApiError> {
    let mut transaction = state.pool.begin().await?;
    let removed = sqlx::query("DELETE FROM passkeys WHERE id = $1 AND account_id = $2")
        .bind(passkey)
        .bind(account.id)
        .execute(&mut *transaction)
        .await?;
    if removed.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    let (token, _) = factors_changed(&mut transaction, &account).await?;
    transaction.commit().await?;
    tracing::warn!(account = %account.id, "removed a passkey");
    Ok((token, StatusCode::NO_CONTENT))
}

/// Replaces all backup codes.
pub(crate) async fn renew_backup_codes(
    State(state): State<AppState>,
    account: ConfirmedAccount,
) -> Result<Json<BackupCodes>, ApiError> {
    let mut transaction = state.pool.begin().await?;
    // Otherwise a second request at the same time would leave its codes behind.
    sqlx::query("SELECT 1 FROM accounts WHERE id = $1 FOR UPDATE")
        .bind(account.id)
        .execute(&mut *transaction)
        .await?;
    let (enrolled, _) = status(&mut transaction, account.id).await?;
    if !enrolled {
        return Err(ApiError::SecondFactorRequired);
    }
    let codes = create_backup_codes(&mut transaction, account.id).await?;
    Event::by(account.id, Kind::FactorsChanged)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    tracing::warn!(account = %account.id, "renewed the backup codes");
    Ok(Json(BackupCodes { codes }))
}

/// Whether the account has a second factor, and whether it must have one.
async fn status(connection: &mut PgConnection, account: Uuid) -> Result<(bool, bool), ApiError> {
    let row = sqlx::query("SELECT enrolled, required FROM second_factors WHERE account_id = $1")
        .bind(account)
        .fetch_one(connection)
        .await?;
    Ok((row.try_get("enrolled")?, row.try_get("required")?))
}

/// Ends other sessions and attempts, and keeps the backup codes in line. Returns new
/// ones for the first factor. Refuses to leave the account without a required factor.
async fn factors_changed(
    connection: &mut PgConnection,
    account: &ConfirmedAccount,
) -> Result<(NewToken, Vec<String>), ApiError> {
    let token = credentials_changed(connection, account).await?;
    Event::by(account.id, Kind::FactorsChanged)
        .record(connection)
        .await?;
    let (enrolled, required) = status(connection, account.id).await?;
    if required && !enrolled {
        return Err(ApiError::SecondFactorRequired);
    }
    if !enrolled {
        sqlx::query("DELETE FROM backup_codes WHERE account_id = $1")
            .bind(account.id)
            .execute(connection)
            .await?;
        return Ok((token, Vec::new()));
    }
    let has_codes: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM backup_codes WHERE account_id = $1)")
            .bind(account.id)
            .fetch_one(&mut *connection)
            .await?;
    let codes = if has_codes {
        Vec::new()
    } else {
        create_backup_codes(connection, account.id).await?
    };
    Ok((token, codes))
}

/// Ends all other sessions, copies of this one and every attempt that is under way.
pub(crate) async fn credentials_changed(
    connection: &mut PgConnection,
    account: &ConfirmedAccount,
) -> Result<NewToken, ApiError> {
    sqlx::query("UPDATE accounts SET credentials_version = credentials_version + 1 WHERE id = $1")
        .bind(account.id)
        .execute(&mut *connection)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE account_id = $1 AND id <> $2")
        .bind(account.id)
        .bind(account.session)
        .execute(&mut *connection)
        .await?;
    connection::withdraw(&mut *connection, account.id).await?;
    account.replace_token(connection).await
}

/// A code of 80 random bits that people can type.
pub(crate) fn random_code() -> Result<String, ApiError> {
    let mut bytes = Zeroizing::new([0; CODE_LEN]);
    getrandom::fill(&mut *bytes).map_err(|_| ApiError::Internal)?;
    let code = BASE32_NOPAD.encode(&*bytes);
    Ok([&code[..4], &code[4..8], &code[8..12], &code[12..]].join("-"))
}

async fn create_backup_codes(
    connection: &mut PgConnection,
    account: Uuid,
) -> Result<Vec<String>, ApiError> {
    sqlx::query("DELETE FROM backup_codes WHERE account_id = $1")
        .bind(account)
        .execute(&mut *connection)
        .await?;
    let mut codes = Vec::with_capacity(BACKUP_CODES);
    for _ in 0..BACKUP_CODES {
        let code = random_code()?;
        sqlx::query("INSERT INTO backup_codes (account_id, code_hash) VALUES ($1, $2)")
            .bind(account)
            .bind(code_hash(&code))
            .execute(&mut *connection)
            .await?;
        codes.push(code);
    }
    Ok(codes)
}

/// Removes every second factor of an account, for people who lost all of them.
/// Returns whether the account exists. Their vault stays closed without the password.
pub(crate) async fn reset(
    connection: &mut PgConnection,
    account: Uuid,
) -> Result<bool, sqlx::Error> {
    let changed = sqlx::query(
        "UPDATE accounts SET totp_secret = NULL, credentials_version = credentials_version + 1
         WHERE id = $1",
    )
    .bind(account)
    .execute(&mut *connection)
    .await?;
    for table in ["passkeys", "backup_codes", "sessions"] {
        let query = format!("DELETE FROM {table} WHERE account_id = $1");
        sqlx::query(sqlx::AssertSqlSafe(query))
            .bind(account)
            .execute(&mut *connection)
            .await?;
    }
    Ok(changed.rows_affected() == 1)
}
