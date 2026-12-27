//! Administrators: first setup, invitations and accounts.
//!
//! Nothing here can reach a vault, because administrators hold no keys of others.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use cyphrnex_protocol::{
    AccountEntry, ChangeAccount, Invitation, InvitationEntry, Invite, People, SetupState,
    normalize_email,
};
use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool, Row};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::{
    AppState,
    access::{Administrator, ConfirmedAdministrator},
    company::{self, Proven},
    error::ApiError,
    events::{Event, Kind},
    factors, mail, policies,
};

/// Why someone may create an account.
#[derive(Clone)]
pub(crate) enum Admission {
    /// The first administrator, who knows the setup code of the server.
    Setup,
    /// Someone an administrator has invited.
    Invitation(Uuid),
    /// Someone who was invited to an organization. Uses its invitation up only when
    /// joining, which needs the account.
    Organization(Uuid),
    /// Someone whom the identity provider of the company knows.
    Company(Proven),
}

fn hash(code: &str) -> [u8; 32] {
    Sha256::digest(code.as_bytes()).into()
}

/// Whether anyone can manage this server. Disabled administrators count, so that
/// disabling accounts never reopens the setup.
async fn has_administrator(connection: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM accounts WHERE administrator)")
        .fetch_one(connection)
        .await
}

pub(crate) async fn needs_setup(state: &AppState) -> Result<bool, ApiError> {
    let mut connection = state.pool.acquire().await?;
    Ok(!has_administrator(&mut connection).await?)
}

/// Makes changes to administrators wait for each other.
pub(crate) async fn lock_administration(connection: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT 1 FROM installation FOR UPDATE")
        .execute(connection)
        .await?;
    Ok(())
}

pub(crate) async fn setup_state(
    State(state): State<AppState>,
) -> Result<Json<SetupState>, ApiError> {
    let mut connection = state.pool.acquire().await?;
    let needed = !has_administrator(&mut connection).await?;
    let policies = policies::load(&mut connection).await?;
    Ok(Json(SetupState {
        needed,
        min_password_length: policies.min_password_length,
        company_sign_in_required: policies.company_sign_in_required,
        providers: company::choices(&mut connection).await?,
    }))
}

/// Checks a code before the client does any work. [`admit`] decides.
pub(crate) async fn check_code(
    state: &AppState,
    email: &str,
    code: &str,
    proven: Option<Proven>,
) -> Result<Admission, ApiError> {
    let access = BASE64URL_NOPAD.decode(code.trim().as_bytes());
    let code = hash(code.trim());
    let mut connection = state.pool.acquire().await?;
    if !has_administrator(&mut connection).await? {
        let expected = state
            .setup_code
            .as_deref()
            .ok_or(ApiError::RegistrationClosed)?;
        return if bool::from(code.ct_eq(&hash(expected))) {
            Ok(Admission::Setup)
        } else {
            Err(ApiError::RegistrationClosed)
        };
    }
    let admission = sqlx::query_scalar(
        "SELECT id FROM invitations
         WHERE email = $1 AND code_hash = $2 AND created_at > now() - interval '7 days'",
    )
    .bind(email)
    .bind(code.as_slice())
    .fetch_optional(&mut *connection)
    .await?
    .map(Admission::Invitation);
    if let Some(admission) = admission {
        return Ok(admission);
    }
    if let Ok(access) = access {
        let admission = sqlx::query_scalar(
            "SELECT id FROM valid_invitations
             WHERE email = $1 AND access_hash = $2 AND account_id IS NULL",
        )
        .bind(email)
        .bind(Sha256::digest(access).as_slice())
        .fetch_optional(&mut *connection)
        .await?
        .map(Admission::Organization);
        if let Some(admission) = admission {
            return Ok(admission);
        }
    }
    // Last, because an invitation can give more rights.
    match proven {
        Some(proven) if company::may_register(&mut connection, &proven, email).await? => {
            Ok(Admission::Company(proven))
        }
        _ => Err(ApiError::RegistrationClosed),
    }
}

/// Uses up the admission within the transaction that creates the account. Returns
/// whether the account becomes an administrator.
pub(crate) async fn admit(
    transaction: &mut PgConnection,
    admission: Admission,
) -> Result<bool, ApiError> {
    match admission {
        Admission::Setup => {
            lock_administration(transaction).await?;
            if has_administrator(transaction).await? {
                Err(ApiError::RegistrationClosed)
            } else {
                Ok(true)
            }
        }
        // The rules may have changed in the meantime.
        Admission::Company(proven) => {
            if company::may_register(transaction, &proven, &proven.email).await? {
                Ok(false)
            } else {
                Err(ApiError::RegistrationClosed)
            }
        }
        // It may have been withdrawn or replaced in the meantime.
        Admission::Invitation(id) => {
            sqlx::query_scalar("DELETE FROM invitations WHERE id = $1 RETURNING administrator")
                .bind(id)
                .fetch_optional(transaction)
                .await?
                .ok_or(ApiError::RegistrationClosed)
        }
        Admission::Organization(id) => {
            sqlx::query("SELECT 1 FROM organization_invitations WHERE id = $1 FOR SHARE")
                .bind(id)
                .fetch_optional(transaction)
                .await?
                .map(|_| false)
                .ok_or(ApiError::RegistrationClosed)
        }
    }
}

pub(crate) async fn people(
    State(state): State<AppState>,
    _: Administrator,
) -> Result<Json<People>, ApiError> {
    let accounts = sqlx::query(
        "SELECT id, email, administrator, disabled, enrolled,
                EXISTS (SELECT 1 FROM identities WHERE account_id = id) AS linked
             FROM accounts JOIN second_factors ON account_id = id ORDER BY email",
    )
    .fetch_all(&state.pool)
    .await?
    .iter()
    .map(|row| {
        Ok(AccountEntry {
            id: row.try_get("id")?,
            email: row.try_get("email")?,
            administrator: row.try_get("administrator")?,
            disabled: row.try_get("disabled")?,
            second_factor: row.try_get("enrolled")?,
            linked: row.try_get("linked")?,
        })
    })
    .collect::<Result<_, sqlx::Error>>()?;
    let invitations = sqlx::query(
        "SELECT id, email, administrator, created_at <= now() - interval '7 days' AS expired
         FROM invitations ORDER BY email",
    )
    .fetch_all(&state.pool)
    .await?
    .iter()
    .map(|row| {
        Ok(InvitationEntry {
            id: row.try_get("id")?,
            email: row.try_get("email")?,
            administrator: row.try_get("administrator")?,
            expired: row.try_get("expired")?,
        })
    })
    .collect::<Result<_, sqlx::Error>>()?;
    Ok(Json(People {
        accounts,
        invitations,
    }))
}

/// Inviting the same address again replaces the earlier code.
pub(crate) async fn invite(
    State(state): State<AppState>,
    administrator: ConfirmedAdministrator,
    Json(body): Json<Invite>,
) -> Result<Json<Invitation>, ApiError> {
    let email = normalize_email(&body.email).ok_or(ApiError::BadRequest)?;
    let taken: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM accounts WHERE email = $1)")
        .bind(&email)
        .fetch_one(&state.pool)
        .await?;
    if taken {
        return Err(ApiError::EmailTaken);
    }
    let mut bytes = [0; 20];
    getrandom::fill(&mut bytes).map_err(|_| ApiError::Internal)?;
    let code = BASE32_NOPAD.encode(&bytes);
    let mut transaction = state.pool.begin().await?;
    sqlx::query(
        "INSERT INTO invitations (id, email, code_hash, administrator) VALUES ($1, $2, $3, $4)
         ON CONFLICT (email) DO UPDATE SET id = excluded.id, code_hash = excluded.code_hash,
            administrator = excluded.administrator, created_at = now()",
    )
    .bind(Uuid::new_v4())
    .bind(&email)
    .bind(hash(&code).as_slice())
    .bind(body.administrator)
    .execute(&mut *transaction)
    .await?;
    Event::by(administrator.id(), Kind::Invited)
        .name(&email)
        .detail(if body.administrator {
            "administrator"
        } else {
            ""
        })
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    tracing::info!(by = %administrator.id(), administrator = body.administrator, "invited someone");
    let emailed = mail::send_invitation(&state, &email, &code).await;
    Ok(Json(Invitation { code, emailed }))
}

pub(crate) async fn withdraw(
    State(state): State<AppState>,
    administrator: Administrator,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    let email: String = sqlx::query_scalar("DELETE FROM invitations WHERE id = $1 RETURNING email")
        .bind(id)
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(ApiError::NotFound)?;
    Event::by(administrator.id(), Kind::InvitationWithdrawn)
        .name(&email)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    tracing::info!(by = %administrator.id(), "withdrew an invitation");
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn change_account(
    State(state): State<AppState>,
    administrator: ConfirmedAdministrator,
    Path(account): Path<Uuid>,
    Json(body): Json<ChangeAccount>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    lock_administration(&mut transaction).await?;
    let changed =
        sqlx::query("UPDATE accounts SET administrator = $2, disabled = $3 WHERE id = $1")
            .bind(account)
            .bind(body.administrator)
            .bind(body.disabled)
            .execute(&mut *transaction)
            .await?;
    if changed.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    let someone_is_left: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM accounts WHERE administrator AND NOT disabled)",
    )
    .fetch_one(&mut *transaction)
    .await?;
    if !someone_is_left {
        return Err(ApiError::LastAdministrator);
    }
    if body.disabled {
        sqlx::query("DELETE FROM sessions WHERE account_id = $1")
            .bind(account)
            .execute(&mut *transaction)
            .await?;
    }
    let detail = [
        (body.administrator, "administrator"),
        (body.disabled, "disabled"),
    ];
    let detail: Vec<_> = detail.iter().filter(|d| d.0).map(|d| d.1).collect();
    Event::by(administrator.id(), Kind::AccountChanged)
        .subject(account)
        .detail(&detail.join(" "))
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    tracing::warn!(by = %administrator.id(), %account, administrator = body.administrator,
        disabled = body.disabled, "changed an account");
    Ok(StatusCode::NO_CONTENT)
}

/// For people who lost every second factor. The master password is still needed.
pub(crate) async fn reset_second_factor(
    State(state): State<AppState>,
    administrator: ConfirmedAdministrator,
    Path(account): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    // Own factors are changed in the settings, where the password must be confirmed.
    if account == administrator.id() {
        return Err(ApiError::BadRequest);
    }
    let mut transaction = state.pool.begin().await?;
    if !factors::reset(&mut transaction, account).await? {
        return Err(ApiError::NotFound);
    }
    Event::by(administrator.id(), Kind::FactorsReset)
        .subject(account)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    tracing::warn!(by = %administrator.id(), %account, "reset the second factors");
    Ok(StatusCode::NO_CONTENT)
}

/// Removes all second factors of an account. For people with access to the server
/// itself. Returns whether the account exists.
pub async fn reset_second_factor_of(pool: &PgPool, email: &str) -> Result<bool, sqlx::Error> {
    let mut transaction = pool.begin().await?;
    let account = sqlx::query_scalar("SELECT id FROM accounts WHERE email = $1")
        .bind(normalize_email(email))
        .fetch_optional(&mut *transaction)
        .await?;
    let Some(account) = account else {
        return Ok(false);
    };
    factors::reset(&mut transaction, account).await?;
    Event::on_server(Kind::FactorsReset)
        .subject(account)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(true)
}

/// Makes an existing account an enabled administrator. For people with access to the
/// server itself, for example when no administrator can sign in any more.
/// Returns whether the account exists.
pub async fn grant_administrator(pool: &PgPool, email: &str) -> Result<bool, sqlx::Error> {
    let mut transaction = pool.begin().await?;
    let account = sqlx::query_scalar(
        "UPDATE accounts SET administrator = true, disabled = false WHERE email = $1 RETURNING id",
    )
    .bind(normalize_email(email))
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(account) = account else {
        return Ok(false);
    };
    Event::on_server(Kind::AccountChanged)
        .subject(account)
        .detail("administrator")
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(true)
}
