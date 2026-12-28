use std::{sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderName, HeaderValue, StatusCode, header},
    middleware,
    routing::{delete, get, post, put},
};
use serde::Serialize;
use sqlx::PgPool;
use tower_http::{set_header::SetResponseHeaderLayer, timeout::TimeoutLayer};

use crate::{
    Config, MIGRATOR,
    account::{self, AccountState},
    admin, attachments,
    auth::{self, AuthState},
    backups::{self, Backups},
    certificate, collections,
    company::{self, CompanyState},
    connection, corporate, deletion,
    error::ApiError,
    events,
    factors::{self, FactorState},
    groups, links, mail, manual_certificate, metrics, offboarding, organizations, policies,
    rotation,
    secret::InstallationSecret,
    session, vault,
};

const MAX_BODY_BYTES: usize = 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// An encrypted file of the largest size, as text.
const MAX_FILE_BODY_BYTES: usize = 35 * 1024 * 1024;

/// The API serves JSON only, so responses may never load or embed anything.
const SECURITY_HEADERS: [(HeaderName, &str); 5] = [
    (header::CACHE_CONTROL, "no-store"),
    (
        header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; frame-ancestors 'none'",
    ),
    (header::REFERRER_POLICY, "no-referrer"),
    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (header::X_FRAME_OPTIONS, "DENY"),
];

#[derive(Serialize)]
struct Health {
    status: &'static str,
}

/// Why the server cannot start.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SetupError {
    /// The database is unavailable.
    #[error("the database is not usable: {0}")]
    Database(#[from] sqlx::Error),
    /// The schema could not be updated.
    #[error("the database could not be migrated: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),
    /// The secret file cannot be read or written.
    #[error("the server secret file is not accessible: {0}")]
    SecretFile(std::io::Error),
    /// The secret file is damaged.
    #[error("the server secret file is damaged; restore it from a backup")]
    SecretMalformed,
    /// The database already belongs to a secret that is gone.
    #[error(
        "the server secret file is missing, but the database already has accounts that need it; \
         restore the file from a backup"
    )]
    SecretMissing,
    /// The database belongs to another secret.
    #[error(
        "the server secret does not belong to this database; restore both from the same backup"
    )]
    SecretMismatch,
    /// The client for requests to identity providers cannot be created.
    #[error("the trusted certificates of the system are not usable")]
    Http,
    /// No randomness.
    #[error("secure random data is unavailable")]
    Random,
}

/// Shared by all requests.
#[derive(Clone)]
pub struct AppState {
    pub(crate) pool: PgPool,
    pub(crate) secret: Arc<InstallationSecret>,
    pub(crate) origin: Arc<str>,
    pub(crate) setup_code: Option<Arc<str>>,
    pub(crate) auth: Arc<AuthState>,
    pub(crate) account: Arc<AccountState>,
    pub(crate) factors: Arc<FactorState>,
    pub(crate) company: Arc<CompanyState>,
    pub(crate) backups: Option<Arc<Backups>>,
    pub(crate) certificate: certificate::Source,
    pub(crate) metrics_token: Option<Arc<str>>,
    pub(crate) slots: Arc<attachments::Slots>,
}

impl AppState {
    /// Updates the database schema and loads the server secret.
    pub async fn new(config: &Config, pool: PgPool) -> Result<Self, SetupError> {
        MIGRATOR.run(&pool).await?;
        let secret = InstallationSecret::load(&config.secret_file, &pool).await?;
        Ok(Self {
            pool,
            secret: Arc::new(secret),
            origin: config.origin.as_str().into(),
            setup_code: config.setup_code.as_deref().map(Into::into),
            auth: Arc::default(),
            account: Arc::default(),
            company: Arc::new(CompanyState::new()?),
            factors: Arc::new(FactorState::new(&config.origin)),
            certificate: certificate::Source::from_mode(config.tls.as_deref()),
            slots: Arc::default(),
            metrics_token: config.metrics_token.as_deref().map(Into::into),
            backups: config
                .backups
                .clone()
                .map(|directory| Arc::new(Backups::new(directory, config.backup_hours))),
        })
    }
}

/// Builds the API router with its security defaults applied to every response.
pub fn router(state: AppState) -> Router {
    let files = Router::new()
        .route(
            "/api/collections/{collection}/attachments/{file}",
            get(attachments::download)
                .put(attachments::upload)
                .delete(attachments::withdraw),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            session::check_origin,
        ))
        .with_state(state.clone())
        .layer(DefaultBodyLimit::max(MAX_FILE_BODY_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            attachments::PATIENCE,
        ));
    let router = Router::new()
        .route("/api/auth/register/start", post(auth::register_start))
        .route("/api/auth/register/finish", post(auth::register_finish))
        .route("/api/auth/login/start", post(auth::login_start))
        .route("/api/auth/login/finish", post(auth::login_finish))
        .route("/api/auth/login/second-factor", post(auth::second_factor))
        .route("/api/auth/logout", post(auth::logout))
        .route("/api/auth/session", get(auth::owner))
        .route("/api/auth/recover/lookup", post(auth::recover_lookup))
        .route("/api/auth/recover/start", post(auth::recover_start))
        .route("/api/auth/recover/finish", post(auth::recover_finish))
        .route("/api/auth/company", get(company::result))
        .route(
            "/api/auth/company/{provider}/callback",
            get(company::callback),
        )
        .route("/api/auth/company/{provider}/start", post(company::start))
        .route(
            "/api/auth/company/{provider}/directory",
            post(company::sign_in_to_directory),
        )
        .route("/api/admin/identity-providers", get(company::providers))
        .route(
            "/api/admin/identity-providers/{id}",
            put(company::save).delete(company::remove),
        )
        .route(
            "/api/admin/accounts/{id}/identities",
            delete(company::unlink),
        )
        .route("/api/setup", get(admin::setup_state))
        .route("/api/admin/system", get(certificate::system))
        .route("/api/admin/certificate", put(manual_certificate::replace))
        .route(
            "/api/admin/certificate/check",
            post(manual_certificate::preview),
        )
        .route(
            "/api/admin/certificate/request",
            post(manual_certificate::request),
        )
        .route("/api/admin/people", get(admin::people))
        .route("/api/admin/invitations", post(admin::invite))
        .route("/api/admin/invitations/{id}", delete(admin::withdraw))
        .route(
            "/api/admin/accounts/{id}",
            put(admin::change_account).delete(deletion::delete_account),
        )
        .route(
            "/api/admin/accounts/{id}/second-factor",
            delete(admin::reset_second_factor),
        )
        .route(
            "/api/admin/policies",
            get(policies::read).put(policies::change),
        )
        .route(
            "/api/admin/personal-vaults",
            get(policies::read_personal_vaults),
        )
        .route("/api/admin/backups", get(backups::state))
        .route(
            "/api/admin/mail",
            get(mail::read).put(mail::save).delete(mail::remove),
        )
        .route("/api/account/security", get(account::security))
        .route("/api/account/session", get(auth::reopen))
        .route("/api/account/unlock/start", post(auth::unlock_start))
        .route("/api/account/unlock/finish", post(auth::unlock_finish))
        .route("/api/auth/passkey/start", post(auth::passkey_start))
        .route("/api/auth/passkey/finish", post(auth::passkey_finish))
        .route("/api/account/confirm", delete(account::confirm_end))
        .route("/api/account/confirm/start", post(account::confirm_start))
        .route("/api/account/confirm/finish", post(account::confirm_finish))
        .route("/api/account/password/start", post(account::password_start))
        .route(
            "/api/account/password/finish",
            post(account::password_finish),
        )
        .route("/api/account/connection-code", post(connection::create))
        .route("/api/account/keys", get(rotation::read))
        .route("/api/account/recovery", put(account::renew_recovery))
        .route("/api/account/sessions", delete(account::end_other_sessions))
        .route("/api/account/sessions/{id}", delete(account::end_session))
        .route("/api/account/totp/start", post(factors::start_totp))
        .route("/api/account/totp/finish", post(factors::finish_totp))
        .route("/api/account/totp", delete(factors::remove_totp))
        .route("/api/account/passkeys/start", post(factors::start_passkey))
        .route(
            "/api/account/passkeys/finish",
            post(factors::finish_passkey),
        )
        .route(
            "/api/account/passkeys/{id}",
            delete(factors::remove_passkey),
        )
        .route(
            "/api/account/backup-codes",
            post(factors::renew_backup_codes),
        )
        .route("/api/admin/events", get(events::of_server))
        .route("/api/organizations", post(organizations::create))
        .route(
            "/api/organizations/{organization}",
            get(organizations::details)
                .put(organizations::rename)
                .delete(organizations::delete),
        )
        .route(
            "/api/organizations/{organization}/rules",
            get(organizations::rules).put(organizations::set_rules),
        )
        .route(
            "/api/organizations/{organization}/personal-vaults",
            get(organizations::personal_vaults),
        )
        .route(
            "/api/organizations/{organization}/workspace",
            post(collections::create_workspace),
        )
        .route(
            "/api/organizations/{organization}/exposure",
            get(offboarding::exposure),
        )
        .route(
            "/api/organizations/{organization}/recovery",
            put(corporate::set_up).delete(corporate::turn_off),
        )
        .route(
            "/api/organizations/{organization}/recovery/overview",
            get(corporate::overview),
        )
        .route(
            "/api/organizations/{organization}/recovery/pass-on",
            post(corporate::pass_on),
        )
        .route(
            "/api/organizations/{organization}/recovery/enrolment",
            delete(corporate::erase_old_agreement),
        )
        .route(
            "/api/organizations/{organization}/recovery/requests",
            post(corporate::start),
        )
        .route(
            "/api/organizations/{organization}/recovery/requests/{request}",
            delete(corporate::finish),
        )
        .route(
            "/api/organizations/{organization}/recovery/requests/{request}/approve",
            post(corporate::approve),
        )
        .route(
            "/api/organizations/{organization}/recovery/requests/{request}/open",
            post(corporate::open),
        )
        .route(
            "/api/organizations/{organization}/recovery/requests/{request}/unusable",
            post(corporate::report),
        )
        .route(
            "/api/organizations/{organization}/recovery/requests/{request}/hand-over",
            post(corporate::hand_over),
        )
        .route(
            "/api/organizations/{organization}/members/{account}/duties",
            put(organizations::set_duties),
        )
        .route(
            "/api/organizations/{organization}/members/{account}/offboarding",
            get(offboarding::read),
        )
        .route(
            "/api/organizations/{organization}/events",
            get(events::of_organization),
        )
        .route(
            "/api/organizations/{organization}/invitations",
            post(organizations::invite),
        )
        .route(
            "/api/organizations/{organization}/invitations/{invitation}",
            post(organizations::confirm).delete(organizations::withdraw),
        )
        .route(
            "/api/organizations/{organization}/management-key",
            post(organizations::give_management_key),
        )
        .route(
            "/api/organizations/{organization}/management-key/unusable",
            post(organizations::report_management_key),
        )
        .route(
            "/api/organizations/{organization}/members/{account}",
            put(organizations::change_member).delete(organizations::remove_member),
        )
        .route(
            "/api/organizations/{organization}/groups/{group}",
            put(groups::save).delete(groups::delete),
        )
        .route(
            "/api/organizations/{organization}/groups/{group}/link",
            put(links::save).delete(links::remove),
        )
        .route(
            "/api/organizations/{organization}/group-links",
            get(links::read),
        )
        .route(
            "/api/organizations/{organization}/directory-groups",
            post(links::search),
        )
        .route(
            "/api/organizations/{organization}/collections",
            post(collections::create),
        )
        .route(
            "/api/organizations/{organization}/collections/{collection}",
            delete(collections::delete),
        )
        .route(
            "/api/invitations/open",
            post(organizations::open_invitation),
        )
        .route(
            "/api/invitations/{invitation}/accept",
            post(organizations::accept_invitation),
        )
        .route(
            "/api/collections/{collection}/access",
            put(collections::change_access),
        )
        .route(
            "/api/collections/{collection}/name",
            put(collections::rename),
        )
        .route(
            "/api/collections/{collection}/keys",
            post(collections::give_keys).put(collections::replace_key),
        )
        .route(
            "/api/collections/{collection}/escrow",
            put(corporate::save_escrow),
        )
        .route(
            "/api/collections/{collection}/keys/unusable",
            post(collections::report_key),
        )
        .route("/api/vault", get(vault::read))
        .route(
            "/api/collections/{collection}/records",
            post(vault::add).put(vault::change_several),
        )
        .route(
            "/api/collections/{collection}/records/move",
            post(vault::relocate_several),
        )
        .route(
            "/api/collections/{collection}/records/restore",
            post(vault::restore_several),
        )
        .route(
            "/api/collections/{collection}/records/erase",
            post(vault::erase_several),
        )
        .route(
            "/api/collections/{collection}/records/trash",
            post(vault::delete_several),
        )
        .route(
            "/api/collections/{collection}/records/{record}",
            put(vault::save).delete(vault::delete),
        )
        .route(
            "/api/collections/{collection}/records/{record}/move",
            post(vault::relocate),
        )
        .route(
            "/api/collections/{collection}/records/{record}/history",
            get(vault::history),
        )
        .route(
            "/api/collections/{collection}/records/{record}/trash",
            post(vault::restore).delete(vault::erase),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            session::check_origin,
        ))
        .route("/api/health/live", get(live))
        .route("/api/health/ready", get(ready))
        .route("/api/metrics", get(metrics::read))
        .fallback(|| async { ApiError::NotFound })
        .with_state(state)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .merge(files);
    SECURITY_HEADERS
        .into_iter()
        .fold(router, |router, (name, value)| {
            router.layer(SetResponseHeaderLayer::overriding(
                name,
                HeaderValue::from_static(value),
            ))
        })
}

/// Whether the process responds at all.
async fn live() -> Json<Health> {
    Json(Health { status: "ok" })
}

/// Whether requests can be served, including the database.
async fn ready(State(state): State<AppState>) -> Result<Json<Health>, ApiError> {
    sqlx::query("SELECT 1").execute(&state.pool).await?;
    Ok(Json(Health { status: "ok" }))
}
