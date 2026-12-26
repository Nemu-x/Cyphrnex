//! Signing in through an identity provider of a company, with OpenID Connect or a directory.
//!
//! It only proves who somebody is. The vault still opens with the master password alone,
//! because no provider may hold a key. See ADR 0010 and ADR 0011.

use std::time::Duration;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use cyphrnex_protocol::{
    CompanyRedirect, Directory, DirectorySignIn, IdentityProvider, ProvenIdentity, ProviderChoice,
    SaveIdentityProvider, normalize_email,
};
use openidconnect::{
    AuthType, AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope,
    core::{
        CoreAuthenticationFlow, CoreClient, CoreClientAuthMethod,
        CoreJwsSigningAlgorithm as Algorithm, CoreProviderMetadata,
    },
};
use serde::Deserialize;
use sqlx::{PgConnection, Row, postgres::PgRow};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    AppState, SetupError,
    access::{Administrator, ConfirmedAdministrator},
    auth::client_address,
    directory::{self, Connection},
    error::ApiError,
    events::{Event, Kind},
    limits::{Attempts, Limiter},
    secret::Purpose,
    session,
};

/// Identifies the attempt in the browser that started it. `Lax`, because the provider
/// sends people back from another website.
const COOKIE: &str = "__Host-cyphrnex-company";
const CALLBACK: &str = "/api/auth/company/callback";
/// Starting makes the server send requests, so it is limited for each address.
const MAX_STARTS: u32 = 30;
/// Wrong passwords for one name in a directory. Few, because directories lock people out.
const MAX_GUESSES: u32 = 5;
/// Tokens signed with a shared secret are never accepted.
const ALGORITHMS: [Algorithm; 9] = [
    Algorithm::RsaSsaPkcs1V15Sha256,
    Algorithm::RsaSsaPkcs1V15Sha384,
    Algorithm::RsaSsaPkcs1V15Sha512,
    Algorithm::RsaSsaPssSha256,
    Algorithm::RsaSsaPssSha384,
    Algorithm::RsaSsaPssSha512,
    Algorithm::EcdsaP256Sha256,
    Algorithm::EcdsaP384Sha384,
    Algorithm::EdDsa,
];

pub(crate) struct CompanyState {
    http: reqwest::Client,
    started: Attempts<Started>,
    proven: Attempts<Proven>,
    limiter: Limiter,
}

/// Someone was sent to the provider.
struct Started {
    provider: Uuid,
    metadata: CoreProviderMetadata,
    state: CsrfToken,
    nonce: Nonce,
    verifier: PkceCodeVerifier,
}

/// The provider told who somebody is. Neither an account nor a session yet.
#[derive(Clone)]
pub(crate) struct Proven {
    provider: Uuid,
    subject: String,
    pub(crate) email: String,
}

impl CompanyState {
    pub(crate) fn new() -> Result<Self, SetupError> {
        let http = reqwest::Client::builder()
            // A redirect could lead the server to addresses that only it can reach.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| SetupError::Http)?;
        Ok(Self {
            http,
            started: Attempts::new(Duration::from_secs(10 * 60)),
            proven: Attempts::new(Duration::from_secs(10 * 60)),
            limiter: Limiter::new(Duration::from_secs(15 * 60)),
        })
    }
}

struct Provider {
    issuer: String,
    client_id: String,
    client_secret: Zeroizing<String>,
    domains: Vec<String>,
    trusts_email: bool,
    directory: Option<Directory>,
}

impl Provider {
    fn connection(&self) -> Option<Connection> {
        Some(Connection {
            address: self.issuer.clone(),
            account: self.client_id.clone(),
            password: self.client_secret.clone(),
            directory: self.directory.clone()?,
        })
    }

    /// Decides whether to believe who somebody is.
    fn accept(
        &self,
        provider: Uuid,
        subject: &str,
        email: Option<&str>,
        verified: Option<bool>,
    ) -> Result<Proven, ApiError> {
        let refused = |reason| refuse(provider, reason);
        let email = email
            .and_then(normalize_email)
            .ok_or_else(|| refused("no email address"))?;
        if !verified.unwrap_or(self.trusts_email) {
            return Err(refused("the email address is not verified"));
        }
        let domain = email.rsplit('@').next().unwrap_or_default();
        if !self.domains.iter().any(|allowed| allowed == domain) {
            return Err(refused("the domain is not allowed"));
        }
        if subject.is_empty() || subject.len() > 255 {
            return Err(refused("the subject is invalid"));
        }
        Ok(Proven {
            provider,
            subject: subject.to_owned(),
            email,
        })
    }
}

fn refuse(provider: Uuid, reason: &'static str) -> ApiError {
    tracing::warn!(%provider, reason, "refused a company sign-in");
    ApiError::InvalidCredentials
}

fn directory_from(row: &PgRow) -> Result<Option<Directory>, sqlx::Error> {
    let base: Option<String> = row.try_get("directory_base")?;
    let filter: Option<String> = row.try_get("directory_filter")?;
    let disables = row.try_get("directory_disables")?;
    Ok(base.zip(filter).map(|(base, filter)| Directory {
        base,
        filter,
        disables,
    }))
}

async fn load(state: &AppState, provider: Uuid) -> Result<Provider, ApiError> {
    let row = sqlx::query("SELECT * FROM identity_providers WHERE id = $1 AND enabled")
        .bind(provider)
        .fetch_optional(&state.pool)
        .await?
        .ok_or(ApiError::NotFound)?;
    let sealed: Vec<u8> = row.try_get("client_secret")?;
    let secret = state
        .secret
        .open(Purpose::IdentityProvider, &sealed, provider)?;
    Ok(Provider {
        issuer: row.try_get("issuer")?,
        client_id: row.try_get("client_id")?,
        client_secret: std::str::from_utf8(&secret)
            .map_err(|_| ApiError::Internal)?
            .to_owned()
            .into(),
        domains: row.try_get("domains")?,
        trusts_email: row.try_get("trusts_email")?,
        directory: directory_from(&row)?,
    })
}

async fn discover(state: &AppState, issuer: &str) -> Result<CoreProviderMetadata, ApiError> {
    let issuer = IssuerUrl::new(issuer.to_owned()).map_err(|_| ApiError::BadRequest)?;
    // Also checks that the document names exactly this issuer, and loads its keys.
    let metadata = CoreProviderMetadata::discover_async(issuer, &state.company.http)
        .await
        .map_err(|_| {
            tracing::warn!("an identity provider could not be read");
            ApiError::ProviderUnavailable
        })?;
    let secure = metadata
        .token_endpoint()
        .is_some_and(|url| is_secure(url.as_str()))
        && is_secure(metadata.authorization_endpoint().as_str());
    secure
        .then_some(metadata)
        .ok_or(ApiError::ProviderUnavailable)
}

/// Requires encryption, except towards the same machine.
fn is_secure(address: &str) -> bool {
    url::Url::parse(address).is_ok_and(|url| {
        let is_local = matches!(url.host_str(), Some("localhost" | "127.0.0.1"));
        url.username().is_empty()
            && url.password().is_none()
            && (url.scheme() == "https" || (url.scheme() == "http" && is_local))
    })
}

/// How the provider wants to receive the client secret. Without a statement, the standard
/// prescribes the header.
fn auth_type(metadata: &CoreProviderMetadata) -> AuthType {
    match metadata.token_endpoint_auth_methods_supported() {
        Some(methods)
            if methods.contains(&CoreClientAuthMethod::ClientSecretPost)
                && !methods.contains(&CoreClientAuthMethod::ClientSecretBasic) =>
        {
            AuthType::RequestBody
        }
        _ => AuthType::BasicAuth,
    }
}

macro_rules! client {
    ($state:expr, $metadata:expr, $id:expr, $secret:expr) => {
        CoreClient::from_provider_metadata(
            $metadata.clone(),
            ClientId::new($id),
            Some(ClientSecret::new($secret.to_string())),
        )
        .set_auth_type(auth_type(&$metadata))
        .set_redirect_uri(
            RedirectUrl::new(format!("{}{CALLBACK}", $state.origin))
                .map_err(|_| ApiError::Internal)?,
        )
    };
}

fn set_cookie(attempt: Uuid) -> Result<HeaderValue, ApiError> {
    HeaderValue::from_str(&format!(
        "{COOKIE}={attempt}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600"
    ))
    .map_err(|_| ApiError::Internal)
}

fn attempt(headers: &HeaderMap) -> Option<Uuid> {
    session::cookie(headers, COOKIE)?.parse().ok()
}

/// Who the provider says uses this browser, if they were there just now.
pub(crate) fn proven(state: &AppState, headers: &HeaderMap) -> Option<Proven> {
    state.company.proven.peek(attempt(headers)?)
}

/// The proof counts for one session only.
pub(crate) fn used(state: &AppState, headers: &HeaderMap) {
    if let Some(attempt) = attempt(headers) {
        state.company.proven.take(attempt);
    }
}

pub(crate) async fn choices(
    connection: &mut PgConnection,
) -> Result<Vec<ProviderChoice>, ApiError> {
    sqlx::query(
        "SELECT id, name, directory_base IS NOT NULL AS directory
         FROM identity_providers WHERE enabled ORDER BY name",
    )
    .fetch_all(connection)
    .await?
    .iter()
    .map(|row| {
        Ok(ProviderChoice {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            directory: row.try_get("directory")?,
        })
    })
    .collect()
}

pub(crate) async fn start(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(provider): Path<Uuid>,
) -> Result<Response, ApiError> {
    if !state
        .company
        .limiter
        .allow(client_address(&headers), MAX_STARTS)
    {
        return Err(ApiError::TooManyAttempts);
    }
    let known = load(&state, provider).await?;
    if known.directory.is_some() {
        return Err(ApiError::NotFound);
    }
    let metadata = discover(&state, &known.issuer).await?;
    let client = client!(state, metadata, known.client_id, known.client_secret);
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let (url, csrf, nonce) = client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .add_scope(Scope::new("email".into()))
        .set_pkce_challenge(challenge)
        .url();
    let attempt = state.company.started.insert(Started {
        provider,
        metadata,
        state: csrf,
        nonce,
        verifier,
    });
    let body = Json(CompanyRedirect { url: url.into() });
    Ok(([(header::SET_COOKIE, set_cookie(attempt)?)], body).into_response())
}

/// Proves an identity with the password of the directory. Unlike the master password, the
/// server sees it, so it must be another one.
pub(crate) async fn sign_in_to_directory(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(provider): Path<Uuid>,
    Json(body): Json<DirectorySignIn>,
) -> Result<Response, ApiError> {
    let name = body.name.trim();
    if name.is_empty() || name.len() > 254 || body.password.len() > 1000 {
        return Err(ApiError::BadRequest);
    }
    let known = load(&state, provider).await?;
    let connection = known.connection().ok_or(ApiError::NotFound)?;
    let limiter = &state.company.limiter;
    let guesses = format!("{provider} {}", name.to_lowercase());
    if !limiter.allow(client_address(&headers), MAX_STARTS) || !limiter.allow(&guesses, MAX_GUESSES)
    {
        return Err(ApiError::TooManyAttempts);
    }
    let person = connection
        .verify(name, &body.password)
        .await
        .map_err(|error| {
            tracing::warn!(%provider, %error, "a directory could not be asked");
            ApiError::ProviderUnavailable
        })?
        .ok_or_else(|| refuse(provider, "unknown, disabled or wrong password"))?;
    let proven = known.accept(provider, &person.identifier, person.email.as_deref(), None)?;
    limiter.reset(&guesses);
    let cookie = set_cookie(state.company.proven.insert(proven))?;
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, cookie)]).into_response())
}

/// Disables the accounts of people who left the directory. Never enables anybody, and
/// leaves administrators alone. If a directory does not answer, nothing changes.
pub async fn synchronize(state: &AppState) -> Result<(), sqlx::Error> {
    let providers: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM identity_providers
         WHERE enabled AND directory_disables AND directory_base IS NOT NULL",
    )
    .fetch_all(&state.pool)
    .await?;
    for provider in providers {
        let subjects: Vec<String> = sqlx::query_scalar(
            "SELECT subject FROM identities JOIN accounts a ON a.id = account_id
             WHERE provider_id = $1 AND NOT disabled AND NOT administrator",
        )
        .bind(provider)
        .fetch_all(&state.pool)
        .await?;
        if subjects.is_empty() {
            continue;
        }
        let missing = match load(state, provider).await.map(|known| known.connection()) {
            Ok(Some(connection)) => connection.missing(&subjects).await.ok(),
            _ => None,
        };
        let Some(missing) = missing else {
            tracing::warn!(%provider, "a directory could not be compared with the accounts");
            continue;
        };
        for subject in missing {
            disable(state, provider, &subject).await?;
        }
    }
    Ok(())
}

async fn disable(state: &AppState, provider: Uuid, subject: &str) -> Result<(), sqlx::Error> {
    let mut transaction = state.pool.begin().await?;
    let account: Option<Uuid> = sqlx::query_scalar(
        "UPDATE accounts SET disabled = true FROM identities
         WHERE provider_id = $1 AND subject = $2 AND account_id = id
           AND NOT disabled AND NOT administrator
         RETURNING id",
    )
    .bind(provider)
    .bind(subject)
    .fetch_optional(&mut *transaction)
    .await?;
    let Some(account) = account else {
        return Ok(());
    };
    sqlx::query("DELETE FROM sessions WHERE account_id = $1")
        .bind(account)
        .execute(&mut *transaction)
        .await?;
    Event::on_server(Kind::AccountChanged)
        .subject(account)
        .detail("disabled directory")
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    tracing::warn!(%provider, %account, "disabled an account that is missing in the directory");
    Ok(())
}

#[derive(Deserialize)]
pub(crate) struct Answer {
    code: Option<String>,
    state: Option<String>,
}

/// Where the provider sends people back to. Leads to the web vault in any case, which
/// asks for the result. Its address contains nothing secret.
pub(crate) async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(answer): Query<Answer>,
) -> Result<Response, ApiError> {
    let result = finish(&state, &headers, answer).await;
    let outcome = if result.is_ok() { "done" } else { "failed" };
    let target = format!("{}/#company={outcome}", state.origin);
    let target = HeaderValue::from_str(&target).map_err(|_| ApiError::Internal)?;
    let mut response = (StatusCode::SEE_OTHER, [(header::LOCATION, target)]).into_response();
    if let Ok(proven) = result {
        // Another identifier than before: nobody else can know it.
        let cookie = set_cookie(state.company.proven.insert(proven))?;
        response.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    Ok(response)
}

async fn finish(state: &AppState, headers: &HeaderMap, answer: Answer) -> Result<Proven, ApiError> {
    let started = attempt(headers)
        .and_then(|attempt| state.company.started.take(attempt))
        .ok_or(ApiError::AttemptExpired)?;
    let returned = answer.state.unwrap_or_default();
    let expected = started.state.secret();
    if !bool::from(returned.as_bytes().ct_eq(expected.as_bytes())) {
        tracing::warn!("an answer of an identity provider belongs to another attempt");
        return Err(ApiError::AttemptExpired);
    }
    // Without a code, the person was refused or changed their mind.
    let code = answer.code.ok_or(ApiError::InvalidCredentials)?;
    let known = load(state, started.provider).await?;
    if known.issuer != started.metadata.issuer().as_str() {
        return Err(ApiError::AttemptExpired);
    }
    let refused = |reason| refuse(started.provider, reason);
    let client = client!(
        state,
        started.metadata,
        known.client_id.clone(),
        known.client_secret
    );
    let tokens = client
        .exchange_code(AuthorizationCode::new(code))
        .map_err(|_| refused("no token endpoint"))?
        .set_pkce_verifier(started.verifier)
        .request_async(&state.company.http)
        .await
        .map_err(|_| refused("the code was not accepted"))?;
    let verifier = client.id_token_verifier().set_allowed_algs(ALGORITHMS);
    let claims = openidconnect::TokenResponse::id_token(&tokens)
        .ok_or_else(|| refused("no identity token"))?
        .claims(&verifier, &started.nonce)
        .map_err(|_| refused("the identity token is invalid"))?;
    known.accept(
        started.provider,
        claims.subject().as_str(),
        claims.email().map(|email| email.as_str()),
        claims.email_verified(),
    )
}

/// Tells the browser that was at the provider what comes next.
pub(crate) async fn result(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ProvenIdentity>, ApiError> {
    let proven = proven(&state, &headers).ok_or(ApiError::AttemptExpired)?;
    let row = sqlx::query(
        "SELECT p.name, p.registers, a.email,
            EXISTS (SELECT 1 FROM accounts WHERE email = $3) AS taken
         FROM identity_providers p
         LEFT JOIN identities i ON i.provider_id = p.id AND i.subject = $2
         LEFT JOIN accounts a ON a.id = i.account_id
         WHERE p.id = $1 AND p.enabled",
    )
    .bind(proven.provider)
    .bind(&proven.subject)
    .bind(&proven.email)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(ApiError::AttemptExpired)?;
    let linked: Option<String> = row.try_get("email")?;
    let registered = linked.is_some() || row.try_get("taken")?;
    Ok(Json(ProvenIdentity {
        provider: row.try_get("name")?,
        email: linked.unwrap_or(proven.email),
        registered,
        registers: !registered && row.try_get("registers")?,
    }))
}

/// Whether the person at the provider and the account belong together. Called after the
/// master password was proven, so linking needs both: the password and an identity with
/// the address of the account. Neither alone is enough.
async fn belongs(
    connection: &mut PgConnection,
    proven: &Proven,
    account: Uuid,
) -> Result<bool, ApiError> {
    let linked: Option<Uuid> = sqlx::query_scalar(
        "SELECT account_id FROM identities i JOIN identity_providers p ON p.id = i.provider_id
         WHERE provider_id = $1 AND subject = $2 AND enabled",
    )
    .bind(proven.provider)
    .bind(&proven.subject)
    .fetch_optional(&mut *connection)
    .await?;
    if let Some(linked) = linked {
        return Ok(linked == account);
    }
    let created = sqlx::query(
        "INSERT INTO identities (provider_id, subject, account_id)
         SELECT p.id, $2, a.id FROM accounts a, identity_providers p
         WHERE a.id = $3 AND a.email = $4 AND p.id = $1 AND p.enabled
         ON CONFLICT DO NOTHING",
    )
    .bind(proven.provider)
    .bind(&proven.subject)
    .bind(account)
    .bind(&proven.email)
    .execute(&mut *connection)
    .await?;
    if created.rows_affected() == 0 {
        return Ok(false);
    }
    Event::by(account, Kind::IdentityLinked)
        .record(connection)
        .await?;
    Ok(true)
}

/// Links the identity in this browser to the account, and refuses the sign-in if the
/// rules need one. Administrators can always sign in without: otherwise a broken
/// provider would lock out those who repair it.
pub(crate) async fn check(
    connection: &mut PgConnection,
    proven: Option<&Proven>,
    account: Uuid,
) -> Result<(), ApiError> {
    let belongs = match proven {
        Some(proven) => belongs(connection, proven, account).await?,
        None => false,
    };
    let required: bool = sqlx::query_scalar(
        "SELECT company_sign_in_required AND NOT administrator
         FROM policies, accounts WHERE id = $1",
    )
    .bind(account)
    .fetch_one(connection)
    .await?;
    if belongs || !required {
        Ok(())
    } else {
        Err(ApiError::CompanySignInRequired)
    }
}

/// Whether someone without an invitation may create an account for this address.
pub(crate) async fn may_register(
    connection: &mut PgConnection,
    proven: &Proven,
    email: &str,
) -> Result<bool, ApiError> {
    let registers: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM identity_providers
         WHERE id = $1 AND enabled AND registers)",
    )
    .bind(proven.provider)
    .fetch_one(connection)
    .await?;
    Ok(registers && proven.email == email)
}

/// Links a new account. Fails if the person has one already.
pub(crate) async fn link_new(
    connection: &mut PgConnection,
    proven: &Proven,
    account: Uuid,
) -> Result<(), ApiError> {
    if belongs(connection, proven, account).await? {
        Ok(())
    } else {
        Err(ApiError::Conflict)
    }
}

fn provider_from(row: &PgRow) -> Result<IdentityProvider, ApiError> {
    Ok(IdentityProvider {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        issuer: row.try_get("issuer")?,
        client_id: row.try_get("client_id")?,
        directory: directory_from(row)?,
        domains: row.try_get("domains")?,
        trusts_email: row.try_get("trusts_email")?,
        registers: row.try_get("registers")?,
        enabled: row.try_get("enabled")?,
    })
}

/// Never returns the client secrets.
pub(crate) async fn providers(
    State(state): State<AppState>,
    _: Administrator,
) -> Result<Json<Vec<IdentityProvider>>, ApiError> {
    sqlx::query("SELECT * FROM identity_providers ORDER BY name")
        .fetch_all(&state.pool)
        .await?
        .iter()
        .map(provider_from)
        .collect::<Result<_, _>>()
        .map(Json)
}

fn is_directory(address: &str, directory: &Directory) -> bool {
    directory::is_address(address)
        && (1..=500).contains(&directory.base.len())
        && (1..=1000).contains(&directory.filter.len())
        && directory.filter.starts_with('(')
        && directory.filter.ends_with(')')
}

fn check_domain(domain: &str) -> Result<String, ApiError> {
    let domain = domain.trim().trim_start_matches('@').to_lowercase();
    let valid = domain.contains('.')
        && domain.len() <= 253
        && domain
            .split('.')
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_alphanumeric() || c == '-'));
    valid.then_some(domain).ok_or(ApiError::BadRequest)
}

/// Creates or changes a provider, after checking that it answers.
pub(crate) async fn save(
    State(state): State<AppState>,
    administrator: ConfirmedAdministrator,
    Path(provider): Path<Uuid>,
    Json(body): Json<SaveIdentityProvider>,
) -> Result<StatusCode, ApiError> {
    let name = body.name.trim();
    let client_id = body.client_id.trim();
    let mut domains = body
        .domains
        .iter()
        .map(|domain| check_domain(domain))
        .collect::<Result<Vec<_>, _>>()?;
    domains.sort_unstable();
    domains.dedup();
    let valid = (1..=100).contains(&name.chars().count())
        && (1..=500).contains(&client_id.len())
        && (1..=50).contains(&domains.len())
        && body.issuer.len() <= 500
        && body.directory.as_ref().map_or_else(
            || is_secure(&body.issuer),
            |d| is_directory(&body.issuer, d),
        );
    if !valid {
        return Err(ApiError::BadRequest);
    }
    let sealed = body
        .client_secret
        .as_ref()
        .filter(|secret| !secret.is_empty())
        .map(|secret| {
            state
                .secret
                .seal(Purpose::IdentityProvider, secret.as_bytes(), provider)
        })
        .transpose()?;

    let mut transaction = state.pool.begin().await?;
    let stored = sqlx::query(
        "SELECT issuer, client_id, client_secret FROM identity_providers
         WHERE id = $1 FOR UPDATE",
    )
    .bind(provider)
    .fetch_optional(&mut *transaction)
    .await?;
    let mut kept = None;
    if let Some(stored) = &stored {
        let same_issuer = stored.try_get::<String, _>("issuer")? == body.issuer;
        if same_issuer {
            kept = Some(stored.try_get::<Vec<u8>, _>("client_secret")?);
        }
        // The same subject may be somebody else there.
        if !same_issuer || stored.try_get::<String, _>("client_id")? != client_id {
            sqlx::query("DELETE FROM identities WHERE provider_id = $1")
                .bind(provider)
                .execute(&mut *transaction)
                .await?;
        }
    }
    // A stored secret is never sent to another provider than the one it was meant for.
    let secret = sealed.or(kept).ok_or(ApiError::BadRequest)?;
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM identity_providers WHERE name = $1 AND id <> $2)",
    )
    .bind(name)
    .bind(provider)
    .fetch_one(&mut *transaction)
    .await?;
    if taken {
        return Err(ApiError::Conflict);
    }
    if body.enabled {
        match body.directory.clone() {
            None => {
                discover(&state, &body.issuer).await?;
            }
            Some(directory) => {
                let password = state
                    .secret
                    .open(Purpose::IdentityProvider, &secret, provider)?;
                let connection = Connection {
                    address: body.issuer.clone(),
                    account: client_id.to_owned(),
                    password: std::str::from_utf8(&password)
                        .map_err(|_| ApiError::Internal)?
                        .to_owned()
                        .into(),
                    directory,
                };
                connection
                    .check()
                    .await
                    .map_err(|_| ApiError::ProviderUnavailable)?;
            }
        }
    }
    sqlx::query(
        "INSERT INTO identity_providers
            (id, name, issuer, client_id, client_secret, domains, trusts_email, registers, enabled,
             directory_base, directory_filter, directory_disables)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, coalesce($12, false))
         ON CONFLICT (id) DO UPDATE SET name = excluded.name, issuer = excluded.issuer,
            client_id = excluded.client_id, client_secret = excluded.client_secret,
            domains = excluded.domains, trusts_email = excluded.trusts_email,
            registers = excluded.registers, enabled = excluded.enabled,
            directory_base = excluded.directory_base,
            directory_filter = excluded.directory_filter,
            directory_disables = excluded.directory_disables",
    )
    .bind(provider)
    .bind(name)
    .bind(&body.issuer)
    .bind(client_id)
    .bind(secret)
    .bind(domains)
    .bind(body.trusts_email)
    .bind(body.registers)
    .bind(body.enabled)
    .bind(body.directory.as_ref().map(|directory| &directory.base))
    .bind(body.directory.as_ref().map(|directory| &directory.filter))
    .bind(body.directory.as_ref().map(|directory| directory.disables))
    .execute(&mut *transaction)
    .await?;
    Event::by(administrator.id(), Kind::IdentityProviderChanged)
        .name(name)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn remove(
    State(state): State<AppState>,
    administrator: ConfirmedAdministrator,
    Path(provider): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    let name: String =
        sqlx::query_scalar("DELETE FROM identity_providers WHERE id = $1 RETURNING name")
            .bind(provider)
            .fetch_optional(&mut *transaction)
            .await?
            .ok_or(ApiError::NotFound)?;
    Event::by(administrator.id(), Kind::IdentityProviderRemoved)
        .name(&name)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// For someone who has a new account at the provider. The next sign-in with the master
/// password and the same address links it again.
pub(crate) async fn unlink(
    State(state): State<AppState>,
    administrator: ConfirmedAdministrator,
    Path(account): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    let removed = sqlx::query("DELETE FROM identities WHERE account_id = $1")
        .bind(account)
        .execute(&mut *transaction)
        .await?;
    if removed.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    Event::by(administrator.id(), Kind::IdentityUnlinked)
        .subject(account)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_encrypted_addresses_are_accepted() {
        for (address, expected) in [
            ("https://login.example.com/tenant/v2.0", true),
            ("http://localhost:9000", true),
            ("http://127.0.0.1", true),
            ("http://login.example.com", false),
            ("http://127.0.0.1.example.com", false),
            ("http://localhost@example.com", false),
            ("https://user:secret@example.com", false),
            ("file:///etc/passwd", false),
            ("", false),
        ] {
            assert_eq!(is_secure(address), expected, "{address}");
        }
    }

    #[test]
    fn domains_are_exact() {
        assert_eq!(check_domain(" @Example.com ").unwrap(), "example.com");
        for wrong in ["", "example", "*.example.com", "a@b.com", ".com", "a b.com"] {
            assert!(check_domain(wrong).is_err(), "{wrong}");
        }
    }
}
