//! Signing in through an identity provider of a company, with OpenID Connect or a directory.
//!
//! It only proves who somebody is. The vault still needs the master password or a passkey,
//! because no provider may hold a key. See ADR 0010, ADR 0011 and ADR 0024.

use std::{
    collections::HashMap,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use cyphrnex_protocol::{
    CompanyRedirect, Directory, DirectoryGroup, DirectorySignIn, IdentityProvider, ProvenIdentity,
    ProviderChoice, SaveIdentityProvider, normalize_email,
};
use openidconnect::{
    AdditionalClaims, AsyncHttpClient, AuthType, AuthorizationCode, Client, ClientId, ClientSecret,
    CsrfToken, EmptyExtraTokenFields, EndpointMaybeSet, EndpointNotSet, EndpointSet,
    HttpClientError, HttpRequest, HttpResponse, IdTokenFields, IssuerUrl, Nonce, PkceCodeChallenge,
    PkceCodeVerifier, RedirectUrl, Scope, StandardErrorResponse, StandardTokenResponse,
    core::{
        CoreAuthDisplay, CoreAuthPrompt, CoreAuthenticationFlow, CoreClientAuthMethod,
        CoreErrorResponseType, CoreGenderClaim, CoreJsonWebKey, CoreJweContentEncryptionAlgorithm,
        CoreJwsSigningAlgorithm as Algorithm, CoreProviderMetadata, CoreRevocableToken,
        CoreRevocationErrorResponse, CoreTokenIntrospectionResponse, CoreTokenType,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgConnection, Row, postgres::PgRow};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    AppState, SetupError,
    access::{Administrator, ConfirmedAdministrator},
    auth::client_address,
    directory::{self, Answer as DirectoryAnswer, Connection, Group, Problem},
    error::ApiError,
    events::{Event, Kind},
    limits::{Attempts, Limiter},
    links::{self, Groups, Scope as LinkScope},
    secret::Purpose,
    session,
};

/// Identifies the attempt in the browser that started it. `Lax`, because the provider
/// sends people back from another website.
const COOKIE: &str = "__Host-cyphrnex-company";
/// Visits of a provider that led to nothing, for each address. Many people can share one.
const MAX_STARTS: u32 = 300;
/// How long signing in waits for the groups of a directory. Without them it goes on.
const GROUPS_AT_SIGN_IN: Duration = Duration::from_secs(4);
/// How long saving a link waits. The hourly comparison does the rest.
const GROUPS_OF_LINK: Duration = Duration::from_secs(15);
/// Wrong passwords for a directory, for each address.
const MAX_ADDRESS_GUESSES: u32 = 30;
/// Wrong passwords for one person in a directory. Few, because directories lock people out.
const MAX_GUESSES: u32 = 5;
/// How long the description of a provider is used again, so that visitors cannot make the
/// server send many requests. Short, because it contains the keys.
const DESCRIPTION_LIFETIME: Duration = Duration::from_secs(60);
/// Far more than any provider needs to say.
const MAX_ANSWER_LEN: usize = 1024 * 1024;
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
    http: Http,
    descriptions: Mutex<HashMap<String, (Instant, Arc<CoreProviderMetadata>)>>,
    started: Attempts<Started>,
    proven: Attempts<Proven>,
    visits: Limiter,
    guesses: Limiter,
}

/// Asks providers. Checks every address before anything is sent, because providers choose
/// some of them, and limits how much they may answer.
struct Http(reqwest::Client);

impl<'c> AsyncHttpClient<'c> for Http {
    type Error = HttpClientError<reqwest::Error>;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, Self::Error>> + Send + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            if !is_secure(&request.uri().to_string()) {
                return Err(HttpClientError::Other("not encrypted".to_owned()));
            }
            let request = request.try_into().map_err(Box::new)?;
            let mut response = self.0.execute(request).await.map_err(Box::new)?;
            let mut answer = axum::http::Response::builder().status(response.status());
            for (name, value) in response.headers() {
                answer = answer.header(name, value);
            }
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(Box::new)? {
                if body.len() + chunk.len() > MAX_ANSWER_LEN {
                    return Err(HttpClientError::Other("too long".to_owned()));
                }
                body.extend_from_slice(&chunk);
            }
            answer.body(body).map_err(HttpClientError::Http)
        })
    }
}

/// Someone was sent to the provider.
struct Started {
    provider: Uuid,
    metadata: Arc<CoreProviderMetadata>,
    state: CsrfToken,
    nonce: Nonce,
    verifier: PkceCodeVerifier,
}

/// The provider told who somebody is. Neither an account nor a session yet.
#[derive(Clone)]
pub(crate) struct Proven {
    provider: Uuid,
    /// The provider may be replaced later. Then this proves nothing any more.
    issuer: String,
    client_id: String,
    subject: String,
    pub(crate) email: String,
    groups: Groups,
    /// When the provider was asked, see [`links::now`].
    asked: i64,
}

impl CompanyState {
    /// Follows no redirects and does not wait for ever. Check addresses with [`is_secure`].
    pub(crate) fn client(&self) -> &reqwest::Client {
        &self.http.0
    }

    pub(crate) fn new() -> Result<Self, SetupError> {
        let http = reqwest::Client::builder()
            // A redirect could lead the server to addresses that only it can reach.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| SetupError::Http)?;
        Ok(Self {
            http: Http(http),
            descriptions: Mutex::default(),
            started: Attempts::new(Duration::from_secs(10 * 60)),
            proven: Attempts::new(Duration::from_secs(10 * 60)),
            visits: Limiter::new(Duration::from_secs(15 * 60)),
            guesses: Limiter::new(Duration::from_secs(15 * 60)),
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
            issuer: self.issuer.clone(),
            client_id: self.client_id.clone(),
            subject: subject.to_owned(),
            email,
            groups: Groups::Unknown,
            asked: links::now(),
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

fn descriptions(
    state: &AppState,
) -> MutexGuard<'_, HashMap<String, (Instant, Arc<CoreProviderMetadata>)>> {
    let map = &state.company.descriptions;
    map.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a provider says about itself, asked again after a short time.
async fn describe(state: &AppState, issuer: &str) -> Result<Arc<CoreProviderMetadata>, ApiError> {
    if let Some((asked, metadata)) = descriptions(state).get(issuer)
        && asked.elapsed() < DESCRIPTION_LIFETIME
    {
        return Ok(Arc::clone(metadata));
    }
    discover(state, issuer).await
}

/// Asks the provider in any case.
async fn discover(state: &AppState, issuer: &str) -> Result<Arc<CoreProviderMetadata>, ApiError> {
    let name = issuer;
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
    if !secure {
        return Err(ApiError::ProviderUnavailable);
    }
    let metadata = Arc::new(metadata);
    let mut descriptions = descriptions(state);
    // Only administrators choose issuers, but they change.
    descriptions.retain(|_, (asked, _)| asked.elapsed() < DESCRIPTION_LIFETIME);
    descriptions.insert(name.to_owned(), (Instant::now(), Arc::clone(&metadata)));
    Ok(metadata)
}

/// Requires encryption, except towards the same machine.
pub(crate) fn is_secure(address: &str) -> bool {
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

/// Every provider has its own, so that none can pass on an answer of another one.
fn callback_address(state: &AppState, provider: Uuid) -> Result<RedirectUrl, ApiError> {
    RedirectUrl::new(format!(
        "{}/api/auth/company/{provider}/callback",
        state.origin
    ))
    .map_err(|_| ApiError::Internal)
}

/// What a provider says about groups. Read as anything, so that an unexpected form cannot
/// stop people from signing in.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct GroupClaims {
    #[serde(default)]
    groups: Option<Value>,
    /// Entra ID refers to another place if somebody has too many groups.
    #[serde(default, rename = "_claim_names")]
    elsewhere: Option<Value>,
    #[serde(default)]
    hasgroups: Option<Value>,
}

impl AdditionalClaims for GroupClaims {}

impl GroupClaims {
    fn read(&self) -> Groups {
        let is_elsewhere = self.hasgroups.is_some()
            || self
                .elsewhere
                .as_ref()
                .is_some_and(|names| !names.is_object() || names.get("groups").is_some());
        match &self.groups {
            _ if is_elsewhere => Groups::Unknown,
            None => Groups::Silent,
            Some(Value::Array(groups)) => groups
                .iter()
                .map(|group| group.as_str().and_then(external_name))
                .collect::<Option<_>>()
                .map_or(Groups::Unknown, Groups::All),
            Some(_) => Groups::Unknown,
        }
    }
}

/// How a provider calls a group in its statements. Identifiers may be written in capitals.
fn external_name(name: &str) -> Option<String> {
    let name = name.trim();
    if let Ok(id) = name.parse::<Uuid>() {
        return Some(id.to_string());
    }
    let valid = (1..=500).contains(&name.len()) && !name.chars().any(char::is_control);
    valid.then(|| name.to_owned())
}

/// Like `CoreClient`, but its identity tokens may name groups.
type CompanyClient = Client<
    GroupClaims,
    CoreAuthDisplay,
    CoreGenderClaim,
    CoreJweContentEncryptionAlgorithm,
    CoreJsonWebKey,
    CoreAuthPrompt,
    StandardErrorResponse<CoreErrorResponseType>,
    StandardTokenResponse<
        IdTokenFields<
            GroupClaims,
            EmptyExtraTokenFields,
            CoreGenderClaim,
            CoreJweContentEncryptionAlgorithm,
            Algorithm,
        >,
        CoreTokenType,
    >,
    CoreTokenIntrospectionResponse,
    CoreRevocableToken,
    CoreRevocationErrorResponse,
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

macro_rules! client {
    ($state:expr, $provider:expr, $metadata:expr, $id:expr, $secret:expr) => {
        CompanyClient::from_provider_metadata(
            CoreProviderMetadata::clone(&$metadata),
            ClientId::new($id),
            Some(ClientSecret::new($secret.to_string())),
        )
        .set_auth_type(auth_type(&$metadata))
        .set_redirect_uri(callback_address(&$state, $provider)?)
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
    let address = client_address(&headers);
    if !state.company.visits.allow(address, MAX_STARTS) {
        return Err(ApiError::TooManyAttempts);
    }
    let known = load(&state, provider).await?;
    if known.directory.is_some() {
        return Err(ApiError::NotFound);
    }
    let metadata = describe(&state, &known.issuer).await?;
    let client = client!(
        state,
        provider,
        metadata,
        known.client_id,
        known.client_secret
    );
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
    let limiter = &state.company.guesses;
    let address = client_address(&headers);
    let by_name = format!("{provider} name {}", name.to_lowercase());
    if !limiter.allow(address, MAX_ADDRESS_GUESSES) || !limiter.allow(&by_name, MAX_GUESSES) {
        return Err(ApiError::TooManyAttempts);
    }
    // The same person has several names, and directories accept many spellings of each.
    let by_person = |identifier: &str| format!("{provider} person {identifier}");
    let answer = connection
        .verify(name, &body.password, |identifier| {
            limiter.allow(&by_person(identifier), MAX_GUESSES)
        })
        .await
        .map_err(|error| {
            tracing::warn!(%provider, %error, "a directory could not be asked");
            ApiError::ProviderUnavailable
        })?;
    let person = match answer {
        DirectoryAnswer::Proven(person) => person,
        DirectoryAnswer::Refused => {
            return Err(refuse(provider, "unknown, disabled or wrong password"));
        }
        DirectoryAnswer::TooManyAttempts => return Err(ApiError::TooManyAttempts),
    };
    // Not reset: the owner signing in must not give an attacker more attempts.
    for key in [address, &by_name, &by_person(&person.identifier)] {
        limiter.forgive(key);
    }
    let mut proven = known.accept(provider, &person.identifier, person.email.as_deref(), None)?;
    // Access should not wait for the next hour. If it does not work now, it does then.
    let linked = linked_groups(&state, provider).await?;
    if !linked.is_empty() {
        let people = [person.identifier.clone()];
        let asking = connection.memberships(&linked, &people);
        if let Ok(Ok(mut found)) = tokio::time::timeout(GROUPS_AT_SIGN_IN, asking).await {
            let answer = found.answers.remove(&person.identifier);
            proven.groups = answer.map_or(Groups::Unknown, Groups::Checked);
        }
    }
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
    let linked: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM identity_providers
         WHERE enabled AND id IN (SELECT provider_id FROM group_links)",
    )
    .fetch_all(&state.pool)
    .await?;
    for provider in linked {
        // One that fails must not keep the others from being compared.
        if let Err(error) = compare_groups(state, provider, None).await {
            tracing::error!(%provider, %error, "the groups of a directory were not stored");
        }
        // Also for other providers: whoever made a link may have become an administrator again.
        links::apply(state, LinkScope::Provider(provider)).await?;
    }
    Ok(())
}

async fn linked_groups(state: &AppState, provider: Uuid) -> Result<Vec<Group>, sqlx::Error> {
    sqlx::query(
        "SELECT external_id, min(external_name) AS name FROM group_links
         WHERE provider_id = $1 GROUP BY external_id",
    )
    .bind(provider)
    .fetch_all(&state.pool)
    .await?
    .iter()
    .map(|row| {
        Ok(Group {
            identifier: row.try_get("external_id")?,
            name: row.try_get("name")?,
        })
    })
    .collect()
}

/// Asks a directory who belongs to the linked groups. Other providers cannot be asked, they
/// only say it when somebody signs in. Without an answer, nothing changes.
async fn compare_groups(
    state: &AppState,
    provider: Uuid,
    only: Option<&str>,
) -> Result<(), sqlx::Error> {
    let Some(connection) = load(state, provider)
        .await
        .ok()
        .and_then(|known| known.connection())
    else {
        return Ok(());
    };
    let mut groups = linked_groups(state, provider).await?;
    groups.retain(|group| only.is_none_or(|only| group.identifier == only));
    let mut people = std::collections::HashMap::new();
    for row in sqlx::query("SELECT subject, account_id FROM identities WHERE provider_id = $1")
        .bind(provider)
        .fetch_all(&state.pool)
        .await?
    {
        people.insert(
            row.try_get::<String, _>("subject")?,
            row.try_get::<Uuid, _>("account_id")?,
        );
    }
    if groups.is_empty() || people.is_empty() {
        return Ok(());
    }
    let subjects: Vec<_> = people.keys().cloned().collect();
    let asked = links::now();
    let Ok(found) = connection.memberships(&groups, &subjects).await else {
        tracing::warn!(%provider, "a directory could not be compared with the groups");
        return Ok(());
    };
    for group in found.groups {
        // Otherwise the page shows a name that may belong to another group by now.
        sqlx::query(
            "UPDATE group_links SET external_name = $3
             WHERE provider_id = $1 AND external_id = $2 AND external_name <> $3
                AND length($3) <= 500",
        )
        .bind(provider)
        .bind(group.identifier)
        .bind(group.name)
        .execute(&state.pool)
        .await?;
    }
    for (subject, answer) in found.answers {
        if let Some(&account) = people.get(&subject) {
            let person = links::Person {
                provider,
                subject: &subject,
                account,
            };
            links::remember(&state.pool, &person, &Groups::Checked(answer), asked).await?;
        }
    }
    Ok(())
}

/// Asks at once about a group that was just linked. Whatever does not work now, the hourly
/// comparison does.
pub(crate) async fn compare_group(state: &AppState, provider: Uuid, group: &str) {
    let comparing = compare_groups(state, provider, Some(group));
    if !matches!(
        tokio::time::timeout(GROUPS_OF_LINK, comparing).await,
        Ok(Ok(()))
    ) {
        tracing::warn!(%provider, "a linked group will be compared later");
    }
}

/// Brings the groups up to date after somebody signed in or registered. Never lets that fail.
pub(crate) async fn follow_groups(state: &AppState, proven: Option<&Proven>, account: Uuid) {
    if let Some(proven) = proven {
        let person = links::Person {
            provider: proven.provider,
            subject: &proven.subject,
            account,
        };
        let stored = links::remember(&state.pool, &person, &proven.groups, proven.asked).await;
        if let Err(error) = stored {
            tracing::error!(%account, %error, "the groups of a company were not stored");
        }
    }
    if let Err(error) = links::apply(state, LinkScope::Account(account)).await {
        tracing::error!(%account, %error, "the groups could not be compared");
    }
}

/// Finds the group that somebody wants to link. Only directories can be asked for it.
pub(crate) async fn find_group(
    state: &AppState,
    provider: Uuid,
    name: &str,
) -> Result<Group, ApiError> {
    let name = external_name(name).ok_or(ApiError::BadRequest)?;
    let Some(connection) = load(state, provider).await?.connection() else {
        return Ok(Group {
            identifier: name.clone(),
            name,
        });
    };
    let found = connection.find_group(&name).await;
    match found.map_err(|_| ApiError::ProviderUnavailable)? {
        Some((group, true)) => Ok(group),
        // Or they cannot be seen. Then everybody would seem to have left.
        Some((_, false)) => Err(ApiError::EmptyGroup),
        None => Err(ApiError::NoSuchGroup),
    }
}

/// Groups of a directory whose name contains the text.
pub(crate) async fn search_groups(
    state: &AppState,
    provider: Uuid,
    text: &str,
) -> Result<Vec<DirectoryGroup>, ApiError> {
    // Other providers cannot be asked.
    let connection = load(state, provider)
        .await?
        .connection()
        .ok_or(ApiError::NotFound)?;
    let found = connection.search_groups(text).await;
    found.map_err(|_| ApiError::ProviderUnavailable)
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
    /// Some providers name themselves here (RFC 9207).
    iss: Option<String>,
}

/// Where the provider sends people back to. Leads to the web vault in any case, which
/// asks for the result. Its address contains nothing secret.
pub(crate) async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(provider): Path<Uuid>,
    Query(answer): Query<Answer>,
) -> Result<Response, ApiError> {
    let result = finish(&state, &headers, provider, answer).await;
    let outcome = if result.is_ok() { "done" } else { "failed" };
    let target = format!("{}/#company={outcome}", state.origin);
    let target = HeaderValue::from_str(&target).map_err(|_| ApiError::Internal)?;
    let mut response = (StatusCode::SEE_OTHER, [(header::LOCATION, target)]).into_response();
    if let Ok(proven) = result {
        // Colleagues behind the same address do not use up each other's attempts.
        state.company.visits.forgive(client_address(&headers));
        // Another identifier than before: nobody else can know it.
        let cookie = set_cookie(state.company.proven.insert(proven))?;
        response.headers_mut().insert(header::SET_COOKIE, cookie);
    }
    Ok(response)
}

async fn finish(
    state: &AppState,
    headers: &HeaderMap,
    provider: Uuid,
    answer: Answer,
) -> Result<Proven, ApiError> {
    let started = attempt(headers)
        .and_then(|attempt| state.company.started.take(attempt))
        .ok_or(ApiError::AttemptExpired)?;
    let returned = answer.state.unwrap_or_default();
    let expected = started.state.secret();
    // Another provider than the one that was asked may pass on somebody else's answer.
    let is_expected = started.provider == provider
        && answer
            .iss
            .is_none_or(|issuer| issuer == started.metadata.issuer().as_str());
    if !is_expected || !bool::from(returned.as_bytes().ct_eq(expected.as_bytes())) {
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
        provider,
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
    let mut proven = known.accept(
        started.provider,
        claims.subject().as_str(),
        claims.email().map(|email| email.as_str()),
        claims.email_verified(),
    )?;
    proven.groups = claims.additional_claims().read();
    Ok(proven)
}

/// Tells the browser that was at the provider what comes next.
pub(crate) async fn result(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<ProvenIdentity>, ApiError> {
    let proven = proven(&state, &headers).ok_or(ApiError::AttemptExpired)?;
    let row = sqlx::query(
        "SELECT p.name, p.registers, a.email,
            EXISTS (SELECT 1 FROM passkeys k WHERE k.account_id = a.id
                AND wrapped_account_key IS NOT NULL) AS passkey,
            EXISTS (SELECT 1 FROM accounts WHERE email = $3) AS taken
         FROM identity_providers p
         LEFT JOIN identities i ON i.provider_id = p.id AND i.subject = $2
         LEFT JOIN accounts a ON a.id = i.account_id
         WHERE p.id = $1 AND p.enabled AND p.issuer = $4 AND p.client_id = $5",
    )
    .bind(proven.provider)
    .bind(&proven.subject)
    .bind(&proven.email)
    .bind(&proven.issuer)
    .bind(&proven.client_id)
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
        passkey: row.try_get("passkey")?,
    }))
}

/// The account that is linked with an identity, as long as the provider stays the same.
pub(crate) async fn linked(
    connection: &mut PgConnection,
    proven: &Proven,
) -> Result<Option<Uuid>, ApiError> {
    Ok(sqlx::query_scalar(
        "SELECT account_id FROM identities i JOIN identity_providers p ON p.id = i.provider_id
         WHERE provider_id = $1 AND subject = $2 AND enabled AND issuer = $3 AND client_id = $4",
    )
    .bind(proven.provider)
    .bind(&proven.subject)
    .bind(&proven.issuer)
    .bind(&proven.client_id)
    .fetch_optional(connection)
    .await?)
}

/// Whether the person at the provider and the account belong together. Called after the
/// master password was proven, so linking needs both: the password and an identity with
/// the address of the account. Neither alone is enough.
async fn belongs(
    connection: &mut PgConnection,
    proven: &Proven,
    account: Uuid,
) -> Result<bool, ApiError> {
    let linked = linked(&mut *connection, proven).await?;
    if let Some(linked) = linked {
        return Ok(linked == account);
    }
    let created = sqlx::query(
        "INSERT INTO identities (provider_id, subject, account_id)
         SELECT p.id, $2, a.id FROM accounts a, identity_providers p
         WHERE a.id = $3 AND a.email = $4 AND p.id = $1 AND p.enabled
           AND p.issuer = $5 AND p.client_id = $6
         FOR SHARE OF p
         ON CONFLICT DO NOTHING",
    )
    .bind(proven.provider)
    .bind(&proven.subject)
    .bind(account)
    .bind(&proven.email)
    .bind(&proven.issuer)
    .bind(&proven.client_id)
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

/// Records that somebody knew the master password, but had no company account. The owner
/// has to hear about it. Once an hour, because nothing limits how often this happens.
pub(crate) async fn record_missing(
    connection: &mut PgConnection,
    account: Uuid,
) -> Result<(), ApiError> {
    tracing::warn!(%account, "the master password was right, but the company account is missing");
    let is_known: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM events WHERE actor_id = $1
            AND kind = 'companySignInMissing' AND at > now() - interval '1 hour')",
    )
    .bind(account)
    .fetch_one(&mut *connection)
    .await?;
    if !is_known {
        Event::by(account, Kind::CompanySignInMissing)
            .record(connection)
            .await?;
    }
    Ok(())
}

/// Whether someone without an invitation may create an account for this address. Holds
/// changes to the provider back until the transaction ends.
pub(crate) async fn may_register(
    connection: &mut PgConnection,
    proven: &Proven,
    email: &str,
) -> Result<bool, ApiError> {
    let registers = sqlx::query(
        "SELECT 1 FROM identity_providers
         WHERE id = $1 AND enabled AND registers AND issuer = $2 AND client_id = $3
           AND split_part($4, '@', 2) = ANY(domains)
         FOR SHARE",
    )
    .bind(proven.provider)
    .bind(&proven.issuer)
    .bind(&proven.client_id)
    .bind(&proven.email)
    .fetch_optional(connection)
    .await?;
    Ok(registers.is_some() && proven.email == email)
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

/// What decides about identities and the secret.
#[derive(PartialEq)]
struct Stored {
    issuer: String,
    client_id: String,
    client_secret: Vec<u8>,
}

impl Stored {
    /// Within a transaction, nobody else can change it afterwards.
    async fn load(
        connection: &mut PgConnection,
        provider: Uuid,
    ) -> Result<Option<Self>, sqlx::Error> {
        sqlx::query(
            "SELECT issuer, client_id, client_secret FROM identity_providers
             WHERE id = $1 FOR UPDATE",
        )
        .bind(provider)
        .fetch_optional(connection)
        .await?
        .map(|row| {
            Ok(Self {
                issuer: row.try_get("issuer")?,
                client_id: row.try_get("client_id")?,
                client_secret: row.try_get("client_secret")?,
            })
        })
        .transpose()
    }
}

/// Fails unless the provider answers as expected.
async fn ask(
    state: &AppState,
    provider: Uuid,
    client_id: &str,
    sealed: &[u8],
    settings: &SaveIdentityProvider,
) -> Result<(), ApiError> {
    let Some(directory) = settings.directory.clone() else {
        return discover(state, &settings.issuer).await.map(|_| ());
    };
    let password = state
        .secret
        .open(Purpose::IdentityProvider, sealed, provider)?;
    let connection = Connection {
        address: settings.issuer.clone(),
        account: client_id.to_owned(),
        password: std::str::from_utf8(&password)
            .map_err(|_| ApiError::Internal)?
            .to_owned()
            .into(),
        directory,
    };
    connection.check().await.map_err(|problem| match problem {
        Problem::Unreachable => ApiError::DirectoryUnreachable,
        Problem::Certificate => ApiError::DirectoryCertificate,
        Problem::Account => ApiError::DirectoryAccountRefused,
        Problem::Nobody => ApiError::DirectoryFindsNobody,
    })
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

    let stored = Stored::load(&mut *state.pool.acquire().await?, provider).await?;
    let same_issuer = stored.as_ref().is_some_and(|s| s.issuer == body.issuer);
    // A stored secret is never sent to another provider than the one it was meant for.
    let kept = stored.as_ref().filter(|_| same_issuer);
    let secret = sealed
        .or_else(|| kept.map(|stored| stored.client_secret.clone()))
        .ok_or(ApiError::BadRequest)?;
    if body.enabled {
        // Before the transaction, which would make sign-ins wait for a slow provider.
        ask(&state, provider, client_id, &secret, &body).await?;
    }

    let mut transaction = state.pool.begin().await?;
    if Stored::load(&mut transaction, provider).await? != stored {
        return Err(ApiError::Conflict);
    }
    // The same subject may be somebody else there.
    if stored.is_some_and(|stored| !same_issuer || stored.client_id != client_id) {
        sqlx::query("DELETE FROM identities WHERE provider_id = $1")
            .bind(provider)
            .execute(&mut *transaction)
            .await?;
        // The same name may be another group there.
        sqlx::query("DELETE FROM group_links WHERE provider_id = $1 AND NOT $2")
            .bind(provider)
            .bind(same_issuer)
            .execute(&mut *transaction)
            .await?;
        sqlx::query("UPDATE identity_providers SET names_groups = false WHERE id = $1")
            .bind(provider)
            .execute(&mut *transaction)
            .await?;
    }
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
    use serde_json::json;

    use super::*;

    #[test]
    fn only_a_complete_list_of_groups_counts() {
        let read = |claims: Value| {
            serde_json::from_value::<GroupClaims>(claims)
                .unwrap()
                .read()
        };
        let staff = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
        assert_eq!(
            read(json!({"groups": [staff.to_uppercase(), " Office "]})),
            Groups::All(vec![staff.to_owned(), "Office".to_owned()])
        );
        assert_eq!(read(json!({"groups": []})), Groups::All(Vec::new()));
        for silent in [json!({}), json!({"_claim_names": {"other": "src1"}})] {
            assert_eq!(read(silent), Groups::Silent);
        }
        for unclear in [
            json!({"_claim_names": {"groups": "src1"}}),
            json!({"groups": [staff], "_claim_names": {"groups": "src1"}}),
            json!({"_claim_names": "groups"}),
            json!({"hasgroups": true}),
            json!({"groups": staff}),
            json!({"groups": [staff, 7]}),
            json!({"groups": [staff, ""]}),
            json!({"groups": [staff, "a\nb"]}),
            json!({"groups": ["x".repeat(501)]}),
        ] {
            assert_eq!(read(unclear.clone()), Groups::Unknown, "{unclear}");
        }
    }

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
