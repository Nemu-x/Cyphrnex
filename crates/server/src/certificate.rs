//! Certificates for HTTPS from an authority that speaks ACME, such as Let's Encrypt.
//!
//! Runs as a command of its own, only if the administrator chose it. It writes a checked
//! candidate. `deploy/docker/certificates.sh` puts it to use, or keeps the old one.

use std::{
    fs, io,
    io::Write,
    path::{Path, PathBuf},
    pin::Pin,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{Json, body::Bytes, extract::State, http};
use cyphrnex_protocol::{CertificateState, Secret, SystemState};
use instant_acme::{
    Account, AccountBuilder, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse,
    ChallengeType, HttpClient, Identifier, LetsEncrypt, NewAccount, NewOrder, Order, OrderStatus,
    RetryPolicy,
};
use rcgen::{KeyPair, PublicKeyData};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use x509_parser::{extensions::GeneralName, pem::Pem, prelude::X509Certificate};

use crate::{AppState, access::Administrator, manual_certificate};

const CLOUDFLARE: &str = "https://api.cloudflare.com/client/v4";
/// How long the authority may take to look at the proof.
const PATIENCE: RetryPolicy = RetryPolicy::new()
    .initial_delay(Duration::from_secs(1))
    .backoff(1.5)
    .timeout(Duration::from_secs(120));

/// Why there is no new certificate. Contains no secrets.
#[derive(Debug, thiserror::Error)]
pub enum CertificateError {
    /// A setting is missing or wrong.
    #[error("{0}")]
    Setting(&'static str),
    /// Files cannot be written or read.
    #[error("cannot use the directory for certificates: {0}")]
    File(#[from] io::Error),
    /// The authority refused or did not answer.
    #[error("the authority: {0}")]
    Authority(#[from] instant_acme::Error),
    /// The authority could not convince itself.
    #[error("the authority could not verify the name: {0}")]
    Refused(String),
    /// Cloudflare refused or did not answer.
    #[error("Cloudflare: {0}")]
    Dns(&'static str),
    /// The new certificate is not usable.
    #[error("the new certificate does not fit: {0}")]
    Unusable(&'static str),
}

/// How to prove that the name belongs to this server.
enum Proof {
    /// A file that Nginx serves on port 80.
    Http(PathBuf),
    /// A record in the DNS. Works without any access from the internet.
    Cloudflare {
        token: Secret,
        api: String,
        /// Until other servers know the record.
        wait: Duration,
    },
}

/// Everything needed to get a certificate, read from environment variables.
pub struct Settings {
    host: String,
    authority: String,
    contact: Option<String>,
    storage: PathBuf,
    proof: Proof,
}

impl Settings {
    /// Reads the process environment.
    pub fn from_env() -> Result<Self, CertificateError> {
        Self::from_lookup(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, CertificateError> {
        let origin = lookup("CYPHRNEX_ORIGIN").unwrap_or_default();
        let host = origin
            .strip_prefix("https://")
            .and_then(|rest| rest.split(':').next())
            .filter(|host| host.contains('.') && host.parse::<std::net::IpAddr>().is_err())
            .ok_or(CertificateError::Setting(
                "CYPHRNEX_ORIGIN must be https:// with a public name to get a certificate",
            ))?;
        if lookup("CYPHRNEX_ACME_TERMS").as_deref() != Some("agreed") {
            return Err(CertificateError::Setting(
                "read the terms of the authority, then set CYPHRNEX_ACME_TERMS=agreed",
            ));
        }
        let authority = match lookup("CYPHRNEX_ACME_AUTHORITY").as_deref() {
            None | Some("letsencrypt") => LetsEncrypt::Production.url().to_owned(),
            Some("letsencrypt-staging") => LetsEncrypt::Staging.url().to_owned(),
            Some(url) if url.starts_with("https://") => url.to_owned(),
            Some(_) => {
                return Err(CertificateError::Setting(
                    "CYPHRNEX_ACME_AUTHORITY must be letsencrypt, letsencrypt-staging or an \
                     https:// address",
                ));
            }
        };
        let proof = match lookup("CYPHRNEX_ACME_CHALLENGE").as_deref() {
            None | Some("http") => Proof::Http("/tmp/acme/.well-known/acme-challenge".into()),
            Some("cloudflare") => Proof::Cloudflare {
                token: lookup("CYPHRNEX_CLOUDFLARE_TOKEN")
                    .ok_or(CertificateError::Setting(
                        "CYPHRNEX_CLOUDFLARE_TOKEN is missing",
                    ))?
                    .into(),
                api: lookup("CYPHRNEX_CLOUDFLARE_API").unwrap_or_else(|| CLOUDFLARE.to_owned()),
                wait: lookup("CYPHRNEX_ACME_DNS_SECONDS")
                    .map_or(Ok(30), |seconds| seconds.parse())
                    .map(Duration::from_secs)
                    .map_err(|_| {
                        CertificateError::Setting("CYPHRNEX_ACME_DNS_SECONDS must be a number")
                    })?,
            },
            Some(_) => {
                return Err(CertificateError::Setting(
                    "CYPHRNEX_ACME_CHALLENGE must be http or cloudflare",
                ));
            }
        };
        Ok(Self {
            host: host.to_owned(),
            authority,
            contact: lookup("CYPHRNEX_ACME_EMAIL"),
            storage: lookup("CYPHRNEX_ACME_DIRECTORY")
                .unwrap_or_else(|| "/data/tls".to_owned())
                .into(),
            proof,
        })
    }

    /// Noted next to a certificate, so that it is replaced after a change of the settings.
    fn source(&self) -> String {
        format!("{}\n{}\n", self.authority, self.host)
    }
}

/// How urgent it is to replace a certificate: 1 soon, 2 very soon, 3 expired. Automatic
/// renewal starts when a third of the time is left, so it had many attempts before.
fn urgency(begins: i64, ends: i64, now: i64) -> Option<i16> {
    const DAY: i64 = 24 * 60 * 60;
    let lifetime = ends.saturating_sub(begins);
    let left = ends.saturating_sub(now);
    if left <= 0 {
        Some(3)
    } else if left < (2 * DAY).min(lifetime / 24) {
        Some(2)
    } else if left < (14 * DAY).min(lifetime / 6) {
        Some(1)
    } else {
        None
    }
}

/// What matters about a certificate.
pub(crate) struct Facts {
    pub(crate) names: Vec<String>,
    pub(crate) issuer: String,
    pub(crate) begins: i64,
    pub(crate) ends: i64,
    /// SHA-256, as browsers show it.
    pub(crate) fingerprint: String,
    /// Browsers refuse certificates that name purposes without this one.
    pub(crate) is_for_servers: bool,
    public_key: Vec<u8>,
}

pub(crate) fn facts(chain: &[u8]) -> Option<Facts> {
    let pem = Pem::iter_from_buffer(chain).next()?.ok()?;
    let certificate: X509Certificate<'_> = pem.parse_x509().ok()?;
    let names = certificate
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|extension| {
            let names = extension.value.general_names.iter();
            names
                .filter_map(|name| match name {
                    GeneralName::DNSName(name) => Some((*name).to_owned()),
                    GeneralName::IPAddress(bytes) => address(bytes),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let issuer = certificate.issuer();
    let issuer = issuer
        .iter_organization()
        .chain(issuer.iter_common_name())
        .find_map(|name| name.as_str().ok())
        .unwrap_or_default();
    Some(Facts {
        names,
        issuer: issuer.to_owned(),
        begins: certificate.validity().not_before.timestamp(),
        ends: certificate.validity().not_after.timestamp(),
        fingerprint: data_encoding::HEXUPPER.encode(&Sha256::digest(&pem.contents)),
        is_for_servers: certificate
            .extended_key_usage()
            .is_ok_and(|usage| usage.is_none_or(|usage| usage.value.server_auth)),
        public_key: certificate.public_key().raw.to_vec(),
    })
}

fn address(bytes: &[u8]) -> Option<String> {
    let address: std::net::IpAddr = if let Ok(bytes) = <[u8; 4]>::try_from(bytes) {
        bytes.into()
    } else {
        <[u8; 16]>::try_from(bytes).ok()?.into()
    };
    Some(address.to_string())
}

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_secs()).ok())
        .unwrap_or_default()
}

/// Whether the certificate in use still fits, with at least a third of its time left.
fn is_fresh(directory: &Path, settings: &Settings, now: i64) -> bool {
    let source = fs::read_to_string(directory.join("source")).unwrap_or_default();
    let Some(facts) = fs::read(directory.join("tls.crt"))
        .ok()
        .and_then(|chain| facts(&chain))
    else {
        return false;
    };
    let lifetime = facts.ends.saturating_sub(facts.begins);
    source == settings.source() && facts.ends.saturating_sub(now) > lifetime / 3
}

/// A certificate for another name, or without its key, would take the vault offline.
fn check(chain: &str, key: &str, host: &str, now: i64) -> Result<(), CertificateError> {
    let facts = facts(chain.as_bytes()).ok_or(CertificateError::Unusable("unreadable"))?;
    let key = KeyPair::from_pem(key).map_err(|_| CertificateError::Unusable("unreadable key"))?;
    if !facts.names.iter().any(|name| name == host) {
        return Err(CertificateError::Unusable("another name"));
    }
    if facts.ends <= now {
        return Err(CertificateError::Unusable("expired"));
    }
    if facts.public_key != key.subject_public_key_info() {
        return Err(CertificateError::Unusable("another key"));
    }
    Ok(())
}

/// Writes a file that only this user can read, completely or not at all.
pub(crate) fn write_private(path: &Path, content: &[u8]) -> io::Result<()> {
    let partial = path.with_extension("partial");
    let _ = fs::remove_file(&partial);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&partial)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::rename(partial, path)
}

/// Gets a new certificate if the one in use does not last much longer, or if `force` is
/// set. Returns the directory with the checked candidate, or `None` if nothing is due.
pub async fn renew(settings: &Settings, force: bool) -> Result<Option<PathBuf>, CertificateError> {
    if !force && is_fresh(&settings.storage.join("current"), settings, now()) {
        return Ok(None);
    }
    fs::create_dir_all(&settings.storage)?;
    let account = account(settings).await?;
    let name = [Identifier::Dns(settings.host.clone())];
    let mut order = account.new_order(&NewOrder::new(&name)).await?;
    prove(settings, &mut order).await?;
    let key: Secret = order.finalize().await?.into();
    let chain = order.poll_certificate(&PATIENCE).await?;
    check(&chain, &key, &settings.host, now())?;

    let candidate = settings.storage.join(Uuid::new_v4().to_string());
    fs::create_dir(&candidate)?;
    write_private(&candidate.join("tls.key"), key.as_bytes())?;
    write_private(&candidate.join("tls.crt"), chain.as_bytes())?;
    write_private(&candidate.join("source"), settings.source().as_bytes())?;
    Ok(Some(candidate))
}

/// Sends the requests of the ACME library like all other requests of this server.
struct Http(reqwest::Client);

impl HttpClient for Http {
    fn request(
        &self,
        request: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let client = self.0.clone();
        Box::pin(async move {
            let other = |error| instant_acme::Error::Other(Box::new(error));
            let request = request.map(reqwest::Body::wrap).try_into().map_err(other)?;
            let response = client.execute(request).await.map_err(other)?;
            Ok(http::Response::<reqwest::Body>::from(response).into())
        })
    }
}

fn http_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()
}

fn account_builder() -> Result<AccountBuilder, CertificateError> {
    let client = http_client().map_err(|error| instant_acme::Error::Other(Box::new(error)))?;
    Ok(Account::builder_with_http(Box::new(Http(client))))
}

/// Every authority has an account of its own. Its key stays on this server.
async fn account(settings: &Settings) -> Result<Account, CertificateError> {
    let id = data_encoding::HEXLOWER.encode(&Sha256::digest(&settings.authority)[..8]);
    let path = settings.storage.join(format!("account-{id}.json"));
    if let Some(credentials) = fs::read(&path)
        .ok()
        .and_then(|stored| serde_json::from_slice::<AccountCredentials>(&stored).ok())
    {
        return Ok(account_builder()?.from_credentials(credentials).await?);
    }
    let contact = settings
        .contact
        .as_ref()
        .map(|email| format!("mailto:{email}"));
    let contact: Vec<&str> = contact.iter().map(String::as_str).collect();
    let request = NewAccount {
        contact: &contact,
        terms_of_service_agreed: true,
        only_return_existing: false,
    };
    let (account, credentials) = account_builder()?
        .create(&request, settings.authority.clone(), None)
        .await?;
    let credentials = serde_json::to_vec(&credentials)
        .map_err(|_| CertificateError::Unusable("the account cannot be stored"))?;
    write_private(&path, &credentials)?;
    Ok(account)
}

/// Removes the proof again, whatever happens.
enum Placed<'a> {
    File(PathBuf),
    Record {
        cloudflare: Cloudflare<'a>,
        zone: String,
        record: String,
    },
}

impl Placed<'_> {
    async fn remove(self) {
        match self {
            Self::File(path) => {
                let _ = fs::remove_file(path);
            }
            Self::Record {
                cloudflare,
                zone,
                record,
            } => {
                if cloudflare.remove(&zone, &record).await.is_err() {
                    tracing::warn!("a record for ACME could not be removed from the DNS");
                }
            }
        }
    }
}

async fn prove(settings: &Settings, order: &mut Order) -> Result<(), CertificateError> {
    let mut placed = Vec::new();
    let result = answer(settings, order, &mut placed).await;
    for proof in placed {
        proof.remove().await;
    }
    result
}

async fn answer<'a>(
    settings: &'a Settings,
    order: &mut Order,
    placed: &mut Vec<Placed<'a>>,
) -> Result<(), CertificateError> {
    let mut authorizations = order.authorizations();
    while let Some(authorization) = authorizations.next().await {
        let mut authorization = authorization?;
        if authorization.status == AuthorizationStatus::Valid {
            continue;
        }
        let kind = match settings.proof {
            Proof::Http(_) => ChallengeType::Http01,
            Proof::Cloudflare { .. } => ChallengeType::Dns01,
        };
        let mut challenge = authorization
            .challenge(kind)
            .ok_or(CertificateError::Unusable(
                "the authority does not offer this kind of proof",
            ))?;
        let response = challenge.key_authorization();
        match &settings.proof {
            Proof::Http(directory) => {
                // It becomes the name of a file.
                let is_name = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
                if challenge.token.is_empty() || !challenge.token.chars().all(is_name) {
                    return Err(CertificateError::Unusable("the token is invalid"));
                }
                fs::create_dir_all(directory)?;
                let path = directory.join(&challenge.token);
                fs::write(&path, response.as_str())?;
                placed.push(Placed::File(path));
            }
            Proof::Cloudflare { token, api, wait } => {
                let cloudflare = Cloudflare::new(token, api)?;
                let zone = cloudflare.zone(&settings.host).await?;
                let name = format!("_acme-challenge.{}", settings.host);
                let record = cloudflare.add(&zone, &name, &response.dns_value()).await?;
                placed.push(Placed::Record {
                    cloudflare,
                    zone,
                    record,
                });
                tokio::time::sleep(*wait).await;
            }
        }
        challenge.set_ready().await?;
    }
    if order.poll_ready(&PATIENCE).await? == OrderStatus::Ready {
        return Ok(());
    }
    // The reason is in the authorization, not in the order.
    let mut reason = String::from("no reason given");
    let mut authorizations = order.authorizations();
    while let Some(Ok(mut authorization)) = authorizations.next().await {
        if let Ok(state) = authorization.refresh().await
            && let Some(problem) = state.challenges.iter().find_map(|c| c.error.as_ref())
        {
            reason = problem.to_string();
        }
    }
    Err(CertificateError::Refused(reason))
}

/// The few requests to the API of Cloudflare that are needed.
struct Cloudflare<'a> {
    http: reqwest::Client,
    token: &'a Secret,
    api: &'a str,
}

#[derive(Deserialize)]
struct CloudflareAnswer<T> {
    success: bool,
    result: Option<T>,
}

#[derive(Deserialize)]
struct Item {
    id: String,
}

impl<'a> Cloudflare<'a> {
    fn new(token: &'a Secret, api: &'a str) -> Result<Self, CertificateError> {
        let http = http_client()
            .map_err(|_| CertificateError::Dns("the trusted certificates are not usable"))?;
        Ok(Self { http, token, api })
    }

    async fn send<T: serde::de::DeserializeOwned>(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<T, CertificateError> {
        let answer: CloudflareAnswer<T> = request
            .bearer_auth(&**self.token)
            .send()
            .await
            .map_err(|_| CertificateError::Dns("no answer"))?
            .json()
            .await
            .map_err(|_| CertificateError::Dns("an unexpected answer"))?;
        answer
            .result
            .filter(|_| answer.success)
            .ok_or(CertificateError::Dns(
                "refused, check the rights of the token",
            ))
    }

    /// The zone that contains the name, which can be several levels above it.
    async fn zone(&self, host: &str) -> Result<String, CertificateError> {
        let mut name = host;
        while name.contains('.') {
            let request = self
                .http
                .get(format!("{}/zones", self.api))
                .query(&[("name", name)]);
            if let Some(zone) = self.send::<Vec<Item>>(request).await?.into_iter().next() {
                return Ok(zone.id);
            }
            name = name.split_once('.').map_or("", |(_, rest)| rest);
        }
        Err(CertificateError::Dns("the token has no access to the zone"))
    }

    async fn add(&self, zone: &str, name: &str, text: &str) -> Result<String, CertificateError> {
        let request = self
            .http
            .post(format!("{}/zones/{zone}/dns_records", self.api))
            .json(&json!({"type": "TXT", "name": name, "content": text, "ttl": 60}));
        self.send::<Item>(request).await.map(|record| record.id)
    }

    async fn remove(&self, zone: &str, record: &str) -> Result<(), CertificateError> {
        let request = self
            .http
            .delete(format!("{}/zones/{zone}/dns_records/{record}", self.api));
        self.send::<Item>(request).await.map(|_| ())
    }
}

/// Where the certificate in use is, according to `CYPHRNEX_TLS`.
#[derive(Clone)]
pub(crate) enum Source {
    /// Another program encrypts the connections.
    Elsewhere,
    Manual(PathBuf),
    Automatic(PathBuf),
}

impl Source {
    pub(crate) fn from_mode(mode: Option<&str>) -> Self {
        match mode {
            // The script decides between the files of the administrator and an uploaded one.
            Some("manual") => Self::Manual("/tmp/certificate".into()),
            Some("acme") => Self::Automatic("/data/tls/current".into()),
            _ => Self::Elsewhere,
        }
    }

    fn facts(&self) -> Option<Facts> {
        let (Self::Manual(directory) | Self::Automatic(directory)) = self else {
            return None;
        };
        let chain = fs::read(directory.join("tls.crt")).ok()?;
        facts(&chain)
    }

    /// When the certificate expires and how urgent that is, if somebody has to act.
    pub(crate) fn expiry(&self) -> Option<(i64, i16)> {
        let facts = self.facts()?;
        Some((facts.ends, urgency(facts.begins, facts.ends, now())?))
    }

    pub(crate) fn state(&self) -> Option<CertificateState> {
        let (directory, automatic) = match self {
            Self::Elsewhere => return None,
            Self::Manual(directory) => (directory, false),
            Self::Automatic(directory) => (directory, true),
        };
        let facts = self.facts();
        Some(CertificateState {
            automatic,
            failed: facts.is_none() || (automatic && directory.with_file_name("failed").exists()),
            expires_at: facts.as_ref().map(|facts| facts.ends),
            temporary: directory.join(manual_certificate::TEMPORARY).exists(),
            replaceable: !automatic,
            requested: !automatic && manual_certificate::is_requested(),
            names: facts
                .as_ref()
                .map(|facts| facts.names.clone())
                .unwrap_or_default(),
            fingerprint: facts
                .as_ref()
                .map(|facts| facts.fingerprint.clone())
                .unwrap_or_default(),
            issuer: facts.map(|facts| facts.issuer).unwrap_or_default(),
        })
    }
}

/// Facts about this installation. Asks nobody on the internet.
pub(crate) async fn system(State(state): State<AppState>, _: Administrator) -> Json<SystemState> {
    Json(SystemState {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        certificate: state.certificate.state(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "vault.example.com";
    const DAY: i64 = 24 * 60 * 60;

    fn settings(values: &[(&str, &str)]) -> Result<Settings, CertificateError> {
        Settings::from_lookup(|name| {
            let found = values.iter().find(|(key, _)| *key == name);
            let default = match name {
                "CYPHRNEX_ORIGIN" => Some("https://vault.example.com"),
                "CYPHRNEX_ACME_TERMS" => Some("agreed"),
                _ => None,
            };
            found
                .map(|(_, value)| *value)
                .or(default)
                .map(str::to_owned)
        })
    }

    /// From 2026-01-01 on, for 90 days.
    fn certificate(host: &str) -> (String, String, i64) {
        let mut params = rcgen::CertificateParams::new([host.to_owned()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        params.not_after = rcgen::date_time_ymd(2026, 4, 1);
        let key = KeyPair::generate().unwrap();
        let begins = params.not_before.unix_timestamp();
        let chain = params.self_signed(&key).unwrap().pem();
        (chain, key.serialize_pem(), begins)
    }

    #[test]
    fn settings_are_strict() {
        assert_eq!(settings(&[]).unwrap().host, HOST);
        for wrong in [
            ("CYPHRNEX_ORIGIN", "http://localhost:8088"),
            ("CYPHRNEX_ORIGIN", "https://10.0.0.1"),
            ("CYPHRNEX_ACME_TERMS", "no"),
            ("CYPHRNEX_ACME_AUTHORITY", "http://ca.example.com"),
            ("CYPHRNEX_ACME_CHALLENGE", "cloudflare"),
            ("CYPHRNEX_ACME_CHALLENGE", "tls"),
        ] {
            assert!(settings(&[wrong]).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn administrators_are_warned_in_time() {
        let after = |lifetime: i64, left: i64| urgency(0, lifetime, lifetime - left);
        for lifetime in [90 * DAY, 3650 * DAY] {
            assert_eq!(after(lifetime, 15 * DAY), None);
            assert_eq!(after(lifetime, 13 * DAY), Some(1));
            assert_eq!(after(lifetime, DAY), Some(2));
            assert_eq!(after(lifetime, 0), Some(3));
            assert_eq!(after(lifetime, -DAY), Some(3));
        }
        // Some authorities issue certificates for six days only.
        assert_eq!(after(6 * DAY, 2 * DAY), None);
        assert_eq!(after(6 * DAY, DAY / 2), Some(1));
    }

    #[test]
    fn only_files_of_this_server_are_watched() {
        let directory = std::env::temp_dir().join(Uuid::new_v4().to_string());
        assert_eq!(Source::Elsewhere.expiry(), None);
        assert_eq!(Source::Manual(directory.clone()).expiry(), None);
        fs::create_dir(&directory).unwrap();
        let mut params = rcgen::CertificateParams::new([HOST.to_owned()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2020, 4, 1);
        let ends = params.not_after.unix_timestamp();
        let chain = params.self_signed(&KeyPair::generate().unwrap()).unwrap();
        fs::write(directory.join("tls.crt"), chain.pem()).unwrap();
        assert_eq!(Source::Manual(directory.clone()).expiry(), Some((ends, 3)));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn unusable_certificates_are_refused() {
        let (chain, key, begins) = certificate(HOST);
        check(&chain, &key, HOST, begins).unwrap();
        let (_, other_key, _) = certificate(HOST);
        assert!(check(&chain, &other_key, HOST, begins).is_err());
        assert!(check(&chain, &key, "other.example.com", begins).is_err());
        assert!(check(&chain, &key, HOST, begins + 91 * DAY).is_err());
        assert!(check("", &key, HOST, begins).is_err());
    }

    #[test]
    fn certificates_are_renewed_in_time_and_after_changes() {
        let settings_now = settings(&[]).unwrap();
        let directory = std::env::temp_dir().join(Uuid::new_v4().to_string());
        fs::create_dir(&directory).unwrap();
        let (chain, _, begins) = certificate(HOST);
        assert!(!is_fresh(&directory, &settings_now, begins));
        write_private(&directory.join("tls.crt"), chain.as_bytes()).unwrap();
        write_private(&directory.join("source"), settings_now.source().as_bytes()).unwrap();
        assert!(is_fresh(&directory, &settings_now, begins + 59 * DAY));
        assert!(!is_fresh(&directory, &settings_now, begins + 61 * DAY));
        let staging = ("CYPHRNEX_ACME_AUTHORITY", "letsencrypt-staging");
        let changed = settings(&[staging]).unwrap();
        assert!(!is_fresh(&directory, &changed, begins));
        fs::remove_dir_all(directory).unwrap();
    }
}
