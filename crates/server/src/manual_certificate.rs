//! Certificates that an administrator brings along, for `CYPHRNEX_TLS=manual`. Makes no
//! request to anybody. See ADR 0012.
//!
//! This module checks and stores a candidate. `deploy/docker/certificates.sh` puts it to use
//! or goes back to the one before.

use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use axum::{Json, extract::State};
use cyphrnex_protocol::{CertificateFacts, CertificateRequest, NewCertificate};
use data_encoding::BASE64;
use rcgen::{CertificateParams, DnType, KeyPair};
use rustls::{
    CertificateError as TlsError, RootCertStore, SignatureAlgorithm,
    client::{verify_server_cert_signed_by_trust_anchor, verify_server_name},
    crypto::ring,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
    server::ParsedCertificate,
    sign::CertifiedKey,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    AppState,
    access::{Administrator, ConfirmedAdministrator},
    certificate::{CertificateError, Facts, Source, facts, now, write_private},
    error::ApiError,
    events::{Event, Kind},
};

const STORAGE: &str = "/data/certificates";
/// The key that belongs to a request for a certificate. It never leaves the server.
const PENDING_KEY: &str = "request.key";
/// Marks a certificate that Cyphrnex signed itself.
pub(crate) const TEMPORARY: &str = "temporary";
const TEMPORARY_DAYS: i64 = 90;
const DAY: i64 = 24 * 60 * 60;
/// More than any real chain needs.
const MAX_CHAIN: usize = 10;

/// Why a certificate cannot be used.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Problem {
    /// Not PEM, or too many certificates.
    Unreadable,
    /// No key, an encrypted one, or one that browsers do not accept.
    Key,
    OtherKey,
    OtherName,
    Expired,
    /// The certificates do not lead to each other.
    Chain,
    /// Not issued for servers.
    Purpose,
}

impl From<Problem> for ApiError {
    fn from(problem: Problem) -> Self {
        match problem {
            Problem::Unreadable => Self::CertificateUnreadable,
            Problem::Key => Self::CertificateKeyUnusable,
            Problem::OtherKey => Self::CertificateOtherKey,
            Problem::OtherName => Self::CertificateOtherName,
            Problem::Expired => Self::CertificateExpired,
            Problem::Chain => Self::CertificateChainBroken,
            Problem::Purpose => Self::CertificateWrongPurpose,
        }
    }
}

/// Whether a key waits for its certificate.
pub(crate) fn is_requested() -> bool {
    Path::new(STORAGE).join(PENDING_KEY).exists()
}

struct Checked {
    /// Written again, so that nothing else from the file gets stored.
    chain: String,
    key: Zeroizing<String>,
    facts: Facts,
    /// Whether this server would trust it: public authorities, and `certs/ca.crt`.
    trusted: bool,
}

/// The name in the address of the vault.
fn host(origin: &str) -> &str {
    let host = origin.split_once("://").map_or(origin, |(_, rest)| rest);
    if let Some((address, _)) = host.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        return address;
    }
    host.split(':').next().unwrap_or_default()
}

fn pem(label: &str, der: &[u8]) -> Zeroizing<String> {
    let encoded = Zeroizing::new(BASE64.encode(der));
    // Large enough from the start: growing would leave copies of a key in memory.
    let mut text = Zeroizing::new(String::with_capacity(encoded.len() * 2 + 100));
    text.push_str(&format!("-----BEGIN {label}-----\n"));
    let mut rest = encoded.as_str();
    while !rest.is_empty() {
        let (line, after) = rest.split_at(rest.len().min(64));
        text.push_str(line);
        text.push('\n');
        rest = after;
    }
    text.push_str(&format!("-----END {label}-----\n"));
    text
}

fn key_label(key: &PrivateKeyDer<'_>) -> Option<&'static str> {
    match key {
        PrivateKeyDer::Pkcs1(_) => Some("RSA PRIVATE KEY"),
        PrivateKeyDer::Sec1(_) => Some("EC PRIVATE KEY"),
        PrivateKeyDer::Pkcs8(_) => Some("PRIVATE KEY"),
        _ => None,
    }
}

fn check(
    chain: &str,
    key: &str,
    host: &str,
    now: i64,
    trusted: &RootCertStore,
) -> Result<Checked, Problem> {
    // The notice is about key exchange. This only reads keys and checks signatures.
    #[expect(deprecated)]
    let provider = ring::default_provider();
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(chain.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|_| Problem::Unreadable)?;
    if chain.is_empty() || chain.len() > MAX_CHAIN {
        return Err(Problem::Unreadable);
    }
    let text: String = chain
        .iter()
        .map(|one| pem("CERTIFICATE", one).to_string())
        .collect();
    let facts = facts(text.as_bytes()).ok_or(Problem::Unreadable)?;

    let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(|_| Problem::Key)?;
    let label = key_label(&key).ok_or(Problem::Key)?;
    let key_text = pem(label, key.secret_der());
    let key = provider
        .key_provider
        .load_private_key(key)
        .map_err(|_| Problem::Key)?;
    // Browsers do not support the others.
    if !matches!(
        key.algorithm(),
        SignatureAlgorithm::RSA | SignatureAlgorithm::ECDSA
    ) {
        return Err(Problem::Key);
    }
    let belongs = |one: &CertificateDer<'static>| {
        CertifiedKey::new(vec![one.clone()], Arc::clone(&key))
            .keys_match()
            .is_ok()
    };
    if !belongs(&chain[0]) {
        // Nginx presents the first one, so the order matters.
        let is_later = chain.iter().any(belongs);
        return Err(if is_later {
            Problem::Chain
        } else {
            Problem::OtherKey
        });
    }

    let own = ParsedCertificate::try_from(&chain[0]).map_err(|_| Problem::Unreadable)?;
    let name = ServerName::try_from(host).map_err(|_| Problem::OtherName)?;
    verify_server_name(&own, &name).map_err(|_| Problem::OtherName)?;
    if facts.begins > now || facts.ends <= now {
        return Err(Problem::Expired);
    }
    if !facts.is_for_servers {
        return Err(Problem::Purpose);
    }
    let seconds = u64::try_from(now).map_err(|_| Problem::Expired)?;
    let leads = |roots: &RootCertStore, between: &[CertificateDer<'_>]| {
        verify_server_cert_signed_by_trust_anchor(
            &own,
            roots,
            between,
            UnixTime::since_unix_epoch(Duration::from_secs(seconds)),
            provider.signature_verification_algorithms.all,
        )
    };
    let trusted = leads(trusted, &chain[1..]).is_ok();
    // An unknown authority is normal for a company. A chain that breaks off is a mistake.
    if let ([_, between @ .., last], false) = (chain.as_slice(), trusted) {
        let mut roots = RootCertStore::empty();
        roots.add(last.clone()).map_err(|_| Problem::Chain)?;
        match leads(&roots, between) {
            Ok(()) => {}
            // Rare kinds of signatures, which browsers may still know.
            Err(rustls::Error::InvalidCertificate(
                TlsError::UnsupportedSignatureAlgorithmContext { .. }
                | TlsError::UnsupportedSignatureAlgorithmForPublicKeyContext { .. },
            )) => {}
            Err(rustls::Error::InvalidCertificate(
                TlsError::Expired
                | TlsError::ExpiredContext { .. }
                | TlsError::NotValidYet
                | TlsError::NotValidYetContext { .. },
            )) => return Err(Problem::Expired),
            Err(_) => return Err(Problem::Chain),
        }
    }
    Ok(Checked {
        chain: text,
        key: key_text,
        facts,
        trusted,
    })
}

/// Public authorities of the system, and the own one of the company.
fn known_authorities() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    roots
}

/// Only with files that belong to Cyphrnex is there something to replace.
fn storage(source: &Source) -> Result<&'static Path, ApiError> {
    match source {
        Source::Manual(_) => Ok(Path::new(STORAGE)),
        _ => Err(ApiError::Conflict),
    }
}

fn stored(result: io::Result<()>) -> Result<(), ApiError> {
    result.map_err(|error| {
        tracing::error!(kind = %error.kind(), "cannot store a certificate");
        ApiError::Internal
    })
}

fn inspect(state: &AppState, new: &NewCertificate) -> Result<Checked, ApiError> {
    let storage = storage(&state.certificate)?;
    let pending;
    let key = if let Some(key) = &new.key {
        &**key
    } else {
        pending = Zeroizing::new(
            fs::read_to_string(storage.join(PENDING_KEY)).map_err(|_| Problem::Key)?,
        );
        pending.as_str()
    };
    let host = host(&state.origin);
    Ok(check(&new.chain, key, host, now(), &known_authorities())?)
}

fn describe(checked: Checked) -> CertificateFacts {
    CertificateFacts {
        names: checked.facts.names,
        issuer: checked.facts.issuer,
        begins_at: checked.facts.begins,
        expires_at: checked.facts.ends,
        fingerprint: checked.facts.fingerprint,
        trusted: checked.trusted,
    }
}

/// Says what a certificate contains and whether it fits. Changes and stores nothing.
pub(crate) async fn preview(
    State(state): State<AppState>,
    _: Administrator,
    Json(body): Json<NewCertificate>,
) -> Result<Json<CertificateFacts>, ApiError> {
    inspect(&state, &body).map(describe).map(Json)
}

/// Puts a certificate to use. If Nginx does not accept it, the previous one stays.
pub(crate) async fn replace(
    State(state): State<AppState>,
    administrator: ConfirmedAdministrator,
    Json(body): Json<NewCertificate>,
) -> Result<Json<CertificateFacts>, ApiError> {
    // Continues if the browser goes away, so that no change is missing in the log of events.
    tokio::spawn(put_to_use(state, administrator, body))
        .await
        .map_err(|_| ApiError::Internal)?
}

async fn put_to_use(
    state: AppState,
    administrator: ConfirmedAdministrator,
    body: NewCertificate,
) -> Result<Json<CertificateFacts>, ApiError> {
    let checked = inspect(&state, &body)?;
    let storage = storage(&state.certificate)?;
    let candidate = storage.join(Uuid::new_v4().to_string());
    stored(store(&candidate, &checked.chain, &checked.key))?;
    // Not a shell, and the only argument is the path from above.
    let used = tokio::process::Command::new("certificates")
        .arg("use")
        .arg(&candidate)
        .stdin(Stdio::null())
        .status()
        .await;
    if !used.is_ok_and(|status| status.success()) {
        // Never the one in use, whatever the script reported.
        if fs::read_link(storage.join("current")).ok().as_ref() != Some(&candidate) {
            let _ = fs::remove_dir_all(&candidate);
        }
        return Err(ApiError::CertificateRefused);
    }
    if body.key.is_none() {
        let _ = fs::remove_file(storage.join(PENDING_KEY));
    }
    tracing::warn!(by = %administrator.id(), "replaced the certificate");
    // It is in use already, so trouble of the database must not look like a refusal.
    if record(&state, &administrator, &checked).await.is_err() {
        tracing::error!("the replacement of the certificate is missing in the log of events");
    }
    Ok(Json(describe(checked)))
}

async fn record(
    state: &AppState,
    administrator: &ConfirmedAdministrator,
    checked: &Checked,
) -> Result<(), sqlx::Error> {
    let mut connection = state.pool.acquire().await?;
    Event::by(administrator.id(), Kind::CertificateReplaced)
        .name(&checked.facts.issuer)
        .record(&mut connection)
        .await
}

/// A request that an authority can sign. The key is created here and stays here. Asking
/// again uses the same key, so that a request that was handed in earlier stays valid.
pub(crate) async fn request(
    State(state): State<AppState>,
    _: ConfirmedAdministrator,
) -> Result<Json<CertificateRequest>, ApiError> {
    let storage = storage(&state.certificate)?;
    let failed = |_| ApiError::Internal;
    stored(fs::create_dir_all(storage))?;
    let path = storage.join(PENDING_KEY);
    // Two at the same time would create two keys, and one request would be worthless.
    static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = ONE_AT_A_TIME.lock().await;
    let known = fs::read_to_string(&path).ok().map(Zeroizing::new);
    let key = match known.and_then(|key| KeyPair::from_pem(&key).ok()) {
        Some(key) => key,
        None => {
            let key = KeyPair::generate().map_err(failed)?;
            stored(write_private(
                &path,
                Zeroizing::new(key.serialize_pem()).as_bytes(),
            ))?;
            key
        }
    };
    let request = params(host(&state.origin))
        .and_then(|params| params.serialize_request(&key))
        .and_then(|request| request.pem())
        .map_err(failed)?;
    Ok(Json(CertificateRequest { request }))
}

fn params(host: &str) -> Result<CertificateParams, rcgen::Error> {
    let mut params = CertificateParams::new([host.to_owned()])?;
    params.distinguished_name.push(DnType::CommonName, host);
    Ok(params)
}

fn store(directory: &Path, chain: &str, key: &str) -> io::Result<()> {
    fs::create_dir_all(directory)?;
    write_private(&directory.join("tls.key"), key.as_bytes())?;
    write_private(&directory.join("tls.crt"), chain.as_bytes())
}

/// Creates a certificate that only encrypts, for reaching the administration before there
/// is a real one. Returns `None` if there is one that is still good.
pub fn temporary(origin: &str) -> Result<Option<PathBuf>, CertificateError> {
    temporary_in(Path::new(STORAGE), host(origin), now())
}

fn temporary_in(storage: &Path, host: &str, now: i64) -> Result<Option<PathBuf>, CertificateError> {
    let current = storage.join("current");
    if let Some(known) = fs::read(current.join("tls.crt"))
        .ok()
        .and_then(|chain| facts(&chain))
    {
        if !current.join(TEMPORARY).exists() {
            return Ok(None);
        }
        // Not for another address, and not until its last day.
        if known.ends > now + 7 * DAY && known.names == [host] {
            announce(&known.fingerprint);
            return Ok(None);
        }
    }
    let invalid = |_| CertificateError::Unusable("cannot be created for this name");
    let key = KeyPair::generate().map_err(invalid)?;
    let mut params = params(host).map_err(invalid)?;
    let time = |at: i64| rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(at.unsigned_abs());
    params.not_before = time(now - DAY);
    params.not_after = time(now + TEMPORARY_DAYS * DAY);
    let chain = params.self_signed(&key).map_err(invalid)?.pem();
    let candidate = storage.join(Uuid::new_v4().to_string());
    store(&candidate, &chain, &Zeroizing::new(key.serialize_pem()))?;
    write_private(&candidate.join(TEMPORARY), b"")?;
    if let Some(facts) = facts(chain.as_bytes()) {
        announce(&facts.fingerprint);
    }
    Ok(Some(candidate))
}

/// Not through the log, whose filter could hide it: people have to compare it.
#[allow(clippy::print_stderr)]
fn announce(fingerprint: &str) {
    eprintln!(
        "certificate: there is only a temporary one, so browsers will warn. Compare its SHA-256 \
         fingerprint before you go on, then add a certificate in the administration: {fingerprint}"
    );
}

#[cfg(test)]
mod tests {
    use rcgen::{BasicConstraints, CertifiedIssuer, IsCa};

    use super::*;

    const HOST: &str = "vault.example.test";

    fn authority(name: &str) -> CertifiedIssuer<'static, KeyPair> {
        let mut params = CertificateParams::new([]).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
    }

    fn between(
        name: &str,
        root: &CertifiedIssuer<'static, KeyPair>,
    ) -> CertifiedIssuer<'static, KeyPair> {
        let mut params = CertificateParams::new([]).unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        CertifiedIssuer::signed_by(params, KeyPair::generate().unwrap(), root).unwrap()
    }

    fn issue(names: &[&str], issuer: &CertifiedIssuer<'static, KeyPair>) -> (String, String) {
        let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(names).unwrap();
        (
            params.signed_by(&key, issuer).unwrap().pem(),
            key.serialize_pem(),
        )
    }

    fn problem(chain: &str, key: &str, host: &str) -> Option<Problem> {
        check(chain, key, host, now(), &RootCertStore::empty()).err()
    }

    #[test]
    fn certificates_of_a_company_are_accepted() {
        let root = authority("Example Root");
        let middle = between("Example Issuing", &root);
        let (own, key) = issue(&[HOST, "10.1.2.3"], &middle);
        let chain = format!("{own}{}{}", middle.pem(), root.pem());
        let found = check(&chain, &key, HOST, now(), &RootCertStore::empty()).unwrap();
        assert!(!found.trusted);
        assert_eq!(found.facts.names, [HOST, "10.1.2.3"]);
        assert_eq!(found.facts.issuer, "Example Issuing");
        // Without the root, and for an address.
        let short = format!("{own}{}", middle.pem());
        assert_eq!(problem(&short, &key, "10.1.2.3"), None);
        assert_eq!(problem(&own, &key, HOST), None);
        // An authority in certs/ca.crt.
        let mut roots = RootCertStore::empty();
        roots.add(root.der().clone()).unwrap();
        assert!(check(&short, &key, HOST, now(), &roots).unwrap().trusted);
        // Without the one in the middle, clients could not verify it.
        assert!(!check(&own, &key, HOST, now(), &roots).unwrap().trusted);
        // One level of any name, not more.
        let (own, key) = issue(&["*.example.test"], &middle);
        assert_eq!(problem(&own, &key, HOST), None);
        assert_eq!(
            problem(&own, &key, "a.b.example.test"),
            Some(Problem::OtherName)
        );
    }

    #[test]
    fn mistakes_are_named() {
        let root = authority("Example Root");
        let middle = between("Example Issuing", &root);
        let (own, key) = issue(&[HOST], &middle);
        let (_, other) = issue(&[HOST], &middle);
        for (chain, key, host, expected) in [
            ("", key.as_str(), HOST, Problem::Unreadable),
            (key.as_str(), key.as_str(), HOST, Problem::Unreadable),
            (own.as_str(), "", HOST, Problem::Key),
            (own.as_str(), own.as_str(), HOST, Problem::Key),
            (own.as_str(), other.as_str(), HOST, Problem::OtherKey),
            (
                own.as_str(),
                key.as_str(),
                "other.example.test",
                Problem::OtherName,
            ),
        ] {
            assert_eq!(problem(chain, key, host), Some(expected));
        }
        // Nginx presents the first one, so the order matters.
        let swapped = format!("{}{own}", middle.pem());
        assert_eq!(problem(&swapped, &key, HOST), Some(Problem::Chain));
        let foreign = format!("{own}{}", authority("Example Root").pem());
        assert_eq!(problem(&foreign, &key, HOST), Some(Problem::Chain));
        let encrypted = key.replace("PRIVATE KEY", "ENCRYPTED PRIVATE KEY");
        assert_eq!(problem(&own, &encrypted, HOST), Some(Problem::Key));

        let mut params = CertificateParams::new([HOST.to_owned()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2020, 4, 1);
        let key = KeyPair::generate().unwrap();
        let old = params.signed_by(&key, &root).unwrap().pem();
        assert_eq!(
            problem(&old, &key.serialize_pem(), HOST),
            Some(Problem::Expired)
        );
        let mut params = CertificateParams::new([HOST.to_owned()]).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let key = KeyPair::generate().unwrap();
        let client = params.signed_by(&key, &root).unwrap().pem();
        assert_eq!(
            problem(&client, &key.serialize_pem(), HOST),
            Some(Problem::Purpose)
        );
        // Old browsers accept it, new ones do not.
        let key = KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let params = CertificateParams::new([HOST.to_owned()]).unwrap();
        let modern = params.signed_by(&key, &root).unwrap().pem();
        assert_eq!(
            problem(&modern, &key.serialize_pem(), HOST),
            Some(Problem::Key)
        );
    }

    #[test]
    fn only_certificate_and_key_are_stored() {
        let root = authority("Example Root");
        let (own, key) = issue(&[HOST], &root);
        // Some programs export everything in one file.
        let all = format!("Bag Attributes: secret\n{key}{own}");
        let found = check(&all, &all, HOST, now(), &RootCertStore::empty()).unwrap();
        assert!(!found.chain.contains("PRIVATE") && !found.chain.contains("Bag"));
        assert_eq!(found.chain.matches("BEGIN").count(), 1);
        assert_eq!(found.key.matches("BEGIN").count(), 1);
        assert_eq!(problem(&found.chain, &found.key, HOST), None);
    }

    #[test]
    fn temporary_certificates_last_until_there_is_another_one() {
        let storage = std::env::temp_dir().join(Uuid::new_v4().to_string());
        let current = storage.join("current");
        let time = now();
        let first = temporary_in(&storage, HOST, time).unwrap().unwrap();
        let read = |directory: &Path, file| fs::read_to_string(directory.join(file)).unwrap();
        let (chain, key) = (read(&first, "tls.crt"), read(&first, "tls.key"));
        assert_eq!(problem(&chain, &key, HOST), None);
        fs::rename(&first, &current).unwrap();
        assert_eq!(temporary_in(&storage, HOST, time).unwrap(), None);
        assert!(
            temporary_in(&storage, "other.example.test", time)
                .unwrap()
                .is_some()
        );
        let later = time + 85 * DAY;
        assert!(temporary_in(&storage, HOST, later).unwrap().is_some());
        // A real one is never replaced, not even after its end.
        fs::remove_file(current.join(TEMPORARY)).unwrap();
        assert_eq!(
            temporary_in(&storage, HOST, time + 400 * DAY).unwrap(),
            None
        );
        fs::remove_dir_all(storage).unwrap();
    }

    #[test]
    fn the_name_comes_from_the_address() {
        assert_eq!(host("https://vault.example.test:8443"), HOST);
        assert_eq!(host("https://10.1.2.3"), "10.1.2.3");
        assert_eq!(host("https://[fd00::1]:8443"), "fd00::1");
    }
}
