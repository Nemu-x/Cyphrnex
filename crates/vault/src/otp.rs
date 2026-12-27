use std::{
    borrow::Cow,
    fmt::Write as _,
    hash::{Hash, Hasher},
};

use data_encoding::BASE32_NOPAD;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use secrecy::{ExposeSecret, SecretSlice, SecretString};
use url::Url;

const DEFAULT_DIGITS: u8 = 6;
const DEFAULT_PERIOD: u64 = 30;
/// RFC 4226 section 4 requires at least 128 bits of shared secret.
const RFC_MINIMUM_SECRET_BYTES: usize = 16;
/// Upper bound against hostile imports. Real enrolments are far smaller.
const MAX_SECRET_BYTES: usize = 1024;
const MAX_PERIOD: u64 = 86_400;

/// RFC 3986 unreserved characters stay readable, everything else is escaped.
const URI_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Hash function of a TOTP configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OtpAlgorithm {
    /// HMAC-SHA-1, the de facto default.
    #[default]
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

impl OtpAlgorithm {
    /// Parses names such as `SHA1`, `sha-256` or `HMAC-SHA-512`.
    pub fn parse(name: &str) -> Result<Self, OtpError> {
        let normalized: String = name
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_uppercase())
            .collect();
        match normalized.strip_prefix("HMAC").unwrap_or(&normalized) {
            "SHA1" => Ok(Self::Sha1),
            "SHA256" => Ok(Self::Sha256),
            "SHA512" => Ok(Self::Sha512),
            _ => Err(OtpError::UnsupportedAlgorithm),
        }
    }

    /// The name used in `otpauth://` URIs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

/// Why a TOTP configuration was rejected. Messages never contain secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OtpError {
    /// The input is not a well-formed `otpauth://` URI.
    #[error("not a valid otpauth URI")]
    InvalidUri,
    /// The URI describes something other than TOTP, such as HOTP.
    #[error("only TOTP is supported")]
    UnsupportedType,
    /// A parameter appears more than once, so its value is ambiguous.
    #[error("a URI parameter is repeated")]
    RepeatedParameter,
    /// The secret is missing or empty.
    #[error("the secret is missing")]
    MissingSecret,
    /// The secret is not valid Base32 or is unreasonably long.
    #[error("the secret is not valid Base32")]
    InvalidSecret,
    /// The hash function is not SHA-1, SHA-256 or SHA-512.
    #[error("unsupported hash algorithm")]
    UnsupportedAlgorithm,
    /// Digits must be 6, 7 or 8.
    #[error("the number of digits must be 6, 7 or 8")]
    InvalidDigits,
    /// The period must be between one second and one day.
    #[error("the time period is out of range")]
    InvalidPeriod,
}

/// Compares and groups enrolments by the codes they produce, whatever their labels.
#[derive(Clone, Copy)]
pub struct EnrolmentKey<'a>(&'a TotpConfig);

impl PartialEq for EnrolmentKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.0.is_same_enrolment(other.0)
    }
}

impl Eq for EnrolmentKey<'_> {}

impl Hash for EnrolmentKey<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // The rest hardly ever differs, and equal ones have equal secrets.
        self.0.secret.expose_secret().hash(state);
    }
}

/// A complete TOTP enrolment, with every parameter needed to reproduce it.
#[derive(Debug, Clone)]
pub struct TotpConfig {
    secret: SecretSlice<u8>,
    algorithm: OtpAlgorithm,
    digits: u8,
    period: u64,
    /// Service that issued the enrolment.
    pub issuer: Option<String>,
    /// Account label.
    pub account: String,
}

impl TotpConfig {
    /// Creates a configuration from a Base32 secret as typed or pasted by a user.
    ///
    /// Spaces, dashes, lower case and padding are accepted.
    pub fn new(
        base32_secret: &str,
        algorithm: OtpAlgorithm,
        digits: u8,
        period: u64,
    ) -> Result<Self, OtpError> {
        if !(6..=8).contains(&digits) {
            return Err(OtpError::InvalidDigits);
        }
        if !(1..=MAX_PERIOD).contains(&period) {
            return Err(OtpError::InvalidPeriod);
        }
        Ok(Self {
            secret: decode_secret(base32_secret)?,
            algorithm,
            digits,
            period,
            issuer: None,
            account: String::new(),
        })
    }

    /// Creates a configuration with the defaults every authenticator app uses.
    pub fn with_defaults(base32_secret: &str) -> Result<Self, OtpError> {
        Self::new(
            base32_secret,
            OtpAlgorithm::default(),
            DEFAULT_DIGITS,
            DEFAULT_PERIOD,
        )
    }

    /// Parses an `otpauth://totp/...` URI, the content of an enrolment QR code.
    pub fn from_uri(uri: &str) -> Result<Self, OtpError> {
        let url = Url::parse(uri.trim()).map_err(|_| OtpError::InvalidUri)?;
        if url.scheme() != "otpauth" {
            return Err(OtpError::InvalidUri);
        }
        match url.host_str() {
            Some(kind) if kind.eq_ignore_ascii_case("totp") => {}
            Some(_) => return Err(OtpError::UnsupportedType),
            None => return Err(OtpError::InvalidUri),
        }

        let (mut secret, mut issuer, mut algorithm, mut digits, mut period) =
            (None, None, None, None, None);
        for (key, value) in url.query_pairs() {
            let slot = match key.to_ascii_lowercase().as_str() {
                "secret" => &mut secret,
                "issuer" => &mut issuer,
                "algorithm" => &mut algorithm,
                "digits" => &mut digits,
                "period" => &mut period,
                // Codes of Steam have letters. They would silently come out wrong.
                "encoder" if !value.trim().is_empty() => return Err(OtpError::UnsupportedType),
                _ => continue,
            };
            if slot.replace(value).is_some() {
                return Err(OtpError::RepeatedParameter);
            }
        }

        let mut config = Self::new(
            &secret.ok_or(OtpError::MissingSecret)?,
            algorithm.map_or(Ok(OtpAlgorithm::default()), |v| OtpAlgorithm::parse(&v))?,
            parse_number(digits, DEFAULT_DIGITS, OtpError::InvalidDigits)?,
            parse_number(period, DEFAULT_PERIOD, OtpError::InvalidPeriod)?,
        )?;

        let label = percent_decode_str(raw_label(uri))
            .decode_utf8()
            .map_err(|_| OtpError::InvalidUri)?;
        let (label_issuer, account) = match label.split_once(':') {
            Some((issuer, account)) => (Some(issuer.trim()), account.trim()),
            None => (None, label.trim()),
        };
        account.clone_into(&mut config.account);
        config.issuer = issuer
            .as_deref()
            .or(label_issuer)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        Ok(config)
    }

    /// Rebuilds the enrolment URI. The result contains the secret: only call this
    /// when an authorized user explicitly asks to reveal or export it.
    #[must_use]
    pub fn to_uri(&self) -> SecretString {
        let encode = |value: &str| utf8_percent_encode(value, URI_COMPONENT).to_string();
        let mut uri = String::from("otpauth://totp/");
        if let Some(issuer) = &self.issuer {
            uri.push_str(&encode(issuer));
            uri.push(':');
        }
        uri.push_str(&encode(&self.account));
        uri.push_str("?secret=");
        BASE32_NOPAD.encode_append(self.secret.expose_secret(), &mut uri);
        if let Some(issuer) = &self.issuer {
            uri.push_str("&issuer=");
            uri.push_str(&encode(issuer));
        }
        // Writing to a String cannot fail.
        let _ = write!(
            uri,
            "&algorithm={}&digits={}&period={}",
            self.algorithm.as_str(),
            self.digits,
            self.period
        );
        SecretString::from(uri)
    }

    /// Computes the code valid at the given Unix time.
    #[must_use]
    pub fn code_at(&self, unix_time: u64) -> SecretString {
        let algorithm = match self.algorithm {
            OtpAlgorithm::Sha1 => totp_rs::Algorithm::SHA1,
            OtpAlgorithm::Sha256 => totp_rs::Algorithm::SHA256,
            OtpAlgorithm::Sha512 => totp_rs::Algorithm::SHA512,
        };
        // `build()` rejects secrets below 128 bits, yet many services still issue
        // 80-bit ones. Refusing them would lose working enrolments, so the ranges
        // that matter for correctness are enforced in `new` instead and weak
        // secrets are surfaced through `has_weak_secret`.
        let totp = totp_rs::Builder::new()
            .with_algorithm(algorithm)
            .with_digits(self.digits)
            .with_step_duration(self.period)
            .with_secret(self.secret.expose_secret())
            .build_noncompliant();
        SecretString::from(totp.generate(unix_time).to_string())
    }

    /// Seconds until the current code expires, from `period` down to 1.
    #[must_use]
    pub const fn seconds_remaining(&self, unix_time: u64) -> u64 {
        self.period - unix_time % self.period
    }

    /// Whether the issuer chose a secret shorter than RFC 4226 requires.
    #[must_use]
    pub fn has_weak_secret(&self) -> bool {
        self.secret.expose_secret().len() < RFC_MINIMUM_SECRET_BYTES
    }

    /// For finding the same enrolment among many.
    #[must_use]
    pub const fn enrolment_key(&self) -> EnrolmentKey<'_> {
        EnrolmentKey(self)
    }

    /// Whether both configurations always produce the same codes, whatever their labels.
    #[must_use]
    pub fn is_same_enrolment(&self, other: &Self) -> bool {
        self.algorithm == other.algorithm
            && self.digits == other.digits
            && self.period == other.period
            && self.secret.expose_secret() == other.secret.expose_secret()
    }

    /// Whether somebody who knows one of them knows both.
    pub(crate) fn has_same_secret(&self, other: &Self) -> bool {
        self.secret.expose_secret() == other.secret.expose_secret()
    }

    /// Hash function.
    #[must_use]
    pub const fn algorithm(&self) -> OtpAlgorithm {
        self.algorithm
    }

    /// Number of digits in a code.
    #[must_use]
    pub const fn digits(&self) -> u8 {
        self.digits
    }

    /// Code lifetime in seconds.
    #[must_use]
    pub const fn period(&self) -> u64 {
        self.period
    }
}

/// Extracts the label without URL normalization, which would treat `.` and `..` as
/// path segments and drop parts of labels such as `team/../prod`.
fn raw_label(uri: &str) -> &str {
    let after_scheme = uri.trim().split_once("://").map_or("", |(_, rest)| rest);
    let before_query = after_scheme.split(['?', '#']).next().unwrap_or_default();
    before_query.split_once('/').map_or("", |(_, label)| label)
}

fn parse_number<T: std::str::FromStr>(
    value: Option<Cow<'_, str>>,
    default: T,
    error: OtpError,
) -> Result<T, OtpError> {
    value.map_or(Ok(default), |v| v.trim().parse().map_err(|_| error))
}

fn decode_secret(input: &str) -> Result<SecretSlice<u8>, OtpError> {
    let normalized = SecretString::from(
        input
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| c.to_ascii_uppercase())
            .collect::<String>()
            .trim_end_matches('=')
            .to_owned(),
    );
    let normalized = normalized.expose_secret();
    if normalized.is_empty() {
        return Err(OtpError::MissingSecret);
    }
    if normalized.len() > MAX_SECRET_BYTES * 8 / 5 {
        return Err(OtpError::InvalidSecret);
    }
    // Some issuers leave non-zero trailing bits, which other apps accept.
    let mut lenient = BASE32_NOPAD.specification();
    lenient.check_trailing_bits = false;
    let bytes = lenient
        .encoding()
        .map_err(|_| OtpError::InvalidSecret)?
        .decode(normalized.as_bytes())
        .map_err(|_| OtpError::InvalidSecret)?;
    if bytes.is_empty() {
        return Err(OtpError::InvalidSecret);
    }
    Ok(SecretSlice::from(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn base32(ascii: &str) -> String {
        BASE32_NOPAD.encode(ascii.as_bytes())
    }

    /// RFC 6238 appendix B, using the per-algorithm seeds from its reference code.
    #[test]
    fn matches_rfc_6238_vectors() {
        let digits = "1234567890".repeat(7);
        let vectors = [
            (59, ["94287082", "46119246", "90693936"]),
            (1_111_111_109, ["07081804", "68084774", "25091201"]),
            (1_111_111_111, ["14050471", "67062674", "99943326"]),
            (1_234_567_890, ["89005924", "91819424", "93441116"]),
            (2_000_000_000, ["69279037", "90698825", "38618901"]),
            (20_000_000_000, ["65353130", "77737706", "47863826"]),
        ];
        let algorithms = [
            (OtpAlgorithm::Sha1, 20),
            (OtpAlgorithm::Sha256, 32),
            (OtpAlgorithm::Sha512, 64),
        ];
        for (index, (algorithm, seed_len)) in algorithms.into_iter().enumerate() {
            let config = TotpConfig::new(&base32(&digits[..seed_len]), algorithm, 8, 30).unwrap();
            for (time, codes) in vectors {
                assert_eq!(
                    config.code_at(time).expose_secret(),
                    codes[index],
                    "{algorithm:?} at {time}"
                );
            }
        }
    }

    #[test]
    fn keeps_every_uri_parameter() {
        let config = TotpConfig::from_uri(
            "otpauth://totp/Example%20Corp:alice%40example.com?secret=JBSWY3DPEHPK3PXP\
             &issuer=Example%20Corp&algorithm=SHA256&digits=8&period=60",
        )
        .unwrap();
        assert_eq!(config.issuer.as_deref(), Some("Example Corp"));
        assert_eq!(config.account, "alice@example.com");
        assert_eq!(config.algorithm(), OtpAlgorithm::Sha256);
        assert_eq!((config.digits(), config.period()), (8, 60));

        let again = TotpConfig::from_uri(config.to_uri().expose_secret()).unwrap();
        assert!(again.is_same_enrolment(&config));
        assert_eq!(
            (again.issuer, again.account),
            (config.issuer, config.account)
        );
    }

    #[test]
    fn labels_are_not_normalized_as_paths() {
        for label in [".", "..", "team/../prod", "team/./prod"] {
            let uri = format!("otpauth://totp/{label}?secret=MFRGG");
            assert_eq!(TotpConfig::from_uri(&uri).unwrap().account, label);
        }
    }

    #[test]
    fn accepts_short_secrets_but_flags_them() {
        let config = TotpConfig::with_defaults("jbsw y3dp-ehpk 3pxp").unwrap();
        assert!(config.has_weak_secret());
        assert_eq!(config.code_at(0).expose_secret().len(), 6);
    }

    #[test]
    fn rejects_unusable_input() {
        let cases = [
            ("https://example.com", OtpError::InvalidUri),
            (
                "otpauth://hotp/a?secret=MFRGG&counter=1",
                OtpError::UnsupportedType,
            ),
            (
                "otpauth://totp/Steam:a?secret=MFRGG&encoder=steam",
                OtpError::UnsupportedType,
            ),
            ("otpauth://totp/a", OtpError::MissingSecret),
            ("otpauth://totp/a?secret=", OtpError::MissingSecret),
            ("otpauth://totp/a?secret=1!", OtpError::InvalidSecret),
            (
                "otpauth://totp/a?secret=MFRGG&secret=MFRGG",
                OtpError::RepeatedParameter,
            ),
            (
                "otpauth://totp/a?secret=MFRGG&digits=10",
                OtpError::InvalidDigits,
            ),
            (
                "otpauth://totp/a?secret=MFRGG&period=0",
                OtpError::InvalidPeriod,
            ),
            (
                "otpauth://totp/a?secret=MFRGG&algorithm=MD5",
                OtpError::UnsupportedAlgorithm,
            ),
        ];
        for (uri, expected) in cases {
            assert_eq!(TotpConfig::from_uri(uri).unwrap_err(), expected, "{uri}");
        }
    }

    #[test]
    fn countdown_covers_the_whole_period() {
        let config = TotpConfig::with_defaults("MFRGGZDF").unwrap();
        assert_eq!(config.seconds_remaining(0), 30);
        assert_eq!(config.seconds_remaining(29), 1);
        assert_eq!(config.seconds_remaining(30), 30);
    }

    #[test]
    fn debug_output_is_redacted() {
        let config = TotpConfig::with_defaults("JBSWY3DPEHPK3PXP").unwrap();
        let output = format!("{config:?}");
        assert!(output.contains("REDACTED"), "{output}");
        assert!(!output.contains("72, 101"), "{output}");
    }

    proptest! {
        #[test]
        fn never_panics_on_arbitrary_uris(input in "(otpauth://totp/)?\\PC{0,200}") {
            let _ = TotpConfig::from_uri(&input);
        }

        #[test]
        fn round_trips(
            secret in proptest::collection::vec(any::<u8>(), 1..64),
            issuer in proptest::option::of("[^:\\s\\pC](?:[^:\\pC]{0,20}[^:\\s\\pC])?"),
            account in "[^:\\s\\pC](?:[^:\\pC]{0,20}[^:\\s\\pC])?",
            digits in 6u8..=8,
            period in 1u64..=300,
        ) {
            let mut config = TotpConfig::new(
                &BASE32_NOPAD.encode(&secret), OtpAlgorithm::Sha512, digits, period,
            ).unwrap();
            config.issuer = issuer;
            config.account = account;
            let again = TotpConfig::from_uri(config.to_uri().expose_secret()).unwrap();
            prop_assert!(again.is_same_enrolment(&config));
            prop_assert_eq!(again.issuer, config.issuer);
            prop_assert_eq!(again.account, config.account);
        }
    }
}
