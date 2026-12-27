use std::{
    fmt,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
};

use sqlx::postgres::PgConnectOptions;

const BIND: &str = "CYPHRNEX_BIND";
const LOG: &str = "CYPHRNEX_LOG";
const DATABASE_URL: &str = "CYPHRNEX_DATABASE_URL";
const ORIGIN: &str = "CYPHRNEX_ORIGIN";
const SETUP_CODE: &str = "CYPHRNEX_SETUP_CODE";
const SECRET_FILE: &str = "CYPHRNEX_SECRET_FILE";
const TLS: &str = "CYPHRNEX_TLS";
const BACKUP_DIRECTORY: &str = "CYPHRNEX_BACKUP_DIRECTORY";
const BACKUP_HOURS: &str = "CYPHRNEX_BACKUP_HOURS";
const BACKUP_RECIPIENT: &str = "CYPHRNEX_BACKUP_RECIPIENT";

const METRICS_TOKEN: &str = "CYPHRNEX_METRICS_TOKEN";

const MIN_SETUP_CODE_LEN: usize = 16;
const MIN_METRICS_TOKEN_LEN: usize = 32;

/// Server configuration, read from environment variables.
#[derive(Clone)]
pub struct Config {
    /// Listening address. Loopback by default so nothing is exposed by accident.
    pub bind: SocketAddr,
    /// `tracing` filter directives.
    pub log: String,
    /// `PostgreSQL` connection.
    pub database: PgConnectOptions,
    /// Address people open in the browser, without a trailing slash.
    pub origin: String,
    /// Required to create the first administrator. Useless afterwards.
    pub setup_code: Option<String>,
    /// Where the server secret is stored. Must be part of every backup.
    pub secret_file: PathBuf,
    /// How connections are encrypted: `manual`, `acme`, or by something in front.
    pub tls: Option<String>,
    /// Where `deploy/docker/backup.sh` stores backups, if they are scheduled.
    pub backups: Option<PathBuf>,
    /// Hours between two backups, or `None` if the setting is invalid.
    pub backup_hours: Option<u32>,
    /// Lets a monitoring system read figures. Without it nobody can.
    pub metrics_token: Option<String>,
}

/// Leaves out the database password and the setup code.
impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("bind", &self.bind)
            .field("origin", &self.origin)
            .field("secret_file", &self.secret_file)
            .finish_non_exhaustive()
    }
}

/// An invalid configuration value.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// `CYPHRNEX_BIND` is not an `address:port` pair.
    #[error("{BIND} must be an address and port such as 127.0.0.1:8080")]
    InvalidBind,
    /// `CYPHRNEX_DATABASE_URL` is missing or invalid.
    #[error("{DATABASE_URL} must be a URL such as postgres://user:password@host/database")]
    InvalidDatabaseUrl,
    /// `CYPHRNEX_ORIGIN` is not an origin.
    #[error(
        "{ORIGIN} must be the address used in the browser, such as https://vault.example.com, \
         without a path; http is only accepted for localhost"
    )]
    InvalidOrigin,
    /// `CYPHRNEX_SETUP_CODE` is guessable.
    #[error("{SETUP_CODE} must have at least {MIN_SETUP_CODE_LEN} characters")]
    WeakSetupCode,
    /// `CYPHRNEX_METRICS_TOKEN` is guessable.
    #[error("{METRICS_TOKEN} must have at least {MIN_METRICS_TOKEN_LEN} characters")]
    WeakMetricsToken,
}

fn is_valid_origin(origin: &str) -> bool {
    let (host, needs_loopback) = match origin.split_once("://") {
        Some(("https", host)) => (host, false),
        Some(("http", host)) => (host, true),
        _ => return false,
    };
    let name = host.split(':').next().unwrap_or_default();
    !name.is_empty()
        && !host.contains(['/', '?', '#', '@', ' '])
        && origin.to_lowercase() == origin
        && (!needs_loopback || matches!(name, "localhost" | "127.0.0.1"))
}

impl Config {
    /// Reads the process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let bind = match lookup(BIND) {
            Some(value) => value.parse().map_err(|_| ConfigError::InvalidBind)?,
            None => SocketAddr::from((Ipv4Addr::LOCALHOST, 8080)),
        };
        let database = lookup(DATABASE_URL)
            .and_then(|url| url.parse().ok())
            .ok_or(ConfigError::InvalidDatabaseUrl)?;
        let origin = lookup(ORIGIN).unwrap_or_else(|| "http://localhost:5173".to_owned());
        if !is_valid_origin(&origin) {
            return Err(ConfigError::InvalidOrigin);
        }
        let setup_code = lookup(SETUP_CODE);
        if setup_code
            .as_ref()
            .is_some_and(|code| code.len() < MIN_SETUP_CODE_LEN)
        {
            return Err(ConfigError::WeakSetupCode);
        }
        let metrics_token = lookup(METRICS_TOKEN);
        if metrics_token
            .as_ref()
            .is_some_and(|token| token.len() < MIN_METRICS_TOKEN_LEN)
        {
            return Err(ConfigError::WeakMetricsToken);
        }
        Ok(Self {
            bind,
            log: lookup(LOG).unwrap_or_else(|| "info".to_owned()),
            database,
            origin,
            setup_code,
            secret_file: lookup(SECRET_FILE)
                .unwrap_or_else(|| "data/server.secret".to_owned())
                .into(),
            tls: lookup(TLS),
            metrics_token,
            // The same rule as in the script. A mistake must not stop the vault.
            backup_hours: lookup(BACKUP_HOURS).map_or(Some(24), |hours| {
                hours.parse().ok().filter(|hours| *hours > 0)
            }),
            backups: lookup(BACKUP_RECIPIENT)
                .and_then(|_| lookup(BACKUP_DIRECTORY))
                .map(Into::into),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(name: &'static str, value: &'static str) -> Result<Config, ConfigError> {
        Config::from_lookup(|asked| {
            if asked == name {
                Some(value.to_owned())
            } else {
                (asked == DATABASE_URL).then(|| "postgres://user:hunter2@localhost/db".to_owned())
            }
        })
    }

    #[test]
    fn defaults_are_closed() {
        let config = with("", "").unwrap();
        assert!(config.bind.ip().is_loopback());
        assert_eq!(config.setup_code, None);
        assert_eq!(config.metrics_token, None);
    }

    #[test]
    fn debug_output_hides_secrets() {
        let config = with(SETUP_CODE, "sixteen-or-more-chars").unwrap();
        let printed = format!("{config:?}");
        assert!(
            !printed.contains("hunter2") && !printed.contains("sixteen"),
            "{printed}"
        );
    }

    #[test]
    fn rejects_invalid_values_instead_of_falling_back() {
        for (name, value, error) in [
            (BIND, "localhost", ConfigError::InvalidBind),
            (DATABASE_URL, "nonsense", ConfigError::InvalidDatabaseUrl),
            (SETUP_CODE, "short", ConfigError::WeakSetupCode),
            (
                METRICS_TOKEN,
                "sixteen-or-more-chars",
                ConfigError::WeakMetricsToken,
            ),
            (ORIGIN, "vault.example.com", ConfigError::InvalidOrigin),
            (
                ORIGIN,
                "https://vault.example.com/",
                ConfigError::InvalidOrigin,
            ),
            (
                ORIGIN,
                "https://Vault.example.com",
                ConfigError::InvalidOrigin,
            ),
            (
                ORIGIN,
                "http://vault.example.com",
                ConfigError::InvalidOrigin,
            ),
            (
                ORIGIN,
                "http://localhost.example.com",
                ConfigError::InvalidOrigin,
            ),
        ] {
            assert_eq!(with(name, value).err(), Some(error), "{name}={value}");
        }
        for origin in ["https://vault.example.com:8443", "http://localhost:8088"] {
            assert!(with(ORIGIN, origin).is_ok());
        }
    }
}
