use std::net::{Ipv4Addr, SocketAddr};

const BIND: &str = "CYPHRNEX_BIND";
const LOG: &str = "CYPHRNEX_LOG";

/// Server configuration, read from environment variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Listening address. Loopback by default so nothing is exposed by accident.
    pub bind: SocketAddr,
    /// `tracing` filter directives.
    pub log: String,
}

/// An invalid configuration value.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// `CYPHRNEX_BIND` is not an `address:port` pair.
    #[error("{BIND} must be an address and port such as 127.0.0.1:8080")]
    InvalidBind,
}

impl Config {
    /// Reads the process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let bind = match lookup(BIND) {
            Some(value) => value.parse().map_err(|_| ConfigError::InvalidBind)?,
            None => SocketAddr::from((Ipv4Addr::LOCALHOST, 8080)),
        };
        Ok(Self {
            bind,
            log: lookup(LOG).unwrap_or_else(|| "info".to_owned()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_loopback() {
        let config = Config::from_lookup(|_| None).unwrap();
        assert!(config.bind.ip().is_loopback());
    }

    #[test]
    fn rejects_an_invalid_address_instead_of_falling_back() {
        let result = Config::from_lookup(|name| (name == BIND).then(|| "localhost".to_owned()));
        assert_eq!(result, Err(ConfigError::InvalidBind));
    }
}
