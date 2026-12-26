//! Cyphrnex API server.
//!
//! Stores ciphertext and decides who may fetch or change it. It never receives
//! master passwords, recovery codes, vault keys or decrypted records.

mod access;
mod admin;
mod app;
mod auth;
mod config;
mod error;
mod limits;
mod secret;
mod session;
mod vault;

pub use admin::grant_administrator;
pub use app::{AppState, SetupError, router};
pub use config::{Config, ConfigError};

/// Database migrations, applied at startup.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();
