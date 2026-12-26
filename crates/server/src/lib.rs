//! Cyphrnex API server.
//!
//! Stores ciphertext and decides who may fetch or change it. It never receives
//! master passwords, recovery codes, vault keys or decrypted records.

mod access;
mod account;
mod admin;
mod app;
mod auth;
mod backups;
mod config;
mod error;
mod factors;
mod limits;
pub mod maintenance;
mod policies;
mod secret;
mod session;
mod vault;

pub use admin::{grant_administrator, reset_second_factor_of};
pub use app::{AppState, SetupError, router};
pub use config::{Config, ConfigError};

/// Database migrations, applied at startup.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();
