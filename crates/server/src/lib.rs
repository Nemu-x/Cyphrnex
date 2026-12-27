//! Cyphrnex API server.
//!
//! Stores ciphertext and decides who may fetch or change it. It never receives
//! master passwords, recovery codes, vault keys or decrypted records.

mod access;
mod account;
mod admin;
mod app;
mod attachments;
mod auth;
mod backups;
pub mod certificate;
mod collections;
mod company;
mod config;
mod connection;
mod corporate;
mod deletion;
mod directory;
mod error;
mod events;
mod factors;
mod groups;
mod limits;
mod links;
pub mod mail;
pub mod maintenance;
pub mod manual_certificate;
mod metrics;
mod offboarding;
mod organizations;
mod policies;
mod rotation;
mod secret;
mod session;
mod teams;
mod vault;

pub use admin::{grant_administrator, reset_second_factor_of};
pub use app::{AppState, SetupError, router};
pub use company::synchronize;
pub use config::{Config, ConfigError};

/// Database migrations, applied at startup.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();
