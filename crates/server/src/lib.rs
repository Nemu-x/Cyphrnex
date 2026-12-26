//! Cyphrnex API server.
//!
//! Only the HTTP foundation exists so far: there is no authentication, storage
//! or vault endpoint yet.

mod app;
mod config;

pub use app::router;
pub use config::{Config, ConfigError};
