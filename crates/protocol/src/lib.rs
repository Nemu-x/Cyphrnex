//! What clients and the server say to each other.
//!
//! Contains message types and the OPAQUE configuration, but no plaintext, no
//! vault keys and no storage. Both sides may therefore depend on it.

mod bytes;
mod messages;
pub mod password;

pub use bytes::Bytes;
pub use messages::*;
