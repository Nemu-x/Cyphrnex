//! Client core shared by the web, extension and desktop applications.
//!
//! Turns passwords and server messages into keys and records, without doing any
//! network access itself: callers transport the messages. Keys and records stay in
//! this crate, which hands out single secrets only on request.

mod account;
mod error;
mod qr;
mod vault;

pub use account::{Recovery, Registration, SignIn, Unlock};
pub use cyphrnex_protocol as protocol;
pub use cyphrnex_vault::{ExposeSecret, OtpError, SecretString};
pub use error::ClientError;
pub use qr::read_qr_code;
pub use vault::{
    Draft, DraftField, DraftOtp, FieldSummary, LoadReport, OtpSummary, PreparedSave, Summary, Vault,
};
