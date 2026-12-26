//! Client core shared by the web, extension and desktop applications.
//!
//! Turns passwords and server messages into keys and records, without doing any
//! network access itself: callers transport the messages. Keys and records stay in
//! this crate, which hands out single secrets only on request.

mod account;
mod error;
mod health;
mod organization;
mod qr;
mod vault;

pub use account::{PasswordChange, Recovery, Registration, SignIn, Unlock, renew_recovery_code};
pub use cyphrnex_protocol as protocol;
pub use cyphrnex_vault::{
    ExposeSecret, OtpError, PassphraseRules, PasswordRules, SecretString, password_strength,
};
pub use error::ClientError;
pub use health::Finding;
pub use organization::{Invitation, NewInvitation, OrganizationSummary, Person, Request, Upkeep};
pub use qr::{QrDrawing, draw_qr_code, read_qr_code};
pub use vault::{
    CollectionSummary, Draft, DraftField, DraftOtp, FieldSummary, HistoryView, LoadReport,
    OtpSummary, PreparedSave, Revision, Summary, Vault,
};

/// Creates a random password.
pub fn generate_password(rules: &PasswordRules) -> Result<SecretString, ClientError> {
    Ok(cyphrnex_vault::generate_password(rules)?)
}

/// Creates a random passphrase.
pub fn generate_passphrase(rules: &PassphraseRules) -> Result<SecretString, ClientError> {
    Ok(cyphrnex_vault::generate_passphrase(rules)?)
}
