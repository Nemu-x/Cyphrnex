//! Client core shared by the web, extension and desktop applications.
//!
//! Turns passwords and server messages into keys and records, without doing any
//! network access itself: callers transport the messages. Keys and records stay in
//! this crate, which hands out single secrets only on request.

mod account;
mod attachment;
mod corporate;
mod error;
mod health;
mod import;
mod organization;
mod qr;
mod rotation;
mod vault;

pub use account::{
    PasswordChange, Recovery, Registration, SignIn, Unlock, open_with_passkey, renew_recovery_code,
    wrap_for_passkey,
};
pub use attachment::{AttachmentSummary, SealedFile};
pub use corporate::{RecoverySummary, Trustee};
pub use cyphrnex_migration::ParseError;
pub use cyphrnex_protocol as protocol;
pub use cyphrnex_vault::{
    ExposeSecret, OtpError, PassphraseRules, PasswordRules, SecretString, password_strength,
};
pub use error::ClientError;
pub use health::Finding;
pub use import::{
    EntryView, FolderView, Import, ImportState, ImportView, IssueView, is_encrypted_export,
};
pub use organization::{Invitation, NewInvitation, OrganizationSummary, Person, Request, Upkeep};
pub use qr::{QrDrawing, draw_qr_code, read_qr_codes};
pub use vault::{
    Change, CollectionSummary, Draft, DraftAttachment, DraftField, DraftOtp, FieldSummary,
    HistoryView, LoadReport, OtpSummary, PreparedSave, Revision, Summary, Vault,
};

/// The `otpauth://` links in the texts of QR codes, and the number of entries that cannot be
/// used. A code can contain several of them.
#[must_use]
pub fn otp_links(texts: &[String]) -> (Vec<SecretString>, usize) {
    let (codes, unusable) = cyphrnex_migration::read_codes(texts);
    let links = codes
        .iter()
        .map(cyphrnex_vault::TotpConfig::to_uri)
        .collect();
    (links, unusable)
}

/// Creates a random password.
pub fn generate_password(rules: &PasswordRules) -> Result<SecretString, ClientError> {
    Ok(cyphrnex_vault::generate_password(rules)?)
}

/// Creates a random passphrase.
pub fn generate_passphrase(rules: &PassphraseRules) -> Result<SecretString, ClientError> {
    Ok(cyphrnex_vault::generate_passphrase(rules)?)
}
