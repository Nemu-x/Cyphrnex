//! Plaintext vault model, used on the client side of the encryption boundary.
//!
//! Nothing in this crate encrypts, stores or transmits data. The server must not
//! depend on it: see `docs/adr/0003-client-core-and-encryption-boundary.md`.

mod document;
mod generator;
mod item;
mod otp;
mod secrets;

pub use document::DocumentError;
pub use generator::{
    GeneratorError, PassphraseRules, PasswordRules, generate_passphrase, generate_password,
    password_strength,
};
pub use item::{Attachment, Field, FieldKind, Item, ItemKind};
pub use otp::{EnrolmentKey, OtpAlgorithm, OtpError, TotpConfig};
pub use secrecy::{ExposeSecret, SecretString};
pub use secrets::SecretVersions;
