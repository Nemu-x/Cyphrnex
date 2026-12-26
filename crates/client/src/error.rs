use cyphrnex_crypto::CryptoError;
use cyphrnex_protocol::password::PasswordError;
use cyphrnex_vault::{DocumentError, OtpError};

/// Why an operation of the client core failed. Never contains secrets.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ClientError {
    /// Not an email address.
    #[error("the email address is invalid")]
    InvalidEmail,
    /// The new master password is too short.
    #[error("the master password is too short")]
    PasswordTooShort,
    /// The new master password is unreasonably long.
    #[error("the master password is too long")]
    PasswordTooLong,
    /// Wrong email address or master password.
    #[error("the email address or master password is wrong")]
    WrongPassword,
    /// The recovery code is mistyped.
    #[error("the recovery code is mistyped or incomplete")]
    InvalidRecoveryCode,
    /// The server sent something invalid or its data was modified.
    #[error("the server's answer cannot be trusted")]
    UntrustedServer,
    /// The record is unknown.
    #[error("the record does not exist")]
    UnknownRecord,
    /// The record has no title.
    #[error("the record needs a title")]
    MissingTitle,
    /// The record is larger than allowed.
    #[error("the record is too large")]
    TooLarge,
    /// The vault already contains this authenticator entry.
    #[error("the authenticator entry already exists")]
    DuplicateOtp,
    /// An authenticator entry is invalid.
    #[error(transparent)]
    Otp(#[from] OtpError),
}

impl From<PasswordError> for ClientError {
    fn from(error: PasswordError) -> Self {
        match error {
            PasswordError::Rejected => Self::WrongPassword,
            PasswordError::Invalid => Self::UntrustedServer,
        }
    }
}

impl From<CryptoError> for ClientError {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::InvalidRecoveryCode => Self::InvalidRecoveryCode,
            CryptoError::TooLarge => Self::TooLarge,
            _ => Self::UntrustedServer,
        }
    }
}

impl From<DocumentError> for ClientError {
    fn from(_: DocumentError) -> Self {
        Self::UntrustedServer
    }
}
