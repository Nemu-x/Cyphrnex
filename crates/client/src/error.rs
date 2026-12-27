use cyphrnex_crypto::CryptoError;
use cyphrnex_migration::ParseError;
use cyphrnex_protocol::password::PasswordError;
use cyphrnex_vault::{DocumentError, GeneratorError, OtpError};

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
    /// The new master password is easy to guess.
    #[error("the master password is easy to guess")]
    PasswordTooWeak,
    /// The rules for a generated password are invalid.
    #[error("the rules for the password are invalid")]
    InvalidRules,
    /// The device provides no secure random data.
    #[error("secure random data is unavailable")]
    RandomUnavailable,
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
    /// The record changed since it was read.
    #[error("the record changed in the meantime")]
    Outdated,
    /// The rights or keys for this are missing.
    #[error("the rights for this are missing")]
    NotAllowed,
    /// The invitation link is damaged or meant for someone else.
    #[error("the invitation link is invalid")]
    InvalidInvitation,
    /// No place accepts new records: personal vaults are switched off, and there is no
    /// workspace yet.
    #[error("there is no place for new records")]
    NoPlace,
    /// Personal vaults are switched off. What is there can be read, exported and moved.
    #[error("personal vaults are switched off")]
    PersonalVaultDisabled,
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
    /// A file cannot be imported.
    #[error(transparent)]
    Import(#[from] ParseError),
    /// The file is an encrypted export.
    #[error("the file needs a passphrase")]
    PassphraseNeeded,
    /// The passphrase of a file is wrong.
    #[error("the passphrase is wrong")]
    WrongPassphrase,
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
            CryptoError::RandomUnavailable => Self::RandomUnavailable,
            CryptoError::TooLarge => Self::TooLarge,
            _ => Self::UntrustedServer,
        }
    }
}

impl From<GeneratorError> for ClientError {
    fn from(error: GeneratorError) -> Self {
        match error {
            GeneratorError::InvalidRules => Self::InvalidRules,
            GeneratorError::Random => Self::RandomUnavailable,
        }
    }
}

impl From<DocumentError> for ClientError {
    fn from(_: DocumentError) -> Self {
        Self::UntrustedServer
    }
}
