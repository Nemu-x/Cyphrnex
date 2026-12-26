/// Reasons why a cryptographic operation failed.
///
/// Messages never contain key material or decrypted content, and decryption
/// failures do not say what exactly was wrong.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// The data is too short, too long or not in the expected layout.
    #[error("the encrypted data is malformed")]
    Malformed,
    /// The data uses a format this version does not know.
    #[error("the encryption format is not supported")]
    UnsupportedFormat,
    /// Wrong key, wrong context or modified data.
    #[error("decryption failed")]
    Decryption,
    /// The signature does not belong to this data, context and author.
    #[error("the signature is invalid")]
    InvalidSignature,
    /// A public key cannot be used safely.
    #[error("the public key is invalid")]
    InvalidPublicKey,
    /// The content exceeds the size limit.
    #[error("the content is too large")]
    TooLarge,
    /// The recovery code has a wrong length, character or checksum.
    #[error("the recovery code is mistyped or incomplete")]
    InvalidRecoveryCode,
    /// The operating system or browser did not provide random data.
    #[error("secure random data is unavailable")]
    RandomUnavailable,
}
