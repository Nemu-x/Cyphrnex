//! Symmetric keys. They are erased when dropped and never printed.

use hkdf::Hkdf;
use secrecy::{ExposeSecret, SecretBox};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{
    CryptoError, Id, aead,
    context::{Encoder, Purpose},
};

pub(crate) const KEY_LEN: usize = 32;
/// Length of an encrypted key.
pub(crate) const WRAPPED_LEN: usize = aead::OVERHEAD + KEY_LEN;

/// Moves key bytes to the heap, so that moving the key leaves no copies behind.
pub(crate) fn boxed(bytes: &[u8; KEY_LEN]) -> SecretBox<[u8; KEY_LEN]> {
    SecretBox::init_with_mut(|key: &mut [u8; KEY_LEN]| key.copy_from_slice(bytes))
}

macro_rules! secret_key {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug)]
        pub struct $name(SecretBox<[u8; KEY_LEN]>);

        impl $name {
            pub(crate) fn from_bytes(bytes: &[u8; KEY_LEN]) -> Self {
                Self($crate::keys::boxed(bytes))
            }

            pub(crate) fn bytes(&self) -> &[u8; KEY_LEN] {
                self.0.expose_secret()
            }
        }
    };
}
pub(crate) use secret_key;

macro_rules! random_key {
    ($name:ident) => {
        impl $name {
            /// Creates a new random key.
            pub fn generate() -> Result<Self, CryptoError> {
                Ok(Self::from_bytes(&*Zeroizing::new(aead::random()?)))
            }
        }
    };
}

secret_key! {
    /// Protects everything that belongs to one account.
    AccountKey
}
secret_key! {
    /// Protects one version of a collection. A personal vault is a collection too.
    CollectionKey
}
secret_key! {
    /// Encrypts a single revision of a single record.
    RecordKey
}
secret_key! {
    /// Opens the account key after the master password was verified.
    UnlockKey
}
secret_key! {
    /// Opens the account key with a recovery code.
    RecoveryKey
}
secret_key! {
    /// Opens the account key with a passkey.
    PasskeyKey
}
random_key!(AccountKey);
random_key!(CollectionKey);
random_key!(RecordKey);

impl UnlockKey {
    /// Derives the key from the 64-byte export key of an OPAQUE exchange.
    pub fn from_opaque_export_key(export_key: &[u8; 64], account: Id) -> Self {
        Self::from_bytes(&derive(export_key, Purpose::DeriveUnlockKey, account))
    }
}

impl PasskeyKey {
    /// Derives the key from the 32 bytes that the `prf` extension of a passkey returns. They
    /// are uniformly random and exist only for this passkey and input.
    pub fn from_prf_output(output: &[u8; KEY_LEN], account: Id) -> Self {
        Self::from_bytes(&derive(output, Purpose::DerivePasskeyKey, account))
    }
}

/// HKDF-SHA256 without a salt. The input must already have full entropy.
pub(crate) fn derive(secret: &[u8], purpose: Purpose, account: Id) -> Zeroizing<[u8; KEY_LEN]> {
    expand(secret, &Encoder::new(purpose).id(account).finish())
}

/// HKDF-SHA256 without a salt, for a complete encoding as the label.
pub(crate) fn expand(secret: &[u8], info: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    let mut key = Zeroizing::new([0; KEY_LEN]);
    let result = Hkdf::<Sha256>::new(None, secret).expand(info, key.as_mut_slice());
    // HKDF-SHA256 only fails above 8160 bytes of output.
    assert!(result.is_ok(), "HKDF output length is fixed and valid");
    key
}

/// Encrypts one key with another.
pub(crate) fn wrap(
    wrapping: &[u8; KEY_LEN],
    context: &[u8],
    key: &[u8; KEY_LEN],
) -> Result<Vec<u8>, CryptoError> {
    aead::encrypt(wrapping, context, key)
}

/// Reverses [`wrap`].
pub(crate) fn unwrap(
    wrapping: &[u8; KEY_LEN],
    context: &[u8],
    wrapped: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    aead::strip_format(wrapped)?;
    if wrapped.len() != WRAPPED_LEN {
        return Err(CryptoError::Malformed);
    }
    let bytes = aead::decrypt(wrapping, context, wrapped)?;
    let mut key = Zeroizing::new([0; KEY_LEN]);
    key.copy_from_slice(&bytes);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_matches_rfc_5869_case_3() {
        assert_eq!(
            data_encoding::HEXLOWER.encode(&*expand(&[0x0b; 22], b"")),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
        );
    }

    #[test]
    fn debug_output_hides_keys() {
        let key = AccountKey::from_bytes(&[0xab; 32]);
        let printed = format!("{key:?}");
        assert!(printed.contains("REDACTED"), "{printed}");
        assert!(!printed.contains("171") && !printed.contains("ab, "));
    }
}
