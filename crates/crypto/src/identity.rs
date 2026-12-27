//! The two key pairs of an account: X25519 to receive keys, Ed25519 to sign.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hpke::{Deserializable, Kem, Serializable, kem::X25519HkdfSha256};
use secrecy::{ExposeSecret, SecretBox};
use zeroize::Zeroizing;

use crate::{
    AccountContext, AccountKey, CryptoError, aead,
    context::{Encoder, Purpose},
    keys::{self, KEY_LEN},
};

type X25519Private = <X25519HkdfSha256 as Kem>::PrivateKey;
pub(crate) type X25519Public = <X25519HkdfSha256 as Kem>::PublicKey;

/// Public key to which collection keys are sealed.
///
/// Holding one proves nothing about its owner. Whoever uses it must have
/// authenticated it first.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SealingPublicKey([u8; KEY_LEN]);

impl SealingPublicKey {
    /// Reads the 32-byte encoding. Unusable points are rejected when sealing.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the 32-byte encoding.
    pub fn to_bytes(self) -> [u8; KEY_LEN] {
        self.0
    }

    pub(crate) fn to_hpke(self) -> Result<X25519Public, CryptoError> {
        X25519Public::from_bytes(&self.0).map_err(|_| CryptoError::InvalidPublicKey)
    }
}

/// Key pair that receives collection keys.
#[derive(Debug)]
pub struct SealingKeyPair {
    private: SecretBox<[u8; KEY_LEN]>,
    public: SealingPublicKey,
}

impl SealingKeyPair {
    /// Creates a new random key pair.
    pub fn generate() -> Result<Self, CryptoError> {
        Self::from_private(&Zeroizing::new(aead::random()?))
    }

    pub(crate) fn from_private(bytes: &[u8; KEY_LEN]) -> Result<Self, CryptoError> {
        let private = X25519Private::from_bytes(bytes).map_err(|_| CryptoError::Malformed)?;
        let public = X25519HkdfSha256::sk_to_pk(&private).to_bytes();
        Ok(Self {
            private: keys::boxed(bytes),
            public: SealingPublicKey(public.into()),
        })
    }

    /// The public half.
    pub fn public(&self) -> SealingPublicKey {
        self.public
    }

    pub(crate) fn private_bytes(&self) -> &[u8; KEY_LEN] {
        self.private.expose_secret()
    }

    pub(crate) fn private(&self) -> Result<X25519Private, CryptoError> {
        X25519Private::from_bytes(self.private.expose_secret()).map_err(|_| CryptoError::Malformed)
    }

    /// Encrypts the private key with the account key.
    pub fn wrap(
        &self,
        account_key: &AccountKey,
        context: &AccountContext,
    ) -> Result<Vec<u8>, CryptoError> {
        let context = Encoder::new(Purpose::SealingPrivateKey)
            .account(context)
            .finish();
        keys::wrap(account_key.bytes(), &context, self.private.expose_secret())
    }

    /// Reverses [`Self::wrap`]. The public key is derived, not taken from the server.
    pub fn unwrap(
        wrapped: &[u8],
        account_key: &AccountKey,
        context: &AccountContext,
    ) -> Result<Self, CryptoError> {
        let context = Encoder::new(Purpose::SealingPrivateKey)
            .account(context)
            .finish();
        Self::from_private(&*keys::unwrap(account_key.bytes(), &context, wrapped)?)
    }
}

/// Public key that verifies who wrote a record or shared a key.
///
/// Holding one proves nothing about its owner. Whoever uses it must have
/// authenticated it first.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SigningPublicKey(VerifyingKey);

impl SigningPublicKey {
    /// Reads the 32-byte encoding and rejects invalid and weak keys.
    pub fn from_bytes(bytes: &[u8; KEY_LEN]) -> Result<Self, CryptoError> {
        VerifyingKey::from_bytes(bytes)
            .ok()
            .filter(|key| !key.is_weak())
            .map(Self)
            .ok_or(CryptoError::InvalidPublicKey)
    }

    /// Returns the 32-byte encoding.
    pub fn to_bytes(&self) -> [u8; KEY_LEN] {
        self.0.to_bytes()
    }

    pub(crate) fn verify(&self, message: &[u8], signature: &[u8; 64]) -> Result<(), CryptoError> {
        self.0
            .verify_strict(message, &Signature::from_bytes(signature))
            .map_err(|_| CryptoError::InvalidSignature)
    }
}

/// Key pair that signs records and shared keys.
#[derive(Debug)]
pub struct SigningKeyPair(pub(crate) SecretBox<[u8; KEY_LEN]>);

impl SigningKeyPair {
    /// Creates a new random key pair.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self::from_seed(&Zeroizing::new(aead::random()?)))
    }

    pub(crate) fn from_seed(seed: &[u8; KEY_LEN]) -> Self {
        Self(keys::boxed(seed))
    }

    fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(self.0.expose_secret())
    }

    /// The public half.
    pub fn public(&self) -> SigningPublicKey {
        SigningPublicKey(self.signing_key().verifying_key())
    }

    pub(crate) fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key().sign(message).to_bytes()
    }

    /// Encrypts the private key with the account key.
    pub fn wrap(
        &self,
        account_key: &AccountKey,
        context: &AccountContext,
    ) -> Result<Vec<u8>, CryptoError> {
        let context = Encoder::new(Purpose::SigningPrivateKey)
            .account(context)
            .finish();
        keys::wrap(account_key.bytes(), &context, self.0.expose_secret())
    }

    /// Reverses [`Self::wrap`]. The public key is derived, not taken from the server.
    pub fn unwrap(
        wrapped: &[u8],
        account_key: &AccountKey,
        context: &AccountContext,
    ) -> Result<Self, CryptoError> {
        let context = Encoder::new(Purpose::SigningPrivateKey)
            .account(context)
            .finish();
        Ok(Self::from_seed(&*keys::unwrap(
            account_key.bytes(),
            &context,
            wrapped,
        )?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_encoding::HEXLOWER;

    #[test]
    fn signature_matches_rfc_8032_test_3() {
        let mut seed = [0; 32];
        seed.copy_from_slice(
            &HEXLOWER
                .decode(b"c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
                .unwrap(),
        );
        let pair = SigningKeyPair::from_seed(&seed);
        assert_eq!(
            HEXLOWER.encode(&pair.public().to_bytes()),
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
        );
        let signature = pair.sign(&[0xaf, 0x82]);
        assert_eq!(
            HEXLOWER.encode(&signature),
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
             18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        );
        assert_eq!(pair.public().verify(&[0xaf, 0x82], &signature), Ok(()));
    }

    #[test]
    fn weak_signing_keys_are_rejected() {
        let mut identity_point = [0; 32];
        identity_point[0] = 1;
        assert_eq!(
            SigningPublicKey::from_bytes(&identity_point),
            Err(CryptoError::InvalidPublicKey)
        );
    }
}
