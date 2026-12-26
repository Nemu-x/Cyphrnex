//! Collection keys: personal, shared with members, and collection names.

use hpke::{
    Deserializable, HpkeError, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305,
    kdf::HkdfSha256, kem::X25519HkdfSha256, single_shot_open, single_shot_seal,
};
use secrecy::SecretSlice;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    AccountContext, AccountKey, CollectionContext, CollectionKey, CryptoError, Id, SealingKeyPair,
    SealingPublicKey, SigningKeyPair, SigningPublicKey,
    aead::{self, FORMAT_V1},
    context::{Encoder, Purpose},
    keys::{self, KEY_LEN},
    record::{pad, unpad},
};

const ENCAPPED_LEN: usize = 32;
const SEALED_LEN: usize = 1 + ENCAPPED_LEN + KEY_LEN + 16;
const SIGNATURE_LEN: usize = 64;

fn personal_context(collection: &CollectionContext, account: &AccountContext) -> Vec<u8> {
    Encoder::new(Purpose::PersonalCollectionKey)
        .account(account)
        .collection(collection)
        .finish()
}

/// Encrypts the key of a personal vault with the account key.
pub fn wrap_personal_key(
    key: &CollectionKey,
    collection: &CollectionContext,
    account_key: &AccountKey,
    account: &AccountContext,
) -> Result<Vec<u8>, CryptoError> {
    let context = personal_context(collection, account);
    keys::wrap(account_key.bytes(), &context, key.bytes())
}

/// Reverses [`wrap_personal_key`].
pub fn unwrap_personal_key(
    wrapped: &[u8],
    collection: &CollectionContext,
    account_key: &AccountKey,
    account: &AccountContext,
) -> Result<CollectionKey, CryptoError> {
    let context = personal_context(collection, account);
    keys::unwrap(account_key.bytes(), &context, wrapped).map(|key| CollectionKey::from_bytes(&key))
}

fn previous_context(collection: &CollectionContext) -> Vec<u8> {
    Encoder::new(Purpose::PreviousCollectionKey)
        .collection(collection)
        .finish()
}

/// Encrypts the previous version of a collection key with the present one, so that
/// people who get the present key can still read older records. `collection` is the
/// context of the present version.
pub fn wrap_previous_key(
    previous: &CollectionKey,
    key: &CollectionKey,
    collection: &CollectionContext,
) -> Result<Vec<u8>, CryptoError> {
    keys::wrap(key.bytes(), &previous_context(collection), previous.bytes())
}

/// Reverses [`wrap_previous_key`].
pub fn unwrap_previous_key(
    wrapped: &[u8],
    key: &CollectionKey,
    collection: &CollectionContext,
) -> Result<CollectionKey, CryptoError> {
    keys::unwrap(key.bytes(), &previous_context(collection), wrapped)
        .map(|key| CollectionKey::from_bytes(&key))
}

fn name_context(collection: &CollectionContext, revision: u64) -> Vec<u8> {
    Encoder::new(Purpose::CollectionName)
        .collection(collection)
        .fixed(&revision.to_be_bytes())
        .finish()
}

/// Encrypts the name of a collection, padded like record content.
pub fn encrypt_collection_name(
    name: &str,
    key: &CollectionKey,
    collection: &CollectionContext,
    revision: u64,
) -> Result<Vec<u8>, CryptoError> {
    let context = name_context(collection, revision);
    aead::encrypt(key.bytes(), &context, &pad(name.as_bytes())?)
}

/// Reverses [`encrypt_collection_name`]. The result is UTF-8 text.
///
/// Names are not signed: any holder of the collection key could have written it.
pub fn decrypt_collection_name(
    encrypted: &[u8],
    key: &CollectionKey,
    collection: &CollectionContext,
    revision: u64,
) -> Result<SecretSlice<u8>, CryptoError> {
    let context = name_context(collection, revision);
    unpad(&aead::decrypt(key.bytes(), &context, encrypted)?)
}

/// A collection key sealed to one member and signed by whoever shared it.
///
/// Sealing alone does not show who sealed: without the signature, the server
/// could hand out a collection key of its own and read everything written with
/// it. Layout: `format (1) | encapsulated key (32) | ciphertext (48) | signature (64)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedCollectionKey {
    sealed: [u8; SEALED_LEN],
    signature: [u8; SIGNATURE_LEN],
}

impl SealedCollectionKey {
    /// Seals `key` to `recipient_key`, which the caller must have authenticated.
    ///
    /// # Panics
    ///
    /// Panics if the operating system or browser cannot provide random data.
    pub fn seal(
        key: &CollectionKey,
        collection: &CollectionContext,
        recipient: Id,
        recipient_key: &SealingPublicKey,
        sender: Id,
        sender_key: &SigningKeyPair,
    ) -> Result<Self, CryptoError> {
        let info = grant_context(Purpose::CollectionGrant, collection, recipient, sender).finish();
        let (encapped, ciphertext) =
            single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
                &OpModeS::Base,
                &recipient_key.to_hpke()?,
                &info,
                key.bytes(),
                &[],
            )
            .map_err(|_| CryptoError::InvalidPublicKey)?;

        let mut bytes = Vec::with_capacity(SEALED_LEN);
        bytes.push(FORMAT_V1);
        bytes.extend_from_slice(&encapped.to_bytes());
        bytes.extend_from_slice(&ciphertext);
        let sealed = bytes.try_into().map_err(|_| CryptoError::Malformed)?;
        let message = grant_message(collection, recipient, recipient_key, sender, &sealed);
        Ok(Self {
            sealed,
            signature: sender_key.sign(&message),
        })
    }

    /// Verifies that `sender` shared this key with `recipient`, then opens it.
    ///
    /// The caller must have authenticated `sender_key`. Whether the sender was
    /// allowed to share the collection is not known here.
    pub fn open(
        &self,
        collection: &CollectionContext,
        recipient: Id,
        recipient_key: &SealingKeyPair,
        sender: Id,
        sender_key: &SigningPublicKey,
    ) -> Result<CollectionKey, CryptoError> {
        let public = recipient_key.public();
        let message = grant_message(collection, recipient, &public, sender, &self.sealed);
        sender_key.verify(&message, &self.signature)?;

        let info = grant_context(Purpose::CollectionGrant, collection, recipient, sender).finish();
        let (encapped, ciphertext) = aead::strip_format(&self.sealed)?
            .split_at_checked(ENCAPPED_LEN)
            .ok_or(CryptoError::Malformed)?;
        let key = open_hpke(recipient_key, encapped, &info, &[], ciphertext)
            .map_err(|_| CryptoError::Decryption)?;
        let key: &[u8; KEY_LEN] = key
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::Malformed)?;
        Ok(CollectionKey::from_bytes(key))
    }

    /// Returns the binary encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        [self.sealed.as_slice(), &self.signature].concat()
    }

    /// Reads the binary encoding. Nothing is verified until [`Self::open`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        aead::strip_format(bytes)?;
        let (sealed, signature) = bytes
            .split_first_chunk::<SEALED_LEN>()
            .ok_or(CryptoError::Malformed)?;
        Ok(Self {
            sealed: *sealed,
            signature: signature.try_into().map_err(|_| CryptoError::Malformed)?,
        })
    }
}

fn grant_context(
    purpose: Purpose,
    collection: &CollectionContext,
    recipient: Id,
    sender: Id,
) -> Encoder {
    Encoder::new(purpose)
        .collection(collection)
        .id(recipient)
        .id(sender)
}

fn grant_message(
    collection: &CollectionContext,
    recipient: Id,
    recipient_key: &SealingPublicKey,
    sender: Id,
    sealed: &[u8; SEALED_LEN],
) -> Vec<u8> {
    grant_context(
        Purpose::CollectionGrantSignature,
        collection,
        recipient,
        sender,
    )
    .fixed(&recipient_key.to_bytes())
    .fixed(&Sha256::digest(sealed).into())
    .finish()
}

fn open_hpke(
    recipient: &SealingKeyPair,
    encapped: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
    let private = recipient
        .private()
        .map_err(|_| HpkeError::ValidationError)?;
    single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &private,
        &Deserializable::from_bytes(encapped)?,
        info,
        ciphertext,
        aad,
    )
    .map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_encoding::HEXLOWER;

    #[test]
    fn hpke_matches_rfc_9180_a_2_1() {
        let hex = |text: &str| HEXLOWER.decode(text.as_bytes()).unwrap();
        let private = hex("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb");
        let recipient = SealingKeyPair::from_private(&private.try_into().unwrap()).unwrap();
        assert_eq!(
            HEXLOWER.encode(&recipient.public().to_bytes()),
            "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a"
        );
        let opened = open_hpke(
            &recipient,
            &hex("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a"),
            &hex("4f6465206f6e2061204772656369616e2055726e"),
            &hex("436f756e742d30"),
            &hex(
                "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db\
                 21993c62ce81883d2dd1b51a28",
            ),
        )
        .unwrap();
        assert_eq!(&*opened, b"Beauty is truth, truth beauty");
    }
}
