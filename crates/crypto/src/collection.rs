//! Collection keys: personal, shared with members, and collection names.

use secrecy::SecretSlice;

use crate::{
    AccountContext, AccountKey, CollectionContext, CollectionKey, CryptoError, Id, SealingKeyPair,
    SealingPublicKey, SigningKeyPair, SigningPublicKey, aead,
    context::{Encoder, Purpose},
    keys,
    record::{pad, unpad},
    sealed::{Place, Sealed},
};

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
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedCollectionKey(Sealed);

fn grant(
    collection: &CollectionContext,
    recipient: Id,
    sender: Id,
) -> Place<impl Fn(Purpose) -> Encoder> {
    Place {
        seal: Purpose::CollectionGrant,
        sign: Purpose::CollectionGrantSignature,
        encode: move |purpose| {
            Encoder::new(purpose)
                .collection(collection)
                .id(recipient)
                .id(sender)
        },
    }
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
        let place = grant(collection, recipient, sender);
        Sealed::seal(key.bytes(), &place, recipient_key, sender_key).map(Self)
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
        let place = grant(collection, recipient, sender);
        let key = self.0.open(&place, recipient_key, sender_key)?;
        Ok(CollectionKey::from_bytes(&key))
    }

    /// Returns the binary encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes()
    }

    /// Reads the binary encoding. Nothing is verified until [`Self::open`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        Sealed::from_bytes(bytes).map(Self)
    }
}
