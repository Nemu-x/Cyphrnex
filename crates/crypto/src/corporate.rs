//! Corporate access recovery, see `docs/adr/0021-ownership-and-corporate-recovery.md`.
//!
//! An organization has a recovery key pair. Its private half is sealed to a few named
//! trustees. Clients seal the keys of **collections of the organization** to its public
//! half, never an account key and never the key of a personal vault. The signing key of the
//! organization states which key pair it is and who the trustees are, so that the server
//! can add neither.

use sha2::{Digest, Sha256};

use crate::{
    CollectionContext, CollectionKey, CryptoError, Id, RecoveryContext, Scope, SealingKeyPair,
    SealingPublicKey, SigningKeyPair, SigningPublicKey,
    context::{Encoder, Purpose},
    sealed::{Place, Sealed},
};

/// Who can recover collections, and the key to which clients seal them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryStatement {
    /// The organization and the version.
    pub context: RecoveryContext,
    /// Public half of the recovery key pair.
    pub key: SealingPublicKey,
    /// Everyone who received the private half, in any order.
    pub trustees: Vec<Id>,
    /// How many other trustees have to approve. Only a promise of the server: every trustee
    /// has the whole key.
    pub approvals: u8,
    /// The version that this one replaces.
    pub previous: Option<Id>,
}

impl RecoveryStatement {
    fn message(&self) -> Vec<u8> {
        let mut trustees: Vec<_> = self.trustees.iter().map(|trustee| trustee.0).collect();
        trustees.sort_unstable();
        Encoder::new(Purpose::CorporateRecoveryStatement)
            .recovery(&self.context)
            .fixed(&self.key.to_bytes())
            .fixed(&Sha256::digest(trustees.concat()).into())
            .fixed(&[self.approvals])
            .fixed(&[u8::from(self.previous.is_some())])
            .id(self.previous.unwrap_or(Id([0; 16])))
            .finish()
    }

    /// Confirms the statement with the key of the organization.
    pub fn sign(&self, organization_key: &SigningKeyPair) -> [u8; 64] {
        organization_key.sign(&self.message())
    }

    /// Verifies [`Self::sign`]. The caller must have pinned `organization_key`.
    pub fn verify(
        &self,
        signature: &[u8],
        organization_key: &SigningPublicKey,
    ) -> Result<(), CryptoError> {
        let signature = signature.try_into().map_err(|_| CryptoError::Malformed)?;
        organization_key.verify(&self.message(), signature)
    }
}

fn grant(context: &RecoveryContext, trustee: Id, sender: Id) -> Place<impl Fn(Purpose) -> Encoder> {
    Place {
        seal: Purpose::TrusteeKeyGrant,
        sign: Purpose::TrusteeKeyGrantSignature,
        encode: move |purpose| {
            Encoder::new(purpose)
                .recovery(context)
                .id(trustee)
                .id(sender)
        },
    }
}

/// Seals the private recovery key to a trustee, whose key the caller has authenticated.
pub fn seal_trustee_key(
    pair: &SealingKeyPair,
    context: &RecoveryContext,
    trustee: Id,
    trustee_key: &SealingPublicKey,
    sender: Id,
    sender_key: &SigningKeyPair,
) -> Result<Vec<u8>, CryptoError> {
    let place = grant(context, trustee, sender);
    Sealed::seal(pair.private_bytes(), &place, trustee_key, sender_key).map(|key| key.to_bytes())
}

/// Reverses [`seal_trustee_key`]. The caller must have authenticated `sender_key`, and has to
/// compare the public half with the [`RecoveryStatement`].
pub fn open_trustee_key(
    sealed: &[u8],
    context: &RecoveryContext,
    trustee: Id,
    trustee_key: &SealingKeyPair,
    sender: Id,
    sender_key: &SigningPublicKey,
) -> Result<SealingKeyPair, CryptoError> {
    let place = grant(context, trustee, sender);
    let private = Sealed::from_bytes(sealed)?.open(&place, trustee_key, sender_key)?;
    SealingKeyPair::from_private(&private)
}

/// `context` is the present version, `previous` the one whose key is sealed.
fn link(context: &RecoveryContext, previous: Id, sender: Id) -> Place<impl Fn(Purpose) -> Encoder> {
    Place {
        seal: Purpose::PreviousRecoveryKey,
        sign: Purpose::PreviousRecoveryKeySignature,
        encode: move |purpose| {
            Encoder::new(purpose)
                .recovery(context)
                .id(previous)
                .id(sender)
        },
    }
}

/// Seals the private key of the version before to the present one, so that its trustees can
/// open what was sealed earlier. `key` comes from a verified [`RecoveryStatement`].
pub fn seal_previous_recovery_key(
    previous: &SealingKeyPair,
    previous_id: Id,
    context: &RecoveryContext,
    key: &SealingPublicKey,
    sender: Id,
    sender_key: &SigningKeyPair,
) -> Result<Vec<u8>, CryptoError> {
    let place = link(context, previous_id, sender);
    Sealed::seal(previous.private_bytes(), &place, key, sender_key).map(|key| key.to_bytes())
}

/// Reverses [`seal_previous_recovery_key`]. The caller must have authenticated `sender_key`.
pub fn open_previous_recovery_key(
    sealed: &[u8],
    previous_id: Id,
    context: &RecoveryContext,
    pair: &SealingKeyPair,
    sender: Id,
    sender_key: &SigningPublicKey,
) -> Result<SealingKeyPair, CryptoError> {
    let place = link(context, previous_id, sender);
    let private = Sealed::from_bytes(sealed)?.open(&place, pair, sender_key)?;
    SealingKeyPair::from_private(&private)
}

/// Fails for everything that does not belong to the organization of the recovery key.
fn escrow(
    context: &RecoveryContext,
    collection: &CollectionContext,
    sender: Id,
) -> Result<Place<impl Fn(Purpose) -> Encoder>, CryptoError> {
    if collection.scope != Scope::Organization(context.organization) {
        return Err(CryptoError::Malformed);
    }
    Ok(Place {
        seal: Purpose::CollectionEscrow,
        sign: Purpose::CollectionEscrowSignature,
        encode: move |purpose| {
            Encoder::new(purpose)
                .recovery(context)
                .collection(collection)
                .id(sender)
        },
    })
}

/// Seals a collection key to the recovery key of a verified [`RecoveryStatement`]. Refuses
/// personal vaults and collections of other organizations. The sender signs, so that the
/// server cannot plant a key of its own.
pub fn seal_collection_escrow(
    key: &CollectionKey,
    context: &RecoveryContext,
    collection: &CollectionContext,
    recovery_key: &SealingPublicKey,
    sender: Id,
    sender_key: &SigningKeyPair,
) -> Result<Vec<u8>, CryptoError> {
    let place = escrow(context, collection, sender)?;
    Sealed::seal(key.bytes(), &place, recovery_key, sender_key).map(|key| key.to_bytes())
}

/// Reverses [`seal_collection_escrow`]. The caller must have authenticated `sender_key`.
pub fn open_collection_escrow(
    sealed: &[u8],
    context: &RecoveryContext,
    collection: &CollectionContext,
    recovery_key: &SealingKeyPair,
    sender: Id,
    sender_key: &SigningPublicKey,
) -> Result<CollectionKey, CryptoError> {
    let place = escrow(context, collection, sender)?;
    let key = Sealed::from_bytes(sealed)?.open(&place, recovery_key, sender_key)?;
    Ok(CollectionKey::from_bytes(&key))
}
