//! Restoring access with the help of an organization.
//!
//! An organization has a recovery key pair. Its private half is sealed to a few named
//! officers. Members who agree seal their account key to its public half. The signing key
//! of the organization states which key pair it is and who the officers are, so that the
//! server can add neither.

use sha2::{Digest, Sha256};

use crate::{
    AccountContext, AccountKey, CryptoError, Id, RecoveryContext, SealingKeyPair, SealingPublicKey,
    SigningKeyPair, SigningPublicKey,
    context::{Encoder, Purpose},
    sealed::{Place, Sealed},
};

/// Who can restore access, and the key to which members seal their account key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryStatement {
    /// The organization and the version.
    pub context: RecoveryContext,
    /// Public half of the recovery key pair.
    pub key: SealingPublicKey,
    /// Everyone who received the private half, in any order.
    pub officers: Vec<Id>,
}

impl RecoveryStatement {
    fn message(&self) -> Vec<u8> {
        let mut officers: Vec<_> = self.officers.iter().map(|officer| officer.0).collect();
        officers.sort_unstable();
        Encoder::new(Purpose::RecoveryStatement)
            .recovery(&self.context)
            .fixed(&self.key.to_bytes())
            .fixed(&Sha256::digest(officers.concat()).into())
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

fn grant(context: &RecoveryContext, officer: Id, sender: Id) -> Place<impl Fn(Purpose) -> Encoder> {
    Place {
        seal: Purpose::RecoveryKeyGrant,
        sign: Purpose::RecoveryKeyGrantSignature,
        encode: move |purpose| {
            Encoder::new(purpose)
                .recovery(context)
                .id(officer)
                .id(sender)
        },
    }
}

/// Seals the private recovery key to an officer, whose key the caller has authenticated.
pub fn seal_recovery_key(
    pair: &SealingKeyPair,
    context: &RecoveryContext,
    officer: Id,
    officer_key: &SealingPublicKey,
    sender: Id,
    sender_key: &SigningKeyPair,
) -> Result<Vec<u8>, CryptoError> {
    let place = grant(context, officer, sender);
    Sealed::seal(pair.private_bytes(), &place, officer_key, sender_key).map(|key| key.to_bytes())
}

/// Reverses [`seal_recovery_key`]. The caller must have authenticated `sender_key`, and has
/// to compare the public half with the [`RecoveryStatement`].
pub fn open_recovery_key(
    sealed: &[u8],
    context: &RecoveryContext,
    officer: Id,
    officer_key: &SealingKeyPair,
    sender: Id,
    sender_key: &SigningPublicKey,
) -> Result<SealingKeyPair, CryptoError> {
    let place = grant(context, officer, sender);
    let private = Sealed::from_bytes(sealed)?.open(&place, officer_key, sender_key)?;
    SealingKeyPair::from_private(&private)
}

fn escrow(
    context: &RecoveryContext,
    account: &AccountContext,
) -> Place<impl Fn(Purpose) -> Encoder> {
    Place {
        seal: Purpose::AccountKeyEscrow,
        sign: Purpose::AccountKeyEscrowSignature,
        encode: move |purpose| Encoder::new(purpose).recovery(context).account(account),
    }
}

/// Seals the account key to the recovery key of a verified [`RecoveryStatement`]. The
/// member signs, so that the server cannot plant an account key of its own.
pub fn seal_escrow(
    key: &AccountKey,
    context: &RecoveryContext,
    account: &AccountContext,
    recovery_key: &SealingPublicKey,
    member_key: &SigningKeyPair,
) -> Result<Vec<u8>, CryptoError> {
    let place = escrow(context, account);
    Sealed::seal(key.bytes(), &place, recovery_key, member_key).map(|key| key.to_bytes())
}

/// Reverses [`seal_escrow`]. The caller must have authenticated `member_key`.
pub fn open_escrow(
    sealed: &[u8],
    context: &RecoveryContext,
    account: &AccountContext,
    recovery_key: &SealingKeyPair,
    member_key: &SigningPublicKey,
) -> Result<AccountKey, CryptoError> {
    let place = escrow(context, account);
    let key = Sealed::from_bytes(sealed)?.open(&place, recovery_key, member_key)?;
    Ok(AccountKey::from_bytes(&key))
}
