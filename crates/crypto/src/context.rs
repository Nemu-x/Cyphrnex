//! The fixed binary encoding that binds each ciphertext to its place.
//!
//! Every encoding starts with a label, the format and a purpose. The purpose
//! determines all following fields, each of which has a fixed length, so two
//! different contexts never share an encoding.

use crate::aead::FORMAT_V1;

const LABEL: &[u8] = b"cyphrnex";

/// A 128-bit identifier, for example the bytes of a UUID.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Id(pub [u8; 16]);

/// Who a collection belongs to.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Scope {
    /// The personal vault of an account.
    Personal(Id),
    /// An organization.
    Organization(Id),
}

/// An account and the version of its account key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccountContext {
    /// The account.
    pub account: Id,
    /// Increases whenever the account key is replaced.
    pub key_version: u32,
}

/// A collection and the version of its key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CollectionContext {
    /// Owner of the collection.
    pub scope: Scope,
    /// The collection.
    pub collection: Id,
    /// Increases whenever the collection key is replaced.
    pub key_version: u32,
}

/// One revision of a record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordContext {
    /// The collection and key version that protect this revision.
    pub collection: CollectionContext,
    /// The record.
    pub record: Id,
    /// Increases with every change.
    pub revision: u64,
}

/// The means of an organization to recover its collections, in one version: new trustees need
/// a new one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryContext {
    /// The organization.
    pub organization: Id,
    /// This version.
    pub recovery: Id,
}

/// What a derived key, ciphertext or signature is for. Values are part of the
/// format: never change or reuse them.
#[derive(Clone, Copy)]
#[repr(u8)]
pub(crate) enum Purpose {
    AccountKeyForUnlock = 1,
    AccountKeyForRecovery = 2,
    SealingPrivateKey = 3,
    SigningPrivateKey = 4,
    PersonalCollectionKey = 5,
    CollectionGrant = 6,
    CollectionGrantSignature = 7,
    CollectionName = 8,
    RecordKey = 9,
    RecordContent = 10,
    RecordSignature = 11,
    DeriveUnlockKey = 12,
    DeriveRecoveryKey = 13,
    DeriveRecoveryProof = 14,
    RecoveryCodeChecksum = 15,
    OrganizationSigningKey = 16,
    OrganizationPin = 17,
    InvitationSecret = 18,
    DeriveInvitationAccess = 19,
    InvitationVouch = 20,
    MembershipCertificate = 21,
    PreviousCollectionKey = 22,
    // 23 to 27 sealed whole account keys to officers of an organization, see ADR 0019. They
    // are taken for ever, but nothing reads or writes them any more.
    CorporateRecoveryStatement = 28,
    TrusteeKeyGrant = 29,
    TrusteeKeyGrantSignature = 30,
    PreviousRecoveryKey = 31,
    PreviousRecoveryKeySignature = 32,
    CollectionEscrow = 33,
    CollectionEscrowSignature = 34,
    AccountKeyForPasskey = 35,
    DerivePasskeyKey = 36,
}

/// Builds an encoding field by field.
pub(crate) struct Encoder(Vec<u8>);

impl Encoder {
    pub(crate) fn new(purpose: Purpose) -> Self {
        let mut bytes = Vec::with_capacity(192);
        bytes.extend_from_slice(LABEL);
        bytes.push(FORMAT_V1);
        bytes.push(purpose as u8);
        Self(bytes)
    }

    pub(crate) fn id(self, id: Id) -> Self {
        self.fixed(&id.0)
    }

    /// Appends a value whose length never varies for this purpose.
    pub(crate) fn fixed<const N: usize>(mut self, value: &[u8; N]) -> Self {
        self.0.extend_from_slice(value);
        self
    }

    pub(crate) fn account(self, context: &AccountContext) -> Self {
        self.id(context.account)
            .fixed(&context.key_version.to_be_bytes())
    }

    pub(crate) fn collection(self, context: &CollectionContext) -> Self {
        let (tag, owner) = match context.scope {
            Scope::Personal(id) => (1, id),
            Scope::Organization(id) => (2, id),
        };
        self.fixed(&[tag])
            .id(owner)
            .id(context.collection)
            .fixed(&context.key_version.to_be_bytes())
    }

    pub(crate) fn record(self, context: &RecordContext) -> Self {
        self.collection(&context.collection)
            .id(context.record)
            .fixed(&context.revision.to_be_bytes())
    }

    pub(crate) fn recovery(self, context: &RecoveryContext) -> Self {
        self.id(context.organization).id(context.recovery)
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_encoding_is_fixed() {
        let context = RecordContext {
            collection: CollectionContext {
                scope: Scope::Organization(Id([0x11; 16])),
                collection: Id([0x22; 16]),
                key_version: 3,
            },
            record: Id([0x33; 16]),
            revision: 4,
        };
        let mut expected = b"cyphrnex\x01\x0a\x02".to_vec();
        expected.extend([0x11; 16]);
        expected.extend([0x22; 16]);
        expected.extend([0, 0, 0, 3]);
        expected.extend([0x33; 16]);
        expected.extend([0, 0, 0, 0, 0, 0, 0, 4]);
        let encoded = Encoder::new(Purpose::RecordContent)
            .record(&context)
            .finish();
        assert_eq!(encoded, expected);
    }
}
