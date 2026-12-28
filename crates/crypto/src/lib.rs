//! Client-side key handling and encryption.
//!
//! Implements the record, key wrapping and recovery code formats of
//! `docs/architecture/cryptography.md`. It combines published algorithms from
//! existing libraries and defines no primitives of its own. The combination has
//! **not been reviewed externally**: do not store real secrets with it.
//!
//! This crate has no network access or storage and is for clients only: the
//! server must never depend on it.

mod account;
mod aead;
mod collection;
mod context;
mod corporate;
mod error;
mod identity;
mod keys;
mod organization;
mod record;
mod recovery;
mod sealed;

pub use account::{
    unwrap_account_key, unwrap_account_key_with_passkey, unwrap_account_key_with_recovery,
    wrap_account_key, wrap_account_key_for_passkey, wrap_account_key_for_recovery,
};
pub use collection::{
    SealedCollectionKey, decrypt_collection_name, encrypt_collection_name, unwrap_personal_key,
    unwrap_previous_key, wrap_personal_key, wrap_previous_key,
};
pub use context::{AccountContext, CollectionContext, Id, RecordContext, RecoveryContext, Scope};
pub use corporate::{
    RecoveryStatement, open_collection_escrow, open_previous_recovery_key, open_trustee_key,
    seal_collection_escrow, seal_previous_recovery_key, seal_trustee_key,
};
pub use error::CryptoError;
pub use identity::{SealingKeyPair, SealingPublicKey, SigningKeyPair, SigningPublicKey};
pub use keys::{AccountKey, CollectionKey, PasskeyKey, RecoveryKey, UnlockKey};
pub use organization::{
    Identity, InvitationSecret, management_context, pin_organization, pinned_organization,
    unwrap_organization_key, wrap_organization_key,
};
pub use record::{EncryptedRecord, MAX_RECORD_LEN};
pub use recovery::{RecoveryCode, RecoveryProof};
