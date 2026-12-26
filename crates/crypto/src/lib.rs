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
mod error;
mod identity;
mod keys;
mod record;
mod recovery;

pub use account::{
    unwrap_account_key, unwrap_account_key_with_recovery, wrap_account_key,
    wrap_account_key_for_recovery,
};
pub use collection::{
    SealedCollectionKey, decrypt_collection_name, encrypt_collection_name, unwrap_personal_key,
    wrap_personal_key,
};
pub use context::{AccountContext, CollectionContext, Id, RecordContext, Scope};
pub use error::CryptoError;
pub use identity::{SealingKeyPair, SealingPublicKey, SigningKeyPair, SigningPublicKey};
pub use keys::{AccountKey, CollectionKey, RecoveryKey, UnlockKey};
pub use record::{EncryptedRecord, MAX_RECORD_LEN};
pub use recovery::{RecoveryCode, RecoveryProof};
