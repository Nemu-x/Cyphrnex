//! Wrapping of the account key.

use crate::{
    AccountContext, AccountKey, CryptoError, RecoveryKey, UnlockKey,
    context::{Encoder, Purpose},
    keys,
};

fn encode(purpose: Purpose, context: &AccountContext) -> Vec<u8> {
    Encoder::new(purpose).account(context).finish()
}

/// Encrypts the account key for unlocking with the master password.
pub fn wrap_account_key(
    key: &AccountKey,
    unlock: &UnlockKey,
    context: &AccountContext,
) -> Result<Vec<u8>, CryptoError> {
    let context = encode(Purpose::AccountKeyForUnlock, context);
    keys::wrap(unlock.bytes(), &context, key.bytes())
}

/// Reverses [`wrap_account_key`].
pub fn unwrap_account_key(
    wrapped: &[u8],
    unlock: &UnlockKey,
    context: &AccountContext,
) -> Result<AccountKey, CryptoError> {
    let context = encode(Purpose::AccountKeyForUnlock, context);
    keys::unwrap(unlock.bytes(), &context, wrapped).map(|key| AccountKey::from_bytes(&key))
}

/// Encrypts the account key for recovery with a recovery code.
pub fn wrap_account_key_for_recovery(
    key: &AccountKey,
    recovery: &RecoveryKey,
    context: &AccountContext,
) -> Result<Vec<u8>, CryptoError> {
    let context = encode(Purpose::AccountKeyForRecovery, context);
    keys::wrap(recovery.bytes(), &context, key.bytes())
}

/// Reverses [`wrap_account_key_for_recovery`].
pub fn unwrap_account_key_with_recovery(
    wrapped: &[u8],
    recovery: &RecoveryKey,
    context: &AccountContext,
) -> Result<AccountKey, CryptoError> {
    let context = encode(Purpose::AccountKeyForRecovery, context);
    keys::unwrap(recovery.bytes(), &context, wrapped).map(|key| AccountKey::from_bytes(&key))
}
