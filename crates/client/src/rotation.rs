//! Replacing the account key.
//!
//! The key pairs stay the same, because certificates and signatures on older records depend
//! on them. Whoever knew the old account key still knows them: see the limits in
//! `docs/adr/0019-organization-recovery.md`.

use cyphrnex_crypto::{
    AccountContext, AccountKey, CollectionContext, CollectionKey, Scope, SealingKeyPair,
    SigningKeyPair, decrypt_collection_name, encrypt_collection_name, pin_organization,
    pinned_organization, unwrap_personal_key, wrap_personal_key, wrap_previous_key,
};
use cyphrnex_protocol::{
    AccountKeys, Collection, KeyMaterial, KeyRotation, NewPersonalKey, OrganizationPin,
};
use cyphrnex_vault::ExposeSecret;

use crate::{ClientError, account::id};

/// A new account key that is not in use yet.
pub(crate) struct Rotated {
    pub(crate) key: AccountKey,
    pub(crate) context: AccountContext,
    pub(crate) message: KeyRotation,
}

/// Everything in `material` must open with the present account key. Leaving something out
/// would lose it, so then nothing is replaced.
pub(crate) fn rotate(
    present: &AccountKey,
    context: &AccountContext,
    material: &KeyMaterial,
) -> Result<Rotated, ClientError> {
    let old = &material.keys;
    if old.key_version != context.key_version || material.personal.is_empty() {
        return Err(ClientError::UntrustedServer);
    }
    let next = AccountContext {
        key_version: next(context.key_version)?,
        ..*context
    };
    let key = AccountKey::generate()?;
    let sealing = SealingKeyPair::unwrap(old.wrapped_sealing_key.as_ref(), present, context)?;
    let signing = SigningKeyPair::unwrap(old.wrapped_signing_key.as_ref(), present, context)?;
    let personal = material
        .personal
        .iter()
        .map(|collection| renew(collection, present, context, &key, &next))
        .collect::<Result<_, _>>()?;
    let pins = material
        .pins
        .iter()
        .map(|old| {
            let organization = id(old.organization);
            let known = pinned_organization(old.pin.as_ref(), organization, present, context)?;
            Ok(OrganizationPin {
                organization: old.organization,
                pin: pin_organization(&known, organization, &key, &next)?.into(),
            })
        })
        .collect::<Result<_, ClientError>>()?;
    let keys = AccountKeys {
        key_version: next.key_version,
        sealing_public_key: sealing.public().to_bytes().to_vec().into(),
        wrapped_sealing_key: sealing.wrap(&key, &next)?.into(),
        signing_public_key: signing.public().to_bytes().to_vec().into(),
        wrapped_signing_key: signing.wrap(&key, &next)?.into(),
    };
    Ok(Rotated {
        message: KeyRotation {
            keys,
            personal,
            pins,
        },
        context: next,
        key,
    })
}

fn next(version: u32) -> Result<u32, ClientError> {
    version.checked_add(1).ok_or(ClientError::UntrustedServer)
}

/// Gives a personal collection its next key.
fn renew(
    collection: &Collection,
    account_key: &AccountKey,
    account: &AccountContext,
    next_key: &AccountKey,
    next_account: &AccountContext,
) -> Result<NewPersonalKey, ClientError> {
    let context = CollectionContext {
        scope: Scope::Personal(account.account),
        collection: id(collection.id),
        key_version: collection.key_version,
    };
    let wrapped = collection.wrapped_key.as_ref();
    let present = unwrap_personal_key(wrapped, &context, account_key, account)?;
    let revision = collection.name_revision;
    let name = decrypt_collection_name(collection.name.as_ref(), &present, &context, revision)?;
    let name =
        std::str::from_utf8(name.expose_secret()).map_err(|_| ClientError::UntrustedServer)?;

    let revision = revision
        .checked_add(1)
        .ok_or(ClientError::UntrustedServer)?;
    let key = CollectionKey::generate()?;
    let context = CollectionContext {
        key_version: next(collection.key_version)?,
        ..context
    };
    Ok(NewPersonalKey {
        id: collection.id,
        key_version: context.key_version,
        wrapped_key: wrap_personal_key(&key, &context, next_key, next_account)?.into(),
        previous: wrap_previous_key(&present, &key, &context)?.into(),
        name: encrypt_collection_name(name, &key, &context, revision)?.into(),
        name_revision: revision,
    })
}
