//! Who belongs to an organization, proven without trusting the server.
//!
//! An organization has a signing key. New members learn its public half from their
//! invitation link and keep it encrypted with their account key. The same link
//! contains a one-time secret with which they vouch for their own keys. An
//! administrator checks that and signs a certificate, which everyone else verifies.

use data_encoding::BASE64URL_NOPAD;
use secrecy::{ExposeSecret, SecretBox, SecretString};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    AccountContext, AccountKey, CollectionContext, CollectionKey, CryptoError, Id, Scope,
    SealingPublicKey, SigningKeyPair, SigningPublicKey, aead,
    context::{Encoder, Purpose},
    keys::{self, KEY_LEN, expand, secret_key},
};

/// The keys that belong to an account of an organization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Identity {
    /// The organization.
    pub organization: Id,
    /// The account and the version of its keys.
    pub account: AccountContext,
    /// Normalized email address. Bound because people choose recipients by it.
    pub email: String,
    /// Receives collection keys.
    pub sealing: SealingPublicKey,
    /// Verifies records and shared keys.
    pub signing: SigningPublicKey,
}

impl Identity {
    fn encode(&self, purpose: Purpose) -> Encoder {
        Encoder::new(purpose)
            .id(self.organization)
            .account(&self.account)
            .fixed(&email_hash(&self.email))
            .fixed(&self.sealing.to_bytes())
            .fixed(&self.signing.to_bytes())
    }

    /// Confirms with the key of the organization that these keys belong to the member.
    pub fn certify(&self, organization_key: &SigningKeyPair) -> [u8; 64] {
        organization_key.sign(&self.encode(Purpose::MembershipCertificate).finish())
    }

    /// Verifies a certificate. The caller must have pinned `organization_key`.
    ///
    /// It says whose keys these are, not whether the person is still a member.
    pub fn verify_certificate(
        &self,
        certificate: &[u8],
        organization_key: &SigningPublicKey,
    ) -> Result<(), CryptoError> {
        let certificate = certificate.try_into().map_err(|_| CryptoError::Malformed)?;
        let message = self.encode(Purpose::MembershipCertificate).finish();
        organization_key.verify(&message, certificate)
    }
}

/// Fixed length, so that encodings stay unambiguous.
fn email_hash(email: &str) -> [u8; 32] {
    Sha256::digest(email.as_bytes()).into()
}

/// The context of the key that all administrators of an organization share. It uses
/// the identifier of the organization, so no real collection may have the same one.
pub fn management_context(organization: Id) -> CollectionContext {
    CollectionContext {
        scope: Scope::Organization(organization),
        collection: organization,
        key_version: 1,
    }
}

fn signing_key_context(organization: Id) -> Vec<u8> {
    Encoder::new(Purpose::OrganizationSigningKey)
        .id(organization)
        .finish()
}

/// Encrypts the signing key of an organization for its administrators.
pub fn wrap_organization_key(
    key: &SigningKeyPair,
    management_key: &CollectionKey,
    organization: Id,
) -> Result<Vec<u8>, CryptoError> {
    let context = signing_key_context(organization);
    keys::wrap(management_key.bytes(), &context, key.seed())
}

/// Reverses [`wrap_organization_key`].
pub fn unwrap_organization_key(
    wrapped: &[u8],
    management_key: &CollectionKey,
    organization: Id,
) -> Result<SigningKeyPair, CryptoError> {
    let context = signing_key_context(organization);
    let seed = keys::unwrap(management_key.bytes(), &context, wrapped)?;
    Ok(SigningKeyPair::from_seed(&seed))
}

fn pin_context(organization: Id, account: &AccountContext) -> Vec<u8> {
    Encoder::new(Purpose::OrganizationPin)
        .account(account)
        .id(organization)
        .finish()
}

/// Remembers the public key of an organization, so that the server cannot replace it.
pub fn pin_organization(
    key: &SigningPublicKey,
    organization: Id,
    account_key: &AccountKey,
    account: &AccountContext,
) -> Result<Vec<u8>, CryptoError> {
    let context = pin_context(organization, account);
    keys::wrap(account_key.bytes(), &context, &key.to_bytes())
}

/// Returns the public key that [`pin_organization`] remembered.
pub fn pinned_organization(
    pin: &[u8],
    organization: Id,
    account_key: &AccountKey,
    account: &AccountContext,
) -> Result<SigningPublicKey, CryptoError> {
    let context = pin_context(organization, account);
    SigningPublicKey::from_bytes(&*keys::unwrap(account_key.bytes(), &context, pin)?)
}

secret_key! {
    /// The one-time secret in an invitation link. The server must never see it.
    InvitationSecret
}

impl InvitationSecret {
    /// Creates a new random secret.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self::from_bytes(&Zeroizing::new(aead::random()?)))
    }

    /// Reads the text from a link.
    pub fn parse(text: &str) -> Result<Self, CryptoError> {
        let bytes = BASE64URL_NOPAD
            .decode(text.as_bytes())
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::Malformed)?;
        let bytes: &[u8; KEY_LEN] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::Malformed)?;
        Ok(Self::from_bytes(bytes))
    }

    /// The text for a link.
    pub fn to_text(&self) -> SecretString {
        BASE64URL_NOPAD.encode(self.bytes()).into()
    }

    /// Derives what shows the server that someone holds the invitation. Reveals
    /// nothing about the secret itself.
    pub fn access(&self, invitation: Id) -> [u8; KEY_LEN] {
        let info = Encoder::new(Purpose::DeriveInvitationAccess)
            .id(invitation)
            .finish();
        *expand(self.bytes(), &info)
    }

    /// Vouches for the own keys. HKDF-SHA256 serves as a pseudorandom function over
    /// the whole statement, so only holders of the secret can create or check it.
    pub fn vouch(
        &self,
        invitation: Id,
        identity: &Identity,
        organization_key: &SigningPublicKey,
    ) -> [u8; KEY_LEN] {
        let info = identity
            .encode(Purpose::InvitationVouch)
            .id(invitation)
            .fixed(&organization_key.to_bytes())
            .finish();
        *expand(self.bytes(), &info)
    }

    /// Verifies [`Self::vouch`].
    pub fn verify(
        &self,
        vouch: &[u8],
        invitation: Id,
        identity: &Identity,
        organization_key: &SigningPublicKey,
    ) -> Result<(), CryptoError> {
        let expected = self.vouch(invitation, identity, organization_key);
        if bool::from(expected.as_slice().ct_eq(vouch)) {
            Ok(())
        } else {
            Err(CryptoError::InvalidSignature)
        }
    }

    fn context(organization: Id, invitation: Id, email: &str) -> Vec<u8> {
        Encoder::new(Purpose::InvitationSecret)
            .id(organization)
            .id(invitation)
            .fixed(&email_hash(email))
            .finish()
    }

    /// Encrypts the secret for all administrators, bound to whom it was meant for.
    pub fn wrap(
        &self,
        management_key: &CollectionKey,
        organization: Id,
        invitation: Id,
        email: &str,
    ) -> Result<Vec<u8>, CryptoError> {
        let context = Self::context(organization, invitation, email);
        keys::wrap(management_key.bytes(), &context, self.bytes())
    }

    /// Reverses [`Self::wrap`].
    pub fn unwrap(
        wrapped: &[u8],
        management_key: &CollectionKey,
        organization: Id,
        invitation: Id,
        email: &str,
    ) -> Result<Self, CryptoError> {
        let context = Self::context(organization, invitation, email);
        keys::unwrap(management_key.bytes(), &context, wrapped).map(|key| Self::from_bytes(&key))
    }
}

impl SigningKeyPair {
    pub(crate) fn seed(&self) -> &[u8; KEY_LEN] {
        self.0.expose_secret()
    }
}
