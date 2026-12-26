//! Membership and key history, against the vectors of the second implementation.

#![allow(clippy::unwrap_used)]

use cyphrnex_crypto::*;
use data_encoding::HEXLOWER;
use secrecy::ExposeSecret;
use serde_json::Value;

struct Vectors(Value);

impl Vectors {
    fn load() -> Self {
        Self(serde_json::from_str(include_str!("vectors/v1.json")).unwrap())
    }

    fn text(&self, name: &str) -> &str {
        self.0[name].as_str().unwrap()
    }

    fn bytes(&self, name: &str) -> Vec<u8> {
        HEXLOWER.decode(self.text(name).as_bytes()).unwrap()
    }

    fn array<const N: usize>(&self, name: &str) -> [u8; N] {
        self.bytes(name).try_into().unwrap()
    }

    fn id(&self, name: &str) -> Id {
        Id(self.array(name))
    }

    fn account(&self) -> AccountContext {
        AccountContext {
            account: self.id("account"),
            key_version: self.0["accountVersion"]
                .as_u64()
                .unwrap()
                .try_into()
                .unwrap(),
        }
    }

    fn account_key(&self) -> AccountKey {
        let unlock =
            UnlockKey::from_opaque_export_key(&self.array("exportKey"), self.id("account"));
        unwrap_account_key(&self.bytes("accountKeyForUnlock"), &unlock, &self.account()).unwrap()
    }

    fn collection(&self) -> CollectionContext {
        CollectionContext {
            scope: Scope::Organization(self.id("organization")),
            collection: self.id("collection"),
            key_version: 3,
        }
    }

    fn collection_key(&self) -> CollectionKey {
        let sealing = SealingKeyPair::unwrap(
            &self.bytes("sealingPrivateKey"),
            &self.account_key(),
            &self.account(),
        );
        SealedCollectionKey::from_bytes(&self.bytes("collectionGrant"))
            .unwrap()
            .open(
                &self.collection(),
                self.id("account"),
                &sealing.unwrap(),
                self.id("sender"),
                &SigningPublicKey::from_bytes(&self.array("senderPublicKey")).unwrap(),
            )
            .unwrap()
    }

    fn management_key(&self) -> CollectionKey {
        let context = management_context(self.id("organization"));
        let wrapped = self.bytes("managementKey");
        unwrap_personal_key(&wrapped, &context, &self.account_key(), &self.account()).unwrap()
    }

    fn organization_key(&self) -> SigningPublicKey {
        SigningPublicKey::from_bytes(&self.array("organizationPublicKey")).unwrap()
    }

    fn identity(&self) -> Identity {
        Identity {
            organization: self.id("organization"),
            account: self.account(),
            email: self.text("email").into(),
            sealing: SealingPublicKey::from_bytes(self.array("sealingPublicKey")),
            signing: SigningPublicKey::from_bytes(&self.array("signingPublicKey")).unwrap(),
        }
    }
}

/// Every way in which a server could lie about whose keys these are.
fn changed_identities(identity: &Identity) -> Vec<Identity> {
    let mut changes = vec![identity.clone(); 6];
    changes[0].organization = Id([0xee; 16]);
    changes[1].account.account = Id([0xee; 16]);
    changes[2].account.key_version += 1;
    changes[3].email = "mallory@example.com".into();
    changes[4].sealing = SealingKeyPair::generate().unwrap().public();
    changes[5].signing = SigningKeyPair::generate().unwrap().public();
    changes
}

#[test]
fn opens_the_independent_vectors() {
    let v = Vectors::load();
    let (organization, invitation) = (v.id("organization"), v.id("invitation"));
    let pair = unwrap_organization_key(
        &v.bytes("organizationSigningKey"),
        &v.management_key(),
        organization,
    )
    .unwrap();
    assert_eq!(pair.public(), v.organization_key());
    let pinned = pinned_organization(
        &v.bytes("organizationPin"),
        organization,
        &v.account_key(),
        &v.account(),
    );
    assert_eq!(pinned, Ok(v.organization_key()));

    let secret = InvitationSecret::unwrap(
        &v.bytes("invitationSecret"),
        &v.management_key(),
        organization,
        invitation,
        v.text("email"),
    )
    .unwrap();
    assert_eq!(
        secret.to_text().expose_secret(),
        v.text("invitationSecretText")
    );
    assert_eq!(secret.access(invitation), v.array("invitationAccess"));
    assert_eq!(
        secret.vouch(invitation, &v.identity(), &v.organization_key()),
        v.array("invitationVouch")
    );
    // Ed25519 is deterministic, so the signature itself can be compared.
    assert_eq!(
        v.identity().certify(&pair),
        v.array("membershipCertificate")
    );

    let previous = unwrap_previous_key(
        &v.bytes("previousCollectionKey"),
        &v.collection_key(),
        &v.collection(),
    )
    .unwrap();
    let context = CollectionContext {
        key_version: 2,
        ..v.collection()
    };
    let name = decrypt_collection_name(&v.bytes("previousName"), &previous, &context, 5).unwrap();
    assert_eq!(name.expose_secret(), v.text("name").as_bytes());
}

#[test]
fn certificates_and_vouchers_cover_the_whole_identity() {
    let v = Vectors::load();
    let (identity, invitation, key) = (v.identity(), v.id("invitation"), v.organization_key());
    let certificate = v.bytes("membershipCertificate");
    let vouch = v.bytes("invitationVouch");
    let secret = InvitationSecret::parse(v.text("invitationSecretText")).unwrap();
    assert_eq!(identity.verify_certificate(&certificate, &key), Ok(()));
    assert_eq!(secret.verify(&vouch, invitation, &identity, &key), Ok(()));

    for changed in changed_identities(&identity) {
        assert!(changed.verify_certificate(&certificate, &key).is_err());
        assert!(secret.verify(&vouch, invitation, &changed, &key).is_err());
    }
    let other = SigningKeyPair::generate().unwrap().public();
    assert!(identity.verify_certificate(&certificate, &other).is_err());
    assert!(
        secret
            .verify(&vouch, invitation, &identity, &other)
            .is_err()
    );
    assert!(
        secret
            .verify(&vouch, Id([0xee; 16]), &identity, &key)
            .is_err()
    );
    let stranger = InvitationSecret::generate().unwrap();
    assert!(
        stranger
            .verify(&vouch, invitation, &identity, &key)
            .is_err()
    );
    // What the server learns is no voucher.
    assert_ne!(secret.access(invitation).as_slice(), vouch);
    assert!(
        secret
            .verify(&vouch[..31], invitation, &identity, &key)
            .is_err()
    );
    assert!(
        identity
            .verify_certificate(&certificate[..63], &key)
            .is_err()
    );
}

#[test]
fn stored_secrets_cannot_be_moved_elsewhere() {
    let v = Vectors::load();
    let (organization, invitation) = (v.id("organization"), v.id("invitation"));
    let (management, foreign) = (v.management_key(), Id([0xee; 16]));
    let secret = v.bytes("invitationSecret");
    for (organization, invitation, email) in [
        (foreign, invitation, "alice@example.com"),
        (organization, foreign, "alice@example.com"),
        (organization, invitation, "mallory@example.com"),
    ] {
        let result =
            InvitationSecret::unwrap(&secret, &management, organization, invitation, email);
        assert_eq!(result.err(), Some(CryptoError::Decryption));
    }
    let key = v.bytes("organizationSigningKey");
    assert!(unwrap_organization_key(&key, &management, foreign).is_err());
    let pin = v.bytes("organizationPin");
    assert!(pinned_organization(&pin, foreign, &v.account_key(), &v.account()).is_err());
    let newer = CollectionContext {
        key_version: 4,
        ..v.collection()
    };
    let previous = v.bytes("previousCollectionKey");
    assert!(unwrap_previous_key(&previous, &v.collection_key(), &newer).is_err());
}
