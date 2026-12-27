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

struct RecoveryVectors {
    v: Vectors,
    context: RecoveryContext,
    officer: SealingKeyPair,
    member: SigningPublicKey,
    sender: SigningPublicKey,
}

impl RecoveryVectors {
    fn load() -> Self {
        let v = Vectors::load();
        let sealing = v.bytes("sealingPrivateKey");
        Self {
            context: RecoveryContext {
                organization: v.id("organization"),
                recovery: v.id("recovery"),
            },
            officer: SealingKeyPair::unwrap(&sealing, &v.account_key(), &v.account()).unwrap(),
            member: SigningPublicKey::from_bytes(&v.array("signingPublicKey")).unwrap(),
            sender: SigningPublicKey::from_bytes(&v.array("senderPublicKey")).unwrap(),
            v,
        }
    }

    /// The officer and the sender are the two accounts of the vectors.
    fn pair(&self) -> SealingKeyPair {
        let (officer, sender) = (self.v.id("account"), self.v.id("sender"));
        let sealed = self.v.bytes("recoveryKeyGrant");
        open_recovery_key(
            &sealed,
            &self.context,
            officer,
            &self.officer,
            sender,
            &self.sender,
        )
        .unwrap()
    }

    fn statement(&self) -> RecoveryStatement {
        RecoveryStatement {
            context: self.context,
            key: SealingPublicKey::from_bytes(self.v.array("recoveryPublicKey")),
            officers: vec![self.v.id("sender"), self.v.id("account")],
        }
    }
}

#[test]
fn officers_open_the_independent_vectors() {
    let r = RecoveryVectors::load();
    let pair = r.pair();
    assert_eq!(pair.public(), r.statement().key);
    let signature = r.v.bytes("recoveryStatement");
    let organization_key = r.v.organization_key();
    assert_eq!(r.statement().verify(&signature, &organization_key), Ok(()));

    let escrow = r.v.bytes("accountKeyEscrow");
    let account = r.v.account();
    let key = open_escrow(&escrow, &r.context, &account, &pair, &r.member).unwrap();
    // It really is the account key.
    let wrapped = r.v.bytes("signingPrivateKey");
    assert!(SigningKeyPair::unwrap(&wrapped, &key, &account).is_ok());
}

#[test]
fn server_can_change_neither_officers_nor_recovery_key() {
    let r = RecoveryVectors::load();
    let signature = r.v.bytes("recoveryStatement");
    let foreign = Id([0xee; 16]);
    let mut changes = vec![r.statement(); 6];
    changes[0].context.organization = foreign;
    changes[1].context.recovery = foreign;
    changes[2].key = SealingKeyPair::generate().unwrap().public();
    changes[3].officers.push(foreign);
    changes[4].officers.pop();
    changes[5].officers[0] = foreign;
    for changed in changes {
        assert_eq!(
            changed.verify(&signature, &r.v.organization_key()),
            Err(CryptoError::InvalidSignature),
            "{changed:?}"
        );
    }
    // Nor sign with a key of its own.
    let own = SigningKeyPair::generate().unwrap();
    let signature = r.statement().sign(&own);
    let result = r.statement().verify(&signature, &r.v.organization_key());
    assert_eq!(result, Err(CryptoError::InvalidSignature));
}

#[test]
fn keys_for_recovery_are_bound_to_their_place() {
    let r = RecoveryVectors::load();
    let (pair, account) = (r.pair(), r.v.account());
    let foreign = Id([0xee; 16]);
    let contexts = [
        RecoveryContext {
            organization: foreign,
            ..r.context
        },
        RecoveryContext {
            recovery: foreign,
            ..r.context
        },
    ];
    let invalid = Some(CryptoError::InvalidSignature);

    let escrow = r.v.bytes("accountKeyEscrow");
    for context in &contexts {
        let result = open_escrow(&escrow, context, &account, &pair, &r.member);
        assert_eq!(result.err(), invalid);
    }
    for changed in [
        AccountContext {
            account: foreign,
            ..account
        },
        AccountContext {
            key_version: account.key_version + 1,
            ..account
        },
    ] {
        let result = open_escrow(&escrow, &r.context, &changed, &pair, &r.member);
        assert_eq!(result.err(), invalid);
    }
    // An account key that the server made up, although sealed correctly.
    let planted = seal_escrow(
        &AccountKey::generate().unwrap(),
        &r.context,
        &account,
        &pair.public(),
        &SigningKeyPair::generate().unwrap(),
    );
    let result = open_escrow(&planted.unwrap(), &r.context, &account, &pair, &r.member);
    assert_eq!(result.err(), invalid);

    let grant = r.v.bytes("recoveryKeyGrant");
    let (officer, sender) = (r.v.id("account"), r.v.id("sender"));
    for (context, officer, sender) in [
        (&contexts[0], officer, sender),
        (&contexts[1], officer, sender),
        (&r.context, foreign, sender),
        (&r.context, officer, foreign),
    ] {
        let result = open_recovery_key(&grant, context, officer, &r.officer, sender, &r.sender);
        assert_eq!(result.err(), invalid);
    }
    // Neither kind can stand in for the other, or for the key of a collection.
    assert!(open_escrow(&grant, &r.context, &account, &r.officer, &r.sender).is_err());
    let collection = SealedCollectionKey::from_bytes(&grant).unwrap();
    let context = management_context(r.context.organization);
    let result = collection.open(&context, officer, &r.officer, sender, &r.sender);
    assert_eq!(result.err(), invalid);
}

#[test]
fn every_changed_byte_of_an_escrow_is_noticed() {
    let r = RecoveryVectors::load();
    let (pair, account) = (r.pair(), r.v.account());
    let escrow = r.v.bytes("accountKeyEscrow");
    for index in 0..escrow.len() {
        let mut changed = escrow.clone();
        changed[index] ^= 1;
        assert!(open_escrow(&changed, &r.context, &account, &pair, &r.member).is_err());
        assert!(open_escrow(&escrow[..index], &r.context, &account, &pair, &r.member).is_err());
    }
}
