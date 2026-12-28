//! Opens independently generated vectors and checks that everything else fails.
//!
//! `vectors/v1.json` comes from `vectors/generate.mjs`, a second implementation.

#![allow(clippy::unwrap_used)]

use cyphrnex_crypto::*;
use data_encoding::HEXLOWER;
use proptest::prelude::*;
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

    fn number(&self, name: &str) -> u32 {
        self.0[name].as_u64().unwrap().try_into().unwrap()
    }

    fn account(&self) -> AccountContext {
        AccountContext {
            account: self.id("account"),
            key_version: self.number("accountVersion"),
        }
    }

    fn collection(&self) -> CollectionContext {
        CollectionContext {
            scope: Scope::Organization(self.id("organization")),
            collection: self.id("collection"),
            key_version: self.number("collectionVersion"),
        }
    }

    fn personal(&self) -> CollectionContext {
        CollectionContext {
            scope: Scope::Personal(self.id("account")),
            collection: self.id("personalCollection"),
            key_version: self.number("personalVersion"),
        }
    }

    fn record(&self) -> RecordContext {
        RecordContext {
            collection: self.collection(),
            record: self.id("record"),
            revision: self.number("revision").into(),
        }
    }

    fn unlock_key(&self) -> UnlockKey {
        UnlockKey::from_opaque_export_key(&self.array("exportKey"), self.id("account"))
    }

    fn account_key(&self) -> AccountKey {
        let wrapped = self.bytes("accountKeyForUnlock");
        unwrap_account_key(&wrapped, &self.unlock_key(), &self.account()).unwrap()
    }

    fn sealing_pair(&self) -> SealingKeyPair {
        let wrapped = self.bytes("sealingPrivateKey");
        SealingKeyPair::unwrap(&wrapped, &self.account_key(), &self.account()).unwrap()
    }

    fn signing_pair(&self) -> SigningKeyPair {
        let wrapped = self.bytes("signingPrivateKey");
        SigningKeyPair::unwrap(&wrapped, &self.account_key(), &self.account()).unwrap()
    }

    fn sender_key(&self) -> SigningPublicKey {
        SigningPublicKey::from_bytes(&self.array("senderPublicKey")).unwrap()
    }

    fn grant(&self) -> SealedCollectionKey {
        SealedCollectionKey::from_bytes(&self.bytes("collectionGrant")).unwrap()
    }

    fn collection_key(&self) -> CollectionKey {
        self.grant()
            .open(
                &self.collection(),
                self.id("account"),
                &self.sealing_pair(),
                self.id("sender"),
                &self.sender_key(),
            )
            .unwrap()
    }
}

fn collection_changes(context: CollectionContext) -> Vec<CollectionContext> {
    let (Scope::Organization(owner) | Scope::Personal(owner)) = context.scope;
    let mut changes = vec![context; 4];
    changes[0].scope = Scope::Organization(Id([0xee; 16]));
    // Same identifier, but another kind of owner.
    changes[1].scope = match context.scope {
        Scope::Organization(_) => Scope::Personal(owner),
        Scope::Personal(_) => Scope::Organization(owner),
    };
    changes[2].collection = Id([0xee; 16]);
    changes[3].key_version += 1;
    changes
}

fn account_changes(context: AccountContext) -> [AccountContext; 2] {
    [
        AccountContext {
            account: Id([0xee; 16]),
            ..context
        },
        AccountContext {
            key_version: context.key_version + 1,
            ..context
        },
    ]
}

#[test]
fn opens_every_independent_vector() {
    let v = Vectors::load();
    assert_eq!(
        v.sealing_pair().public().to_bytes(),
        v.array("sealingPublicKey")
    );
    assert_eq!(
        v.signing_pair().public().to_bytes(),
        v.array("signingPublicKey")
    );

    let personal = unwrap_personal_key(
        &v.bytes("personalKey"),
        &v.personal(),
        &v.account_key(),
        &v.account(),
    )
    .unwrap();
    let name = decrypt_collection_name(
        &v.bytes("personalName"),
        &personal,
        &v.personal(),
        v.number("revision").into(),
    )
    .unwrap();
    assert_eq!(name.expose_secret(), v.text("name").as_bytes());

    let content = EncryptedRecord::from_bytes(&v.bytes("encryptedRecord"))
        .unwrap()
        .open(
            &v.record(),
            &v.collection_key(),
            v.id("account"),
            &v.signing_pair().public(),
        )
        .unwrap();
    assert_eq!(content.expose_secret(), v.text("content").as_bytes());
}

#[test]
fn recovery_code_opens_the_same_account() {
    let v = Vectors::load();
    let code = RecoveryCode::parse(v.text("recoveryCode")).unwrap();
    assert_eq!(code.to_text().expose_secret(), v.text("recoveryCode"));
    let proof = code.proof(v.id("account"));
    assert_eq!(proof.expose(), &v.array("recoveryProof"));
    assert_eq!(proof.verifier(), v.array("recoveryVerifier"));

    let recovered = unwrap_account_key_with_recovery(
        &v.bytes("accountKeyForRecovery"),
        &code.key(v.id("account")),
        &v.account(),
    )
    .unwrap();
    SigningKeyPair::unwrap(&v.bytes("signingPrivateKey"), &recovered, &v.account()).unwrap();
}

#[test]
fn passkey_opens_the_same_account_and_nothing_else() {
    let v = Vectors::load();
    let wrapped = v.bytes("accountKeyForPasskey");
    let key = PasskeyKey::from_prf_output(&v.array("passkeyOutput"), v.id("account"));
    let opened = unwrap_account_key_with_passkey(&wrapped, &key, &v.account()).unwrap();
    SigningKeyPair::unwrap(&v.bytes("signingPrivateKey"), &opened, &v.account()).unwrap();

    for context in account_changes(v.account()) {
        let opened = unwrap_account_key_with_passkey(&wrapped, &key, &context);
        assert_eq!(opened.err(), Some(CryptoError::Decryption));
    }
    // Neither another passkey, nor the same one for another account.
    for other in [
        PasskeyKey::from_prf_output(&[0x30; 32], v.id("account")),
        PasskeyKey::from_prf_output(&v.array("passkeyOutput"), v.id("sender")),
    ] {
        let opened = unwrap_account_key_with_passkey(&wrapped, &other, &v.account());
        assert_eq!(opened.err(), Some(CryptoError::Decryption));
    }

    let again = wrap_account_key_for_passkey(&opened, &key, &v.account()).unwrap();
    assert_ne!(again, wrapped);
    unwrap_account_key_with_passkey(&again, &key, &v.account()).unwrap();
}

#[test]
fn recovery_code_tolerates_typing_but_not_mistakes() {
    let v = Vectors::load();
    let text = v.text("recoveryCode");
    let sloppy = format!("  {} ", text.to_lowercase().replace('-', " "));
    assert_eq!(
        RecoveryCode::parse(&sloppy)
            .unwrap()
            .to_text()
            .expose_secret(),
        text
    );

    let mut wrong = vec![
        String::new(),
        text[1..].to_owned(),
        format!("{text}A"),
        text.replacen(|c: char| c != '-', "é", 1),
        text.replacen(|c: char| c != '-', "9", 1),
    ];
    for (index, original) in text.char_indices().filter(|(_, c)| *c != '-') {
        let other = if original == 'A' { "C" } else { "A" };
        let mut changed = text.to_owned();
        changed.replace_range(index..=index, other);
        wrong.push(changed);
    }
    for code in wrong {
        assert_eq!(
            RecoveryCode::parse(&code).unwrap_err(),
            CryptoError::InvalidRecoveryCode,
            "{code}"
        );
    }
}

#[test]
fn account_data_is_bound_to_account_version_and_purpose() {
    let v = Vectors::load();
    let account_key = v.account_key();
    let code = RecoveryCode::parse(v.text("recoveryCode")).unwrap();
    let recovery = code.key(v.id("account"));
    for context in account_changes(v.account()) {
        let failures = [
            unwrap_account_key(&v.bytes("accountKeyForUnlock"), &v.unlock_key(), &context).err(),
            unwrap_account_key_with_recovery(
                &v.bytes("accountKeyForRecovery"),
                &recovery,
                &context,
            )
            .err(),
            SealingKeyPair::unwrap(&v.bytes("sealingPrivateKey"), &account_key, &context).err(),
            SigningKeyPair::unwrap(&v.bytes("signingPrivateKey"), &account_key, &context).err(),
            unwrap_personal_key(
                &v.bytes("personalKey"),
                &v.personal(),
                &account_key,
                &context,
            )
            .err(),
        ];
        assert_eq!(failures, [Some(CryptoError::Decryption); 5]);
    }

    // Swapping two values encrypted with the same key must not work either.
    assert_eq!(
        SigningKeyPair::unwrap(&v.bytes("sealingPrivateKey"), &account_key, &v.account()).err(),
        Some(CryptoError::Decryption)
    );
    // Neither does a key derived for another account from the same secret.
    let other = UnlockKey::from_opaque_export_key(&v.array("exportKey"), v.id("sender"));
    assert_eq!(
        unwrap_account_key(&v.bytes("accountKeyForUnlock"), &other, &v.account()).err(),
        Some(CryptoError::Decryption)
    );
}

#[test]
fn personal_key_and_name_are_bound_to_the_collection() {
    let v = Vectors::load();
    let account_key = v.account_key();
    let (wrapped, name) = (v.bytes("personalKey"), v.bytes("personalName"));
    let revision = v.number("revision").into();
    let key = unwrap_personal_key(&wrapped, &v.personal(), &account_key, &v.account()).unwrap();
    for context in collection_changes(v.personal()) {
        assert_eq!(
            unwrap_personal_key(&wrapped, &context, &account_key, &v.account()).err(),
            Some(CryptoError::Decryption)
        );
        assert_eq!(
            decrypt_collection_name(&name, &key, &context, revision).err(),
            Some(CryptoError::Decryption)
        );
    }
    assert_eq!(
        decrypt_collection_name(&name, &key, &v.personal(), revision + 1).err(),
        Some(CryptoError::Decryption)
    );
}

#[test]
fn record_is_bound_to_context_and_author() {
    let v = Vectors::load();
    let record = EncryptedRecord::from_bytes(&v.bytes("encryptedRecord")).unwrap();
    let key = v.collection_key();
    let author_key = v.signing_pair().public();
    let open = |context: &RecordContext, author, author_key: &SigningPublicKey| {
        record.open(context, &key, author, author_key).err()
    };

    let mut changes: Vec<_> = collection_changes(v.collection())
        .into_iter()
        .map(|collection| RecordContext {
            collection,
            ..v.record()
        })
        .collect();
    changes.push(RecordContext {
        record: Id([0xee; 16]),
        ..v.record()
    });
    changes.push(RecordContext {
        revision: v.record().revision + 1,
        ..v.record()
    });
    for context in changes {
        assert_eq!(
            open(&context, v.id("account"), &author_key),
            Some(CryptoError::InvalidSignature),
            "{context:?}"
        );
    }
    assert_eq!(
        open(&v.record(), v.id("sender"), &author_key),
        Some(CryptoError::InvalidSignature)
    );
    assert_eq!(
        open(&v.record(), v.id("account"), &v.sender_key()),
        Some(CryptoError::InvalidSignature)
    );
}

#[test]
fn shared_key_is_bound_to_collection_and_people() {
    let v = Vectors::load();
    let grant = v.grant();
    let pair = v.sealing_pair();
    let (recipient, sender) = (v.id("account"), v.id("sender"));
    for context in collection_changes(v.collection()) {
        assert_eq!(
            grant
                .open(&context, recipient, &pair, sender, &v.sender_key())
                .err(),
            Some(CryptoError::InvalidSignature)
        );
    }
    for (to, from) in [(sender, sender), (recipient, recipient)] {
        assert_eq!(
            grant
                .open(&v.collection(), to, &pair, from, &v.sender_key())
                .err(),
            Some(CryptoError::InvalidSignature)
        );
    }
    let stranger = SealingKeyPair::generate().unwrap();
    assert_eq!(
        grant
            .open(
                &v.collection(),
                recipient,
                &stranger,
                sender,
                &v.sender_key()
            )
            .err(),
        Some(CryptoError::InvalidSignature)
    );
}

#[test]
fn server_cannot_plant_its_own_collection_key() {
    let v = Vectors::load();
    let (recipient, sender) = (v.id("account"), v.id("sender"));
    // The server knows every public key, but not the sender's private key.
    let forged = SealedCollectionKey::seal(
        &CollectionKey::generate().unwrap(),
        &v.collection(),
        recipient,
        &v.sealing_pair().public(),
        sender,
        &SigningKeyPair::generate().unwrap(),
    )
    .unwrap();
    assert_eq!(
        forged
            .open(
                &v.collection(),
                recipient,
                &v.sealing_pair(),
                sender,
                &v.sender_key()
            )
            .err(),
        Some(CryptoError::InvalidSignature)
    );
}

#[test]
fn removed_member_cannot_open_the_next_key_version() {
    let v = Vectors::load();
    let old_key = v.collection_key();
    let author = v.signing_pair();
    let mut context = v.record();
    context.collection.key_version += 1;
    context.revision += 1;
    let record = EncryptedRecord::seal(
        b"changed",
        &context,
        &CollectionKey::generate().unwrap(),
        v.id("account"),
        &author,
    )
    .unwrap();
    assert_eq!(
        record
            .open(&context, &old_key, v.id("account"), &author.public())
            .err(),
        Some(CryptoError::Decryption)
    );
}

#[test]
fn unusable_recipient_keys_are_rejected() {
    let v = Vectors::load();
    let result = SealedCollectionKey::seal(
        &v.collection_key(),
        &v.collection(),
        v.id("account"),
        &SealingPublicKey::from_bytes([0; 32]),
        v.id("sender"),
        &SigningKeyPair::generate().unwrap(),
    );
    assert_eq!(result, Err(CryptoError::InvalidPublicKey));
}

#[test]
fn unknown_formats_are_reported() {
    let v = Vectors::load();
    let changed = |name| {
        let mut bytes = v.bytes(name);
        bytes[0] = 2;
        bytes
    };
    let unsupported = Some(CryptoError::UnsupportedFormat);
    assert_eq!(
        EncryptedRecord::from_bytes(&changed("encryptedRecord")).err(),
        unsupported
    );
    assert_eq!(
        SealedCollectionKey::from_bytes(&changed("collectionGrant")).err(),
        unsupported
    );
    assert_eq!(
        unwrap_account_key(
            &changed("accountKeyForUnlock"),
            &v.unlock_key(),
            &v.account()
        )
        .err(),
        unsupported
    );
}

#[test]
fn every_modified_or_missing_byte_is_detected() {
    let v = Vectors::load();
    let (unlock, collection_key, sealing) = (v.unlock_key(), v.collection_key(), v.sealing_pair());
    let author_key = v.signing_pair().public();
    let opens_account = |bytes: &[u8]| unwrap_account_key(bytes, &unlock, &v.account()).is_ok();
    let opens_grant = |bytes: &[u8]| {
        SealedCollectionKey::from_bytes(bytes)
            .and_then(|grant| {
                grant.open(
                    &v.collection(),
                    v.id("account"),
                    &sealing,
                    v.id("sender"),
                    &v.sender_key(),
                )
            })
            .is_ok()
    };
    let opens_record = |bytes: &[u8]| {
        EncryptedRecord::from_bytes(bytes)
            .and_then(|record| {
                record.open(&v.record(), &collection_key, v.id("account"), &author_key)
            })
            .is_ok()
    };
    type Opens<'a> = &'a dyn Fn(&[u8]) -> bool;
    let cases: [(&str, Opens); 3] = [
        ("accountKeyForUnlock", &opens_account),
        ("collectionGrant", &opens_grant),
        ("encryptedRecord", &opens_record),
    ];
    for (name, opens) in cases {
        let valid = v.bytes(name);
        assert!(opens(&valid), "{name}");
        for index in 0..valid.len() {
            let mut changed = valid.clone();
            changed[index] ^= 1;
            assert!(!opens(&changed), "{name}: byte {index}");
            assert!(!opens(&valid[..index]), "{name}: length {index}");
        }
        assert!(!opens(&[valid.as_slice(), &[0]].concat()), "{name}: longer");
    }
}

#[test]
fn content_size_is_limited_and_hidden() {
    let v = Vectors::load();
    let (key, author) = (v.collection_key(), v.signing_pair());
    let seal = |len| {
        EncryptedRecord::seal(&vec![7; len], &v.record(), &key, v.id("account"), &author)
            .map(|record| record.to_bytes())
    };
    assert_eq!(seal(0).unwrap().len(), seal(255).unwrap().len());
    assert_eq!(seal(MAX_RECORD_LEN + 1).unwrap_err(), CryptoError::TooLarge);
    let largest = seal(MAX_RECORD_LEN).unwrap();
    assert!(EncryptedRecord::from_bytes(&largest).is_ok());
    assert_eq!(
        EncryptedRecord::from_bytes(&[largest, vec![0; 256]].concat()),
        Err(CryptoError::TooLarge)
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn records_round_trip(content in proptest::collection::vec(any::<u8>(), 0..2000)) {
        let v = Vectors::load();
        let (key, author) = (v.collection_key(), v.signing_pair());
        let sealed =
            EncryptedRecord::seal(&content, &v.record(), &key, v.id("account"), &author).unwrap();
        let read = EncryptedRecord::from_bytes(&sealed.to_bytes()).unwrap();
        let opened = read
            .open(&v.record(), &key, v.id("account"), &author.public())
            .unwrap();
        prop_assert_eq!(opened.expose_secret(), content.as_slice());
    }

    #[test]
    fn new_accounts_round_trip(export_key in any::<[u8; 32]>(), account in any::<[u8; 16]>()) {
        let context = AccountContext { account: Id(account), key_version: 1 };
        let unlock =
            UnlockKey::from_opaque_export_key(&[export_key; 2].concat().try_into().unwrap(), Id(account));
        let key = AccountKey::generate().unwrap();
        let sealing = SealingKeyPair::generate().unwrap();
        let wrapped_pair = sealing.wrap(&key, &context).unwrap();

        let code = RecoveryCode::parse(RecoveryCode::generate().unwrap().to_text().expose_secret()).unwrap();
        let by_password = wrap_account_key(&key, &unlock, &context).unwrap();
        let by_code = wrap_account_key_for_recovery(&key, &code.key(Id(account)), &context).unwrap();
        for key in [
            unwrap_account_key(&by_password, &unlock, &context).unwrap(),
            unwrap_account_key_with_recovery(&by_code, &code.key(Id(account)), &context).unwrap(),
        ] {
            let pair = SealingKeyPair::unwrap(&wrapped_pair, &key, &context).unwrap();
            prop_assert_eq!(pair.public(), sealing.public());
        }
    }

    #[test]
    fn decoders_never_panic(mut bytes in proptest::collection::vec(any::<u8>(), 0..700), text in ".*") {
        let v = Vectors::load();
        if let Some(first) = bytes.first_mut() {
            *first = 1;
        }
        let _ = EncryptedRecord::from_bytes(&bytes);
        let _ = SealedCollectionKey::from_bytes(&bytes);
        prop_assert!(unwrap_account_key(&bytes, &v.unlock_key(), &v.account()).is_err());
        let _ = RecoveryCode::parse(&text);
    }
}
