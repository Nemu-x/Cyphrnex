//! A key sealed to someone's public key and signed by whoever sealed it.
//!
//! Sealing alone does not show who sealed: without the signature, the server could hand
//! out a key of its own. Layout:
//! `format (1) | encapsulated key (32) | ciphertext (48) | signature (64)`.

use hpke::{
    Deserializable, HpkeError, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305,
    kdf::HkdfSha256, kem::X25519HkdfSha256, single_shot_open, single_shot_seal,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    CryptoError, SealingKeyPair, SealingPublicKey, SigningKeyPair, SigningPublicKey,
    aead::{self, FORMAT_V1},
    context::{Encoder, Purpose},
    keys::KEY_LEN,
};

const ENCAPPED_LEN: usize = 32;
const SEALED_LEN: usize = 1 + ENCAPPED_LEN + KEY_LEN + 16;
const SIGNATURE_LEN: usize = 64;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Sealed {
    sealed: [u8; SEALED_LEN],
    signature: [u8; SIGNATURE_LEN],
}

/// What a sealed key is for. `encode` gives the place it belongs to, with everyone
/// involved, for either purpose.
pub(crate) struct Place<F: Fn(Purpose) -> Encoder> {
    pub(crate) seal: Purpose,
    pub(crate) sign: Purpose,
    pub(crate) encode: F,
}

impl<F: Fn(Purpose) -> Encoder> Place<F> {
    fn info(&self) -> Vec<u8> {
        (self.encode)(self.seal).finish()
    }

    fn message(&self, recipient_key: &SealingPublicKey, sealed: &[u8; SEALED_LEN]) -> Vec<u8> {
        (self.encode)(self.sign)
            .fixed(&recipient_key.to_bytes())
            .fixed(&Sha256::digest(sealed).into())
            .finish()
    }
}

impl Sealed {
    pub(crate) fn seal<F: Fn(Purpose) -> Encoder>(
        key: &[u8; KEY_LEN],
        place: &Place<F>,
        recipient_key: &SealingPublicKey,
        sender_key: &SigningKeyPair,
    ) -> Result<Self, CryptoError> {
        let (encapped, ciphertext) =
            single_shot_seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
                &OpModeS::Base,
                &recipient_key.to_hpke()?,
                &place.info(),
                key,
                &[],
            )
            .map_err(|_| CryptoError::InvalidPublicKey)?;

        let mut bytes = Vec::with_capacity(SEALED_LEN);
        bytes.push(FORMAT_V1);
        bytes.extend_from_slice(&encapped.to_bytes());
        bytes.extend_from_slice(&ciphertext);
        let sealed = bytes.try_into().map_err(|_| CryptoError::Malformed)?;
        let signature = sender_key.sign(&place.message(recipient_key, &sealed));
        Ok(Self { sealed, signature })
    }

    /// The caller must have authenticated `sender_key`.
    pub(crate) fn open<F: Fn(Purpose) -> Encoder>(
        &self,
        place: &Place<F>,
        recipient_key: &SealingKeyPair,
        sender_key: &SigningPublicKey,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
        let message = place.message(&recipient_key.public(), &self.sealed);
        sender_key.verify(&message, &self.signature)?;

        let (encapped, ciphertext) = aead::strip_format(&self.sealed)?
            .split_at_checked(ENCAPPED_LEN)
            .ok_or(CryptoError::Malformed)?;
        let opened = open_hpke(recipient_key, encapped, &place.info(), &[], ciphertext)
            .map_err(|_| CryptoError::Decryption)?;
        if opened.len() != KEY_LEN {
            return Err(CryptoError::Malformed);
        }
        let mut key = Zeroizing::new([0; KEY_LEN]);
        key.copy_from_slice(&opened);
        Ok(key)
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        [self.sealed.as_slice(), &self.signature].concat()
    }

    /// Nothing is verified until [`Self::open`].
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        aead::strip_format(bytes)?;
        let (sealed, signature) = bytes
            .split_first_chunk::<SEALED_LEN>()
            .ok_or(CryptoError::Malformed)?;
        Ok(Self {
            sealed: *sealed,
            signature: signature.try_into().map_err(|_| CryptoError::Malformed)?,
        })
    }
}

fn open_hpke(
    recipient: &SealingKeyPair,
    encapped: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, HpkeError> {
    let private = recipient
        .private()
        .map_err(|_| HpkeError::ValidationError)?;
    single_shot_open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &private,
        &Deserializable::from_bytes(encapped)?,
        info,
        ciphertext,
        aad,
    )
    .map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_encoding::HEXLOWER;

    #[test]
    fn hpke_matches_rfc_9180_a_2_1() {
        let hex = |text: &str| HEXLOWER.decode(text.as_bytes()).unwrap();
        let private = hex("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb");
        let recipient = SealingKeyPair::from_private(&private.try_into().unwrap()).unwrap();
        assert_eq!(
            HEXLOWER.encode(&recipient.public().to_bytes()),
            "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a"
        );
        let opened = open_hpke(
            &recipient,
            &hex("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a"),
            &hex("4f6465206f6e2061204772656369616e2055726e"),
            &hex("436f756e742d30"),
            &hex(
                "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db\
                 21993c62ce81883d2dd1b51a28",
            ),
        )
        .unwrap();
        assert_eq!(&*opened, b"Beauty is truth, truth beauty");
    }
}
