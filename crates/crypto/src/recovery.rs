//! The personal recovery code.

use data_encoding::BASE32_NOPAD_VISUAL;
use secrecy::{ExposeSecret, SecretBox, SecretString};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    CryptoError, Id, RecoveryKey, aead,
    context::{Encoder, Purpose},
    keys::{KEY_LEN, derive, secret_key},
};

const SECRET_LEN: usize = 20;
const CHECKSUM_LEN: usize = 5;
const TEXT_LEN: usize = 40;
const GROUP_LEN: usize = 5;

/// 160 random bits that open an account when the master password is lost.
///
/// Written as eight groups of five Base32 characters, the last eight of which are a
/// checksum. Reading ignores case, spaces and hyphens and accepts `0`, `1` and
/// `8` for the similar letters `O`, `I` and `B`.
#[derive(Debug)]
pub struct RecoveryCode(SecretBox<[u8; SECRET_LEN]>);

impl RecoveryCode {
    /// Creates a new random code.
    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self::from_secret(&Zeroizing::new(aead::random()?)))
    }

    fn from_secret(secret: &[u8; SECRET_LEN]) -> Self {
        Self(SecretBox::init_with_mut(|code: &mut [u8; SECRET_LEN]| {
            code.copy_from_slice(secret);
        }))
    }

    /// Reads a code typed by a person.
    pub fn parse(text: &str) -> Result<Self, CryptoError> {
        let mut compact = Zeroizing::new(Vec::with_capacity(TEXT_LEN));
        for character in text.chars().filter(|c| *c != '-' && !c.is_whitespace()) {
            let byte = u8::try_from(character).map_err(|_| CryptoError::InvalidRecoveryCode)?;
            if compact.len() == TEXT_LEN {
                return Err(CryptoError::InvalidRecoveryCode);
            }
            compact.push(byte.to_ascii_uppercase());
        }
        let bytes = BASE32_NOPAD_VISUAL
            .decode(&compact)
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::InvalidRecoveryCode)?;
        let (secret, check) = bytes
            .split_first_chunk::<SECRET_LEN>()
            .ok_or(CryptoError::InvalidRecoveryCode)?;
        if check != checksum(secret) {
            return Err(CryptoError::InvalidRecoveryCode);
        }
        Ok(Self::from_secret(secret))
    }

    /// Returns the code as shown to the person.
    pub fn to_text(&self) -> SecretString {
        let secret = self.0.expose_secret();
        let mut bytes = Zeroizing::new([0; SECRET_LEN + CHECKSUM_LEN]);
        bytes[..SECRET_LEN].copy_from_slice(secret);
        bytes[SECRET_LEN..].copy_from_slice(&checksum(secret));
        let compact = Zeroizing::new(BASE32_NOPAD_VISUAL.encode(&*bytes));

        let mut text = String::with_capacity(TEXT_LEN + TEXT_LEN / GROUP_LEN - 1);
        for (index, character) in compact.chars().enumerate() {
            if index > 0 && index % GROUP_LEN == 0 {
                text.push('-');
            }
            text.push(character);
        }
        text.into()
    }

    /// Derives the key that opens the account key. It never leaves the device.
    pub fn key(&self, account: Id) -> RecoveryKey {
        let secret = self.0.expose_secret();
        RecoveryKey::from_bytes(&derive(secret, Purpose::DeriveRecoveryKey, account))
    }

    /// Derives what the client shows the server to be allowed to recover.
    pub fn proof(&self, account: Id) -> RecoveryProof {
        let secret = self.0.expose_secret();
        RecoveryProof::from_bytes(&derive(secret, Purpose::DeriveRecoveryProof, account))
    }
}

fn checksum(secret: &[u8; SECRET_LEN]) -> [u8; CHECKSUM_LEN] {
    let input = Zeroizing::new(
        Encoder::new(Purpose::RecoveryCodeChecksum)
            .fixed(secret)
            .finish(),
    );
    let digest: [u8; 32] = Sha256::digest(&*input).into();
    let mut checksum = [0; CHECKSUM_LEN];
    checksum.copy_from_slice(&digest[..CHECKSUM_LEN]);
    checksum
}

secret_key! {
    /// Proves knowledge of a recovery code without revealing it or the recovery key.
    RecoveryProof
}

impl RecoveryProof {
    /// The value to send to the server when recovering.
    pub fn expose(&self) -> &[u8; KEY_LEN] {
        self.bytes()
    }

    /// The value the server stores: the SHA-256 hash of the proof.
    ///
    /// A plain hash is enough because the proof is not guessable.
    pub fn verifier(&self) -> [u8; KEY_LEN] {
        Sha256::digest(self.bytes()).into()
    }
}
