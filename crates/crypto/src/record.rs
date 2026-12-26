//! Encrypted and signed record revisions.

use secrecy::{SecretBox, SecretSlice};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    CollectionKey, CryptoError, Id, RecordContext, SigningKeyPair, SigningPublicKey, aead,
    context::{Encoder, Purpose},
    keys::{self, RecordKey, WRAPPED_LEN},
};

/// Largest record content in bytes, before padding.
pub const MAX_RECORD_LEN: usize = 256 * 1024;
const PADDING_BLOCK: usize = 256;
const SIGNATURE_LEN: usize = 64;
const MAX_CONTENT_LEN: usize = MAX_RECORD_LEN + PADDING_BLOCK + aead::OVERHEAD;

/// One revision of a record.
///
/// Every revision gets its own key, so that someone who knows an older key
/// cannot read later changes. Layout:
/// `wrapped key (73) | signature (64) | encrypted content`, where the wrapped key
/// and the content each start with their format.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptedRecord {
    wrapped_key: [u8; WRAPPED_LEN],
    signature: [u8; SIGNATURE_LEN],
    content: Vec<u8>,
}

impl EncryptedRecord {
    /// Encrypts `content` and signs the result as `author`.
    pub fn seal(
        content: &[u8],
        context: &RecordContext,
        collection_key: &CollectionKey,
        author: Id,
        author_key: &SigningKeyPair,
    ) -> Result<Self, CryptoError> {
        let padded = pad(content)?;
        let record_key = RecordKey::generate()?;
        let wrapped_key = keys::wrap(
            collection_key.bytes(),
            &encode(Purpose::RecordKey, context),
            record_key.bytes(),
        )?
        .try_into()
        .map_err(|_| CryptoError::Malformed)?;
        let content = aead::encrypt(
            record_key.bytes(),
            &encode(Purpose::RecordContent, context),
            &padded,
        )?;
        let signature = author_key.sign(&message(context, author, &wrapped_key, &content));
        Ok(Self {
            wrapped_key,
            signature,
            content,
        })
    }

    /// Verifies that `author` wrote this revision, then decrypts it.
    ///
    /// The caller must have authenticated `author_key`. Whether the author was
    /// allowed to change the record is not known here.
    pub fn open(
        &self,
        context: &RecordContext,
        collection_key: &CollectionKey,
        author: Id,
        author_key: &SigningPublicKey,
    ) -> Result<SecretSlice<u8>, CryptoError> {
        author_key.verify(
            &message(context, author, &self.wrapped_key, &self.content),
            &self.signature,
        )?;
        let record_key = RecordKey::from_bytes(&*keys::unwrap(
            collection_key.bytes(),
            &encode(Purpose::RecordKey, context),
            &self.wrapped_key,
        )?);
        unpad(&aead::decrypt(
            record_key.bytes(),
            &encode(Purpose::RecordContent, context),
            &self.content,
        )?)
    }

    /// Returns the binary encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        [
            self.wrapped_key.as_slice(),
            &self.signature,
            self.content.as_slice(),
        ]
        .concat()
    }

    /// Reads the binary encoding. Nothing is verified until [`Self::open`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        aead::strip_format(bytes)?;
        let (wrapped_key, rest) = bytes
            .split_first_chunk::<WRAPPED_LEN>()
            .ok_or(CryptoError::Malformed)?;
        let (signature, content) = rest
            .split_first_chunk::<SIGNATURE_LEN>()
            .ok_or(CryptoError::Malformed)?;
        aead::strip_format(content)?;
        if content.len() < aead::OVERHEAD + PADDING_BLOCK {
            return Err(CryptoError::Malformed);
        }
        if content.len() > MAX_CONTENT_LEN {
            return Err(CryptoError::TooLarge);
        }
        Ok(Self {
            wrapped_key: *wrapped_key,
            signature: *signature,
            content: content.to_vec(),
        })
    }
}

fn encode(purpose: Purpose, context: &RecordContext) -> Vec<u8> {
    Encoder::new(purpose).record(context).finish()
}

fn message(
    context: &RecordContext,
    author: Id,
    wrapped_key: &[u8; WRAPPED_LEN],
    content: &[u8],
) -> Vec<u8> {
    Encoder::new(Purpose::RecordSignature)
        .record(context)
        .id(author)
        .fixed(&Sha256::digest(wrapped_key).into())
        .fixed(&Sha256::digest(content).into())
        .finish()
}

/// Appends `0x80` and zeros up to a multiple of 256 bytes, to hide the exact length.
pub(crate) fn pad(content: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if content.len() > MAX_RECORD_LEN {
        return Err(CryptoError::TooLarge);
    }
    let len = (content.len() + 1).next_multiple_of(PADDING_BLOCK);
    // Allocated once: growing would leave unerased copies in memory.
    let mut padded = Zeroizing::new(Vec::with_capacity(len));
    padded.extend_from_slice(content);
    padded.push(0x80);
    padded.resize(len, 0);
    Ok(padded)
}

/// Reverses [`pad`] and accepts only what it produces.
pub(crate) fn unpad(padded: &[u8]) -> Result<SecretSlice<u8>, CryptoError> {
    let end = padded
        .iter()
        .rposition(|&byte| byte != 0)
        .ok_or(CryptoError::Malformed)?;
    if padded[end] != 0x80 || padded.len() != (end + 1).next_multiple_of(PADDING_BLOCK) {
        return Err(CryptoError::Malformed);
    }
    Ok(SecretBox::new(Box::from(&padded[..end])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn padding_hides_length_and_round_trips() {
        for (len, padded_len) in [(0, 256), (1, 256), (255, 256), (256, 512), (511, 512)] {
            // Trailing marker bytes in the content must survive.
            let content = vec![0x80; len];
            let padded = pad(&content).unwrap();
            assert_eq!(padded.len(), padded_len);
            assert_eq!(unpad(&padded).unwrap().expose_secret(), content);
        }
    }

    #[test]
    fn invalid_padding_is_rejected() {
        let mut two_blocks = vec![0; 512];
        two_blocks[0] = 0x80;
        for bytes in [vec![], vec![0; 256], vec![1; 256], vec![0x80], two_blocks] {
            assert!(matches!(unpad(&bytes), Err(CryptoError::Malformed)));
        }
    }

    #[test]
    fn oversized_content_is_rejected() {
        assert!(pad(&vec![0; MAX_RECORD_LEN]).is_ok());
        assert_eq!(
            pad(&vec![0; MAX_RECORD_LEN + 1]).unwrap_err(),
            CryptoError::TooLarge
        );
    }
}
