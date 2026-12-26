//! XChaCha20-Poly1305 with a random nonce: `format (1) | nonce (24) | ciphertext | tag (16)`.

use chacha20poly1305::{
    Key, XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::Zeroizing;

use crate::CryptoError;

/// Identifies the complete set of algorithms used by version 1.
pub(crate) const FORMAT_V1: u8 = 1;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
/// Bytes added to the plaintext length.
pub(crate) const OVERHEAD: usize = 1 + NONCE_LEN + TAG_LEN;

pub(crate) fn random<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| CryptoError::RandomUnavailable)?;
    Ok(bytes)
}

/// Splits off the format byte and checks it.
pub(crate) fn strip_format(data: &[u8]) -> Result<&[u8], CryptoError> {
    match data.split_first() {
        Some((&FORMAT_V1, rest)) => Ok(rest),
        Some(_) => Err(CryptoError::UnsupportedFormat),
        None => Err(CryptoError::Malformed),
    }
}

pub(crate) fn encrypt(
    key: &[u8; 32],
    context: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let nonce: [u8; NONCE_LEN] = random()?;
    let payload = Payload {
        msg: plaintext,
        aad: context,
    };
    let ciphertext = XChaCha20Poly1305::new(<&Key>::from(key))
        .encrypt(<&XNonce>::from(&nonce), payload)
        .map_err(|_| CryptoError::TooLarge)?;
    let mut sealed = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
    sealed.push(FORMAT_V1);
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

pub(crate) fn decrypt(
    key: &[u8; 32],
    context: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let (nonce, ciphertext) = strip_format(sealed)?
        .split_first_chunk::<NONCE_LEN>()
        .ok_or(CryptoError::Malformed)?;
    if ciphertext.len() < TAG_LEN {
        return Err(CryptoError::Malformed);
    }
    let payload = Payload {
        msg: ciphertext,
        aad: context,
    };
    XChaCha20Poly1305::new(<&Key>::from(key))
        .decrypt(<&XNonce>::from(nonce), payload)
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Decryption)
}

#[cfg(test)]
mod tests {
    use super::*;
    use data_encoding::HEXLOWER;

    #[test]
    fn matches_the_xchacha_draft_vector_a_3_1() {
        let key: Vec<u8> = (0x80..=0x9f).collect();
        let mut sealed = vec![FORMAT_V1];
        sealed.extend(0x40..=0x57);
        sealed.extend(
            HEXLOWER
                .decode(
                    b"bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
                      731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
                      2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
                      21f9664c97637da9768812f615c68b13b52e\
                      c0875924c1c7987947deafd8780acf49",
                )
                .unwrap(),
        );
        let aad = HEXLOWER.decode(b"50515253c0c1c2c3c4c5c6c7").unwrap();
        let opened = decrypt(&key.try_into().unwrap(), &aad, &sealed).unwrap();
        assert_eq!(
            &*opened,
            b"Ladies and Gentlemen of the class of '99: If I could offer you \
              only one tip for the future, sunscreen would be it."
        );
    }

    #[test]
    fn nonces_differ() {
        let first = encrypt(&[1; 32], b"", b"same").unwrap();
        let second = encrypt(&[1; 32], b"", b"same").unwrap();
        assert_ne!(first[1..25], second[1..25]);
    }
}
