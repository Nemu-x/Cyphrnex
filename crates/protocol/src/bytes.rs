use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

/// Binary data, written as unpadded base64url in JSON.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Bytes(pub Vec<u8>);

impl From<Vec<u8>> for Bytes {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for Bytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// In parts, because the library refuses more than 8 MiB at once where addresses have 32 bits,
/// as in a browser. Parts of three bytes join without a trace.
fn encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for part in bytes.chunks(3 << 20) {
        BASE64URL_NOPAD.encode_append(part, &mut text);
    }
    text
}

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        BASE64URL_NOPAD
            .decode(text.as_bytes())
            .map(Self)
            // The message must not repeat the input.
            .map_err(|_| D::Error::custom("invalid base64url"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_join_without_a_trace() {
        for length in [0, 1, (3 << 20) - 1, 3 << 20, (3 << 20) + 1, (6 << 20) + 2] {
            let bytes: Vec<u8> = (0..length).map(|n: u32| n.to_le_bytes()[1]).collect();
            assert!(encode(&bytes) == BASE64URL_NOPAD.encode(&bytes), "{length}");
        }
    }
}
