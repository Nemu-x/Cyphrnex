//! The JSON document that is encrypted as the content of a record.

use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{Field, FieldKind, Item, ItemKind, OtpError, TotpConfig};

const VERSION: u32 = 1;

/// Why a decrypted record could not be read. Never contains its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DocumentError {
    /// Written by a newer version.
    #[error("the record was written by a newer version")]
    UnsupportedVersion,
    /// Not a valid record.
    #[error("the record is malformed")]
    Malformed,
}

type Secret = Zeroizing<String>;

#[derive(Serialize, Deserialize)]
struct Document {
    version: u32,
    kind: ItemKind,
    title: Secret,
    urls: Vec<Secret>,
    fields: Vec<DocumentField>,
    /// `otpauth://` URIs.
    otps: Vec<Secret>,
    tags: Vec<Secret>,
    favorite: bool,
    notes: Option<Secret>,
}

#[derive(Serialize, Deserialize)]
struct DocumentField {
    name: Secret,
    value: Secret,
    concealed: bool,
}

#[derive(Deserialize)]
struct VersionOnly {
    version: u32,
}

fn secret(text: &str) -> Secret {
    Zeroizing::new(text.to_owned())
}

fn secrets(texts: &[String]) -> Vec<Secret> {
    texts.iter().map(|text| secret(text)).collect()
}

fn plain(mut text: Secret) -> String {
    std::mem::take(&mut *text)
}

fn plains(texts: Vec<Secret>) -> Vec<String> {
    texts.into_iter().map(plain).collect()
}

impl Item {
    /// Encodes the record for encryption.
    pub fn to_document(&self) -> Result<Zeroizing<Vec<u8>>, DocumentError> {
        let document = Document {
            version: VERSION,
            kind: self.kind,
            title: secret(&self.title),
            urls: secrets(&self.urls),
            fields: self
                .fields
                .iter()
                .map(|field| DocumentField {
                    name: secret(&field.name),
                    value: secret(field.value.expose_secret()),
                    concealed: field.kind == FieldKind::Concealed,
                })
                .collect(),
            otps: self
                .otps
                .iter()
                .map(|otp| secret(otp.to_uri().expose_secret()))
                .collect(),
            tags: secrets(&self.tags),
            favorite: self.favorite,
            notes: self
                .notes
                .as_ref()
                .map(|notes| secret(notes.expose_secret())),
        };
        serde_json::to_vec(&document)
            .map(Zeroizing::new)
            .map_err(|_| DocumentError::Malformed)
    }

    /// Reverses [`Self::to_document`].
    pub fn from_document(bytes: &[u8]) -> Result<Self, DocumentError> {
        let malformed = |_| DocumentError::Malformed;
        // The version comes first: newer documents may look different.
        let VersionOnly { version } = serde_json::from_slice(bytes).map_err(malformed)?;
        if version != VERSION {
            return Err(DocumentError::UnsupportedVersion);
        }
        let document: Document = serde_json::from_slice(bytes).map_err(malformed)?;
        let otps: Result<Vec<_>, OtpError> = document
            .otps
            .iter()
            .map(|uri| TotpConfig::from_uri(uri))
            .collect();
        Ok(Self {
            kind: document.kind,
            title: plain(document.title),
            urls: plains(document.urls),
            fields: document
                .fields
                .into_iter()
                .map(|field| Field {
                    name: plain(field.name),
                    value: plain(field.value).into(),
                    kind: if field.concealed {
                        FieldKind::Concealed
                    } else {
                        FieldKind::Text
                    },
                })
                .collect(),
            otps: otps.map_err(|_| DocumentError::Malformed)?,
            tags: plains(document.tags),
            favorite: document.favorite,
            notes: document.notes.map(|notes| plain(notes).into()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_everything() {
        let item = Item {
            kind: ItemKind::WebsiteLogin,
            title: "Пример \"quoted\"".into(),
            urls: vec!["https://example.com/a?b=c".into()],
            fields: vec![
                Field {
                    name: "username".into(),
                    value: "alice".to_owned().into(),
                    kind: FieldKind::Text,
                },
                Field {
                    name: "password".into(),
                    value: "p\\\n\u{1f511}".to_owned().into(),
                    kind: FieldKind::Concealed,
                },
            ],
            otps: vec![
                TotpConfig::from_uri(
                    "otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQ&algorithm=SHA256&digits=8&period=60",
                )
                .unwrap(),
            ],
            tags: vec!["work".into()],
            favorite: true,
            notes: Some("line 1\nline 2".to_owned().into()),
        };
        let bytes = item.to_document().unwrap();
        let read = Item::from_document(&bytes).unwrap();
        assert_eq!(*read.to_document().unwrap(), *bytes);
        assert_eq!(read.title, item.title);
        assert_eq!(read.fields[1].kind, FieldKind::Concealed);
        assert_eq!(read.fields[1].value.expose_secret(), "p\\\n\u{1f511}");
        assert!(read.otps[0].is_same_enrolment(&item.otps[0]));
    }

    #[test]
    fn reports_newer_and_malformed_documents() {
        for (bytes, error) in [
            (
                r#"{"version":2,"other":[]}"#,
                DocumentError::UnsupportedVersion,
            ),
            (r#"{"version":1}"#, DocumentError::Malformed),
            ("not json", DocumentError::Malformed),
        ] {
            assert_eq!(Item::from_document(bytes.as_bytes()).unwrap_err(), error);
        }
    }
}
