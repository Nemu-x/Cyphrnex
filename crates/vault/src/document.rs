//! The JSON document that is encrypted as the content of a record.

use data_encoding::HEXLOWER;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{Attachment, Field, FieldKind, Item, ItemKind, OtpError, SecretVersions, TotpConfig};

const VERSION: u32 = 1;
/// Only for records with attachments: older clients would lose them when they save.
const VERSION_WITH_ATTACHMENTS: u32 = 2;
/// Only for records whose secrets are older than their last change: older clients would forget
/// that somebody knows them.
const VERSION_WITH_SECRET_VERSIONS: u32 = 3;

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
#[serde(rename_all = "camelCase")]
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    attachments: Vec<DocumentAttachment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secret_versions: Option<DocumentSecretVersions>,
}

impl Document {
    /// Exactly one for each content, so that nothing can hide in an earlier one.
    fn expected_version(&self) -> u32 {
        if self.secret_versions.is_some() {
            VERSION_WITH_SECRET_VERSIONS
        } else if self.attachments.is_empty() {
            VERSION
        } else {
            VERSION_WITH_ATTACHMENTS
        }
    }
}

#[derive(Serialize, Deserialize)]
struct DocumentSecretVersions {
    fields: Vec<u32>,
    otps: Vec<u32>,
    attachments: Vec<u32>,
    notes: u32,
    concealed: Vec<bool>,
    notes_secret: bool,
}

#[derive(Serialize, Deserialize)]
struct DocumentAttachment {
    id: Uuid,
    name: Secret,
    size: u64,
    sha256: String,
    key: Secret,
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
        let mut document = Document {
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
            attachments: self
                .attachments
                .iter()
                .map(|file| DocumentAttachment {
                    id: file.id,
                    name: secret(&file.name),
                    size: file.size,
                    sha256: HEXLOWER.encode(&file.hash),
                    key: secret(file.key.expose_secret()),
                })
                .collect(),
            secret_versions: (self.secret_versions.clone()).map(|versions| {
                DocumentSecretVersions {
                    fields: versions.fields,
                    otps: versions.otps,
                    attachments: versions.attachments,
                    notes: versions.notes,
                    concealed: versions.concealed,
                    notes_secret: versions.notes_secret,
                }
            }),
        };
        document.version = document.expected_version();
        serde_json::to_vec(&document)
            .map(Zeroizing::new)
            .map_err(|_| DocumentError::Malformed)
    }

    /// Reverses [`Self::to_document`].
    pub fn from_document(bytes: &[u8]) -> Result<Self, DocumentError> {
        let malformed = |_| DocumentError::Malformed;
        // The version comes first: newer documents may look different.
        let VersionOnly { version } = serde_json::from_slice(bytes).map_err(malformed)?;
        if !(VERSION..=VERSION_WITH_SECRET_VERSIONS).contains(&version) {
            return Err(DocumentError::UnsupportedVersion);
        }
        let document: Document = serde_json::from_slice(bytes).map_err(malformed)?;
        if version != document.expected_version() {
            return Err(DocumentError::Malformed);
        }
        let attachments: Option<Vec<_>> = document
            .attachments
            .into_iter()
            .map(|file| {
                let hash = HEXLOWER.decode(file.sha256.as_bytes()).ok()?;
                Some(Attachment {
                    id: file.id,
                    name: plain(file.name),
                    size: file.size,
                    hash: hash.try_into().ok()?,
                    key: plain(file.key).into(),
                })
            })
            .collect();
        let otps: Result<Vec<_>, OtpError> = document
            .otps
            .iter()
            .map(|uri| TotpConfig::from_uri(uri))
            .collect();
        let item = Self {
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
            attachments: attachments.ok_or(DocumentError::Malformed)?,
            secret_versions: document.secret_versions.map(|versions| SecretVersions {
                fields: versions.fields,
                otps: versions.otps,
                attachments: versions.attachments,
                notes: versions.notes,
                concealed: versions.concealed,
                notes_secret: versions.notes_secret,
            }),
        };
        let versions = item.secret_versions.as_ref();
        if versions.is_some_and(|versions| !versions.fits(&item)) {
            return Err(DocumentError::Malformed);
        }
        Ok(item)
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
            attachments: Vec::new(),
            secret_versions: None,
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
    fn attachments_change_the_version() {
        let mut item = Item::from_document(
            br#"{"version":1,"kind":"secureNote","title":"a","urls":[],"fields":[],"otps":[],"tags":[],"favorite":false,"notes":null}"#,
        )
        .unwrap();
        let text = |item: &Item| String::from_utf8(item.to_document().unwrap().to_vec()).unwrap();
        // Records without files stay readable for older clients.
        assert!(
            text(&item).starts_with(r#"{"version":1,"#) && !text(&item).contains("attachments")
        );
        item.attachments.push(Attachment {
            id: Uuid::nil(),
            name: "key.pem".into(),
            size: 3,
            hash: [7; 32],
            key: "synthetic".to_owned().into(),
        });
        let written = text(&item);
        assert!(written.starts_with(r#"{"version":2,"#));
        let read = Item::from_document(written.as_bytes()).unwrap();
        assert_eq!(text(&read), written);
        assert_eq!(read.attachments[0].hash, [7; 32]);
        for damaged in [
            written.replace(r#""version":2"#, r#""version":1"#),
            text(&Item {
                attachments: Vec::new(),
                ..item
            })
            .replace(r#""version":1"#, r#""version":2"#),
            written.replace("0707", "07"),
        ] {
            let error = Item::from_document(damaged.as_bytes()).unwrap_err();
            assert_eq!(error, DocumentError::Malformed);
        }
    }

    #[test]
    fn versions_of_secrets_change_the_version() {
        let mut item = Item::from_document(
            br#"{"version":1,"kind":"secureNote","title":"a","urls":[],"fields":[{"name":"password","value":"b","concealed":true}],"otps":[],"tags":[],"favorite":false,"notes":null}"#,
        )
        .unwrap();
        item.follow(&item.clone(), 1, 2);
        let written = String::from_utf8(item.to_document().unwrap().to_vec()).unwrap();
        assert!(written.starts_with(r#"{"version":3,"#));
        let read = Item::from_document(written.as_bytes()).unwrap();
        assert_eq!(read.secret_versions, item.secret_versions);
        assert_eq!(read.oldest_secret(2), Some(1));
        for damaged in [
            written.replace(r#""version":3"#, r#""version":1"#),
            written.replace(r#""fields":[1]"#, r#""fields":[1,1]"#),
        ] {
            assert_ne!(damaged, written);
            let error = Item::from_document(damaged.as_bytes()).unwrap_err();
            assert_eq!(error, DocumentError::Malformed);
        }
    }

    #[test]
    fn reports_newer_and_malformed_documents() {
        for (bytes, error) in [
            (
                r#"{"version":4,"other":[]}"#,
                DocumentError::UnsupportedVersion,
            ),
            (r#"{"version":1}"#, DocumentError::Malformed),
            ("not json", DocumentError::Malformed),
        ] {
            assert_eq!(Item::from_document(bytes.as_bytes()).unwrap_err(), error);
        }
    }
}
