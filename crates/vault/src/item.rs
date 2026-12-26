use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::TotpConfig;

/// The record types a vault can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ItemKind {
    /// Credentials for a website.
    WebsiteLogin,
    /// Credentials for a non-web application.
    ApplicationLogin,
    /// Free-form encrypted text.
    SecureNote,
    /// A standalone authenticator entry.
    Authenticator,
    /// An SSH key pair.
    SshKey,
    /// Credentials for connecting to a server.
    ServerCredential,
    /// Credentials for a database.
    DatabaseCredential,
    /// API keys and tokens.
    ApiCredential,
    /// A payment card.
    PaymentCard,
    /// Personal identity data.
    Identity,
    /// Account recovery codes.
    RecoveryCodes,
    /// Anything without a dedicated type.
    Custom,
}

/// How a field is presented. Every field value is encrypted regardless of kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    /// Shown without an explicit reveal action.
    Text,
    /// Hidden until revealed.
    Concealed,
}

/// A named value inside a record.
#[derive(Debug, Clone)]
pub struct Field {
    /// Field label.
    pub name: String,
    /// Field value. Redacted in `Debug` output.
    pub value: SecretString,
    /// Presentation hint.
    pub kind: FieldKind,
}

/// A decrypted vault record.
#[derive(Debug, Clone)]
pub struct Item {
    /// Record type.
    pub kind: ItemKind,
    /// Display name.
    pub title: String,
    /// Associated URLs.
    pub urls: Vec<String>,
    /// Ordered fields.
    pub fields: Vec<Field>,
    /// Any number of authenticator configurations.
    pub otps: Vec<TotpConfig>,
    /// User-defined tags.
    pub tags: Vec<String>,
    /// Whether the record is marked as a favorite.
    pub favorite: bool,
    /// Free-form notes.
    pub notes: Option<SecretString>,
}
