use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{Bytes, password::KdfParams};

/// Trims and lowercases an email address, or returns `None` if it cannot be one.
pub fn normalize_email(email: &str) -> Option<String> {
    let email = email.trim().to_lowercase();
    let (local, domain) = email.rsplit_once('@')?;
    let valid = !local.is_empty()
        && !domain.is_empty()
        && email.len() <= 254
        && !email.chars().any(|c| c.is_whitespace() || c.is_control());
    valid.then_some(email)
}

macro_rules! messages {
    ($($(#[$doc:meta])* $name:ident { $($(#[$field_doc:meta])* $field:ident: $type:ty,)* })*) => {$(
        $(#[$doc])*
        #[derive(Clone, Debug, Serialize, Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        pub struct $name { $($(#[$field_doc])* pub $field: $type,)* }
    )*};
}

messages! {
    /// Every error response.
    ErrorBody {
        /// Stable code that clients translate.
        error: String,
    }

    /// Asks to create an account.
    RegisterStart {
        /// Email address.
        email: String,
        /// Code the server administrator hands out.
        registration_code: String,
        /// OPAQUE registration request.
        request: Bytes,
    }

    /// Answers [`RegisterStart`] and [`RecoverStart`].
    RegistrationChallenge {
        /// Identifies this attempt.
        attempt: Uuid,
        /// The account.
        account: Uuid,
        /// OPAQUE registration response.
        response: Bytes,
    }

    /// How the master password opens the account.
    PasswordCredential {
        /// OPAQUE registration upload.
        upload: Bytes,
        /// Password hardening parameters.
        kdf: KdfParams,
        /// Account key, encrypted with the unlock key.
        wrapped_account_key: Bytes,
    }

    /// How the recovery code opens the account.
    RecoveryCredential {
        /// Hash of the recovery proof.
        verifier: Bytes,
        /// Account key, encrypted with the recovery key.
        wrapped_account_key: Bytes,
    }

    /// Keys of an account. Private keys are encrypted with the account key.
    AccountKeys {
        /// Version of the account key.
        key_version: u32,
        /// X25519 public key.
        sealing_public_key: Bytes,
        /// Encrypted X25519 private key.
        wrapped_sealing_key: Bytes,
        /// Ed25519 public key.
        signing_public_key: Bytes,
        /// Encrypted Ed25519 private key.
        wrapped_signing_key: Bytes,
    }

    /// A collection as stored by the server.
    Collection {
        /// The collection.
        id: Uuid,
        /// Version of its key.
        key_version: u32,
        /// Its key, encrypted for this account.
        wrapped_key: Bytes,
        /// Its encrypted name.
        name: Bytes,
        /// Revision of the name.
        name_revision: u64,
    }

    /// Completes a registration.
    RegisterFinish {
        /// From [`RegistrationChallenge`].
        attempt: Uuid,
        /// Master password credential.
        password: PasswordCredential,
        /// Recovery code credential.
        recovery: RecoveryCredential,
        /// Account keys.
        keys: AccountKeys,
        /// The personal vault.
        personal: Collection,
    }

    /// Asks to sign in.
    LoginStart {
        /// Email address.
        email: String,
        /// OPAQUE credential request.
        request: Bytes,
    }

    /// Answers [`LoginStart`], also for unknown accounts.
    LoginChallenge {
        /// Identifies this attempt.
        attempt: Uuid,
        /// OPAQUE credential response.
        response: Bytes,
        /// Password hardening parameters.
        kdf: KdfParams,
    }

    /// Proves knowledge of the master password.
    LoginFinish {
        /// From [`LoginChallenge`].
        attempt: Uuid,
        /// OPAQUE credential finalization.
        finalization: Bytes,
    }

    /// Everything a client needs to unlock after signing in.
    Session {
        /// The account.
        account: Uuid,
        /// Email address.
        email: String,
        /// Account key, encrypted with the unlock key.
        wrapped_account_key: Bytes,
        /// Account keys.
        keys: AccountKeys,
        /// Only for clients that cannot use cookies, such as browser extensions.
        token: Option<String>,
    }

    /// Asks which account identifier a recovery code belongs to.
    RecoverLookup {
        /// Email address.
        email: String,
    }

    /// Answers [`RecoverLookup`], with an invented identifier for unknown accounts.
    RecoverAccount {
        /// The account.
        account: Uuid,
    }

    /// Asks to recover an account.
    RecoverStart {
        /// From [`RecoverAccount`].
        account: Uuid,
        /// Derived from the recovery code.
        proof: Bytes,
        /// OPAQUE registration request for the new master password.
        request: Bytes,
    }

    /// Answers a valid [`RecoverStart`].
    RecoverChallenge {
        /// Registration of the new master password.
        registration: RegistrationChallenge,
        /// Account key, encrypted with the recovery key.
        wrapped_account_key: Bytes,
        /// Version of the account key.
        key_version: u32,
    }

    /// Completes a recovery with a new master password and a new code.
    RecoverFinish {
        /// From [`RegistrationChallenge`].
        attempt: Uuid,
        /// New master password credential.
        password: PasswordCredential,
        /// New recovery code credential.
        recovery: RecoveryCredential,
    }

    /// One encrypted record.
    Record {
        /// The record.
        id: Uuid,
        /// Its collection.
        collection: Uuid,
        /// Version of the collection key used.
        key_version: u32,
        /// Increases by one with every change.
        revision: u64,
        /// Who wrote this revision.
        author: Uuid,
        /// Encrypted and signed content.
        data: Bytes,
    }

    /// All encrypted data the account may read.
    Vault {
        /// Collections.
        collections: Vec<Collection>,
        /// Records.
        records: Vec<Record>,
    }

    /// Stores one revision of a record. The server adds the author.
    SaveRecord {
        /// Version of the collection key used.
        key_version: u32,
        /// One more than the stored revision, or 1 for a new record.
        revision: u64,
        /// Encrypted and signed content.
        data: Bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_rejects_emails() {
        assert_eq!(
            normalize_email(" Alice@Example.COM ").as_deref(),
            Some("alice@example.com")
        );
        for invalid in [
            "",
            "alice",
            "@example.com",
            "alice@",
            "a b@example.com",
            "a\n@b",
        ] {
            assert_eq!(normalize_email(invalid), None, "{invalid:?}");
        }
        assert_eq!(normalize_email(&format!("{}@b", "a".repeat(260))), None);
    }
}
