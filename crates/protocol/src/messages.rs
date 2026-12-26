use serde::{Deserialize, Serialize};
use serde_json::Value;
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
        /// Setup code of the server for the first account, later a personal invitation.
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

    /// What people need to know before they have an account.
    SetupState {
        /// The next account needs the setup code and becomes an administrator.
        needed: bool,
        /// From [`Policies`].
        min_password_length: u32,
    }

    /// Everyone an administrator manages.
    People {
        /// Existing accounts.
        accounts: Vec<AccountEntry>,
        /// Invitations nobody has used yet.
        invitations: Vec<InvitationEntry>,
    }

    /// An account as administrators see it. Contains nothing about its vault.
    AccountEntry {
        /// The account.
        id: Uuid,
        /// Email address.
        email: String,
        /// Whether it manages the server.
        administrator: bool,
        /// Whether it can no longer sign in.
        disabled: bool,
        /// Whether signing in needs a second factor.
        second_factor: bool,
    }

    /// An invitation nobody has used yet.
    InvitationEntry {
        /// The invitation.
        id: Uuid,
        /// The only address it works for.
        email: String,
        /// Whether the account will manage the server.
        administrator: bool,
        /// Whether the code no longer works.
        expired: bool,
    }

    /// Asks to invite someone.
    Invite {
        /// Email address.
        email: String,
        /// Whether the account will manage the server.
        administrator: bool,
    }

    /// Answers [`Invite`].
    Invitation {
        /// Works once, for seven days. The server cannot show it again.
        code: String,
    }

    /// New state of an account.
    ChangeAccount {
        /// Whether it manages the server.
        administrator: bool,
        /// Whether it can no longer sign in.
        disabled: bool,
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

    /// Answers [`LoginFinish`] with exactly one of the two.
    LoginResult {
        /// The account has no second factor.
        session: Option<Session>,
        /// A second factor is needed first.
        second_factor: Option<SecondFactorChallenge>,
    }

    /// Which second factors can complete this sign-in.
    SecondFactorChallenge {
        /// Identifies this attempt.
        attempt: Uuid,
        /// A code from an authenticator app.
        totp: bool,
        /// Request options for `navigator.credentials.get`.
        passkey: Option<Value>,
    }

    /// Answers [`SecondFactorChallenge`] with exactly one of the two.
    SecondFactorFinish {
        /// From [`SecondFactorChallenge`].
        attempt: Uuid,
        /// Code from an authenticator app, or a backup code.
        code: Option<String>,
        /// The credential from `navigator.credentials.get`.
        passkey: Option<Value>,
    }

    /// Rules an administrator sets for the whole server.
    Policies {
        /// Whether everyone needs a second factor. Administrators always do.
        second_factor_required: bool,
        /// Shortest accepted new master password. Enforced by clients only,
        /// because the server never sees passwords.
        min_password_length: u32,
        /// Longest time without input until clients lock.
        max_lock_minutes: u32,
        /// Days until deleted records are erased.
        trash_days: u32,
        /// Earlier revisions kept for each record.
        history_limit: u32,
    }

    /// The state of the scheduled backups.
    BackupState {
        /// Whether backups are scheduled.
        enabled: bool,
        /// Unix time of the newest backup.
        latest_at: Option<i64>,
        /// Number of stored backups.
        count: u32,
        /// Whether the last attempt did not finish.
        failed: bool,
    }

    /// The second factors and sessions of an account.
    AccountSecurity {
        /// Whether an authenticator app is set up.
        totp: bool,
        /// Registered passkeys.
        passkeys: Vec<PasskeyEntry>,
        /// Unused backup codes.
        backup_codes: u32,
        /// Active sessions.
        sessions: Vec<SessionEntry>,
    }

    /// A registered passkey.
    PasskeyEntry {
        /// The passkey.
        id: Uuid,
        /// Name chosen by the person.
        name: String,
        /// Unix time.
        created_at: i64,
        /// Unix time.
        last_used_at: Option<i64>,
    }

    /// An active session.
    SessionEntry {
        /// The session. Not its token.
        id: Uuid,
        /// Rough description of the browser.
        client: String,
        /// Unix time.
        created_at: i64,
        /// Unix time.
        last_used_at: i64,
        /// Whether this request belongs to it.
        current: bool,
    }

    /// A new secret for an authenticator app. Nothing changes until it is confirmed.
    TotpEnrolment {
        /// Identifies this attempt.
        attempt: Uuid,
        /// Base32 secret.
        secret: String,
        /// Content of the QR code.
        uri: String,
    }

    /// Proves that the authenticator app works.
    TotpConfirm {
        /// From [`TotpEnrolment`].
        attempt: Uuid,
        /// Current code.
        code: String,
    }

    /// Creation options for a passkey.
    PasskeyEnrolment {
        /// Identifies this attempt.
        attempt: Uuid,
        /// Options for `navigator.credentials.create`.
        options: Value,
    }

    /// Registers a passkey.
    PasskeyConfirm {
        /// From [`PasskeyEnrolment`].
        attempt: Uuid,
        /// Name chosen by the person.
        name: String,
        /// The credential from `navigator.credentials.create`.
        credential: Value,
    }

    /// New backup codes. Empty if the earlier ones stay valid.
    BackupCodes {
        /// Each works once. The server cannot show them again.
        codes: Vec<String>,
    }

    /// Asks to replace the master password. Needs a recent confirmation.
    PasswordChangeStart {
        /// OPAQUE registration request.
        request: Bytes,
    }

    /// Replaces the master password.
    PasswordChangeFinish {
        /// From [`RegistrationChallenge`].
        attempt: Uuid,
        /// New master password credential.
        password: PasswordCredential,
    }

    /// Everything a client needs to unlock after signing in.
    Session {
        /// Whether the account manages the server.
        administrator: bool,
        /// The account.
        account: Uuid,
        /// Email address.
        email: String,
        /// Account key, encrypted with the unlock key.
        wrapped_account_key: Bytes,
        /// Account keys.
        keys: AccountKeys,
        /// Rules of the server.
        policies: Policies,
        /// The person must set up a second factor before anything else works.
        enrolment_required: bool,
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
        /// Unix time of this revision, as claimed by the server.
        updated_at: i64,
        /// Unix time of the deletion, if the record is in the trash.
        deleted_at: Option<i64>,
    }

    /// Earlier revisions of a record, newest first.
    History {
        /// Encrypted like the current one.
        revisions: Vec<Record>,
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
