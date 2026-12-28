use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::{Bytes, password::KdfParams};

/// Files of one record.
pub const MAX_ATTACHMENTS: usize = 20;

/// Largest file that administrators can allow, in MiB.
pub const MAX_ATTACHMENT_MIB: u32 = 25;

/// Length of an encrypted file: a header, and 16 bytes for each 64 KiB.
#[must_use]
pub const fn encrypted_length(size: u64) -> u64 {
    size.saturating_add(size / 4096).saturating_add(1024)
}

/// Version of the key pairs of every account. The account key can be replaced, but the pairs
/// stay the same: certificates and signatures on older records depend on them.
pub const IDENTITY_VERSION: u32 = 1;

/// How many records one request may add, change, move or delete.
pub const MAX_BATCH: usize = 100;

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

/// The language of messages that the server sends.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MailLanguage {
    /// English.
    En,
    /// Russian.
    Ru,
}

/// What someone may do in an organization. This never includes a key.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Role {
    /// Reads what is granted, never changes anything.
    ReadOnly,
    /// Uses what is granted.
    Member,
    /// Also creates collections.
    Manager,
    /// Also manages members and groups.
    Administrator,
    /// Manages everything, including other owners.
    Owner,
}

/// Who may export records of an organization. Clients follow it. The server cannot enforce
/// it, because whoever reads a record can also copy it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ExportRule {
    /// Everyone, what they can read.
    Everyone,
    /// People who manage access to a collection, for that one.
    Managers,
    /// Nobody.
    Nobody,
}

/// What an installation is for. Only chooses defaults for new organizations.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Profile {
    /// For people and families: everyone has a personal vault.
    Personal,
    /// For companies: records belong to the organization.
    Enterprise,
}

/// Why trustees open a collection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RecoveryReason {
    /// The person left.
    Departure,
    /// Away for long.
    Absence,
    /// They cannot sign in any more.
    LostAccess,
    /// Somebody else may use the account.
    Compromise,
    /// Work has to go on.
    Continuity,
    /// See the note.
    Other,
}

/// Where a corporate recovery stands.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RecoveryState {
    /// Waits for approvals.
    Pending,
    /// Can be opened.
    Approved,
    /// The trustee has access.
    Open,
    /// Over, for whatever reason.
    Over,
}

/// What gives somebody a right in a collection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AccessKind {
    /// The list of a collection.
    List,
    /// The own workspace.
    Workspace,
    /// A corporate recovery, for a limited time.
    Recovery,
}

/// How a person dealt with exposed secrets. Nobody can verify it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Handled {
    /// Changed at the service as well.
    Rotated,
    /// Left as it is on purpose.
    Accepted,
}

/// A text that is never shown when debugging, and erased from memory after use.
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(zeroize::Zeroizing<String>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[secret]")
    }
}

impl From<String> for Secret {
    fn from(text: String) -> Self {
        Self(text.into())
    }
}

impl std::ops::Deref for Secret {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

macro_rules! messages {
    ($($(#[$meta:meta])* $name:ident { $($(#[$field_doc:meta])* $field:ident: $type:ty,)* })*) => {$(
        $(#[$meta])*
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
        /// Earlier keys, newest first, each encrypted with its successor.
        previous: Vec<PreviousKey>,
        /// Its encrypted name.
        name: Bytes,
        /// Revision of the name.
        name_revision: u64,
    }

    /// Everything that the account key protects, to protect it with a new one.
    KeyMaterial {
        /// The present keys.
        keys: AccountKeys,
        /// The personal vault.
        personal: Vec<Collection>,
        /// The remembered key of each organization that the account belongs to or joins.
        pins: Vec<OrganizationPin>,
    }

    /// The public key of an organization, encrypted by the account.
    OrganizationPin {
        /// The organization.
        organization: Uuid,
        /// See [`Organization`].
        pin: Bytes,
    }

    /// Replaces the account key and the keys of the personal vault, all or nothing.
    KeyRotation {
        /// The same key pairs, encrypted with the new account key.
        keys: AccountKeys,
        /// New keys of the personal vault.
        personal: Vec<NewPersonalKey>,
        /// The same public keys, encrypted with the new account key.
        pins: Vec<OrganizationPin>,
    }

    /// The next key of a personal collection.
    NewPersonalKey {
        /// The collection.
        id: Uuid,
        /// Version of the new key.
        key_version: u32,
        /// The new key, encrypted with the new account key.
        wrapped_key: Bytes,
        /// The present key, encrypted with the new one.
        previous: Bytes,
        /// The name, encrypted with the new key.
        name: Bytes,
        /// Increases by one.
        name_revision: u64,
    }

    /// A new account key, together with the recovery code that opens it.
    Renewal {
        /// The keys.
        keys: KeyRotation,
        /// The present code stops working.
        recovery: RecoveryCredential,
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
        /// From [`Policies`].
        company_sign_in_required: bool,
        /// Where people can sign in with their company account.
        providers: Vec<ProviderChoice>,
    }

    /// An identity provider to choose from.
    ProviderChoice {
        /// The provider.
        id: Uuid,
        /// Its name.
        name: String,
        /// Whether it is a directory, which needs name and password here.
        directory: bool,
    }

    /// Where to go for signing in at the company.
    CompanyRedirect {
        /// Address at the provider.
        url: String,
    }

    /// Who the provider says somebody is.
    ProvenIdentity {
        /// Name of the provider.
        provider: String,
        /// Address of the account, or the one that a new account gets.
        email: String,
        /// Whether there is an account already.
        registered: bool,
        /// Whether an account can be created without an invitation.
        registers: bool,
        /// Whether a passkey of the account opens its vault.
        passkey: bool,
    }

    /// Asks for a passkey that opens the vault.
    PasskeyChallenge {
        /// Identifies this attempt.
        attempt: Uuid,
        /// Request options for `navigator.credentials.get`.
        options: Value,
    }

    /// Answers [`PasskeyChallenge`].
    PasskeyAnswer {
        /// From [`PasskeyChallenge`].
        attempt: Uuid,
        /// The credential from `navigator.credentials.get`, without what `prf` returned.
        passkey: Value,
    }

    /// The account key, encrypted for one passkey.
    PasskeyKey {
        /// Version of the account key.
        key_version: u32,
        /// Opened with a key that only the passkey can compute.
        wrapped_account_key: Bytes,
    }

    /// Name and password for a directory. This password is not the master password.
    DirectorySignIn {
        /// Email address or name in the directory.
        name: String,
        /// The password in the directory.
        password: Secret,
    }

    /// How to find people in a directory (LDAP, Active Directory).
    Directory {
        /// Where to search, for example `dc=example,dc=com`.
        base: String,
        /// Who may sign in, for example `(objectClass=person)`.
        filter: String,
        /// Whether to disable accounts of people who are missing or disabled there.
        disables: bool,
    }

    /// An identity provider, for administrators. Without its secret.
    IdentityProvider {
        /// The provider.
        id: Uuid,
        /// Shown to people who sign in.
        name: String,
        /// Its address, exactly as in its tokens.
        issuer: String,
        /// Identifies this server at the provider.
        client_id: String,
        /// Only for directories. The issuer is their address then, and client ID and secret
        /// are those of an account for searching.
        directory: Option<Directory>,
        /// Accepted domains of email addresses.
        domains: Vec<String>,
        /// Whether to believe addresses that are not marked as verified.
        trusts_email: bool,
        /// Whether people without an account may create one.
        registers: bool,
        /// Whether it can be used.
        enabled: bool,
    }

    /// Creates or changes an [`IdentityProvider`].
    SaveIdentityProvider {
        /// Shown to people who sign in.
        name: String,
        /// Its address, exactly as in its tokens.
        issuer: String,
        /// Identifies this server at the provider.
        client_id: String,
        /// Proves it. Without one, the stored secret stays.
        client_secret: Option<Secret>,
        /// Only for directories. The issuer is their address then, and client ID and secret
        /// are those of an account for searching.
        directory: Option<Directory>,
        /// Accepted domains of email addresses.
        domains: Vec<String>,
        /// Whether to believe addresses that are not marked as verified.
        trusts_email: bool,
        /// Whether people without an account may create one.
        registers: bool,
        /// Whether it can be used.
        enabled: bool,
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
        /// Whether an identity of a company is linked.
        linked: bool,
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
        /// Whether the mail server accepted it for the invited person.
        emailed: bool,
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
        /// A [`ConnectionCode`] instead of the second factor and the company account.
        connection_code: Option<String>,
    }

    /// Connects another client, together with the master password. Works once, for five
    /// minutes.
    ConnectionCode {
        /// To be entered in the other client.
        code: String,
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
        /// Days until events are erased.
        event_days: u32,
        /// Whether everyone except administrators must also sign in at the company.
        company_sign_in_required: bool,
        /// Largest file in MiB. No files at all with 0.
        attachment_mib: u32,
        /// Space for the files of each collection in MiB.
        attachment_space_mib: u32,
        /// Defaults for new organizations.
        profile: Profile,
        /// Whether people may use their personal vault.
        personal_vaults: bool,
    }

    /// Facts about the installation.
    SystemState {
        /// Of the server.
        version: String,
        /// The certificate for HTTPS, unless another program encrypts the connections.
        certificate: Option<CertificateState>,
    }

    /// The certificate in use.
    CertificateState {
        /// Whether it is renewed automatically.
        automatic: bool,
        /// Whether it is unreadable, or the last renewal failed.
        failed: bool,
        /// Unix time.
        expires_at: Option<i64>,
        /// Who issued it.
        issuer: String,
        /// Names it is valid for.
        names: Vec<String>,
        /// SHA-256 of the certificate, to compare it with what a browser shows.
        fingerprint: String,
        /// Whether Cyphrnex signed it itself, because there is no other one yet.
        temporary: bool,
        /// Whether it can be replaced in the administration.
        replaceable: bool,
        /// Whether a request for an authority was created, whose key waits for a certificate.
        requested: bool,
    }

    /// A certificate that an administrator brings along.
    NewCertificate {
        /// The own certificate first, then those that lead to the authority, as PEM.
        /// Secret, because some programs write the key into the same file.
        chain: Secret,
        /// The private key without a passphrase, as PEM. Missing for the certificate that
        /// belongs to the last request.
        key: Option<Secret>,
    }

    /// What a certificate contains. Never the key.
    CertificateFacts {
        /// Names it is valid for.
        names: Vec<String>,
        /// Who issued it.
        issuer: String,
        /// Unix time.
        begins_at: i64,
        /// Unix time.
        expires_at: i64,
        /// SHA-256 of the certificate.
        fingerprint: String,
        /// Whether this server knows the authority. Others can still be right for a company.
        trusted: bool,
    }

    /// What an authority needs to issue a certificate.
    CertificateRequest {
        /// PKCS #10 as PEM. Contains no secret.
        request: String,
    }

    /// How the server sends email.
    MailSettings {
        /// The mail server.
        host: String,
        /// Its port.
        port: u16,
        /// Whether encryption begins with STARTTLS. It is never left out.
        starts_plain: bool,
        /// Empty if the mail server needs no password.
        username: String,
        /// Address of the sender, optionally with a name.
        sender: String,
        /// Language of the messages.
        language: MailLanguage,
        /// Signs in as an application instead of with a password, which Microsoft 365 asks for.
        application: Option<MailApplication>,
    }

    /// An application that may send email. Its secret takes the place of the password.
    MailApplication {
        /// Where the application gets its token (OAuth 2.0 client credentials).
        token_address: String,
        /// Its ID.
        client_id: String,
        /// What it asks for.
        scope: String,
    }

    /// The email of the server. The password is never returned.
    MailState {
        /// Without settings, nothing is sent.
        settings: Option<MailSettings>,
        /// Whether the last message was not accepted.
        failed: bool,
    }

    /// Changes how the server sends email.
    SaveMailSettings {
        /// New settings.
        settings: MailSettings,
        /// Without one, the stored password stays.
        password: Option<Secret>,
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
        /// Whether it opens the vault, instead of only being a second factor.
        unlocks: bool,
    }

    /// Whose session a page finds after it was loaded again.
    #[derive(Eq, PartialEq)]
    SessionOwner {
        /// The account.
        account: Uuid,
        /// Its email address.
        email: String,
        /// Whether a passkey opens the vault.
        passkey: bool,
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
        /// The credential from `navigator.credentials.create`, without what `prf` returned.
        credential: Value,
        /// If the passkey shall also open the vault.
        unlock: Option<PasskeyKey>,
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
        /// After somebody else may have known the old password. Ends every session.
        renewal: Option<Renewal>,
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
        /// The account key is always replaced: nobody knows who else saw the code, or why the
        /// password was lost.
        material: KeyMaterial,
    }

    /// Completes a recovery with a new master password and a new code.
    RecoverFinish {
        /// From [`RegistrationChallenge`].
        attempt: Uuid,
        /// New master password credential.
        password: PasswordCredential,
        /// New recovery code credential.
        recovery: RecoveryCredential,
        /// New account keys.
        keys: KeyRotation,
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
        /// The personal vault.
        collections: Vec<Collection>,
        /// Organizations the account belongs to.
        organizations: Vec<Organization>,
        /// Collections of organizations.
        shared: Vec<SharedCollection>,
        /// Records.
        records: Vec<Record>,
        /// Names of organizations that still have to confirm the account.
        joining: Vec<String>,
        /// Whether new and changed records are accepted in the personal vault.
        personal_vault_allowed: bool,
    }

    /// An organization as one of its members sees it.
    Organization {
        /// The organization.
        id: Uuid,
        /// Its name. The server can read it.
        name: String,
        /// Role of this account.
        role: Role,
        /// Who may export.
        export_rule: ExportRule,
        /// Public key of the organization, encrypted by this account when it joined.
        pin: Bytes,
        /// Whose keys are whose, also of former members.
        certificates: Vec<Certificate>,
        /// Collections this account may read, but still lacks the key of.
        waiting: u32,
        /// Only for administrators.
        administration: Option<OrganizationKeys>,
        /// Tasks of this account.
        duties: Duties,
        /// Whether members get a workspace.
        workspaces: bool,
        /// Whether members may use their personal vault.
        personal_vaults: bool,
        /// This account should get a workspace and has none.
        workspace_missing: bool,
        /// Whether and how the organization can recover its collections.
        recovery: Option<CorporateRecovery>,
        /// This account agreed to the recovery of ADR 0019. Its sealed account key is still
        /// stored, although nothing uses it.
        old_agreement: bool,
    }

    /// How an organization recovers its own collections. Never opens a personal vault.
    CorporateRecovery {
        /// Changes whenever the key, the trustees or the approvals change.
        id: Uuid,
        /// X25519 public key to which clients seal the keys of collections.
        public_key: Bytes,
        /// Everyone who received its private half.
        trustees: Vec<Uuid>,
        /// How many trustees have to approve, besides the one who asks.
        approvals: u8,
        /// The version before.
        previous: Option<Uuid>,
        /// Signature of the organization over the values above.
        signature: Bytes,
        /// Trustees who can no longer act, for example because they left.
        inactive: Vec<Uuid>,
        /// Earlier versions whose private key only this account can pass on.
        handovers: Vec<TrusteeKey>,
        /// Requests that wait for this account.
        waiting: u32,
    }

    /// The private key of one version, sealed for a trustee.
    TrusteeKey {
        /// The version.
        recovery: Uuid,
        /// The key.
        key: SealedKey,
    }

    /// Names trustees, with a new key.
    SetUpCorporateRecovery {
        /// Chosen by the client, because the signatures contain it.
        id: Uuid,
        /// The new public key.
        public_key: Bytes,
        /// How many trustees have to approve, besides the one who asks.
        approvals: u8,
        /// The present version, if there is one.
        previous: Option<Uuid>,
        /// Signature of the organization.
        signature: Bytes,
        /// The private key, sealed for each trustee.
        keys: Vec<KeyFor>,
        /// Earlier private keys that the sender could pass on.
        links: Vec<RecoveryLink>,
    }

    /// An earlier private key, sealed to the present public key.
    RecoveryLink {
        /// The earlier version.
        previous: Uuid,
        /// The key.
        sealed_key: Bytes,
    }

    /// Passes an earlier private key on to the present trustees.
    PassOnRecovery {
        /// The present version.
        recovery: Uuid,
        /// The key.
        link: RecoveryLink,
    }

    /// The key of a collection, sealed to the recovery key.
    EscrowKey {
        /// The version of the recovery key.
        recovery: Uuid,
        /// Version of the collection key.
        key_version: u32,
        /// The key.
        sealed_key: Bytes,
    }

    /// What trustees, owners and auditors see.
    RecoveryOverview {
        /// Everything that belongs to the organization, without names.
        collections: Vec<OwnedCollection>,
        /// Requests, the newest first.
        requests: Vec<AccessRecovery>,
    }

    /// A collection of the organization.
    OwnedCollection {
        /// The collection.
        id: Uuid,
        /// Whose workspace it is, or none for a shared collection.
        workspace_of: Option<Uuid>,
        /// Whether the person left.
        closed: bool,
        /// Records that are not in the trash.
        records: u32,
        /// Whether the present trustees could open it.
        recoverable: bool,
    }

    /// A request to open one collection.
    AccessRecovery {
        /// The request.
        id: Uuid,
        /// The collection.
        collection: Uuid,
        /// Whose workspace it is.
        workspace_of: Option<Uuid>,
        /// The trustee who asked.
        requester: Uuid,
        /// Why.
        reason: RecoveryReason,
        /// In their own words. Empty for the person concerned.
        note: String,
        /// How long the access lasts.
        hours: u8,
        /// Who approved and still counts.
        approvals: Vec<Uuid>,
        /// How many are needed.
        needed: u8,
        /// Where it stands.
        state: RecoveryState,
        /// Unix time.
        created_at: i64,
        /// Unix time at which it ends without another step.
        ends_at: i64,
    }

    /// Asks to open one collection.
    StartAccessRecovery {
        /// The collection.
        collection: Uuid,
        /// Why.
        reason: RecoveryReason,
        /// In own words, for the approvers and the event log. Never secrets.
        note: String,
        /// How long the access lasts, 1 to 72.
        hours: u8,
    }

    /// Everything a trustee needs to open one collection, and nothing else.
    RecoveredKeys {
        /// The organization.
        organization: Uuid,
        /// The collection.
        collection: Uuid,
        /// Version of its key.
        key_version: u32,
        /// The version of the recovery key to which it is sealed.
        recovery: Uuid,
        /// The key of the collection.
        escrow: SealedKey,
        /// The present private recovery key.
        trustee_key: SealedKey,
        /// The way from the present version to `recovery`.
        links: Vec<OpenedLink>,
    }

    /// One step to an earlier recovery key.
    OpenedLink {
        /// The later version, whose key opens it.
        recovery: Uuid,
        /// The earlier version.
        previous: Uuid,
        /// Its private key.
        key: SealedKey,
    }

    /// Makes a closed workspace a shared collection of a successor.
    HandOverWorkspace {
        /// The successor.
        account: Uuid,
    }

    /// Creates the workspace of the sender.
    CreateWorkspace {
        /// Chosen by the client, because the encryption is bound to it.
        id: Uuid,
        /// The encrypted name, revision 1.
        name: Bytes,
        /// The key, sealed for the sender.
        sealed_key: Bytes,
    }

    /// Rules of an organization.
    OrganizationRules {
        /// Who may export.
        export_rule: ExportRule,
        /// Whether members get a workspace of their own.
        workspaces: bool,
        /// Whether members may use their personal vault. Only possible to refuse with
        /// workspaces.
        personal_vaults: bool,
    }

    /// Personal vaults that a rule concerns.
    PersonalVaultUse {
        /// People with records in their personal vault.
        accounts: u32,
    }

    /// Tasks in addition to a role. Neither contains a key.
    Duties {
        /// Rules, event log and exposed records.
        security_officer: bool,
        /// Reads event log and rights.
        auditor: bool,
    }

    /// What has to be known before somebody leaves.
    Offboarding {
        /// The person.
        account: Uuid,
        /// Email address.
        email: String,
        /// Role.
        role: Role,
        /// Whether access is paused.
        suspended: bool,
        /// Whether the account is disabled on the whole server.
        disabled: bool,
        /// Signed-in clients on the whole server.
        sessions: u32,
        /// Groups.
        groups: Vec<Uuid>,
        /// Collections they can use now, without the workspace.
        collections: Vec<Uuid>,
        /// Collections that only they can share now.
        only_manager: Vec<Uuid>,
        /// Records in those collections and the workspace.
        records: u32,
        /// The workspace.
        workspace: Option<OwnedCollection>,
        /// Whether they are a trustee.
        trustee: bool,
        /// Closed workspaces with records that nobody could open without this person.
        needed_for: u32,
        /// Whether they are the last active owner.
        last_owner: bool,
    }

    /// Records whose secrets somebody may know who lost access. Without names.
    ExposureReport {
        /// One for each collection with such records.
        collections: Vec<ExposedCollection>,
        /// People who lost access to these collections, as far as the event log goes back.
        people: Vec<LostAccess>,
        /// Records whose secrets were reported as changed at the service, or whose risk was
        /// accepted, as far as the event log goes back. Nobody verified it.
        rotated: u32,
        /// See above.
        accepted: u32,
    }

    /// Exposed records of a collection.
    ExposedCollection {
        /// The collection.
        id: Uuid,
        /// Whose workspace it is.
        workspace_of: Option<Uuid>,
        /// How many records.
        records: u32,
        /// Whether somebody without access still knows the key itself.
        outdated: bool,
    }

    /// Somebody who could read a collection.
    LostAccess {
        /// The collection.
        collection: Uuid,
        /// Email address at that time.
        email: String,
        /// Unix time.
        at: i64,
    }

    /// What the clients of administrators need to confirm members.
    OrganizationKeys {
        /// Signing key of the organization, encrypted with the shared key.
        wrapped_signing_key: Bytes,
        /// Key shared by all administrators. Missing until another one hands it over.
        management_key: Option<SealedKey>,
        /// People who accepted their invitation.
        joining: Vec<Joining>,
        /// Administrators who still lack the shared key.
        lacking: Vec<Uuid>,
    }

    /// A key someone sealed for this account.
    SealedKey {
        /// Who sealed it.
        sender: Uuid,
        /// The sealed and signed key.
        sealed_key: Bytes,
    }

    /// A key sealed for someone else.
    KeyFor {
        /// The recipient.
        account: Uuid,
        /// The sealed and signed key.
        sealed_key: Bytes,
    }

    /// Whose keys these are, signed with the key of the organization.
    Certificate {
        /// The account.
        account: Uuid,
        /// Email address.
        email: String,
        /// Version of the account key.
        key_version: u32,
        /// X25519 public key.
        sealing_public_key: Bytes,
        /// Ed25519 public key.
        signing_public_key: Bytes,
        /// Ed25519 signature.
        signature: Bytes,
    }

    /// Someone who accepted an invitation and waits for the certificate.
    Joining {
        /// The invitation.
        invitation: Uuid,
        /// Whom it was meant for.
        email: String,
        /// Its secret, encrypted with the shared key of the administrators.
        wrapped_secret: Bytes,
        /// Proves that the invited person has these keys.
        vouch: Bytes,
        /// The account.
        account: Uuid,
        /// Version of the account key.
        key_version: u32,
        /// X25519 public key.
        sealing_public_key: Bytes,
        /// Ed25519 public key.
        signing_public_key: Bytes,
    }

    /// A collection of an organization.
    SharedCollection {
        /// The collection.
        id: Uuid,
        /// Its organization.
        organization: Uuid,
        /// The collection above it, which this account may not know.
        parent: Option<Uuid>,
        /// Version of its key.
        key_version: u32,
        /// Its key.
        key: SealedKey,
        /// Earlier keys, newest first, each encrypted with its successor.
        previous: Vec<PreviousKey>,
        /// Its encrypted name.
        name: Bytes,
        /// Revision of the name.
        name_revision: u64,
        /// Whether this account may change records.
        writes: bool,
        /// Whether this account may manage access.
        shares: bool,
        /// Everyone who may read. Only for accounts that manage access.
        readers: Vec<Reader>,
        /// Someone who may no longer read had the key, so it must be replaced.
        outdated: bool,
        /// Whose workspace it is, or none for a shared collection.
        workspace_of: Option<Uuid>,
        /// Unix time at which access of a corporate recovery ends.
        recovered_until: Option<i64>,
        /// Whether the present trustees can open the present key. Only for accounts that
        /// manage access.
        sealed_for_recovery: bool,
    }

    /// An earlier collection key.
    PreviousKey {
        /// Its version.
        key_version: u32,
        /// The key, encrypted with the next version.
        wrapped_key: Bytes,
    }

    /// Someone who may read a collection.
    Reader {
        /// The account.
        account: Uuid,
        /// Whether somebody already sealed the key for them.
        has_key: bool,
    }

    /// Creates an organization with this account as its owner.
    CreateOrganization {
        /// Chosen by the client, because the signatures contain it.
        id: Uuid,
        /// Its name.
        name: String,
        /// Its signing key, encrypted with the management key.
        wrapped_signing_key: Bytes,
        /// The management key, sealed for this account.
        management_key: Bytes,
        /// Version of the account key.
        key_version: u32,
        /// Public key of the organization, encrypted with the account key.
        pin: Bytes,
        /// Signature that certifies the keys of this account.
        certificate: Bytes,
    }

    /// Changes the name of an organization or a group.
    Rename {
        /// The new name.
        name: String,
    }

    /// Invites someone to an organization.
    InviteMember {
        /// Chosen by the client, because the secret is bound to it.
        id: Uuid,
        /// Email address.
        email: String,
        /// Future role.
        role: Role,
        /// SHA-256 hash of what the invited person shows.
        access_hash: Bytes,
        /// The secret, encrypted with the shared key of the administrators.
        wrapped_secret: Bytes,
        /// Groups the person joins at once. Absent in messages of older clients.
        #[serde(default)]
        groups: Vec<Uuid>,
    }

    /// Shows an invitation, before or after signing in.
    OpenInvitation {
        /// The invitation.
        id: Uuid,
        /// Derived from the secret in the link.
        access: Bytes,
    }

    /// Answers [`OpenInvitation`].
    InvitationDetails {
        /// The organization.
        organization: Uuid,
        /// Its name.
        name: String,
        /// Whom the invitation is for.
        email: String,
        /// Future role.
        role: Role,
        /// Whether the address already has an account.
        registered: bool,
    }

    /// Accepts an invitation with the signed-in account.
    AcceptInvitation {
        /// Derived from the secret in the link.
        access: Bytes,
        /// Proves that these are the keys of this account.
        vouch: Bytes,
        /// Public key of the organization, encrypted with the account key.
        pin: Bytes,
        /// Version of the account key.
        key_version: u32,
    }

    /// Confirms someone who accepted an invitation.
    ConfirmMember {
        /// Version of the account key.
        key_version: u32,
        /// Signature that certifies the keys.
        certificate: Bytes,
    }

    /// New state of a member.
    ChangeMember {
        /// The role.
        role: Role,
        /// Whether all access is paused.
        suspended: bool,
        /// What the person saw that others gain. Empty to ask for that.
        confirmed: Vec<AccessEntry>,
    }

    /// Creates a collection.
    CreateCollection {
        /// Chosen by the client, because the encryption is bound to it.
        id: Uuid,
        /// The collection above it.
        parent: Option<Uuid>,
        /// Whether the list of the parent applies. Otherwise only the creator has access.
        inherits: bool,
        /// The encrypted name, revision 1.
        name: Bytes,
        /// The key, sealed for the creator.
        sealed_key: Bytes,
    }

    /// Renames a collection.
    RenameCollection {
        /// Version of the key used.
        key_version: u32,
        /// The encrypted name.
        name: Bytes,
        /// One more than the stored revision.
        name_revision: u64,
    }

    /// Hands the present key of a collection to readers who lack it.
    GiveKeys {
        /// Version of the key.
        key_version: u32,
        /// One for each recipient.
        keys: Vec<KeyFor>,
    }

    /// Tells that the own sealed key cannot be opened, so that somebody seals it again.
    ReportKey {
        /// Version of the key.
        key_version: u32,
    }

    /// Replaces the key of a collection.
    ReplaceKey {
        /// One more than the present version.
        key_version: u32,
        /// The present key, encrypted with the new one.
        previous: Bytes,
        /// The name, encrypted with the new key.
        name: Bytes,
        /// One more than the stored revision.
        name_revision: u64,
        /// One for the sender and each other reader whose keys are certified. Readers
        /// left out have to wait until somebody gives them the key.
        keys: Vec<KeyFor>,
        /// The new key for the trustees, if the organization has any.
        escrow: Option<EscrowKey>,
    }

    /// Who may use a collection: exactly one of account and group. Always includes reading.
    Grant {
        /// A member.
        account: Option<Uuid>,
        /// A group.
        group: Option<Uuid>,
        /// May change records.
        writes: bool,
        /// May manage access. Only together with `writes`.
        shares: bool,
    }

    /// Changes where a collection is and who may use it.
    ChangeAccess {
        /// The collection above it.
        parent: Option<Uuid>,
        /// Whether the list of the parent applies.
        inherits: bool,
        /// The complete list, empty if it is inherited.
        grants: Vec<Grant>,
        /// What the person saw that others gain. Empty to ask for that.
        confirmed: Vec<AccessEntry>,
    }

    /// Creates or replaces a group.
    SaveGroup {
        /// Its name.
        name: String,
        /// All of its members.
        members: Vec<Uuid>,
        /// What the person saw that others gain. Empty to ask for that.
        confirmed: Vec<AccessEntry>,
    }

    /// What a change of access means.
    AccessChange {
        /// Who may do more than before, with everything they may do now.
        gained: Vec<AccessEntry>,
        /// Who may do less than before, with what is left.
        lost: Vec<AccessEntry>,
        /// Whether it was carried out. Otherwise it has to be confirmed.
        applied: bool,
    }

    /// The rights of one account in one collection.
    #[derive(Eq, PartialEq)]
    AccessEntry {
        /// The collection.
        collection: Uuid,
        /// The account.
        account: Uuid,
        /// May read.
        reads: bool,
        /// May change records.
        writes: bool,
        /// May manage access.
        shares: bool,
    }

    /// Everything about access within an organization. People who only manage single
    /// collections see the grants of those.
    OrganizationDetails {
        /// Confirmed members.
        members: Vec<MemberEntry>,
        /// Invitations that are not completed.
        invitations: Vec<MemberInvitation>,
        /// Groups.
        groups: Vec<Group>,
        /// Collections, without names.
        collections: Vec<CollectionEntry>,
        /// Own lists of the collections.
        grants: Vec<CollectionGrant>,
        /// Why someone may use a collection.
        reasons: Vec<AccessReason>,
    }

    /// A confirmed member.
    MemberEntry {
        /// The account.
        account: Uuid,
        /// Email address.
        email: String,
        /// The role.
        role: Role,
        /// Whether all access is paused.
        suspended: bool,
        /// Whether the account is disabled on the whole server.
        disabled: bool,
        /// Tasks.
        duties: Duties,
    }

    /// An invitation that is not completed.
    MemberInvitation {
        /// The invitation.
        id: Uuid,
        /// Email address.
        email: String,
        /// Future role.
        role: Role,
        /// Whether the person accepted and only the confirmation is missing.
        accepted: bool,
        /// Whether the link no longer works.
        expired: bool,
        /// Groups the person joins at once.
        groups: Vec<Uuid>,
    }

    /// Lets a group follow one of a directory or identity provider.
    LinkGroup {
        /// The provider.
        provider: Uuid,
        /// In a directory the distinguished name, otherwise what the provider calls the group
        /// in its statements, such as the object ID in Entra ID.
        external: String,
        /// Whether new people join without a question. Otherwise they are only suggested.
        automatic: bool,
    }

    /// Asks a directory for groups.
    SearchGroups {
        /// The directory.
        provider: Uuid,
        /// A part of the name.
        text: String,
    }

    /// A group in a directory.
    DirectoryGroup {
        /// The distinguished name.
        name: String,
        /// What people call it.
        title: String,
    }

    /// Which groups of an organization follow others.
    GroupLinks {
        /// Providers to choose from.
        providers: Vec<ProviderChoice>,
        /// The links.
        links: Vec<GroupLink>,
    }

    /// A group that follows another one.
    GroupLink {
        /// The group here.
        group: Uuid,
        /// The provider.
        provider: Uuid,
        /// The group there.
        external: String,
        /// Whether new people join without a question.
        automatic: bool,
        /// Whether nobody joins at present, because the provider is switched off or whoever
        /// made the link no longer manages people.
        paused: bool,
        /// Who made the link. This person never joins through it.
        linked_by: Uuid,
        /// Whom the provider said something about.
        people: Vec<GroupPerson>,
    }

    /// What a provider said about somebody and a group.
    GroupPerson {
        /// The account.
        account: Uuid,
        /// Email address.
        email: String,
        /// Whether the person belongs to the group there.
        belongs: bool,
        /// Whether the person is a member of the organization.
        joined: bool,
    }

    /// A group.
    Group {
        /// The group.
        id: Uuid,
        /// Its name.
        name: String,
        /// Its members.
        members: Vec<Uuid>,
    }

    /// A collection without its content.
    CollectionEntry {
        /// The collection.
        id: Uuid,
        /// The collection above it.
        parent: Option<Uuid>,
        /// Whether the list of the parent applies.
        inherits: bool,
        /// Whose workspace it is, or none for a shared collection.
        workspace_of: Option<Uuid>,
        /// Whether the person of the workspace left.
        closed: bool,
    }

    /// One line of the list of a collection.
    CollectionGrant {
        /// The collection.
        collection: Uuid,
        /// The rights.
        grant: Grant,
    }

    /// One reason why someone may use a collection.
    AccessReason {
        /// The collection.
        collection: Uuid,
        /// The collection whose list applies.
        source: Uuid,
        /// The account.
        account: Uuid,
        /// The group, or none for a direct grant.
        group: Option<Uuid>,
        /// May change records.
        writes: bool,
        /// May manage access.
        shares: bool,
        /// What gives the right.
        kind: AccessKind,
    }

    /// Copies a record into another collection and moves the original to the trash.
    MoveRecord {
        /// The target.
        collection: Uuid,
        /// Identifier of the copy.
        record: Uuid,
        /// Present revision of the original.
        revision: u64,
        /// The copy, encrypted for the target.
        copy: SaveRecord,
    }

    /// Moves several records of a collection into another one: all of them, or none.
    MoveRecords {
        /// At most [`MAX_BATCH`], all with the same target.
        moves: Vec<MoveOne>,
    }

    /// One of several records to move.
    MoveOne {
        /// The original.
        original: Uuid,
        /// Where it goes.
        to: MoveRecord,
    }

    /// Names several records of a collection that are in the trash.
    TrashedRecords {
        /// At most [`MAX_BATCH`].
        records: Vec<Uuid>,
    }

    /// Stores several records of a collection: all of them, or none. Either all are new, or
    /// all are changed.
    AddRecords {
        /// At most [`MAX_BATCH`].
        records: Vec<AddRecord>,
    }

    /// One of several records to store.
    AddRecord {
        /// Its identifier.
        record: Uuid,
        /// The first revision, or the next one of a changed record.
        body: SaveRecord,
    }

    /// Moves several records of a collection to the trash: all of them, or none.
    TrashRecords {
        /// At most [`MAX_BATCH`].
        records: Vec<TrashRecord>,
    }

    /// One of several records for the trash.
    TrashRecord {
        /// Its identifier.
        record: Uuid,
        /// Its present revision.
        revision: u64,
    }

    /// A part of the event log, newest first.
    Events {
        /// The events.
        events: Vec<Event>,
        /// Whether there are older ones.
        more: bool,
    }

    /// Something that happened. Never contains secrets.
    Event {
        /// Ascending number.
        id: i64,
        /// Unix time.
        at: i64,
        /// Email address at that time. Empty for commands on the server itself.
        actor: String,
        /// What happened.
        kind: String,
        /// The collection it happened in.
        collection: Option<Uuid>,
        /// Whom or what it happened to.
        subject_id: Option<Uuid>,
        /// Email address or name at that time.
        subject: String,
        /// Further detail, for example the new role.
        detail: String,
    }

    /// Stores one revision of a record. The server adds the author.
    SaveRecord {
        /// Version of the collection key used.
        key_version: u32,
        /// One more than the stored revision, or 1 for a new record.
        revision: u64,
        /// Encrypted and signed content.
        data: Bytes,
        /// Encrypted files that this revision uses. The content names them as well.
        #[serde(default)]
        attachments: Vec<Uuid>,
        /// The oldest version of the collection key under which a secret of the record was
        /// already the same, or 0 if somebody without access knew it before. None without
        /// secrets. Lets the organization count what has to be changed, without seeing it.
        /// Required, because clients that do not know it would hide exposed secrets.
        #[serde(deserialize_with = "Option::deserialize")]
        secrets_key_version: Option<u32>,
        /// Set if a person says that exposed secrets are dealt with.
        #[serde(default)]
        handled: Option<Handled>,
    }

    /// An encrypted file, see ADR 0018.
    AttachmentData {
        /// In the format of `age`.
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
