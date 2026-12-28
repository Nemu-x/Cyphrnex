//! WebAssembly interface of the client core.
//!
//! JavaScript transports messages, as JSON text, and receives opaque handles.
//! Keys stay in WebAssembly memory. Secrets come out one at a time, when a person
//! reveals or copies them.
//!
//! Every function throws an `Error` whose message is a stable code.

use cyphrnex_client::{
    ClientError, ExposeSecret, Import as CoreImport, Invitation as CoreInvitation, OtpError,
    ParseError, PasswordChange as CorePasswordChange, Recovery as CoreRecovery,
    Registration as CoreRegistration, SecretString, SignIn as CoreSignIn, Unlock,
    Vault as CoreVault,
};

use serde::{Serialize, de::DeserializeOwned};
use uuid::Uuid;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, JsError>;

fn read<T: DeserializeOwned>(json: &str) -> Result<T> {
    // Never forward the parser's message: it can quote secrets.
    serde_json::from_str(json).map_err(|_| JsError::new("untrustedServer"))
}

fn write(value: &impl Serialize) -> Result<String> {
    serde_json::to_string(value).map_err(|_| JsError::new("internal"))
}

fn internal() -> JsError {
    JsError::new("internal")
}

fn record_id(text: &str) -> Result<Uuid> {
    text.parse().map_err(|_| to_js(ClientError::UnknownRecord))
}

/// Handles are used once per step; a second call is a mistake of the caller.
fn take<T>(state: &mut Option<T>) -> Result<T> {
    state.take().ok_or_else(|| JsError::new("internal"))
}

/// Creating an account.
#[wasm_bindgen]
pub struct Registration {
    state: Option<CoreRegistration>,
    message: String,
    code: Option<SecretString>,
}

#[wasm_bindgen]
impl Registration {
    /// Checks the input and prepares the first message.
    pub fn start(email: &str, registration_code: &str, password: &str) -> Result<Self> {
        let (state, message) =
            CoreRegistration::start(email, registration_code, password).map_err(to_js)?;
        Ok(Self {
            state: Some(state),
            message: write(&message)?,
            code: None,
        })
    }

    /// The first message.
    #[wasm_bindgen(getter)]
    pub fn message(&self) -> String {
        self.message.clone()
    }

    /// Takes the server's answer and returns the last message.
    pub fn finish(&mut self, challenge: &str, vault_name: &str) -> Result<String> {
        let (message, code) = take(&mut self.state)?
            .finish(&read(challenge)?, vault_name)
            .map_err(to_js)?;
        self.code = Some(code);
        write(&message)
    }

    /// The recovery code to show, available after `finish`.
    #[wasm_bindgen(getter, js_name = recoveryCode)]
    pub fn recovery_code(&self) -> Option<String> {
        self.code.as_ref().map(|code| code.expose_secret().into())
    }
}

/// Signing in and unlocking.
#[wasm_bindgen]
pub struct SignIn {
    state: Option<CoreSignIn>,
    message: String,
    unlock: Option<Unlock>,
}

#[wasm_bindgen]
impl SignIn {
    /// Checks the input and prepares the first message.
    pub fn start(email: &str, password: &str) -> Result<Self> {
        let (state, message) = CoreSignIn::start(email, password).map_err(to_js)?;
        Ok(Self {
            state: Some(state),
            message: write(&message)?,
            unlock: None,
        })
    }

    /// The first message.
    #[wasm_bindgen(getter)]
    pub fn message(&self) -> String {
        self.message.clone()
    }

    /// Takes the server's answer and returns the proof. Fails for a wrong password.
    pub fn finish(&mut self, challenge: &str) -> Result<String> {
        let (unlock, message) = take(&mut self.state)?
            .finish(&read(challenge)?)
            .map_err(to_js)?;
        self.unlock = Some(unlock);
        write(&message)
    }

    /// Opens the vault with the session the server returned.
    pub fn open(&mut self, session: &str) -> Result<Vault> {
        let vault = take(&mut self.unlock)?
            .open(&read(session)?)
            .map_err(to_js)?;
        Ok(Vault(vault))
    }
}

/// Reads what the `prf` extension of a passkey returned.
fn prf_output(secret: Vec<u8>) -> Result<Zeroizing<[u8; 32]>> {
    let secret = Zeroizing::new(secret);
    let mut output = Zeroizing::new([0; 32]);
    if secret.len() != output.len() {
        return Err(internal());
    }
    output.copy_from_slice(&secret);
    Ok(output)
}

/// Opens the vault with a passkey and the session the server returned for it.
#[wasm_bindgen(js_name = openWithPasskey)]
pub fn open_with_passkey(secret: Vec<u8>, session: &str) -> Result<Vault> {
    cyphrnex_client::open_with_passkey(&*prf_output(secret)?, &read(session)?)
        .map(Vault)
        .map_err(to_js)
}

/// Setting a new master password with a recovery code.
#[wasm_bindgen]
pub struct Recovery {
    state: Option<CoreRecovery>,
    message: String,
    code: Option<SecretString>,
}

#[wasm_bindgen]
impl Recovery {
    /// Checks the input and prepares the first message.
    pub fn start(email: &str, code: &str, new_password: &str) -> Result<Self> {
        let (state, message) = CoreRecovery::start(email, code, new_password).map_err(to_js)?;
        Ok(Self {
            state: Some(state),
            message: write(&message)?,
            code: None,
        })
    }

    /// The first message.
    #[wasm_bindgen(getter)]
    pub fn message(&self) -> String {
        self.message.clone()
    }

    /// Proves knowledge of the code.
    pub fn prove(&self, account: &str) -> Result<String> {
        let state = self
            .state
            .as_ref()
            .ok_or_else(|| JsError::new("internal"))?;
        write(&state.prove(&read(account)?))
    }

    /// Takes the server's answer and returns the last message.
    pub fn finish(&mut self, challenge: &str) -> Result<String> {
        let (message, code) = take(&mut self.state)?
            .finish(&read(challenge)?)
            .map_err(to_js)?;
        self.code = Some(code);
        write(&message)
    }

    /// The new recovery code to show, available after `finish`.
    #[wasm_bindgen(getter, js_name = recoveryCode)]
    pub fn recovery_code(&self) -> Option<String> {
        self.code.as_ref().map(|code| code.expose_secret().into())
    }
}

/// Replacing the master password.
#[wasm_bindgen]
pub struct PasswordChange {
    state: Option<CorePasswordChange>,
    message: String,
    recovery_code: Option<SecretString>,
}

#[wasm_bindgen]
impl PasswordChange {
    /// The first message.
    #[wasm_bindgen(getter)]
    pub fn message(&self) -> String {
        self.message.clone()
    }

    /// Takes the server's answer and returns the last message.
    pub fn finish(&mut self, vault: &Vault, challenge: &str) -> Result<String> {
        let message = take(&mut self.state)?
            .finish(&vault.0, &read(challenge)?)
            .map_err(to_js)?;
        write(&message)
    }

    /// Like `finish`, with new account keys. `material` are the present ones. Send the
    /// message only after the person saved the recovery code.
    #[wasm_bindgen(js_name = finishWithNewKeys)]
    pub fn finish_with_new_keys(
        &mut self,
        vault: &Vault,
        challenge: &str,
        material: &str,
    ) -> Result<String> {
        let (challenge, material) = (read(challenge)?, read(material)?);
        let (message, code) = take(&mut self.state)?
            .finish_with_new_keys(&vault.0, &challenge, &material)
            .map_err(to_js)?;
        self.recovery_code = Some(code);
        write(&message)
    }

    /// The new recovery code, after `finishWithNewKeys`.
    #[wasm_bindgen(getter, js_name = recoveryCode)]
    pub fn recovery_code(&self) -> Option<String> {
        let code = self.recovery_code.as_ref()?;
        Some(code.expose_secret().to_owned())
    }
}

/// A new recovery code, to be stored after the person saved it.
#[wasm_bindgen]
pub struct NewRecoveryCode {
    message: String,
    code: SecretString,
}

#[wasm_bindgen]
impl NewRecoveryCode {
    /// The message that replaces the old code.
    #[wasm_bindgen(getter)]
    pub fn message(&self) -> String {
        self.message.clone()
    }

    /// The code to show.
    #[wasm_bindgen(getter)]
    pub fn code(&self) -> String {
        self.code.expose_secret().to_owned()
    }
}

/// An unlocked vault. Calling `free()` locks it.
#[wasm_bindgen]
pub struct Vault(CoreVault);

#[wasm_bindgen]
impl Vault {
    /// Identifier of the account.
    #[wasm_bindgen(getter)]
    pub fn account(&self) -> String {
        self.0.account().to_string()
    }

    /// Email address of the account.
    #[wasm_bindgen(getter)]
    pub fn email(&self) -> String {
        self.0.email().to_owned()
    }

    /// Starts replacing the master password.
    #[wasm_bindgen(js_name = changePassword)]
    pub fn change_password(&self, password: &str) -> Result<PasswordChange> {
        let (state, message) = CorePasswordChange::start(&self.0, password).map_err(to_js)?;
        Ok(PasswordChange {
            state: Some(state),
            message: write(&message)?,
            recovery_code: None,
        })
    }

    /// Encrypts the account key for a passkey.
    #[wasm_bindgen(js_name = wrapForPasskey)]
    pub fn wrap_for_passkey(&self, secret: Vec<u8>) -> Result<String> {
        let key = cyphrnex_client::wrap_for_passkey(&self.0, &*prf_output(secret)?);
        write(&key.map_err(to_js)?)
    }

    /// Creates a new recovery code.
    #[wasm_bindgen(js_name = renewRecoveryCode)]
    pub fn renew_recovery_code(&self) -> Result<NewRecoveryCode> {
        let (message, code) = cyphrnex_client::renew_recovery_code(&self.0).map_err(to_js)?;
        Ok(NewRecoveryCode {
            message: write(&message)?,
            code,
        })
    }

    /// Replaces the content. Returns how many items failed verification.
    pub fn load(&mut self, vault: &str) -> Result<usize> {
        Ok(self.0.load(&read(vault)?).rejected)
    }

    /// All records without concealed values, as JSON.
    pub fn summaries(&self) -> Result<String> {
        write(&self.0.summaries())
    }

    /// One field value.
    #[wasm_bindgen(js_name = revealField)]
    pub fn reveal_field(&self, record: &str, index: usize) -> Result<String> {
        let value = self.0.reveal_field(record_id(record)?, index);
        value.map(str::to_owned).map_err(to_js)
    }

    /// The notes of a record.
    #[wasm_bindgen(js_name = revealNotes)]
    pub fn reveal_notes(&self, record: &str) -> Result<String> {
        let notes = self.0.reveal_notes(record_id(record)?);
        notes.map(str::to_owned).map_err(to_js)
    }

    /// The authenticator code for a time in milliseconds, as returned by `Date.now()`.
    #[wasm_bindgen(js_name = otpCode)]
    pub fn otp_code(&self, record: &str, index: usize, now_ms: f64) -> Result<String> {
        let otp = self.0.otp(record_id(record)?, index).map_err(to_js)?;
        Ok(otp.code_at(seconds(now_ms)).expose_secret().to_owned())
    }

    /// Seconds until the authenticator code for the given time expires.
    #[wasm_bindgen(js_name = otpSecondsRemaining)]
    pub fn otp_seconds_remaining(&self, record: &str, index: usize, now_ms: f64) -> Result<u32> {
        let otp = self.0.otp(record_id(record)?, index).map_err(to_js)?;
        let remaining = otp.seconds_remaining(seconds(now_ms));
        Ok(u32::try_from(remaining).unwrap_or(u32::MAX))
    }

    /// Encrypts a new or changed record. Returns `{ collection, record, body }`.
    pub fn prepare(&mut self, draft: &str) -> Result<String> {
        let draft = serde_json::from_str(draft).map_err(|_| JsError::new("internal"))?;
        write(&self.0.prepare(draft).map_err(to_js)?)
    }

    /// Applies a prepared change after the server stored it.
    pub fn commit(&mut self, record: &str, now_ms: f64) -> Result<()> {
        self.0
            .commit(record_id(record)?, unix_time(now_ms))
            .map_err(to_js)
    }

    /// Erases a prepared change that was not stored.
    pub fn forget(&mut self, record: &str) -> Result<()> {
        self.0.forget(record_id(record)?);
        Ok(())
    }

    /// Opens the history of a record and describes it as JSON.
    #[wasm_bindgen(js_name = openHistory)]
    pub fn open_history(&mut self, record: &str, history: &str) -> Result<String> {
        let view = self
            .0
            .open_history(record_id(record)?, &read(history)?)
            .map_err(to_js)?;
        write(&view)
    }

    /// Erases the open history from memory.
    #[wasm_bindgen(js_name = closeHistory)]
    pub fn close_history(&mut self) {
        self.0.close_history();
    }

    /// One field value from the open history.
    #[wasm_bindgen(js_name = revealOldField)]
    pub fn reveal_old_field(&self, revision: u32, index: usize) -> Result<String> {
        let value = self.0.reveal_old_field(revision.into(), index);
        value.map(str::to_owned).map_err(to_js)
    }

    /// The notes from the open history.
    #[wasm_bindgen(js_name = revealOldNotes)]
    pub fn reveal_old_notes(&self, revision: u32) -> Result<String> {
        let notes = self.0.reveal_old_notes(revision.into());
        notes.map(str::to_owned).map_err(to_js)
    }

    /// Encrypts an earlier revision as a new one, like `prepare`.
    #[wasm_bindgen(js_name = prepareOld)]
    pub fn prepare_old(&mut self, revision: u32) -> Result<String> {
        write(&self.0.prepare_old(revision.into()).map_err(to_js)?)
    }

    /// Records that need attention, as JSON.
    #[wasm_bindgen(js_name = checkHealth)]
    pub fn check_health(&self, now_ms: f64) -> Result<String> {
        write(&self.0.check_health(unix_time(now_ms)))
    }

    /// Marks a record as deleted after the server moved it to the trash.
    #[wasm_bindgen(js_name = markDeleted)]
    pub fn mark_deleted(&mut self, record: &str, now_ms: f64) -> Result<()> {
        let at = Some(unix_time(now_ms));
        self.0.set_deleted(record_id(record)?, at).map_err(to_js)
    }

    /// Marks a record as restored after the server took it out of the trash.
    #[wasm_bindgen(js_name = markRestored)]
    pub fn mark_restored(&mut self, record: &str) -> Result<()> {
        self.0.set_deleted(record_id(record)?, None).map_err(to_js)
    }

    /// The request path of a record.
    #[wasm_bindgen(js_name = recordPath)]
    pub fn record_path(&self, record: &str) -> Result<String> {
        let record = record_id(record)?;
        let (collection, _) = self.0.location(record).map_err(to_js)?;
        Ok(format!("/api/collections/{collection}/records/{record}"))
    }

    /// Requests that move several records to the trash: `[{ method, path, body, records }]`.
    #[wasm_bindgen(js_name = trashRequests)]
    pub fn trash_requests(&self, records: &str) -> Result<String> {
        let records: Vec<Uuid> = serde_json::from_str(records).map_err(|_| internal())?;
        write(&self.0.trash_requests(&records).map_err(to_js)?)
    }

    /// Requests that take records out of the trash, or erase them for good.
    #[wasm_bindgen(js_name = trashedRequests)]
    pub fn trashed_requests(&self, records: &str, erase: bool) -> Result<String> {
        write(
            &self
                .0
                .trashed_requests(&read::<Vec<Uuid>>(records)?, erase)
                .map_err(to_js)?,
        )
    }

    /// Encrypts one change of several records. `change` is JSON.
    #[wasm_bindgen(js_name = changeRequests)]
    pub fn change_requests(&mut self, records: &str, change: &str) -> Result<String> {
        let records: Vec<Uuid> = read(records)?;
        write(
            &self
                .0
                .change_requests(&records, &read(change)?)
                .map_err(to_js)?,
        )
    }

    /// Encrypts copies of several records for another collection.
    #[wasm_bindgen(js_name = moveRequests)]
    pub fn move_requests(&self, records: &str, target: &str) -> Result<String> {
        let records: Vec<Uuid> = read(records)?;
        write(
            &self
                .0
                .move_requests(&records, record_id(target)?)
                .map_err(to_js)?,
        )
    }

    /// The request path that deletes a record.
    #[wasm_bindgen(js_name = deletionPath)]
    pub fn deletion_path(&self, record: &str) -> Result<String> {
        let record = record_id(record)?;
        let (collection, revision) = self.0.location(record).map_err(to_js)?;
        Ok(format!(
            "/api/collections/{collection}/records/{record}?revision={revision}"
        ))
    }

    /// Forgets a record after the server erased it.
    pub fn remove(&mut self, record: &str) -> Result<()> {
        self.0.remove(record_id(record)?);
        Ok(())
    }
}

/// Files that belong to records. They pass as JSON messages like everything else.
#[wasm_bindgen]
impl Vault {
    /// The collection of a record, or where a new one goes.
    pub fn place(&self, record: Option<String>, collection: Option<String>) -> Result<String> {
        let id = |text: Option<String>| text.map(|text| record_id(&text)).transpose();
        let place = self.0.place(id(record)?, id(collection)?).map_err(to_js)?;
        Ok(place.to_string())
    }

    /// Encrypts a new file: `{ id, body }`. A draft can name it once the server has it.
    #[wasm_bindgen(js_name = sealFile)]
    pub fn seal_file(&mut self, name: &str, content: Vec<u8>) -> Result<String> {
        let content = Zeroizing::new(content);
        write(&self.0.seal_file(name, &content).map_err(to_js)?)
    }

    /// Encrypts a stored file again before its record moves: `{ id, body }`.
    #[wasm_bindgen(js_name = copyFile)]
    pub fn copy_file(&mut self, record: &str, file: &str, stored: &str) -> Result<String> {
        let copy = self
            .0
            .copy_file(record_id(record)?, record_id(file)?, &read(stored)?);
        write(&copy.map_err(to_js)?)
    }

    /// Erases the key of a new file, after its record was stored or refused.
    #[wasm_bindgen(js_name = forgetFile)]
    pub fn forget_file(&mut self, file: &str) -> Result<()> {
        self.0.forget_file(record_id(file)?);
        Ok(())
    }

    /// Verifies and decrypts a file of a record, or of a revision in the open history.
    #[wasm_bindgen(js_name = openFile)]
    pub fn open_file(
        &self,
        record: &str,
        revision: Option<u32>,
        file: &str,
        stored: &str,
    ) -> Result<Vec<u8>> {
        let revision = revision.map(u64::from);
        let content = self.0.open_file(
            record_id(record)?,
            revision,
            record_id(file)?,
            &read(stored)?,
        );
        Ok(content.map_err(to_js)?.to_vec())
    }
}

/// Moving records in and out.
#[wasm_bindgen]
impl Vault {
    /// Compares a file with the vault. `targets` is a JSON list with the collection for
    /// each folder, or `null`. Returns the state of each record as JSON.
    #[wasm_bindgen(js_name = compareImport)]
    pub fn compare_import(&self, import: &Import, targets: &str) -> Result<String> {
        let targets: Vec<Option<Uuid>> = serde_json::from_str(targets).map_err(|_| internal())?;
        write(&self.0.compare_import(&import.0, &targets).map_err(to_js)?)
    }

    /// Encrypts one record of a file, like `prepare`.
    #[wasm_bindgen(js_name = prepareImport)]
    pub fn prepare_import(
        &mut self,
        import: &Import,
        entry: usize,
        target: &str,
    ) -> Result<String> {
        let prepared = self.0.prepare_import(&import.0, entry, record_id(target)?);
        write(&prepared.map_err(to_js)?)
    }

    /// Encrypts the records of collections, given as a JSON list, with a passphrase.
    #[wasm_bindgen(js_name = exportRecords)]
    pub fn export_records(&self, collections: &str, passphrase: &str) -> Result<Vec<u8>> {
        let collections: Vec<Uuid> = serde_json::from_str(collections).map_err(|_| internal())?;
        self.0
            .export(&collections, &passphrase.into())
            .map_err(to_js)
    }

    /// The link of an authenticator entry, which contains its key. For a QR code.
    #[wasm_bindgen(js_name = otpLink)]
    pub fn otp_link(&self, record: &str, index: usize) -> Result<String> {
        let otp = self.0.otp(record_id(record)?, index).map_err(to_js)?;
        Ok(otp.to_uri().expose_secret().to_owned())
    }
}

/// An opened file. Calling `free()` erases it.
#[wasm_bindgen]
pub struct Import(CoreImport);

#[wasm_bindgen]
impl Import {
    /// Reads a file of another program or an encrypted export.
    pub fn open(file: Vec<u8>, passphrase: Option<String>) -> Result<Self> {
        let file = Zeroizing::new(file);
        let passphrase = passphrase.map(SecretString::from);
        CoreImport::open(&file, passphrase.as_ref())
            .map(Self)
            .map_err(to_js)
    }

    /// Reads the texts of QR codes, given as a JSON list.
    #[wasm_bindgen(js_name = fromCodes)]
    pub fn from_codes(texts: &str) -> Result<Self> {
        let texts =
            Zeroizing::new(serde_json::from_str::<Vec<String>>(texts).map_err(|_| internal())?);
        Ok(Self(CoreImport::from_codes(&texts).map_err(to_js)?))
    }

    /// Describes the content without concealed values, as JSON.
    pub fn view(&self) -> Result<String> {
        write(&self.0.view())
    }

    /// Who had access in Psono, from the file of an administrator, as JSON.
    pub fn access(&self, file: &[u8], now_ms: f64) -> Result<String> {
        write(&self.0.access(file, unix_time(now_ms)).map_err(to_js)?)
    }
}

/// Working with organizations. Each function returns a JSON message for the server.
#[wasm_bindgen]
impl Vault {
    /// All collections, as JSON.
    pub fn collections(&self) -> Result<String> {
        write(&self.0.collections())
    }

    /// All organizations, as JSON.
    pub fn organizations(&self) -> Result<String> {
        write(&self.0.organizations())
    }

    /// Names of organizations that still have to confirm the account, as JSON.
    pub fn joining(&self) -> Result<String> {
        write(&self.0.joining())
    }

    /// What this client can do for others: `{ requests, suspicious }`.
    pub fn upkeep(&self) -> Result<String> {
        write(&self.0.upkeep().map_err(to_js)?)
    }

    /// Creates an organization.
    #[wasm_bindgen(js_name = createOrganization)]
    pub fn create_organization(&self, name: &str) -> Result<String> {
        write(&self.0.create_organization(name).map_err(to_js)?)
    }

    /// Creates an invitation: `{ message, link }`. The link is not for the server.
    pub fn invite(&self, organization: &str, email: &str, role: &str) -> Result<String> {
        let role = serde_json::from_value(role.into()).map_err(|_| JsError::new("internal"))?;
        let invitation = self
            .0
            .invite(record_id(organization)?, email, role)
            .map_err(to_js)?;
        write(&serde_json::json!({
            "message": invitation.message,
            "link": invitation.link.expose_secret(),
        }))
    }

    /// The request that hands the key of the administrators to someone.
    #[wasm_bindgen(js_name = handOver)]
    pub fn hand_over(&self, organization: &str, account: &str) -> Result<String> {
        let request = self
            .0
            .hand_over(record_id(organization)?, record_id(account)?);
        write(&request.map_err(to_js)?)
    }

    /// Creates the key with which these trustees, a JSON list, can open collections of the
    /// organization.
    #[wasm_bindgen(js_name = setUpRecovery)]
    pub fn set_up_recovery(
        &self,
        organization: &str,
        trustees: &str,
        approvals: u8,
    ) -> Result<String> {
        let trustees: Vec<Uuid> = read(trustees)?;
        let organization = record_id(organization)?;
        let message = self.0.set_up_recovery(organization, &trustees, approvals);
        write(&message.map_err(to_js)?)
    }

    /// Lets the present trustees use the earlier keys of this account: a JSON list of
    /// messages.
    #[wasm_bindgen(js_name = passOnRecovery)]
    pub fn pass_on_recovery(&self, organization: &str) -> Result<String> {
        let messages = self.0.pass_on_recovery(record_id(organization)?);
        write(&messages.map_err(to_js)?)
    }

    /// The request with which a trustee gets the key of a recovered collection.
    #[wasm_bindgen(js_name = openRecovered)]
    pub fn open_recovered(&self, keys: &str) -> Result<String> {
        write(&self.0.open_recovered(&read(keys)?).map_err(to_js)?)
    }

    /// Creates a collection.
    #[wasm_bindgen(js_name = createCollection)]
    pub fn create_collection(
        &self,
        organization: &str,
        parent: Option<String>,
        inherits: bool,
        name: &str,
    ) -> Result<String> {
        let parent = parent.as_deref().map(record_id).transpose()?;
        let organization = record_id(organization)?;
        let message = self
            .0
            .create_collection(organization, parent, inherits, name);
        write(&message.map_err(to_js)?)
    }

    /// Renames a collection.
    #[wasm_bindgen(js_name = renameCollection)]
    pub fn rename_collection(&self, collection: &str, name: &str) -> Result<String> {
        let message = self.0.rename_collection(record_id(collection)?, name);
        write(&message.map_err(to_js)?)
    }

    /// Encrypts a copy of a record for another collection.
    #[wasm_bindgen(js_name = prepareMove)]
    pub fn prepare_move(&self, record: &str, target: &str) -> Result<String> {
        let message = self.0.prepare_move(record_id(record)?, record_id(target)?);
        write(&message.map_err(to_js)?)
    }
}

/// An invitation link that somebody received.
#[wasm_bindgen]
pub struct Invitation(CoreInvitation);

#[wasm_bindgen]
impl Invitation {
    /// Reads a link, or the part behind its `#`.
    pub fn parse(link: &str) -> Result<Self> {
        CoreInvitation::parse(link).map(Self).map_err(to_js)
    }

    /// The message that asks the server what the invitation is for.
    #[wasm_bindgen(getter)]
    pub fn message(&self) -> Result<String> {
        write(&self.0.open())
    }

    /// Allows the invited person to create an account.
    #[wasm_bindgen(getter, js_name = registrationCode)]
    pub fn registration_code(&self) -> String {
        self.0.registration_code()
    }

    /// Accepts with an unlocked account. Takes the server's answer to `message` and
    /// returns the request `{ method, path, body }`.
    pub fn accept(&self, vault: &Vault, details: &str) -> Result<String> {
        write(&self.0.accept(&vault.0, &read(details)?).map_err(to_js)?)
    }
}

/// Creates a random password from rules given as JSON.
#[wasm_bindgen(js_name = generatePassword)]
pub fn generate_password(rules: &str) -> Result<String> {
    let rules = serde_json::from_str(rules).map_err(|_| to_js(ClientError::InvalidRules))?;
    let password = cyphrnex_client::generate_password(&rules).map_err(to_js)?;
    Ok(password.expose_secret().to_owned())
}

/// Creates a random passphrase from rules given as JSON.
#[wasm_bindgen(js_name = generatePassphrase)]
pub fn generate_passphrase(rules: &str) -> Result<String> {
    let rules = serde_json::from_str(rules).map_err(|_| to_js(ClientError::InvalidRules))?;
    let phrase = cyphrnex_client::generate_passphrase(&rules).map_err(to_js)?;
    Ok(phrase.expose_secret().to_owned())
}

/// Estimates how hard a password is to guess, from 0 to 4.
#[wasm_bindgen(js_name = passwordStrength)]
#[must_use]
pub fn password_strength(password: &str) -> u8 {
    cyphrnex_client::password_strength(password, &[])
}

/// Reads all QR codes of an image with one brightness byte per pixel.
#[wasm_bindgen(js_name = readQrCodes)]
#[must_use]
pub fn read_qr_codes(brightness: Vec<u8>, width: usize) -> Vec<String> {
    let brightness = Zeroizing::new(brightness);
    let codes = cyphrnex_client::read_qr_codes(&brightness, width);
    codes
        .iter()
        .map(|text| text.expose_secret().to_owned())
        .collect()
}

#[derive(serde::Serialize)]
struct OtpLinks<'a> {
    links: Vec<&'a str>,
    unusable: usize,
}

/// Takes the texts of QR codes as a JSON list. Returns the `otpauth://` links in them and the
/// number of entries that cannot be used: `{ links, unusable }`.
#[wasm_bindgen(js_name = otpLinks)]
pub fn otp_links(texts: &str) -> Result<String> {
    let texts = Zeroizing::new(serde_json::from_str::<Vec<String>>(texts).map_err(|_| internal())?);
    let (links, unusable) = cyphrnex_client::otp_links(&texts);
    let links: Vec<_> = links.iter().map(ExposeSecret::expose_secret).collect();
    write(&OtpLinks { links, unusable })
}

/// Draws a QR code. Returns `{ size, path }` as JSON.
#[wasm_bindgen(js_name = drawQrCode)]
pub fn draw_qr_code(text: &str) -> Result<String> {
    let drawing = cyphrnex_client::draw_qr_code(text);
    write(&drawing.ok_or_else(|| JsError::new("internal"))?)
}

/// Float-to-integer casts saturate, so negative or invalid times become zero.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn seconds(now_ms: f64) -> u64 {
    (now_ms / 1000.0) as u64
}

#[allow(clippy::cast_possible_truncation)]
fn unix_time(now_ms: f64) -> i64 {
    (now_ms / 1000.0) as i64
}

fn to_js(error: ClientError) -> JsError {
    JsError::new(error_code(error))
}

/// Stable codes the interface translates. Keep in sync with `packages/api-client`.
const fn error_code(error: ClientError) -> &'static str {
    match error {
        ClientError::InvalidEmail => "invalidEmail",
        ClientError::PasswordTooShort => "passwordTooShort",
        ClientError::PasswordTooLong => "passwordTooLong",
        ClientError::PasswordTooWeak => "passwordTooWeak",
        ClientError::InvalidRules => "invalidRules",
        ClientError::RandomUnavailable => "internal",
        ClientError::WrongPassword => "wrongPassword",
        ClientError::InvalidRecoveryCode => "invalidRecoveryCode",
        ClientError::UntrustedServer => "untrustedServer",
        ClientError::UnknownRecord => "unknownRecord",
        // The same as when only the server notices.
        ClientError::Outdated => "conflict",
        ClientError::NotAllowed => "forbidden",
        ClientError::InvalidInvitation => "invalidInvitation",
        ClientError::NoPlace => "noPlace",
        ClientError::PersonalVaultDisabled => "personalVaultDisabled",
        ClientError::MissingTitle => "missingTitle",
        ClientError::TooLarge => "tooLarge",
        ClientError::DuplicateOtp => "duplicateOtp",
        ClientError::PassphraseNeeded => "passphraseNeeded",
        ClientError::WrongPassphrase => "wrongPassphrase",
        ClientError::Import(error) => match error {
            ParseError::TooLarge => "fileTooLarge",
            ParseError::Malformed => "damagedFile",
            ParseError::UnknownFormat => "unknownFormat",
            ParseError::Encrypted => "encryptedFile",
        },
        ClientError::Otp(error) => match error {
            OtpError::InvalidUri => "invalidUri",
            OtpError::UnsupportedType => "unsupportedType",
            OtpError::RepeatedParameter => "repeatedParameter",
            OtpError::MissingSecret => "missingSecret",
            OtpError::InvalidSecret => "invalidSecret",
            OtpError::UnsupportedAlgorithm => "unsupportedAlgorithm",
            OtpError::InvalidDigits => "invalidDigits",
            OtpError::InvalidPeriod => "invalidPeriod",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_milliseconds_and_tolerates_invalid_times() {
        assert_eq!(seconds(59_999.0), 59);
        assert_eq!(seconds(-1.0), 0);
        assert_eq!(seconds(f64::NAN), 0);
    }
}
