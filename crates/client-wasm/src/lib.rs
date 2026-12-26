//! WebAssembly interface of the client core.
//!
//! JavaScript transports messages, as JSON text, and receives opaque handles.
//! Keys stay in WebAssembly memory. Secrets come out one at a time, when a person
//! reveals or copies them.
//!
//! Every function throws an `Error` whose message is a stable code.

use cyphrnex_client::{
    ClientError, ExposeSecret, OtpError, Recovery as CoreRecovery,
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

/// An unlocked vault. Calling `free()` locks it.
#[wasm_bindgen]
pub struct Vault(CoreVault);

#[wasm_bindgen]
impl Vault {
    /// Email address of the account.
    #[wasm_bindgen(getter)]
    pub fn email(&self) -> String {
        self.0.email().to_owned()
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
    pub fn commit(&mut self, record: &str) -> Result<()> {
        self.0.commit(record_id(record)?).map_err(to_js)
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

    /// Forgets a record after the server deleted it.
    pub fn remove(&mut self, record: &str) -> Result<()> {
        self.0.remove(record_id(record)?);
        Ok(())
    }
}

/// Reads a QR code from an image with one brightness byte per pixel.
#[wasm_bindgen(js_name = readQrCode)]
#[must_use]
pub fn read_qr_code(brightness: Vec<u8>, width: usize) -> Option<String> {
    let brightness = Zeroizing::new(brightness);
    cyphrnex_client::read_qr_code(&brightness, width).map(|text| text.expose_secret().to_owned())
}

/// Float-to-integer casts saturate, so negative or invalid times become zero.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn seconds(now_ms: f64) -> u64 {
    (now_ms / 1000.0) as u64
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
        ClientError::WrongPassword => "wrongPassword",
        ClientError::InvalidRecoveryCode => "invalidRecoveryCode",
        ClientError::UntrustedServer => "untrustedServer",
        ClientError::UnknownRecord => "unknownRecord",
        ClientError::MissingTitle => "missingTitle",
        ClientError::TooLarge => "tooLarge",
        ClientError::DuplicateOtp => "duplicateOtp",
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
