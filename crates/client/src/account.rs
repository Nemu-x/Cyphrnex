//! Registration, sign-in and recovery, as sequences of messages.

use cyphrnex_crypto::{
    AccountContext, AccountKey, CollectionContext, CollectionKey, Id, RecoveryCode, Scope,
    SealingKeyPair, SigningKeyPair, UnlockKey, encrypt_collection_name, unwrap_account_key,
    unwrap_account_key_with_recovery, wrap_account_key, wrap_account_key_for_recovery,
    wrap_personal_key,
};
use cyphrnex_protocol::{
    AccountKeys, Collection, LoginChallenge, LoginFinish, LoginStart, PasswordCredential,
    RecoverAccount, RecoverChallenge, RecoverFinish, RecoverLookup, RecoverStart,
    RecoveryCredential, RegisterFinish, RegisterStart, RegistrationChallenge, Session,
    normalize_email,
    password::{ClientRegister, ClientSignIn, ExportKey, KdfParams},
};
use cyphrnex_vault::SecretString;
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{ClientError, Vault};

const MIN_PASSWORD_CHARS: usize = 12;
const MAX_PASSWORD_BYTES: usize = 1024;

pub(crate) fn id(uuid: Uuid) -> Id {
    Id(uuid.into_bytes())
}

fn email(text: &str) -> Result<String, ClientError> {
    normalize_email(text).ok_or(ClientError::InvalidEmail)
}

/// The same password can be encoded in several ways, depending on the device.
/// NFC follows the OpaqueString profile of RFC 8265.
fn normalize_password(password: &str) -> Zeroizing<Vec<u8>> {
    // Large enough that it never grows and leaves copies behind.
    let mut normalized = Zeroizing::new(String::with_capacity(password.len() * 3));
    normalized.extend(password.nfc());
    Zeroizing::new(normalized.as_bytes().to_vec())
}

fn new_password(password: &str) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    if password.nfc().count() < MIN_PASSWORD_CHARS {
        return Err(ClientError::PasswordTooShort);
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(ClientError::PasswordTooLong);
    }
    Ok(normalize_password(password))
}

/// Finishes the password exchange and creates both ways to open the account key.
fn credentials(
    exchange: ClientRegister,
    challenge: &RegistrationChallenge,
    account_key: &AccountKey,
    context: &AccountContext,
) -> Result<(PasswordCredential, RecoveryCredential, SecretString), ClientError> {
    let kdf = KdfParams::MINIMUM;
    let (upload, export_key) = exchange.finish(challenge.response.as_ref(), kdf)?;
    let unlock_key = UnlockKey::from_opaque_export_key(&export_key, context.account);
    let code = RecoveryCode::generate()?;
    Ok((
        PasswordCredential {
            upload: upload.into(),
            kdf,
            wrapped_account_key: wrap_account_key(account_key, &unlock_key, context)?.into(),
        },
        RecoveryCredential {
            verifier: code.proof(context.account).verifier().to_vec().into(),
            wrapped_account_key: wrap_account_key_for_recovery(
                account_key,
                &code.key(context.account),
                context,
            )?
            .into(),
        },
        code.to_text(),
    ))
}

/// Creating an account.
pub struct Registration {
    exchange: ClientRegister,
}

impl Registration {
    /// Checks the input and returns the first message.
    pub fn start(
        email_text: &str,
        registration_code: &str,
        password: &str,
    ) -> Result<(Self, RegisterStart), ClientError> {
        let email = email(email_text)?;
        let (exchange, request) = ClientRegister::start(&new_password(password)?)?;
        let message = RegisterStart {
            email,
            registration_code: registration_code.trim().to_owned(),
            request: request.into(),
        };
        Ok((Self { exchange }, message))
    }

    /// Creates all keys. The message must only be sent after the person confirmed
    /// that the returned recovery code was saved.
    pub fn finish(
        self,
        challenge: &RegistrationChallenge,
        vault_name: &str,
    ) -> Result<(RegisterFinish, SecretString), ClientError> {
        let context = AccountContext {
            account: id(challenge.account),
            key_version: 1,
        };
        let account_key = AccountKey::generate()?;
        let (password, recovery, code) =
            credentials(self.exchange, challenge, &account_key, &context)?;
        let sealing = SealingKeyPair::generate()?;
        let signing = SigningKeyPair::generate()?;

        let collection = Uuid::new_v4();
        let collection_context = CollectionContext {
            scope: Scope::Personal(context.account),
            collection: id(collection),
            key_version: 1,
        };
        let collection_key = CollectionKey::generate()?;
        let message = RegisterFinish {
            attempt: challenge.attempt,
            password,
            recovery,
            keys: AccountKeys {
                key_version: context.key_version,
                sealing_public_key: sealing.public().to_bytes().to_vec().into(),
                wrapped_sealing_key: sealing.wrap(&account_key, &context)?.into(),
                signing_public_key: signing.public().to_bytes().to_vec().into(),
                wrapped_signing_key: signing.wrap(&account_key, &context)?.into(),
            },
            personal: Collection {
                id: collection,
                key_version: collection_context.key_version,
                wrapped_key: wrap_personal_key(
                    &collection_key,
                    &collection_context,
                    &account_key,
                    &context,
                )?
                .into(),
                name: encrypt_collection_name(vault_name, &collection_key, &collection_context, 1)?
                    .into(),
                name_revision: 1,
            },
        };
        Ok((message, code))
    }
}

/// Signing in, up to the proof for the server.
pub struct SignIn {
    exchange: ClientSignIn,
}

impl SignIn {
    /// Returns the first message.
    pub fn start(email_text: &str, password: &str) -> Result<(Self, LoginStart), ClientError> {
        let email = email(email_text)?;
        if password.len() > MAX_PASSWORD_BYTES {
            return Err(ClientError::WrongPassword);
        }
        let (exchange, request) = ClientSignIn::start(&normalize_password(password))?;
        let message = LoginStart {
            email,
            request: request.into(),
        };
        Ok((Self { exchange }, message))
    }

    /// Fails here if the password is wrong or the server is not the right one.
    pub fn finish(self, challenge: &LoginChallenge) -> Result<(Unlock, LoginFinish), ClientError> {
        let (finalization, export_key) = self
            .exchange
            .finish(challenge.response.as_ref(), challenge.kdf)?;
        let message = LoginFinish {
            attempt: challenge.attempt,
            finalization: finalization.into(),
        };
        Ok((Unlock { export_key }, message))
    }
}

/// A verified master password, waiting for the encrypted account keys.
pub struct Unlock {
    export_key: ExportKey,
}

impl Unlock {
    /// Opens the account keys and returns the still empty vault.
    pub fn open(self, session: &Session) -> Result<Vault, ClientError> {
        let context = AccountContext {
            account: id(session.account),
            key_version: session.keys.key_version,
        };
        let unlock_key = UnlockKey::from_opaque_export_key(&self.export_key, context.account);
        let account_key =
            unwrap_account_key(session.wrapped_account_key.as_ref(), &unlock_key, &context)?;
        let signing = SigningKeyPair::unwrap(
            session.keys.wrapped_signing_key.as_ref(),
            &account_key,
            &context,
        )?;
        Ok(Vault::new(
            session.account,
            session.email.clone(),
            context,
            account_key,
            signing,
        ))
    }
}

/// Setting a new master password with a recovery code.
pub struct Recovery {
    code: RecoveryCode,
    exchange: ClientRegister,
    request: Vec<u8>,
}

impl Recovery {
    /// Checks the input and returns the first message.
    pub fn start(
        email_text: &str,
        code: &str,
        new_password_text: &str,
    ) -> Result<(Self, RecoverLookup), ClientError> {
        let email = email(email_text)?;
        let code = RecoveryCode::parse(code)?;
        let (exchange, request) = ClientRegister::start(&new_password(new_password_text)?)?;
        let state = Self {
            code,
            exchange,
            request,
        };
        Ok((state, RecoverLookup { email }))
    }

    /// Proves knowledge of the code for the account.
    pub fn prove(&self, lookup: &RecoverAccount) -> RecoverStart {
        RecoverStart {
            account: lookup.account,
            proof: self.code.proof(id(lookup.account)).expose().to_vec().into(),
            request: self.request.clone().into(),
        }
    }

    /// Opens the account key and protects it with the new password and a new code.
    /// Send the message only after the person saved the new code.
    pub fn finish(
        self,
        challenge: &RecoverChallenge,
    ) -> Result<(RecoverFinish, SecretString), ClientError> {
        let registration = &challenge.registration;
        let context = AccountContext {
            account: id(registration.account),
            key_version: challenge.key_version,
        };
        let account_key = unwrap_account_key_with_recovery(
            challenge.wrapped_account_key.as_ref(),
            &self.code.key(context.account),
            &context,
        )?;
        let (password, recovery, code) =
            credentials(self.exchange, registration, &account_key, &context)?;
        let message = RecoverFinish {
            attempt: registration.attempt,
            password,
            recovery,
        };
        Ok((message, code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_encodings_are_equivalent() {
        // "й" as one character, and as "и" with a combining mark.
        assert_eq!(
            normalize_password("Мой пароль"),
            normalize_password("Мои\u{306} пароль")
        );
        assert_ne!(normalize_password("Пароль"), normalize_password("пароль"));
    }

    #[test]
    fn new_passwords_have_limits() {
        assert_eq!(
            new_password("elevenchars"),
            Err(ClientError::PasswordTooShort)
        );
        // Combining marks do not count twice.
        assert_eq!(
            new_password(&"и\u{306}".repeat(11)),
            Err(ClientError::PasswordTooShort)
        );
        assert!(new_password("twelve chars").is_ok());
        assert_eq!(
            new_password(&"a".repeat(1025)),
            Err(ClientError::PasswordTooLong)
        );
    }
}
