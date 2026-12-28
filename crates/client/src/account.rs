//! Registration, sign-in and recovery, as sequences of messages.

use cyphrnex_crypto::{
    AccountContext, AccountKey, CollectionContext, CollectionKey, Id, PasskeyKey, RecoveryCode,
    Scope, SealingKeyPair, SigningKeyPair, UnlockKey, encrypt_collection_name, unwrap_account_key,
    unwrap_account_key_with_passkey, unwrap_account_key_with_recovery, wrap_account_key,
    wrap_account_key_for_passkey, wrap_account_key_for_recovery, wrap_personal_key,
};
use cyphrnex_protocol::{
    AccountKeys, Collection, KeyMaterial, LoginChallenge, LoginFinish, LoginStart,
    PasswordChangeFinish, PasswordChangeStart, PasswordCredential, RecoverAccount,
    RecoverChallenge, RecoverFinish, RecoverLookup, RecoverStart, RecoveryCredential,
    RegisterFinish, RegisterStart, RegistrationChallenge, Renewal, Session, normalize_email,
    password::{ClientRegister, ClientSignIn, ExportKey, KdfParams},
};
use cyphrnex_vault::{SecretString, password_strength};
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{ClientError, Vault, protocol, rotation::rotate};

const MIN_PASSWORD_CHARS: usize = 12;
const MAX_PASSWORD_BYTES: usize = 1024;
/// More than 10^8 guesses, each of which costs a full Argon2id run.
const MIN_STRENGTH: u8 = 3;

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

/// `email` is what an attacker would try first.
fn new_password(password: &str, email: &str) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    if password.nfc().count() < MIN_PASSWORD_CHARS {
        return Err(ClientError::PasswordTooShort);
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(ClientError::PasswordTooLong);
    }
    // Everything depends on this one password, so a guessable one is refused.
    if password_strength(password, &[email]) < MIN_STRENGTH {
        return Err(ClientError::PasswordTooWeak);
    }
    Ok(normalize_password(password))
}

fn password_credential(
    exchange: ClientRegister,
    challenge: &RegistrationChallenge,
    account_key: &AccountKey,
    context: &AccountContext,
) -> Result<PasswordCredential, ClientError> {
    let kdf = KdfParams::MINIMUM;
    let (upload, export_key) = exchange.finish(challenge.response.as_ref(), kdf)?;
    let unlock_key = UnlockKey::from_opaque_export_key(&export_key, context.account);
    Ok(PasswordCredential {
        upload: upload.into(),
        kdf,
        wrapped_account_key: wrap_account_key(account_key, &unlock_key, context)?.into(),
    })
}

pub(crate) fn recovery_credential(
    account_key: &AccountKey,
    context: &AccountContext,
) -> Result<(RecoveryCredential, SecretString), ClientError> {
    let code = RecoveryCode::generate()?;
    let key = code.key(context.account);
    let credential = RecoveryCredential {
        verifier: code.proof(context.account).verifier().to_vec().into(),
        wrapped_account_key: wrap_account_key_for_recovery(account_key, &key, context)?.into(),
    };
    Ok((credential, code.to_text()))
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
        let (exchange, request) = ClientRegister::start(&new_password(password, &email)?)?;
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
        let password = password_credential(self.exchange, challenge, &account_key, &context)?;
        let (recovery, code) = recovery_credential(&account_key, &context)?;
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
                previous: Vec::new(),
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
            connection_code: None,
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
        open(account_key, context, session)
    }
}

/// Opens the vault with what the `prf` extension of a passkey returned.
pub fn open_with_passkey(output: &[u8; 32], session: &Session) -> Result<Vault, ClientError> {
    let context = AccountContext {
        account: id(session.account),
        key_version: session.keys.key_version,
    };
    let passkey = PasskeyKey::from_prf_output(output, context.account);
    let account_key =
        unwrap_account_key_with_passkey(session.wrapped_account_key.as_ref(), &passkey, &context)?;
    open(account_key, context, session)
}

/// Lets a passkey open the vault as well.
pub fn wrap_for_passkey(
    vault: &Vault,
    output: &[u8; 32],
) -> Result<protocol::PasskeyKey, ClientError> {
    let (key, context) = vault.account_key();
    let passkey = PasskeyKey::from_prf_output(output, context.account);
    Ok(protocol::PasskeyKey {
        key_version: context.key_version,
        wrapped_account_key: wrap_account_key_for_passkey(key, &passkey, context)?.into(),
    })
}

fn open(
    account_key: AccountKey,
    context: AccountContext,
    session: &Session,
) -> Result<Vault, ClientError> {
    let signing = SigningKeyPair::unwrap(
        session.keys.wrapped_signing_key.as_ref(),
        &account_key,
        &context,
    )?;
    let sealing = SealingKeyPair::unwrap(
        session.keys.wrapped_sealing_key.as_ref(),
        &account_key,
        &context,
    )?;
    Ok(Vault::new(
        session.account,
        session.email.clone(),
        context,
        account_key,
        sealing,
        signing,
    ))
}

/// Replacing the master password of an unlocked vault.
pub struct PasswordChange {
    exchange: ClientRegister,
}

impl PasswordChange {
    /// Checks the new password and returns the first message.
    pub fn start(
        vault: &Vault,
        password: &str,
    ) -> Result<(Self, PasswordChangeStart), ClientError> {
        let (exchange, request) = ClientRegister::start(&new_password(password, vault.email())?)?;
        let message = PasswordChangeStart {
            request: request.into(),
        };
        Ok((Self { exchange }, message))
    }

    /// Protects the unchanged account key with the new password.
    pub fn finish(
        self,
        vault: &Vault,
        challenge: &RegistrationChallenge,
    ) -> Result<PasswordChangeFinish, ClientError> {
        let (account_key, context) = vault.account_key();
        check_account(challenge, context)?;
        Ok(PasswordChangeFinish {
            attempt: challenge.attempt,
            password: password_credential(self.exchange, challenge, account_key, context)?,
            renewal: None,
        })
    }

    /// Also replaces the account key, for when somebody may have known the old password.
    /// Send the message only after the person saved the new recovery code. The vault has to
    /// be unlocked again afterwards.
    pub fn finish_with_new_keys(
        self,
        vault: &Vault,
        challenge: &RegistrationChallenge,
        material: &KeyMaterial,
    ) -> Result<(PasswordChangeFinish, SecretString), ClientError> {
        let (account_key, context) = vault.account_key();
        check_account(challenge, context)?;
        let rotated = rotate(account_key, context, material)?;
        let (recovery, code) = recovery_credential(&rotated.key, &rotated.context)?;
        let password =
            password_credential(self.exchange, challenge, &rotated.key, &rotated.context)?;
        let message = PasswordChangeFinish {
            attempt: challenge.attempt,
            password,
            renewal: Some(Renewal {
                keys: rotated.message,
                recovery,
            }),
        };
        Ok((message, code))
    }
}

/// Otherwise the server could bind the password to another account.
fn check_account(
    challenge: &RegistrationChallenge,
    context: &AccountContext,
) -> Result<(), ClientError> {
    if id(challenge.account) == context.account {
        Ok(())
    } else {
        Err(ClientError::UntrustedServer)
    }
}

/// Creates a new recovery code for an unlocked vault. Send the credential only after
/// the person saved the code.
pub fn renew_recovery_code(
    vault: &Vault,
) -> Result<(RecoveryCredential, SecretString), ClientError> {
    let (account_key, context) = vault.account_key();
    recovery_credential(account_key, context)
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
        let (exchange, request) = ClientRegister::start(&new_password(new_password_text, &email)?)?;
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
        // Officers of an organization who made the code could read the account key. The server
        // does not say whether they did, so the key is always replaced.
        let rotated = rotate(&account_key, &context, &challenge.material)?;
        let (account_key, context) = (&rotated.key, &rotated.context);
        let password = password_credential(self.exchange, registration, account_key, context)?;
        let (recovery, code) = recovery_credential(account_key, context)?;
        let message = RecoverFinish {
            attempt: registration.attempt,
            password,
            recovery,
            keys: rotated.message,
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
            new_password("elevenchars", ""),
            Err(ClientError::PasswordTooShort)
        );
        // Combining marks do not count twice.
        assert_eq!(
            new_password(&"и\u{306}".repeat(11), ""),
            Err(ClientError::PasswordTooShort)
        );
        assert!(new_password("twelve chars and more", "").is_ok());
        assert_eq!(
            new_password("password1234", ""),
            Err(ClientError::PasswordTooWeak)
        );
        assert_eq!(
            new_password("alice@example.com", "alice@example.com"),
            Err(ClientError::PasswordTooWeak)
        );
        assert_eq!(
            new_password(&"a".repeat(1025), ""),
            Err(ClientError::PasswordTooLong)
        );
    }
}
