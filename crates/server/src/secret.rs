//! The secret of an installation, stored in a file outside the database.

use std::{fs, io::Write, path::Path};

use cyphrnex_protocol::password::ServerSecret;
use data_encoding::BASE64URL_NOPAD;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::SetupError;

const PREFIX: &str = "cyphrnex-server-secret-1";

pub(crate) struct InstallationSecret {
    /// Verifies master passwords.
    pub(crate) password: ServerSecret,
    /// Derives values that must look random to outsiders.
    key: Zeroizing<[u8; 32]>,
}

impl InstallationSecret {
    fn generate() -> Result<Self, SetupError> {
        let mut key = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *key).map_err(|_| SetupError::Random)?;
        Ok(Self {
            password: ServerSecret::generate(),
            key,
        })
    }

    fn encode(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{PREFIX}:{}:{}\n",
            *Zeroizing::new(BASE64URL_NOPAD.encode(&self.password.to_bytes())),
            *Zeroizing::new(BASE64URL_NOPAD.encode(&*self.key)),
        ))
    }

    fn decode(text: &str) -> Option<Self> {
        let mut parts = text.trim().split(':');
        let (PREFIX, password, key, None) =
            (parts.next()?, parts.next()?, parts.next()?, parts.next())
        else {
            return None;
        };
        let password = Zeroizing::new(BASE64URL_NOPAD.decode(password.as_bytes()).ok()?);
        let key = Zeroizing::new(BASE64URL_NOPAD.decode(key.as_bytes()).ok()?);
        Some(Self {
            password: ServerSecret::from_bytes(&password).ok()?,
            key: Zeroizing::new(key.as_slice().try_into().ok()?),
        })
    }

    fn fingerprint(&self) -> [u8; 32] {
        Sha256::digest(self.encode().as_bytes()).into()
    }

    /// A stable invented identifier, so that asking for an unknown email address
    /// looks like asking for a known one.
    pub(crate) fn invented_account(&self, email: &str) -> Uuid {
        let mut bytes = [0; 16];
        let info = [b"invented-account:", email.as_bytes()];
        let result = Hkdf::<Sha256>::new(None, &*self.key).expand_multi_info(&info, &mut bytes);
        assert!(result.is_ok(), "HKDF output length is fixed and valid");
        uuid::Builder::from_random_bytes(bytes).into_uuid()
    }

    /// Loads the secret, or creates it for a new installation.
    ///
    /// Refuses to start when the database was used with another secret: creating a
    /// new one would silently invalidate every master password.
    pub(crate) async fn load(path: &Path, pool: &PgPool) -> Result<Self, SetupError> {
        let expected: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT secret_fingerprint FROM installation")
                .fetch_optional(pool)
                .await?;
        let secret = match fs::read_to_string(path) {
            Ok(text) => Self::decode(&Zeroizing::new(text)).ok_or(SetupError::SecretMalformed)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if expected.is_some() {
                    return Err(SetupError::SecretMissing);
                }
                let secret = Self::generate()?;
                write_new(path, secret.encode().as_bytes()).map_err(SetupError::SecretFile)?;
                tracing::warn!("created the server secret; include it in backups");
                secret
            }
            Err(error) => return Err(SetupError::SecretFile(error)),
        };
        match expected {
            Some(expected) if expected != secret.fingerprint() => Err(SetupError::SecretMismatch),
            Some(_) => Ok(secret),
            None => {
                sqlx::query("INSERT INTO installation (secret_fingerprint) VALUES ($1)")
                    .bind(secret.fingerprint().to_vec())
                    .execute(pool)
                    .await?;
                Ok(secret)
            }
        }
    }
}

fn write_new(path: &Path, content: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(content)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_round_trips_and_rejects_damage() {
        let secret = InstallationSecret::generate().unwrap();
        let text = secret.encode();
        let read = InstallationSecret::decode(&text).unwrap();
        assert_eq!(read.fingerprint(), secret.fingerprint());
        assert_eq!(read.invented_account("a@b"), secret.invented_account("a@b"));
        assert_ne!(read.invented_account("a@b"), secret.invented_account("c@b"));
        for damaged in [
            "",
            PREFIX,
            &text[..text.len() - 5],
            &format!("{}:x", text.trim()),
        ] {
            assert!(InstallationSecret::decode(damaged).is_none());
        }
    }
}
