//! Files that belong to records, see ADR 0018.
//!
//! Each is encrypted with `age` for a key pair of its own. The private key, the name and the
//! hash of the encrypted file stand in the encrypted and signed record.

use std::{
    io::{Read, Write},
    iter,
};

use cyphrnex_protocol::{AttachmentData, MAX_ATTACHMENT_MIB};
use cyphrnex_vault::{Attachment, ExposeSecret, SecretString};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{ClientError, Vault};

const MAX_NAME: usize = 200;

/// A file for display, without its key.
#[derive(Clone, Debug, Serialize)]
pub struct AttachmentSummary {
    /// The file.
    pub id: Uuid,
    /// A name that is safe to show and to save under.
    pub name: String,
    /// Length of the content in bytes.
    pub size: u64,
}

/// An encrypted file for the server.
#[derive(Debug, Serialize)]
pub struct SealedFile {
    /// Its new identifier.
    pub id: Uuid,
    /// The message.
    pub body: AttachmentData,
}

/// Waits for the record that will use it.
pub(crate) struct NewFile {
    pub(crate) file: Attachment,
    /// The file it replaces when a record moves.
    pub(crate) copy_of: Option<Uuid>,
}

/// Names come from other people: without folders, and without characters that hide the
/// ending, such as those that turn the direction of writing.
pub(crate) fn file_name(name: &str) -> String {
    let is_deceptive = |c: char| {
        c.is_control()
            || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
    };
    let name: String = name
        .chars()
        .map(|c| if is_deceptive(c) { '_' } else { c })
        .collect();
    let name = name.trim().trim_end_matches('.');
    if name.is_empty() {
        return "file".to_owned();
    }
    let length = name.chars().count();
    // The ending says what kind of file it is.
    name.chars().skip(length.saturating_sub(MAX_NAME)).collect()
}

// The library recommends keys that also resist quantum computers. Here nobody learns the public
// key: it is in no file, and the private one only in the encrypted record. See ADR 0018.
#[allow(deprecated)]
fn encrypt(content: &[u8]) -> Result<(Vec<u8>, SecretString), ClientError> {
    let failed = ClientError::RandomUnavailable;
    let identity = age::x25519::Identity::generate();
    let recipient = identity.to_public();
    let encryptor = age::Encryptor::with_recipients(iter::once(&recipient as &dyn age::Recipient))
        .map_err(|_| failed)?;
    let mut data = Vec::with_capacity(content.len() + content.len() / 1000 + 1000);
    let mut writer = encryptor.wrap_output(&mut data).map_err(|_| failed)?;
    writer.write_all(content).map_err(|_| failed)?;
    writer.finish().map_err(|_| failed)?;
    Ok((data, identity.to_string()))
}

/// The hash makes sure that it is exactly the file that the author of the record meant.
fn decrypt(file: &Attachment, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, ClientError> {
    let wrong = ClientError::UntrustedServer;
    if <[u8; 32]>::from(Sha256::digest(data)) != file.hash {
        return Err(wrong);
    }
    let identity: age::x25519::Identity = file.key.expose_secret().parse().map_err(|_| wrong)?;
    let mut reader = age::Decryptor::new(data)
        .and_then(|decryptor| decryptor.decrypt(iter::once(&identity as &dyn age::Identity)))
        .map_err(|_| wrong)?;
    // Never longer than the encrypted file, so it does not grow and leave copies in memory.
    let mut content = Zeroizing::new(Vec::with_capacity(data.len()));
    reader.read_to_end(&mut content).map_err(|_| wrong)?;
    if u64::try_from(content.len()) != Ok(file.size) {
        return Err(wrong);
    }
    Ok(content)
}

impl Vault {
    fn keep_file(
        &mut self,
        name: String,
        content: &[u8],
        copy_of: Option<Uuid>,
    ) -> Result<SealedFile, ClientError> {
        if content.len() > (MAX_ATTACHMENT_MIB as usize) << 20 {
            return Err(ClientError::TooLarge);
        }
        let (data, key) = encrypt(content)?;
        let file = Attachment {
            id: Uuid::new_v4(),
            name,
            size: content.len() as u64,
            hash: Sha256::digest(&data).into(),
            key,
        };
        let id = file.id;
        self.new_files.insert(id, NewFile { file, copy_of });
        Ok(SealedFile {
            id,
            body: AttachmentData { data: data.into() },
        })
    }

    /// Encrypts a new file. Once the server has it, a draft can name it. Call
    /// [`Self::forget_file`] when the record is stored, or will not be.
    pub fn seal_file(&mut self, name: &str, content: &[u8]) -> Result<SealedFile, ClientError> {
        self.keep_file(file_name(name), content, None)
    }

    /// Encrypts a stored file again for a record that moves to other readers. Afterwards
    /// [`Self::prepare_move`] uses the copy.
    pub fn copy_file(
        &mut self,
        record: Uuid,
        file: Uuid,
        stored: &AttachmentData,
    ) -> Result<SealedFile, ClientError> {
        let known = self.file(record, None, file)?;
        let content = decrypt(known, stored.data.as_ref())?;
        let name = known.name.clone();
        self.new_files.retain(|_, new| new.copy_of != Some(file));
        self.keep_file(name, &content, Some(file))
    }

    /// Erases the key of a new file.
    pub fn forget_file(&mut self, file: Uuid) {
        self.new_files.remove(&file);
    }

    /// Verifies and decrypts a file of a record, or of a revision in the open history.
    pub fn open_file(
        &self,
        record: Uuid,
        revision: Option<u64>,
        file: Uuid,
        stored: &AttachmentData,
    ) -> Result<Zeroizing<Vec<u8>>, ClientError> {
        decrypt(self.file(record, revision, file)?, stored.data.as_ref())
    }

    fn file(
        &self,
        record: Uuid,
        revision: Option<u64>,
        file: Uuid,
    ) -> Result<&Attachment, ClientError> {
        let unknown = ClientError::UnknownRecord;
        let item = match revision {
            None => &self.entries.get(&record).ok_or(unknown)?.item,
            Some(revision) => {
                let (owner, entry) = self.old_entry(revision)?;
                if owner != record {
                    return Err(unknown);
                }
                &entry.item
            }
        };
        item.attachments
            .iter()
            .find(|known| known.id == file)
            .ok_or(unknown)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn sealed(content: &[u8]) -> (Attachment, Vec<u8>) {
        let (data, key) = encrypt(content).unwrap();
        let file = Attachment {
            id: Uuid::nil(),
            name: String::new(),
            size: content.len() as u64,
            hash: Sha256::digest(&data).into(),
            key,
        };
        (file, data)
    }

    #[test]
    fn files_of_every_length_survive() {
        // Around the length of the parts that age encrypts.
        for length in [0, 1, 65_535, 65_536, 65_537, 200_000] {
            let content: Vec<u8> = (0..length).map(|n: u32| n.to_le_bytes()[0]).collect();
            let (file, data) = sealed(&content);
            assert_eq!(*decrypt(&file, &data).unwrap(), content);
            assert!(data.len() as u64 <= cyphrnex_protocol::encrypted_length(file.size));
            assert!(length < 16 || !data.windows(16).any(|part| part == &content[..16]));
        }
    }

    /// Made by `age` 1.3.2 with a key that was never used for anything else. This keeps stored
    /// files readable without this project.
    #[test]
    fn files_of_the_age_program_open() {
        let data = data_encoding::BASE64
            .decode(b"YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBTeFM3UE5LalZJZWdHL1IxMm52K3ZGWlBvMnlmWTRVaG1XOURLcEZHcmhJCkE0dzVqaGYxWnVPTnZxeDlWNXhnMmluaGZ1TnRBK3dqM2RiRDVUb1l2NlEKLS0tIHk2VEkvb0RoK1lzczFjMU1jaEJidVA1eW5WNDRMMjVidE4wWXpseXMxbW8K9kR3dRIytIW9FtjkhMK9Hs0ZVQUkSd4VA/iaST11csTi3nrpOhvnT6AiOzX9xnWVF6j6FfzX0mY/lVo=")
            .unwrap();
        let key = concat!(
            "AGE-SECRET-",
            "KEY-1KLYGKKK86DEP24DVUAHAKQ6GUN9ATN0ADUFFWYSKZKR26D6GNZZQKM7AY5"
        );
        let file = Attachment {
            id: Uuid::nil(),
            name: String::new(),
            size: 27,
            hash: Sha256::digest(&data).into(),
            key: key.into(),
        };
        assert_eq!(
            *decrypt(&file, &data).unwrap(),
            b"synthetic content of a file"
        );
    }

    /// The other direction, which `docs/TESTING.md` explains.
    #[test]
    #[ignore = "writes a file for the age program"]
    fn write_a_file_for_the_age_program() {
        let (file, data) = sealed(b"synthetic content of a file");
        let folder = std::path::PathBuf::from(std::env::var("OUTPUT").unwrap());
        std::fs::write(folder.join("file.age"), data).unwrap();
        std::fs::write(folder.join("key"), file.key.expose_secret()).unwrap();
    }

    #[test]
    fn the_same_content_never_looks_the_same() {
        let (one, first) = sealed(b"synthetic");
        let (two, second) = sealed(b"synthetic");
        assert_ne!(first, second);
        assert_ne!(one.key.expose_secret(), two.key.expose_secret());
    }

    #[test]
    fn exchanged_changed_and_shortened_files_are_refused() {
        let (file, data) = sealed(b"synthetic");
        let (_, other) = sealed(b"synthetic");
        let mut changed = data.clone();
        *changed.last_mut().unwrap() ^= 1;
        for wrong in [&other[..], &changed, &data[..data.len() - 1], b""] {
            let error = decrypt(&file, wrong).unwrap_err();
            assert_eq!(error, ClientError::UntrustedServer);
            // The format notices it as well, without the hash.
            let hash = Sha256::digest(wrong).into();
            let accepting = Attachment {
                hash,
                ..file.clone()
            };
            assert!(decrypt(&accepting, wrong).is_err());
        }
        let longer = Attachment { size: 10, ..file };
        assert!(decrypt(&longer, &data).is_err());
    }

    #[test]
    fn names_cannot_deceive() {
        for (name, expected) in [
            ("Ключ 1.pem", "Ключ 1.pem"),
            ("../../etc/passwd", ".._.._etc_passwd"),
            ("C:\\a.txt", "C__a.txt"),
            ("invoice\u{202e}fdp.exe", "invoice_fdp.exe"),
            ("a\r\nb.", "a__b"),
            ("  ", "file"),
            ("..", "file"),
        ] {
            assert_eq!(file_name(name), expected);
        }
        let long = file_name(&format!("{}.pdf", "a".repeat(500)));
        assert!(long.ends_with(".pdf") && long.len() == MAX_NAME);
    }
}
