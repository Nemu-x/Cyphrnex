//! Master password verification with OPAQUE (RFC 9807), using ristretto255.
//!
//! The server never receives the password. The client also obtains an export key
//! that the server cannot compute.

use opaque_ke::{
    ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest,
    CredentialResponse, Identifiers, RegistrationRequest, RegistrationResponse, RegistrationUpload,
    ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup,
    argon2::{Algorithm, Argon2, Params, Version},
    ciphersuite::CipherSuite,
    errors::InternalError,
    generic_array::{ArrayLength, GenericArray},
    ksf::Ksf,
};
use rand_opaque::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const CONTEXT: &[u8] = b"cyphrnex/v1";

/// Argon2id parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KdfParams {
    /// Memory in KiB.
    pub memory_kib: u32,
    /// Number of passes.
    pub passes: u32,
    /// Number of lanes.
    pub lanes: u32,
}

impl KdfParams {
    /// Used for new passwords, and the least a client accepts.
    pub const MINIMUM: Self = Self {
        memory_kib: 64 * 1024,
        passes: 3,
        lanes: 1,
    };

    /// Whether the values are neither weaker than the minimum nor absurdly
    /// expensive. Otherwise a malicious server could weaken or block clients.
    pub fn is_acceptable(self) -> bool {
        (Self::MINIMUM.memory_kib..=1024 * 1024).contains(&self.memory_kib)
            && (Self::MINIMUM.passes..=16).contains(&self.passes)
            && self.lanes == 1
    }
}

/// Argon2id as OPAQUE's key stretching function.
pub struct Stretch(KdfParams);

impl Default for Stretch {
    fn default() -> Self {
        Self(KdfParams::MINIMUM)
    }
}

impl Ksf for Stretch {
    fn hash<L: ArrayLength<u8>>(
        &self,
        input: GenericArray<u8, L>,
    ) -> Result<GenericArray<u8, L>, InternalError> {
        let params = Params::new(self.0.memory_kib, self.0.passes, self.0.lanes, None)
            .map_err(|_| InternalError::KsfError)?;
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash(input)
    }
}

struct Suite;

impl CipherSuite for Suite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2_opaque::Sha512>;
    type Ksf = Stretch;
}

/// Why a password exchange failed. Deliberately says nothing about the cause.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PasswordError {
    /// A message is malformed or the parameters are not acceptable.
    #[error("the password exchange is invalid")]
    Invalid,
    /// Wrong password, unknown account or a server without the right secret.
    #[error("the password is not accepted")]
    Rejected,
}

type Result<T, E = PasswordError> = std::result::Result<T, E>;

fn invalid<E>(_: E) -> PasswordError {
    PasswordError::Invalid
}

/// 64 bytes only the client can derive from the password.
pub type ExportKey = Zeroizing<[u8; 64]>;

fn export_key(bytes: &[u8]) -> Result<ExportKey> {
    let mut key = Zeroizing::new([0; 64]);
    if bytes.len() != key.len() {
        return Err(PasswordError::Invalid);
    }
    key.copy_from_slice(bytes);
    Ok(key)
}

/// Client side of setting a password.
pub struct ClientRegister {
    password: Zeroizing<Vec<u8>>,
    state: ClientRegistration<Suite>,
}

impl ClientRegister {
    /// Returns the state and the request for the server.
    pub fn start(password: &[u8]) -> Result<(Self, Vec<u8>)> {
        let start = ClientRegistration::<Suite>::start(&mut OsRng, password).map_err(invalid)?;
        let state = Self {
            password: Zeroizing::new(password.to_vec()),
            state: start.state,
        };
        Ok((state, start.message.serialize().to_vec()))
    }

    /// Returns the upload for the server and the export key.
    pub fn finish(self, response: &[u8], kdf: KdfParams) -> Result<(Vec<u8>, ExportKey)> {
        if !kdf.is_acceptable() {
            return Err(PasswordError::Invalid);
        }
        let result = self
            .state
            .finish(
                &mut OsRng,
                &self.password,
                RegistrationResponse::deserialize(response).map_err(invalid)?,
                ClientRegistrationFinishParameters::new(
                    Identifiers::default(),
                    Some(&Stretch(kdf)),
                ),
            )
            .map_err(invalid)?;
        Ok((
            result.message.serialize().to_vec(),
            export_key(&result.export_key)?,
        ))
    }
}

/// Client side of signing in.
pub struct ClientSignIn {
    password: Zeroizing<Vec<u8>>,
    state: ClientLogin<Suite>,
}

impl ClientSignIn {
    /// Returns the state and the request for the server.
    pub fn start(password: &[u8]) -> Result<(Self, Vec<u8>)> {
        let start = ClientLogin::<Suite>::start(&mut OsRng, password).map_err(invalid)?;
        let state = Self {
            password: Zeroizing::new(password.to_vec()),
            state: start.state,
        };
        Ok((state, start.message.serialize().to_vec()))
    }

    /// Returns the finalization for the server and the export key.
    pub fn finish(self, response: &[u8], kdf: KdfParams) -> Result<(Vec<u8>, ExportKey)> {
        if !kdf.is_acceptable() {
            return Err(PasswordError::Invalid);
        }
        let result = self
            .state
            .finish(
                &mut OsRng,
                &self.password,
                CredentialResponse::deserialize(response).map_err(invalid)?,
                ClientLoginFinishParameters::new(
                    Some(CONTEXT),
                    Identifiers::default(),
                    Some(&Stretch(kdf)),
                ),
            )
            .map_err(|_| PasswordError::Rejected)?;
        Ok((
            result.message.serialize().to_vec(),
            export_key(&result.export_key)?,
        ))
    }
}

/// The server's long-term secret. Without it no master password works.
pub struct ServerSecret(ServerSetup<Suite>);

impl ServerSecret {
    /// Creates the secret of a new installation.
    pub fn generate() -> Self {
        Self(ServerSetup::new(&mut OsRng))
    }

    /// Reads [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ServerSetup::deserialize(bytes).map(Self).map_err(invalid)
    }

    /// Returns the binary encoding.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.serialize().to_vec())
    }

    /// Answers a registration request for the credential identified by `id`.
    pub fn register(&self, request: &[u8], id: &[u8]) -> Result<Vec<u8>> {
        let request = RegistrationRequest::deserialize(request).map_err(invalid)?;
        ServerRegistration::<Suite>::start(&self.0, request, id)
            .map(|start| start.message.serialize().to_vec())
            .map_err(invalid)
    }

    /// Answers a sign-in request. Without a `record` the answer is a convincing
    /// fake, so that unknown accounts are not revealed.
    pub fn sign_in(
        &self,
        request: &[u8],
        id: &[u8],
        record: Option<&[u8]>,
    ) -> Result<(ServerSignIn, Vec<u8>)> {
        let record = record
            .map(ServerRegistration::<Suite>::deserialize)
            .transpose()
            .map_err(invalid)?;
        let start = ServerLogin::start(
            &mut OsRng,
            &self.0,
            record,
            CredentialRequest::deserialize(request).map_err(invalid)?,
            id,
            login_parameters(),
        )
        .map_err(invalid)?;
        Ok((
            ServerSignIn(start.state),
            start.message.serialize().to_vec(),
        ))
    }
}

/// Checks a registration upload and returns the record to store.
pub fn registration_record(upload: &[u8]) -> Result<Vec<u8>> {
    let upload = RegistrationUpload::<Suite>::deserialize(upload).map_err(invalid)?;
    Ok(ServerRegistration::finish(upload).serialize().to_vec())
}

/// Server side of one sign-in attempt.
pub struct ServerSignIn(ServerLogin<Suite>);

impl ServerSignIn {
    /// Succeeds only if the client knew the password.
    pub fn finish(self, finalization: &[u8]) -> Result<()> {
        let finalization = CredentialFinalization::deserialize(finalization).map_err(invalid)?;
        self.0
            .finish(finalization, login_parameters())
            .map(|_| ())
            .map_err(|_| PasswordError::Rejected)
    }
}

fn login_parameters() -> ServerLoginParameters<'static, 'static> {
    ServerLoginParameters {
        context: Some(CONTEXT),
        identifiers: Identifiers::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KDF: KdfParams = KdfParams::MINIMUM;

    fn register(server: &ServerSecret, password: &[u8], id: &[u8]) -> (Vec<u8>, ExportKey) {
        let (client, request) = ClientRegister::start(password).unwrap();
        let response = server.register(&request, id).unwrap();
        let (upload, key) = client.finish(&response, KDF).unwrap();
        (registration_record(&upload).unwrap(), key)
    }

    fn sign_in(
        server: &ServerSecret,
        password: &[u8],
        id: &[u8],
        record: Option<&[u8]>,
    ) -> Result<ExportKey> {
        let (client, request) = ClientSignIn::start(password).unwrap();
        let (state, response) = server.sign_in(&request, id, record).unwrap();
        let (finalization, key) = client.finish(&response, KDF)?;
        state.finish(&finalization)?;
        Ok(key)
    }

    #[test]
    fn accepts_only_the_right_password_account_and_server() {
        let server = ServerSecret::from_bytes(&ServerSecret::generate().to_bytes()).unwrap();
        let (record, key) = register(&server, b"correct", b"alice");
        let accepted = |server, password, id, record| sign_in(server, password, id, record);

        assert_eq!(
            accepted(&server, b"correct", b"alice", Some(&record)),
            Ok(key)
        );
        for (password, id, record) in [
            (b"wrong".as_slice(), b"alice".as_slice(), Some(&record)),
            (b"correct", b"bob", Some(&record)),
            (b"correct", b"alice", None),
        ] {
            assert_eq!(
                accepted(&server, password, id, record.map(Vec::as_slice)),
                Err(PasswordError::Rejected)
            );
        }
        // A lost server secret cannot be replaced.
        assert_eq!(
            accepted(
                &ServerSecret::generate(),
                b"correct",
                b"alice",
                Some(&record)
            ),
            Err(PasswordError::Rejected)
        );
    }

    #[test]
    fn server_cannot_weaken_or_exhaust_clients() {
        let change = |memory_kib, passes, lanes| KdfParams {
            memory_kib,
            passes,
            lanes,
        };
        assert!(KDF.is_acceptable());
        assert!(change(128 * 1024, 4, 1).is_acceptable());
        for kdf in [
            change(19 * 1024, 3, 1),
            change(64 * 1024, 2, 1),
            change(u32::MAX, 3, 1),
            change(64 * 1024, u32::MAX, 1),
            change(64 * 1024, 3, 0),
        ] {
            assert!(!kdf.is_acceptable(), "{kdf:?}");
        }
    }
}
