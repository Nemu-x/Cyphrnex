//! Organizations: whom to trust, and what administrators' clients do for others.

use std::collections::HashMap;

use cyphrnex_crypto::{
    AccountContext, CollectionContext, CollectionKey, Identity, InvitationSecret, Scope,
    SealedCollectionKey, SealingPublicKey, SigningKeyPair, SigningPublicKey,
    decrypt_collection_name, encrypt_collection_name, management_context, pin_organization,
    pinned_organization, unwrap_organization_key, wrap_organization_key, wrap_previous_key,
};
use cyphrnex_protocol::{
    self as protocol, AcceptInvitation, Bytes, ConfirmMember, CreateCollection, CreateOrganization,
    CreateWorkspace, Duties, ExportRule, GiveKeys, IDENTITY_VERSION, InvitationDetails,
    InviteMember, Joining, KeyFor, OpenInvitation, RenameCollection, ReplaceKey, ReportKey, Role,
    SealedKey, SharedCollection, normalize_email,
};
use cyphrnex_vault::{ExposeSecret, SecretString};
use data_encoding::BASE64URL_NOPAD;
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    ClientError, Vault,
    account::id,
    corporate::{OpenRecovery, RecoverySummary},
    vault::{OpenCollection, Shared, with_previous},
};

/// An organization whose key matches the one remembered when joining.
pub(crate) struct OpenOrganization {
    name: String,
    pub(crate) role: Role,
    pub(crate) export_rule: ExportRule,
    pub(crate) key: SigningPublicKey,
    /// Certified keys of each account, the newest last.
    identities: HashMap<Uuid, Vec<Identity>>,
    waiting: u32,
    pub(crate) administration: Option<Administration>,
    pub(crate) recovery: Option<OpenRecovery>,
    duties: Duties,
    workspaces: bool,
    pub(crate) personal_vaults: bool,
    workspace_missing: bool,
    old_agreement: bool,
    /// The key of the administrators was sealed for this account, but does not open.
    unusable: bool,
}

/// What only administrators can open.
pub(crate) struct Administration {
    management_key: CollectionKey,
    pub(crate) signing_key: SigningKeyPair,
    joining: Vec<Joining>,
    lacking: Vec<Uuid>,
}

impl OpenOrganization {
    pub(crate) fn signing_keys(&self, account: Uuid) -> Vec<&SigningPublicKey> {
        let identities = self.identities.get(&account);
        identities
            .into_iter()
            .flatten()
            .map(|identity| &identity.signing)
            .collect()
    }

    pub(crate) fn recipient(&self, account: Uuid) -> Option<&Identity> {
        self.identities.get(&account)?.last()
    }
}

/// An organization for display.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationSummary {
    /// The organization.
    pub id: Uuid,
    /// Its name, as claimed by the server.
    pub name: String,
    /// Role of this account.
    pub role: Role,
    /// Who may export records.
    pub export_rule: ExportRule,
    /// Collections whose key somebody still has to hand over.
    pub waiting: u32,
    /// Everyone with certified keys, also former members.
    pub people: Vec<Person>,
    /// Administrators without the key that they share. Whether they really are
    /// administrators is only claimed by the server, so a person has to decide.
    pub lacking: Vec<Person>,
    /// Tasks of this account in addition to the role.
    pub duties: Duties,
    /// Whether members get a workspace of their own.
    pub workspaces: bool,
    /// Whether members may use their personal vault.
    pub personal_vaults: bool,
    /// This account agreed to the recovery of earlier versions, which opened everything.
    /// Its sealed account key can be erased.
    pub old_agreement: bool,
    /// Who can open the collections of the organization, if anybody.
    pub recovery: Option<RecoverySummary>,
}

/// Someone whose keys were certified.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Person {
    /// The account.
    pub account: Uuid,
    /// Email address, confirmed by the certificate.
    pub email: String,
}

/// A request that still has to be sent.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    /// HTTP method.
    pub method: &'static str,
    /// Path on the server.
    pub path: String,
    /// JSON body.
    pub body: serde_json::Value,
}

/// What this client can do for others right now.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Upkeep {
    /// Each can fail alone, for example because another client was faster.
    pub requests: Vec<Request>,
    /// Addresses of people whose keys do not match their invitation. Someone may have
    /// tampered with them, so they have to be invited again.
    pub suspicious: Vec<String>,
}

/// A new invitation. The server never sees `link`.
pub struct NewInvitation {
    /// The message for the server.
    pub message: InviteMember,
    /// Goes behind the `#` in the address of the web vault.
    pub link: SecretString,
}

/// An invitation link that somebody received.
pub struct Invitation {
    id: Uuid,
    secret: InvitationSecret,
    organization_key: SigningPublicKey,
}

/// Starts the part of an invitation link that browsers do not send.
const LINK_PREFIX: &str = "join=";

pub(crate) fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], ClientError> {
    bytes.try_into().map_err(|_| ClientError::UntrustedServer)
}

pub(crate) fn request(
    method: &'static str,
    path: String,
    body: &impl Serialize,
) -> Result<Request, ClientError> {
    let body = serde_json::to_value(body).map_err(|_| ClientError::UntrustedServer)?;
    Ok(Request { method, path, body })
}

fn shared_context(organization: Uuid, collection: Uuid, key_version: u32) -> CollectionContext {
    CollectionContext {
        scope: Scope::Organization(id(organization)),
        collection: id(collection),
        key_version,
    }
}

impl Invitation {
    /// Reads a link, or the part behind its `#`.
    pub fn parse(text: &str) -> Result<Self, ClientError> {
        let invalid = ClientError::InvalidInvitation;
        let (_, parts) = text.trim().rsplit_once(LINK_PREFIX).ok_or(invalid)?;
        let mut parts = parts.split('.');
        let (Some(invitation), Some(secret), Some(key), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(invalid);
        };
        let key = BASE64URL_NOPAD
            .decode(key.as_bytes())
            .ok()
            .and_then(|key| <[u8; 32]>::try_from(key).ok())
            .ok_or(invalid)?;
        Ok(Self {
            id: invitation.parse().map_err(|_| invalid)?,
            secret: InvitationSecret::parse(secret).map_err(|_| invalid)?,
            organization_key: SigningPublicKey::from_bytes(&key).map_err(|_| invalid)?,
        })
    }

    /// Asks the server what the invitation is for.
    pub fn open(&self) -> OpenInvitation {
        OpenInvitation {
            id: self.id,
            access: self.access(),
        }
    }

    fn access(&self) -> Bytes {
        self.secret.access(id(self.id)).to_vec().into()
    }

    /// Allows the invited person to create an account.
    pub fn registration_code(&self) -> String {
        BASE64URL_NOPAD.encode(self.access().as_ref())
    }

    /// Vouches for the keys of the unlocked account and remembers the organization.
    pub fn accept(
        &self,
        vault: &Vault,
        details: &InvitationDetails,
    ) -> Result<Request, ClientError> {
        if details.email != vault.email {
            return Err(ClientError::InvalidInvitation);
        }
        let identity = vault.identity(details.organization);
        let body = AcceptInvitation {
            access: self.access(),
            vouch: self
                .secret
                .vouch(id(self.id), &identity, &self.organization_key)
                .to_vec()
                .into(),
            pin: pin_organization(
                &self.organization_key,
                id(details.organization),
                &vault.account_key,
                &vault.context,
            )?
            .into(),
            key_version: vault.context.key_version,
        };
        let path = format!("/api/invitations/{}/accept", self.id);
        request("POST", path, &body)
    }
}

impl Vault {
    /// The own keys, as other members have to see them.
    pub(crate) fn identity(&self, organization: Uuid) -> Identity {
        Identity {
            organization: id(organization),
            account: AccountContext {
                key_version: IDENTITY_VERSION,
                ..self.context
            },
            email: self.email.clone(),
            sealing: self.sealing.public(),
            signing: self.signing.public(),
        }
    }

    /// Verifies an organization. Returns how many of its parts were rejected.
    pub(crate) fn open_organization(
        &self,
        organization: &protocol::Organization,
    ) -> Result<(OpenOrganization, usize), ClientError> {
        let key = pinned_organization(
            organization.pin.as_ref(),
            id(organization.id),
            &self.account_key,
            &self.context,
        )?;
        let mut rejected = 0;
        let mut identities = HashMap::<Uuid, Vec<Identity>>::new();
        for certificate in &organization.certificates {
            match certified(organization.id, certificate, &key) {
                Ok(identity) => identities
                    .entry(certificate.account)
                    .or_default()
                    .push(identity),
                Err(_) => rejected += 1,
            }
        }
        for known in identities.values_mut() {
            known.sort_by_key(|identity| identity.account.key_version);
        }
        let mut open = OpenOrganization {
            name: organization.name.clone(),
            role: organization.role,
            export_rule: organization.export_rule,
            key,
            identities,
            waiting: organization.waiting,
            administration: None,
            recovery: None,
            duties: organization.duties.clone(),
            workspaces: organization.workspaces,
            personal_vaults: organization.personal_vaults,
            workspace_missing: organization.workspace_missing,
            old_agreement: organization.old_agreement,
            unusable: false,
        };
        if let Some(recovery) = &organization.recovery {
            match OpenRecovery::verify(organization.id, &open, recovery) {
                Ok(recovery) => open.recovery = Some(recovery),
                Err(_) => rejected += 1,
            }
        }
        if let Some(keys) = &organization.administration
            && let Some(sealed) = &keys.management_key
        {
            match self.open_administration(organization.id, &open, keys, sealed) {
                Ok(administration) => open.administration = Some(administration),
                Err(_) => {
                    open.unusable = true;
                    rejected += 1;
                }
            }
        }
        Ok((open, rejected))
    }

    fn open_administration(
        &self,
        organization: Uuid,
        open: &OpenOrganization,
        keys: &protocol::OrganizationKeys,
        sealed: &SealedKey,
    ) -> Result<Administration, ClientError> {
        let context = management_context(id(organization));
        let management_key = self.open_sealed(open, &context, sealed)?;
        let signing_key = unwrap_organization_key(
            keys.wrapped_signing_key.as_ref(),
            &management_key,
            id(organization),
        )?;
        // Certificates signed with another key would be worthless.
        if signing_key.public() != open.key {
            return Err(ClientError::UntrustedServer);
        }
        Ok(Administration {
            management_key,
            signing_key,
            joining: keys.joining.clone(),
            lacking: keys.lacking.clone(),
        })
    }

    /// Opens a key that a certified member sealed for this account.
    fn open_sealed(
        &self,
        organization: &OpenOrganization,
        context: &CollectionContext,
        sealed: &SealedKey,
    ) -> Result<CollectionKey, ClientError> {
        let key = SealedCollectionKey::from_bytes(sealed.sealed_key.as_ref())?;
        organization
            .signing_keys(sealed.sender)
            .into_iter()
            .find_map(|sender_key| {
                key.open(
                    context,
                    id(self.account),
                    &self.sealing,
                    id(sealed.sender),
                    sender_key,
                )
                .ok()
            })
            .ok_or(ClientError::UntrustedServer)
    }

    /// Only fails if the present key cannot be opened. Anything else that is broken must
    /// not hide the collection: whoever manages it could not repair it any more.
    pub(crate) fn open_shared(
        &self,
        collection: &SharedCollection,
    ) -> Result<(OpenCollection, usize), ClientError> {
        let organization = self
            .organizations
            .get(&collection.organization)
            .filter(|_| collection.id != collection.organization)
            .ok_or(ClientError::UntrustedServer)?;
        let context = shared_context(
            collection.organization,
            collection.id,
            collection.key_version,
        );
        let present = self.open_sealed(organization, &context, &collection.key)?;
        let mut rejected = 0;
        let name = decrypt_collection_name(
            collection.name.as_ref(),
            &present,
            &context,
            collection.name_revision,
        )
        .ok()
        .and_then(|name| String::from_utf8(name.expose_secret().to_vec()).ok())
        .unwrap_or_else(|| {
            rejected += 1;
            String::new()
        });

        let (keys, broken) = with_previous(present, &context, &collection.previous);
        rejected += broken;
        // A workspace has one person, and trustees for a limited time. If the server names
        // others, it is none, and nobody gets a key because of it.
        let mut readers = collection.readers.clone();
        let mut workspace_of = collection.workspace_of;
        if let Some(owner) = workspace_of {
            let recovery = organization.recovery.as_ref();
            readers.retain(|reader| {
                reader.account == owner
                    || recovery.is_some_and(|recovery| recovery.names(reader.account))
            });
            if readers.len() < collection.readers.len() {
                workspace_of = None;
                rejected += 1;
            }
        }
        let open = OpenCollection {
            keys,
            context,
            name,
            writes: collection.writes,
            shared: Some(Shared {
                organization: collection.organization,
                parent: collection.parent,
                name_revision: collection.name_revision,
                shares: collection.shares,
                readers,
                outdated: collection.outdated,
                workspace_of,
                recovered_until: collection.recovered_until,
                sealed_for_recovery: collection.sealed_for_recovery,
            }),
        };
        Ok((open, rejected))
    }

    /// All organizations of the account.
    pub fn organizations(&self) -> Vec<OrganizationSummary> {
        self.organizations
            .iter()
            .map(|(&id, open)| {
                let describe = |account: &Uuid| {
                    Some(Person {
                        account: *account,
                        email: open.recipient(*account)?.email.clone(),
                    })
                };
                let mut people: Vec<_> = open.identities.keys().filter_map(describe).collect();
                people.sort_by(|a, b| a.email.cmp(&b.email));
                let administration = open.administration.iter();
                let lacking = administration
                    .flat_map(|administration| &administration.lacking)
                    .filter_map(describe)
                    .collect();
                OrganizationSummary {
                    id,
                    name: open.name.clone(),
                    role: open.role,
                    export_rule: open.export_rule,
                    waiting: open.waiting,
                    people,
                    lacking,
                    duties: open.duties.clone(),
                    workspaces: open.workspaces,
                    personal_vaults: open.personal_vaults,
                    old_agreement: open.old_agreement,
                    recovery: open
                        .recovery
                        .as_ref()
                        .map(|recovery| recovery.summary(self.account, open)),
                }
            })
            .collect()
    }

    /// Names of organizations that still have to confirm this account.
    pub fn joining(&self) -> &[String] {
        &self.joining
    }

    /// Creates an organization with all of its keys.
    pub fn create_organization(&self, name: &str) -> Result<CreateOrganization, ClientError> {
        let organization = Uuid::new_v4();
        let signing_key = SigningKeyPair::generate()?;
        let management_key = CollectionKey::generate()?;
        let identity = self.identity(organization);
        let context = management_context(id(organization));
        Ok(CreateOrganization {
            id: organization,
            name: name.trim().to_owned(),
            wrapped_signing_key: wrap_organization_key(
                &signing_key,
                &management_key,
                id(organization),
            )?
            .into(),
            management_key: self
                .seal_for(&management_key, &context, &identity)?
                .sealed_key,
            key_version: self.account_key().1.key_version,
            pin: pin_organization(
                &signing_key.public(),
                id(organization),
                &self.account_key,
                &self.context,
            )?
            .into(),
            certificate: identity.certify(&signing_key).to_vec().into(),
        })
    }

    pub(crate) fn seal_for(
        &self,
        key: &CollectionKey,
        context: &CollectionContext,
        recipient: &Identity,
    ) -> Result<KeyFor, ClientError> {
        let account = recipient.account.account;
        let sealed = SealedCollectionKey::seal(
            key,
            context,
            account,
            &recipient.sealing,
            id(self.account),
            &self.signing,
        )?;
        Ok(KeyFor {
            account: Uuid::from_bytes(account.0),
            sealed_key: sealed.to_bytes().into(),
        })
    }

    /// Creates an invitation. Send the link through a channel the server does not
    /// control: whoever controls the link decides whose keys are trusted.
    pub fn invite(
        &self,
        organization: Uuid,
        email: &str,
        role: Role,
    ) -> Result<NewInvitation, ClientError> {
        let email = normalize_email(email).ok_or(ClientError::InvalidEmail)?;
        let open = self.organization(organization)?;
        let administration = open.administration.as_ref();
        let administration = administration.ok_or(ClientError::NotAllowed)?;
        let invitation = Uuid::new_v4();
        let secret = InvitationSecret::generate()?;
        let link = format!(
            "{LINK_PREFIX}{invitation}.{}.{}",
            secret.to_text().expose_secret(),
            BASE64URL_NOPAD.encode(&open.key.to_bytes()),
        );
        Ok(NewInvitation {
            message: InviteMember {
                groups: Vec::new(),
                id: invitation,
                role,
                access_hash: Sha256::digest(secret.access(id(invitation)))
                    .to_vec()
                    .into(),
                wrapped_secret: secret
                    .wrap(
                        &administration.management_key,
                        id(organization),
                        id(invitation),
                        &email,
                    )?
                    .into(),
                email,
            },
            link: link.into(),
        })
    }

    pub(crate) fn organization(
        &self,
        organization: Uuid,
    ) -> Result<&OpenOrganization, ClientError> {
        self.organizations
            .get(&organization)
            .ok_or(ClientError::NotAllowed)
    }

    fn shared(&self, collection: Uuid) -> Result<(&OpenCollection, &Shared), ClientError> {
        self.collections
            .get(&collection)
            .and_then(|open| Some((open, open.shared.as_ref()?)))
            .filter(|(_, shared)| shared.shares)
            .ok_or(ClientError::NotAllowed)
    }

    /// Creates a collection with its first key.
    pub fn create_collection(
        &self,
        organization: Uuid,
        parent: Option<Uuid>,
        inherits: bool,
        name: &str,
    ) -> Result<CreateCollection, ClientError> {
        self.organization(organization)?;
        let name = collection_name(name)?;
        let collection = Uuid::new_v4();
        let context = shared_context(organization, collection, 1);
        let key = CollectionKey::generate()?;
        let own = self.identity(organization);
        Ok(CreateCollection {
            id: collection,
            parent,
            inherits,
            name: encrypt_collection_name(name, &key, &context, 1)?.into(),
            sealed_key: self.seal_for(&key, &context, &own)?.sealed_key,
        })
    }

    /// The own workspace. Nobody can choose its name, so that trustees recognize it.
    fn create_workspace(&self, organization: Uuid) -> Result<CreateWorkspace, ClientError> {
        let created = self.create_collection(organization, None, false, &self.email)?;
        Ok(CreateWorkspace {
            id: created.id,
            name: created.name,
            sealed_key: created.sealed_key,
        })
    }

    /// Renames a collection.
    pub fn rename_collection(
        &self,
        collection: Uuid,
        name: &str,
    ) -> Result<RenameCollection, ClientError> {
        let (open, shared) = self.shared(collection)?;
        let revision = shared.name_revision + 1;
        Ok(RenameCollection {
            key_version: open.context.key_version,
            name: encrypt_collection_name(
                collection_name(name)?,
                open.key()?,
                &open.context,
                revision,
            )?
            .into(),
            name_revision: revision,
        })
    }

    /// Everything this client can do so that others get, or lose, their keys. Send the
    /// requests, load the vault again and repeat until nothing is left.
    pub fn upkeep(&self) -> Result<Upkeep, ClientError> {
        let mut upkeep = Upkeep::default();
        for (organization, open) in &self.organizations {
            if open.unusable {
                let path = format!("/api/organizations/{organization}/management-key/unusable");
                upkeep.requests.push(request("POST", path, &())?);
            }
            if let Some(administration) = &open.administration {
                self.confirm_members(*organization, open, administration, &mut upkeep)?;
            }
            if open.workspace_missing {
                let path = format!("/api/organizations/{organization}/workspace");
                let body = self.create_workspace(*organization)?;
                upkeep.requests.push(request("POST", path, &body)?);
            }
        }
        for &(collection, key_version) in &self.unusable {
            let path = format!("/api/collections/{collection}/keys/unusable");
            let body = ReportKey { key_version };
            upkeep.requests.push(request("POST", path, &body)?);
        }
        for (collection, open) in &self.collections {
            if let Some(shared) = open.shared.as_ref().filter(|shared| shared.shares) {
                upkeep
                    .requests
                    .extend(self.share_keys(*collection, open, shared)?);
            }
        }
        Ok(upkeep)
    }

    fn confirm_members(
        &self,
        organization: Uuid,
        open: &OpenOrganization,
        administration: &Administration,
        upkeep: &mut Upkeep,
    ) -> Result<(), ClientError> {
        for joining in &administration.joining {
            let Ok(identity) = vouched(organization, joining, open, administration) else {
                upkeep.suspicious.push(joining.email.clone());
                continue;
            };
            let certificate = identity.certify(&administration.signing_key).to_vec();
            let body = ConfirmMember {
                key_version: joining.key_version,
                certificate: certificate.into(),
            };
            let path = format!(
                "/api/organizations/{organization}/invitations/{}",
                joining.invitation
            );
            upkeep.requests.push(request("POST", path, &body)?);
        }
        Ok(())
    }

    /// Hands the key of the administrators to someone. With it they decide whose keys
    /// everyone trusts, for ever. A certificate proves whose keys these are, but not that
    /// the person is an administrator, so never do this because the server says so.
    pub fn hand_over(&self, organization: Uuid, account: Uuid) -> Result<Request, ClientError> {
        let open = self.organization(organization)?;
        let administration = open.administration.as_ref();
        let administration = administration.ok_or(ClientError::NotAllowed)?;
        let recipient = open.recipient(account).ok_or(ClientError::NotAllowed)?;
        let context = management_context(id(organization));
        let body = self.seal_for(&administration.management_key, &context, recipient)?;
        let path = format!("/api/organizations/{organization}/management-key");
        request("POST", path, &body)
    }

    /// Replaces the key after someone lost access, or hands it to those who lack it, and to
    /// the trustees of the organization.
    fn share_keys(
        &self,
        collection: Uuid,
        open: &OpenCollection,
        shared: &Shared,
    ) -> Result<Vec<Request>, ClientError> {
        let organization = self.organization(shared.organization)?;
        let path = format!("/api/collections/{collection}/keys");
        let seal = |key: &CollectionKey, context: &CollectionContext, only_missing: bool| {
            shared
                .readers
                .iter()
                .filter(|reader| !(only_missing && reader.has_key))
                .filter_map(|reader| organization.recipient(reader.account))
                .map(|recipient| self.seal_for(key, context, recipient))
                .collect::<Result<Vec<_>, _>>()
        };
        if !shared.outdated {
            let keys = seal(open.key()?, &open.context, true)?;
            let body = GiveKeys {
                key_version: open.context.key_version,
                keys,
            };
            let mut requests = Vec::new();
            if !body.keys.is_empty() {
                requests.push(request("POST", path, &body)?);
            }
            if !shared.sealed_for_recovery
                && let Some(escrow) = self.escrow(organization, open.key()?, &open.context)?
            {
                let path = format!("/api/collections/{collection}/escrow");
                requests.push(request("PUT", path, &escrow)?);
            }
            return Ok(requests);
        }
        let context = CollectionContext {
            key_version: open.context.key_version + 1,
            ..open.context
        };
        let key = CollectionKey::generate()?;
        let revision = shared.name_revision + 1;
        let body = ReplaceKey {
            key_version: context.key_version,
            previous: wrap_previous_key(open.key()?, &key, &context)?.into(),
            name: encrypt_collection_name(&open.name, &key, &context, revision)?.into(),
            name_revision: revision,
            keys: seal(&key, &context, false)?,
            escrow: self.escrow(organization, &key, &context)?,
        };
        Ok(vec![request("PUT", path, &body)?])
    }
}

fn collection_name(name: &str) -> Result<&str, ClientError> {
    let name = name.trim();
    if name.is_empty() {
        Err(ClientError::MissingTitle)
    } else if name.len() > 400 {
        Err(ClientError::TooLarge)
    } else {
        Ok(name)
    }
}

fn certified(
    organization: Uuid,
    certificate: &protocol::Certificate,
    key: &SigningPublicKey,
) -> Result<Identity, ClientError> {
    let identity = Identity {
        organization: id(organization),
        account: AccountContext {
            account: id(certificate.account),
            key_version: certificate.key_version,
        },
        email: certificate.email.clone(),
        sealing: SealingPublicKey::from_bytes(array(certificate.sealing_public_key.as_ref())?),
        signing: SigningPublicKey::from_bytes(&array(certificate.signing_public_key.as_ref())?)?,
    };
    identity.verify_certificate(certificate.signature.as_ref(), key)?;
    Ok(identity)
}

/// The keys of someone who accepted an invitation, if the secret of the link proves them.
fn vouched(
    organization: Uuid,
    joining: &Joining,
    open: &OpenOrganization,
    administration: &Administration,
) -> Result<Identity, ClientError> {
    let secret = InvitationSecret::unwrap(
        joining.wrapped_secret.as_ref(),
        &administration.management_key,
        id(organization),
        id(joining.invitation),
        &joining.email,
    )?;
    let identity = Identity {
        organization: id(organization),
        account: AccountContext {
            account: id(joining.account),
            key_version: joining.key_version,
        },
        email: joining.email.clone(),
        sealing: SealingPublicKey::from_bytes(array(joining.sealing_public_key.as_ref())?),
        signing: SigningPublicKey::from_bytes(&array(joining.signing_public_key.as_ref())?)?,
    };
    secret.verify(
        joining.vouch.as_ref(),
        id(joining.invitation),
        &identity,
        &open.key,
    )?;
    Ok(identity)
}
