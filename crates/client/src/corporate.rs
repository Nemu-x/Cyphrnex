//! Corporate access recovery: how trustees open one collection of their organization, see
//! `docs/adr/0021-ownership-and-corporate-recovery.md`.
//!
//! Only keys of collections of an organization get here. The account key and the personal
//! vault are not even reachable: `cyphrnex_crypto` refuses to seal them.

use std::collections::{BTreeSet, HashSet};

use cyphrnex_crypto::{
    CollectionContext, CollectionKey, RecoveryContext, RecoveryStatement, Scope, SealingKeyPair,
    SealingPublicKey, open_collection_escrow, open_previous_recovery_key, open_trustee_key,
    seal_collection_escrow, seal_previous_recovery_key, seal_trustee_key,
};
use cyphrnex_protocol::{
    CorporateRecovery, EscrowKey, GiveKeys, KeyFor, PassOnRecovery, RecoveredKeys, RecoveryLink,
    Role, SealedKey, SetUpCorporateRecovery,
};
use serde::Serialize;
use uuid::Uuid;

use crate::{
    ClientError, Vault,
    account::id,
    organization::{OpenOrganization, Request, array, request},
};

/// If the only one leaves or forgets the password, everything would be lost.
const MIN_TRUSTEES: usize = 2;

/// The corporate recovery of an organization, confirmed by its key.
pub(crate) struct OpenRecovery {
    statement: RecoveryStatement,
    stored: CorporateRecovery,
}

/// Who can open the collections of an organization, for display.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoverySummary {
    /// Changes with key, trustees and number of approvals.
    pub id: Uuid,
    /// Everyone with the private recovery key.
    pub trustees: Vec<Trustee>,
    /// How many of them have to approve, besides the one who asks. Only the server
    /// enforces it.
    pub approvals: u8,
    /// Whether this account is a trustee who can act.
    pub trustee: bool,
    /// Whether this account should pass on an earlier key, see [`Vault::pass_on_recovery`].
    pub handover: bool,
    /// Requests that wait for this account.
    pub waiting: u32,
}

/// Someone who can open collections.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Trustee {
    /// The account.
    pub account: Uuid,
    /// Email address, confirmed by the certificate.
    pub email: String,
    /// Whether the server still accepts them as a trustee.
    pub active: bool,
}

fn context(organization: Uuid, recovery: Uuid) -> RecoveryContext {
    RecoveryContext {
        organization: id(organization),
        recovery: id(recovery),
    }
}

impl OpenRecovery {
    pub(crate) fn verify(
        organization: Uuid,
        open: &OpenOrganization,
        stored: &CorporateRecovery,
    ) -> Result<Self, ClientError> {
        let statement = RecoveryStatement {
            context: context(organization, stored.id),
            key: SealingPublicKey::from_bytes(array(stored.public_key.as_ref())?),
            trustees: stored.trustees.iter().copied().map(id).collect(),
            approvals: stored.approvals,
            previous: stored.previous.map(id),
        };
        statement.verify(stored.signature.as_ref(), &open.key)?;
        // Without a certificate, nobody could tell who the trustee is.
        let known = |trustee: &Uuid| open.recipient(*trustee).is_some();
        if !stored.trustees.iter().all(known) {
            return Err(ClientError::UntrustedServer);
        }
        Ok(Self {
            statement,
            stored: stored.clone(),
        })
    }

    /// Whether somebody is a trustee, as the organization confirmed.
    pub(crate) fn names(&self, account: Uuid) -> bool {
        self.stored.trustees.contains(&account)
    }

    pub(crate) fn summary(&self, own: Uuid, open: &OpenOrganization) -> RecoverySummary {
        let stored = &self.stored;
        let active = |account: &Uuid| !stored.inactive.contains(account);
        let trustees = stored.trustees.iter().map(|account| Trustee {
            account: *account,
            email: open
                .recipient(*account)
                .map(|person| person.email.clone())
                .unwrap_or_default(),
            active: active(account),
        });
        RecoverySummary {
            id: stored.id,
            trustees: trustees.collect(),
            approvals: stored.approvals,
            trustee: stored.trustees.contains(&own) && active(&own),
            handover: !stored.handovers.is_empty(),
            waiting: stored.waiting,
        }
    }
}

impl Vault {
    /// Creates a new recovery key for these trustees. What was sealed to the key before can
    /// only be opened by them once a trustee of that time passes it on.
    pub fn set_up_recovery(
        &self,
        organization: Uuid,
        trustees: &[Uuid],
        approvals: u8,
    ) -> Result<SetUpCorporateRecovery, ClientError> {
        let open = self.organization(organization)?;
        let administration = open.administration.as_ref();
        let administration = administration
            .filter(|_| open.role == Role::Owner)
            .ok_or(ClientError::NotAllowed)?;
        let trustees: BTreeSet<_> = trustees.iter().copied().collect();
        if trustees.len() < MIN_TRUSTEES.max(usize::from(approvals) + 1) {
            return Err(ClientError::NotAllowed);
        }
        let recovery = Uuid::new_v4();
        let pair = SealingKeyPair::generate()?;
        let previous = open.recovery.as_ref().map(|recovery| recovery.stored.id);
        let statement = RecoveryStatement {
            context: context(organization, recovery),
            key: pair.public(),
            trustees: trustees.iter().copied().map(id).collect(),
            approvals,
            previous: previous.map(id),
        };
        let keys = trustees
            .into_iter()
            .map(|trustee| {
                let recipient = open.recipient(trustee).ok_or(ClientError::NotAllowed)?;
                let sealed_key = seal_trustee_key(
                    &pair,
                    &statement.context,
                    id(trustee),
                    &recipient.sealing,
                    id(self.account),
                    &self.signing,
                )?;
                Ok(KeyFor {
                    account: trustee,
                    sealed_key: sealed_key.into(),
                })
            })
            .collect::<Result<_, ClientError>>()?;
        Ok(SetUpCorporateRecovery {
            id: recovery,
            public_key: statement.key.to_bytes().to_vec().into(),
            approvals,
            previous,
            signature: statement.sign(&administration.signing_key).to_vec().into(),
            keys,
            links: self.links(open, organization, &statement)?,
        })
    }

    /// Earlier private keys of this account, sealed for the trustees of `statement`.
    fn links(
        &self,
        open: &OpenOrganization,
        organization: Uuid,
        statement: &RecoveryStatement,
    ) -> Result<Vec<RecoveryLink>, ClientError> {
        let handovers = open
            .recovery
            .iter()
            .flat_map(|recovery| &recovery.stored.handovers);
        handovers
            .map(|old| {
                let pair = self.trustee_key(open, organization, old.recovery, &old.key)?;
                let sealed_key = seal_previous_recovery_key(
                    &pair,
                    id(old.recovery),
                    &statement.context,
                    &statement.key,
                    id(self.account),
                    &self.signing,
                )?;
                Ok(RecoveryLink {
                    previous: old.recovery,
                    sealed_key: sealed_key.into(),
                })
            })
            .collect()
    }

    /// Lets the present trustees open what was sealed when this account was a trustee.
    /// A person decides that, because it gives others access.
    pub fn pass_on_recovery(&self, organization: Uuid) -> Result<Vec<PassOnRecovery>, ClientError> {
        let open = self.organization(organization)?;
        let present = open.recovery.as_ref().ok_or(ClientError::NotAllowed)?;
        let links = self.links(open, organization, &present.statement)?;
        Ok(links
            .into_iter()
            .map(|link| PassOnRecovery {
                recovery: present.stored.id,
                link,
            })
            .collect())
    }

    /// The private key of one version, sealed for this account.
    fn trustee_key(
        &self,
        open: &OpenOrganization,
        organization: Uuid,
        recovery: Uuid,
        sealed: &SealedKey,
    ) -> Result<SealingKeyPair, ClientError> {
        open.signing_keys(sealed.sender)
            .into_iter()
            .find_map(|sender_key| {
                open_trustee_key(
                    sealed.sealed_key.as_ref(),
                    &context(organization, recovery),
                    id(self.account),
                    &self.sealing,
                    id(sealed.sender),
                    sender_key,
                )
                .ok()
            })
            .ok_or(ClientError::UntrustedServer)
    }

    /// Seals the key of a collection for the trustees, if the organization has any.
    pub(crate) fn escrow(
        &self,
        open: &OpenOrganization,
        key: &CollectionKey,
        collection: &CollectionContext,
    ) -> Result<Option<EscrowKey>, ClientError> {
        let Some(recovery) = &open.recovery else {
            return Ok(None);
        };
        let sealed_key = seal_collection_escrow(
            key,
            &recovery.statement.context,
            collection,
            &recovery.statement.key,
            id(self.account),
            &self.signing,
        )?;
        Ok(Some(EscrowKey {
            recovery: recovery.stored.id,
            key_version: collection.key_version,
            sealed_key: sealed_key.into(),
        }))
    }

    /// Opens the key of the collection of an approved request, and seals it for this account.
    /// Send the request and load the vault again. [`ClientError::UntrustedServer`] means that
    /// the sealed key is damaged, which the caller should report.
    pub fn open_recovered(&self, keys: &RecoveredKeys) -> Result<Request, ClientError> {
        let untrusted = ClientError::UntrustedServer;
        let organization = keys.organization;
        let open = self.organization(organization)?;
        let present = open.recovery.as_ref().ok_or(ClientError::NotAllowed)?;
        let mut version = present.stored.id;
        let mut pair = self.trustee_key(open, organization, version, &keys.trustee_key)?;
        // The organization confirmed this one.
        if pair.public() != present.statement.key {
            return Err(untrusted);
        }
        let mut visited = HashSet::from([version]);
        for link in &keys.links {
            if link.recovery != version || !visited.insert(link.previous) {
                return Err(untrusted);
            }
            pair = open
                .signing_keys(link.key.sender)
                .into_iter()
                .find_map(|sender_key| {
                    open_previous_recovery_key(
                        link.key.sealed_key.as_ref(),
                        id(link.previous),
                        &context(organization, version),
                        &pair,
                        id(link.key.sender),
                        sender_key,
                    )
                    .ok()
                })
                .ok_or(untrusted)?;
            version = link.previous;
        }
        if version != keys.recovery {
            return Err(untrusted);
        }
        let collection = CollectionContext {
            scope: Scope::Organization(id(organization)),
            collection: id(keys.collection),
            key_version: keys.key_version,
        };
        let key = open
            .signing_keys(keys.escrow.sender)
            .into_iter()
            .find_map(|sender_key| {
                open_collection_escrow(
                    keys.escrow.sealed_key.as_ref(),
                    &context(organization, version),
                    &collection,
                    &pair,
                    id(keys.escrow.sender),
                    sender_key,
                )
                .ok()
            })
            .ok_or(untrusted)?;
        let own = self.identity(organization);
        let body = GiveKeys {
            key_version: keys.key_version,
            keys: vec![self.seal_for(&key, &collection, &own)?],
        };
        let path = format!("/api/collections/{}/keys", keys.collection);
        request("POST", path, &body)
    }
}
