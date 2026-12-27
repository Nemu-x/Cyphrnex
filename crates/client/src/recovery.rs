//! Restoring access with the help of an organization, see
//! `docs/adr/0019-organization-recovery.md`.

use std::collections::BTreeSet;

use cyphrnex_crypto::{
    AccountContext, RecoveryContext, RecoveryStatement, SealingKeyPair, SealingPublicKey,
    open_escrow, open_recovery_key, seal_escrow, seal_recovery_key,
};
use cyphrnex_protocol::{
    EnrolRecovery, KeyFor, OrganizationRecovery, RecoveryCredential, RecoveryKeys, RecoveryRequest,
    Role, SetUpRecovery,
};
use cyphrnex_vault::SecretString;
use serde::Serialize;
use uuid::Uuid;

use crate::{
    ClientError, Vault,
    account::{id, recovery_credential},
    organization::{OpenOrganization, Person, array},
};

/// One officer alone must not be enough.
const MIN_OFFICERS: usize = 2;

/// The recovery of an organization, confirmed by its key.
pub(crate) struct OpenRecovery {
    statement: RecoveryStatement,
    stored: OrganizationRecovery,
}

/// How an organization can restore access, for display.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoverySummary {
    /// Changes with key and officers. Agreeing repeats it.
    pub id: Uuid,
    /// Who could read the vaults of those who agree.
    pub officers: Vec<Officer>,
    /// Whether this account is an officer who can act.
    pub officer: bool,
    /// Whether this account agreed, as claimed by the server.
    pub enrolled: bool,
    /// Who agreed. Only known to owners and officers.
    pub members: Vec<Person>,
    /// Open requests.
    pub requests: Vec<RequestSummary>,
}

/// Someone who can restore access.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Officer {
    /// The account.
    pub account: Uuid,
    /// Email address, confirmed by the certificate.
    pub email: String,
    /// Whether the server still accepts them as an officer.
    pub active: bool,
}

/// An attempt to restore access, for display.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestSummary {
    /// The request.
    pub id: Uuid,
    /// Whose access it is.
    pub account: Uuid,
    /// Their email address.
    pub email: String,
    /// Email address of the officer who carries it out.
    pub requester: String,
    /// Email address of the officer who agreed.
    pub approver: Option<String>,
    /// Whether this account carries it out.
    pub own: bool,
    /// Whether this account may agree to it.
    pub approvable: bool,
    /// Whether there is a code already.
    pub prepared: bool,
    /// Unix time.
    pub expires_at: i64,
}

impl OpenRecovery {
    pub(crate) fn verify(
        organization: Uuid,
        open: &OpenOrganization,
        stored: &OrganizationRecovery,
    ) -> Result<Self, ClientError> {
        let statement = RecoveryStatement {
            context: RecoveryContext {
                organization: id(organization),
                recovery: id(stored.id),
            },
            key: SealingPublicKey::from_bytes(array(stored.public_key.as_ref())?),
            officers: stored.officers.iter().copied().map(id).collect(),
        };
        statement.verify(stored.signature.as_ref(), &open.key)?;
        // Without a certificate, nobody could tell a member who the officer is.
        let known = |officer: &Uuid| open.recipient(*officer).is_some();
        if !stored.officers.iter().all(known) {
            return Err(ClientError::UntrustedServer);
        }
        Ok(Self {
            statement,
            stored: stored.clone(),
        })
    }

    fn is_officer(&self, account: Uuid) -> bool {
        self.stored.officers.contains(&account) && !self.stored.inactive.contains(&account)
    }

    pub(crate) fn summary(&self, own: Uuid, open: &OpenOrganization) -> RecoverySummary {
        let email = |account: Uuid| {
            open.recipient(account)
                .map(|person| person.email.clone())
                .unwrap_or_default()
        };
        let officer = self.is_officer(own);
        let request = |request: &RecoveryRequest| RequestSummary {
            id: request.id,
            account: request.account,
            email: email(request.account),
            requester: email(request.requester),
            approver: request.approver.map(email),
            own: request.requester == own,
            approvable: officer
                && request.approver.is_none()
                && request.requester != own
                && request.account != own,
            prepared: request.prepared,
            expires_at: request.expires_at,
        };
        RecoverySummary {
            id: self.stored.id,
            officers: (self.stored.officers.iter())
                .map(|&account| Officer {
                    account,
                    email: email(account),
                    active: !self.stored.inactive.contains(&account),
                })
                .collect(),
            officer,
            enrolled: self.stored.enrolled,
            members: (self.stored.members.iter())
                .map(|&account| Person {
                    account,
                    email: email(account),
                })
                .collect(),
            requests: self.stored.requests.iter().map(request).collect(),
        }
    }
}

impl Vault {
    /// Creates a new recovery key for these officers. Everyone has to agree again.
    pub fn set_up_recovery(
        &self,
        organization: Uuid,
        officers: &[Uuid],
    ) -> Result<SetUpRecovery, ClientError> {
        let open = self.organization(organization)?;
        let administration = open.administration.as_ref();
        let administration = administration
            .filter(|_| open.role == Role::Owner)
            .ok_or(ClientError::NotAllowed)?;
        let officers: BTreeSet<_> = officers.iter().copied().collect();
        if officers.len() < MIN_OFFICERS {
            return Err(ClientError::NotAllowed);
        }
        let recovery = Uuid::new_v4();
        let pair = SealingKeyPair::generate()?;
        let statement = RecoveryStatement {
            context: RecoveryContext {
                organization: id(organization),
                recovery: id(recovery),
            },
            key: pair.public(),
            officers: officers.iter().copied().map(id).collect(),
        };
        let keys = officers
            .into_iter()
            .map(|officer| {
                let recipient = open.recipient(officer).ok_or(ClientError::NotAllowed)?;
                let sealed_key = seal_recovery_key(
                    &pair,
                    &statement.context,
                    id(officer),
                    &recipient.sealing,
                    id(self.account),
                    &self.signing,
                )?;
                Ok(KeyFor {
                    account: officer,
                    sealed_key: sealed_key.into(),
                })
            })
            .collect::<Result<_, ClientError>>()?;
        Ok(SetUpRecovery {
            id: recovery,
            public_key: statement.key.to_bytes().to_vec().into(),
            signature: statement.sign(&administration.signing_key).to_vec().into(),
            keys,
        })
    }

    /// Seals the account key to the recovery key. `recovery` is the version whose officers
    /// the person saw: nobody else may benefit from their consent.
    pub fn enrol_recovery(
        &self,
        organization: Uuid,
        recovery: Uuid,
    ) -> Result<EnrolRecovery, ClientError> {
        let open = self.organization(organization)?;
        let known = open.recovery.as_ref().ok_or(ClientError::NotAllowed)?;
        if known.stored.id != recovery {
            return Err(ClientError::Outdated);
        }
        let (account_key, context) = self.account_key();
        // Officers could not verify a signature with other keys than the certified ones.
        if !open
            .signing_keys(self.account)
            .contains(&self.signing_public())
        {
            return Err(ClientError::UntrustedServer);
        }
        let statement = &known.statement;
        Ok(EnrolRecovery {
            recovery,
            key_version: context.key_version,
            sealed_key: seal_escrow(
                account_key,
                &statement.context,
                context,
                &statement.key,
                &self.signing,
            )?
            .into(),
        })
    }

    /// Opens the account key of a member and protects it with a new code that works once.
    /// The code must reach the member through a channel that the server does not control.
    pub fn recovery_code_for(
        &self,
        organization: Uuid,
        member: Uuid,
        keys: &RecoveryKeys,
    ) -> Result<(RecoveryCredential, SecretString), ClientError> {
        let open = self.organization(organization)?;
        let known = open.recovery.as_ref().ok_or(ClientError::NotAllowed)?;
        let context = &known.statement.context;
        let sender = keys.recovery_key.sender;
        let pair = open
            .signing_keys(sender)
            .into_iter()
            .find_map(|sender_key| {
                open_recovery_key(
                    keys.recovery_key.sealed_key.as_ref(),
                    context,
                    id(self.account),
                    &self.sealing,
                    id(sender),
                    sender_key,
                )
                .ok()
            })
            .filter(|pair| pair.public() == known.statement.key)
            .ok_or(ClientError::UntrustedServer)?;
        let account = AccountContext {
            account: id(member),
            key_version: keys.key_version,
        };
        let account_key = open
            .signing_keys(member)
            .into_iter()
            .find_map(|member_key| {
                let sealed = keys.account_key.as_ref();
                open_escrow(sealed, context, &account, &pair, member_key).ok()
            })
            .ok_or(ClientError::UntrustedServer)?;
        recovery_credential(&account_key, &account)
    }
}
