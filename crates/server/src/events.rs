//! The log of what happened, for administrators of the server and of organizations.
//!
//! Events are written in the transaction of the change itself: neither exists without
//! the other. They never contain secrets, and names of records or collections only as
//! identifiers, because the server cannot read them.

use axum::{
    Json,
    extract::{Path, Query, State},
};
use cyphrnex_protocol::{Event as Entry, Events};
use serde::Deserialize;
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

use crate::{
    AppState,
    access::{Administrator, Member, Membership},
    error::ApiError,
};

const MAX_PAGE: i64 = 500;

macro_rules! kinds {
    ($($name:ident = $text:literal,)*) => {
        /// What happened. The interface translates these names.
        #[derive(Clone, Copy)]
        pub(crate) enum Kind { $($name,)* }

        impl Kind {
            const fn name(self) -> &'static str {
                match self { $(Self::$name => $text,)* }
            }
        }
    };
}

kinds! {
    // The whole server.
    AccountCreated = "accountCreated",
    SignedIn = "signedIn",
    WrongSecondFactor = "wrongSecondFactor",
    WrongPasskey = "wrongPasskey",
    BackupCodeUsed = "backupCodeUsed",
    ConnectionCodeCreated = "connectionCodeCreated",
    ConnectionCodeUsed = "connectionCodeUsed",
    CompanySignInMissing = "companySignInMissing",
    PasswordChanged = "passwordChanged",
    RecoveryCodeRenewed = "recoveryCodeRenewed",
    AccountKeyReplaced = "accountKeyReplaced",
    AccountRecovered = "accountRecovered",
    FactorsChanged = "factorsChanged",
    FactorsReset = "factorsReset",
    Invited = "invited",
    InvitationWithdrawn = "invitationWithdrawn",
    AccountChanged = "accountChanged",
    AccountDeleted = "accountDeleted",
    PoliciesChanged = "policiesChanged",
    IdentityProviderChanged = "identityProviderChanged",
    IdentityProviderRemoved = "identityProviderRemoved",
    CertificateReplaced = "certificateReplaced",
    MailChanged = "mailChanged",
    MailRemoved = "mailRemoved",
    IdentityLinked = "identityLinked",
    IdentityUnlinked = "identityUnlinked",
    OrganizationCreated = "organizationCreated",
    OrganizationDeleted = "organizationDeleted",
    // One organization.
    OrganizationRenamed = "organizationRenamed",
    RulesChanged = "rulesChanged",
    DutiesChanged = "dutiesChanged",
    WorkspaceCreated = "workspaceCreated",
    SecretsRotated = "secretsRotated",
    ExposureAccepted = "exposureAccepted",
    MemberInvited = "memberInvited",
    MemberInvitationWithdrawn = "memberInvitationWithdrawn",
    InvitationAccepted = "invitationAccepted",
    MemberConfirmed = "memberConfirmed",
    MemberChanged = "memberChanged",
    MemberRemoved = "memberRemoved",
    GroupCreated = "groupCreated",
    GroupChanged = "groupChanged",
    GroupDeleted = "groupDeleted",
    GroupLinked = "groupLinked",
    GroupUnlinked = "groupUnlinked",
    GroupJoined = "groupJoined",
    GroupLeft = "groupLeft",
    CollectionCreated = "collectionCreated",
    CollectionRenamed = "collectionRenamed",
    CollectionDeleted = "collectionDeleted",
    CollectionAccessChanged = "collectionAccessChanged",
    AccessGained = "accessGained",
    AccessLost = "accessLost",
    KeyShared = "keyShared",
    KeyReplaced = "keyReplaced",
    // Others of ADR 0019 may still be in the log, the interface knows them.
    RecoveryAgreementWithdrawn = "recoveryAgreementWithdrawn",
    TrusteeNamed = "trusteeNamed",
    RecoveryKeyPassedOn = "recoveryKeyPassedOn",
    CorporateRecoveryTurnedOff = "corporateRecoveryTurnedOff",
    AccessRecoveryRequested = "accessRecoveryRequested",
    AccessRecoveryApproved = "accessRecoveryApproved",
    AccessRecoveryOpened = "accessRecoveryOpened",
    AccessRecoveryEnded = "accessRecoveryEnded",
    OwnershipHandedOver = "ownershipHandedOver",
    KeyUnusable = "keyUnusable",
    ManagementKeyShared = "managementKeyShared",
    RecordCreated = "recordCreated",
    RecordChanged = "recordChanged",
    RecordDeleted = "recordDeleted",
    RecordRestored = "recordRestored",
    RecordErased = "recordErased",
    RecordMoved = "recordMoved",
}

/// An event about to be written.
pub(crate) struct Event<'a> {
    kind: Kind,
    actor: Option<Uuid>,
    organization: Option<Uuid>,
    collection: Option<Uuid>,
    subject_id: Option<Uuid>,
    subject: &'a str,
    detail: &'a str,
}

impl<'a> Event<'a> {
    /// Something a signed-in account did.
    pub(crate) fn by(actor: Uuid, kind: Kind) -> Self {
        Self {
            actor: Some(actor),
            ..Self::on_server(kind)
        }
    }

    /// Something a command on the server itself did.
    pub(crate) fn on_server(kind: Kind) -> Self {
        Self {
            kind,
            actor: None,
            organization: None,
            collection: None,
            subject_id: None,
            subject: "",
            detail: "",
        }
    }

    pub(crate) fn organization(mut self, id: Uuid) -> Self {
        self.organization = Some(id);
        self
    }

    pub(crate) fn collection(mut self, id: Uuid) -> Self {
        self.collection = Some(id);
        self
    }

    /// Without a name, the email address of the account with this identifier is added.
    pub(crate) fn subject(mut self, id: Uuid) -> Self {
        self.subject_id = Some(id);
        self
    }

    pub(crate) fn name(mut self, name: &'a str) -> Self {
        self.subject = name;
        self
    }

    pub(crate) fn detail(mut self, detail: &'a str) -> Self {
        self.detail = detail;
        self
    }

    pub(crate) async fn record(self, connection: &mut PgConnection) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO events
                (organization_id, actor_id, actor, kind, collection_id, subject_id, subject, detail)
             VALUES ($1, $2, coalesce((SELECT email FROM accounts WHERE id = $2), ''), $3, $4, $5,
                CASE WHEN $6 = '' THEN coalesce((SELECT email FROM accounts WHERE id = $5), '')
                    ELSE $6 END, $7)",
        )
        .bind(self.organization)
        .bind(self.actor)
        .bind(self.kind.name())
        .bind(self.collection)
        .bind(self.subject_id)
        .bind(self.subject)
        .bind(self.detail)
        .execute(connection)
        .await?;
        Ok(())
    }
}

/// Which events to return. Everything is optional and combined.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Filter {
    /// Only events with a smaller number, for the next page.
    before: Option<i64>,
    kind: Option<String>,
    /// Part of the address of the actor, or of the name of the subject.
    person: Option<String>,
    /// Unix times, the second one exclusive.
    from: Option<i64>,
    to: Option<i64>,
    limit: Option<i64>,
}

pub(crate) async fn of_server(
    State(state): State<AppState>,
    _: Administrator,
    Query(filter): Query<Filter>,
) -> Result<Json<Events>, ApiError> {
    load(&state.pool, None, filter).await.map(Json)
}

pub(crate) async fn of_organization(
    State(state): State<AppState>,
    member: Member,
    Path(organization): Path<Uuid>,
    Query(filter): Query<Filter>,
) -> Result<Json<Events>, ApiError> {
    let mut connection = state.pool.acquire().await?;
    Membership::load(&mut connection, &member, organization)
        .await?
        .audits()?;
    load(&state.pool, Some(organization), filter)
        .await
        .map(Json)
}

async fn load(
    pool: &PgPool,
    organization: Option<Uuid>,
    filter: Filter,
) -> Result<Events, ApiError> {
    let limit = filter.limit.unwrap_or(100).clamp(1, MAX_PAGE);
    let rows = sqlx::query(
        "SELECT id, extract(epoch FROM at)::bigint AS at, actor, kind, collection_id, subject_id,
            subject, detail
         FROM events
         WHERE organization_id IS NOT DISTINCT FROM $1
           AND ($2::bigint IS NULL OR id < $2)
           AND ($3::text IS NULL OR kind = $3)
           AND ($4::text IS NULL
                OR strpos(lower(actor), lower($4)) > 0 OR strpos(lower(subject), lower($4)) > 0)
           AND ($5::bigint IS NULL OR at >= to_timestamp($5))
           AND ($6::bigint IS NULL OR at < to_timestamp($6))
         ORDER BY events.id DESC LIMIT $7 + 1",
    )
    .bind(organization)
    .bind(filter.before)
    .bind(filter.kind)
    .bind(filter.person)
    .bind(filter.from)
    .bind(filter.to)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    let limit = usize::try_from(limit).map_err(|_| ApiError::Internal)?;
    let events = rows
        .iter()
        .take(limit)
        .map(|row| {
            Ok(Entry {
                id: row.try_get("id")?,
                at: row.try_get("at")?,
                actor: row.try_get("actor")?,
                kind: row.try_get("kind")?,
                collection: row.try_get("collection_id")?,
                subject_id: row.try_get("subject_id")?,
                subject: row.try_get("subject")?,
                detail: row.try_get("detail")?,
            })
        })
        .collect::<Result<_, sqlx::Error>>()?;
    Ok(Events {
        events,
        more: rows.len() > limit,
    })
}
