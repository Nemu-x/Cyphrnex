//! The only place that decides who may use which collection.
//!
//! Everything is denied unless a rule here allows it.

use std::collections::{BTreeMap, BTreeSet};

use axum::{extract::FromRequestParts, http::request::Parts};
use cyphrnex_protocol::{
    AccessChange, AccessEntry, AccessKind, Duties, ExportRule, RecoveryReason, Role,
};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::{
    AppState,
    error::ApiError,
    events::{Event, Kind},
    session::{ConfirmedAccount, CurrentAccount},
};

/// A signed-in account that satisfies the rules of the server. Only managing the own
/// sign-in works without this proof, so that a missing second factor can be set up.
pub(crate) struct Member {
    pub(crate) id: Uuid,
}

impl FromRequestParts<AppState> for Member {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let account = CurrentAccount::from_request_parts(parts, state).await?;
        sqlx::query_scalar(
            "SELECT account_id FROM second_factors
             WHERE account_id = $1 AND (enrolled OR NOT required)",
        )
        .bind(account.id)
        .fetch_optional(&state.pool)
        .await?
        .map(|id| Self { id })
        .ok_or(ApiError::SecondFactorRequired)
    }
}

/// Proof that the account manages the server. This never includes vaults.
pub(crate) struct Administrator {
    id: Uuid,
}

impl Administrator {
    pub(crate) fn id(&self) -> Uuid {
        self.id
    }
}

impl FromRequestParts<AppState> for Administrator {
    type Rejection = ApiError;

    /// Read from the database every time, so withdrawn rights end at once.
    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let account = Member::from_request_parts(parts, state).await?;
        sqlx::query_scalar("SELECT id FROM accounts WHERE id = $1 AND administrator")
            .bind(account.id)
            .fetch_optional(&state.pool)
            .await?
            .map(|id| Self { id })
            .ok_or(ApiError::NotFound)
    }
}

/// An administrator who also proved recently that they know the master password.
/// Needed for changes that would outlast a stolen session.
pub(crate) struct ConfirmedAdministrator {
    id: Uuid,
}

impl ConfirmedAdministrator {
    pub(crate) fn id(&self) -> Uuid {
        self.id
    }
}

impl FromRequestParts<AppState> for ConfirmedAdministrator {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let Administrator { id } = Administrator::from_request_parts(parts, state).await?;
        ConfirmedAccount::from_request_parts(parts, state).await?;
        Ok(Self { id })
    }
}

/// The names of the roles in the database are those of the protocol.
pub(crate) const fn role_name(role: Role) -> &'static str {
    match role {
        Role::ReadOnly => "readOnly",
        Role::Member => "member",
        Role::Manager => "manager",
        Role::Administrator => "administrator",
        Role::Owner => "owner",
    }
}

pub(crate) fn role_from(name: &str) -> Result<Role, ApiError> {
    [
        Role::ReadOnly,
        Role::Member,
        Role::Manager,
        Role::Administrator,
        Role::Owner,
    ]
    .into_iter()
    .find(|role| role_name(*role) == name)
    .ok_or(ApiError::Internal)
}

/// As with roles, the names in the database are those of the protocol.
pub(crate) const fn export_rule_name(rule: ExportRule) -> &'static str {
    match rule {
        ExportRule::Everyone => "everyone",
        ExportRule::Managers => "managers",
        ExportRule::Nobody => "nobody",
    }
}

pub(crate) fn export_rule_from(name: &str) -> Result<ExportRule, ApiError> {
    [
        ExportRule::Everyone,
        ExportRule::Managers,
        ExportRule::Nobody,
    ]
    .into_iter()
    .find(|rule| export_rule_name(*rule) == name)
    .ok_or(ApiError::Internal)
}

pub(crate) const fn reason_name(reason: RecoveryReason) -> &'static str {
    match reason {
        RecoveryReason::Departure => "departure",
        RecoveryReason::Absence => "absence",
        RecoveryReason::LostAccess => "lostAccess",
        RecoveryReason::Compromise => "compromise",
        RecoveryReason::Continuity => "continuity",
        RecoveryReason::Other => "other",
    }
}

pub(crate) fn reason_from(name: &str) -> Result<RecoveryReason, ApiError> {
    [
        RecoveryReason::Departure,
        RecoveryReason::Absence,
        RecoveryReason::LostAccess,
        RecoveryReason::Compromise,
        RecoveryReason::Continuity,
        RecoveryReason::Other,
    ]
    .into_iter()
    .find(|reason| reason_name(*reason) == name)
    .ok_or(ApiError::Internal)
}

pub(crate) fn kind_from(name: &str) -> Result<AccessKind, ApiError> {
    match name {
        "list" => Ok(AccessKind::List),
        "workspace" => Ok(AccessKind::Workspace),
        "recovery" => Ok(AccessKind::Recovery),
        _ => Err(ApiError::Internal),
    }
}

/// Proof that the account is an active member of an organization.
pub(crate) struct Membership {
    role: Role,
    duties: Duties,
}

impl Membership {
    /// Organizations someone does not belong to are reported as missing.
    pub(crate) async fn load(
        connection: &mut PgConnection,
        member: &Member,
        organization: Uuid,
    ) -> Result<Self, ApiError> {
        let row = sqlx::query(
            "SELECT role, security_officer, auditor FROM members
             WHERE organization_id = $1 AND account_id = $2 AND NOT suspended",
        )
        .bind(organization)
        .bind(member.id)
        .fetch_optional(connection)
        .await?
        .ok_or(ApiError::NotFound)?;
        Ok(Self {
            role: role_from(row.try_get("role")?)?,
            duties: Duties {
                security_officer: row.try_get("security_officer")?,
                auditor: row.try_get("auditor")?,
            },
        })
    }

    /// Reads the event log and who may do what.
    pub(crate) fn audits(&self) -> Result<(), ApiError> {
        if self.role == Role::Owner || self.duties.auditor || self.duties.security_officer {
            Ok(())
        } else {
            Err(ApiError::Forbidden)
        }
    }

    /// Changes the rules of the organization.
    pub(crate) fn sets_rules(&self) -> Result<(), ApiError> {
        if self.role == Role::Owner || self.duties.security_officer {
            Ok(())
        } else {
            Err(ApiError::Forbidden)
        }
    }

    pub(crate) fn at_least(&self, role: Role) -> Result<(), ApiError> {
        if self.role >= role {
            Ok(())
        } else {
            Err(ApiError::Forbidden)
        }
    }

    pub(crate) fn administers(&self) -> Result<(), ApiError> {
        self.at_least(Role::Administrator)
    }

    /// Owners manage everyone. Administrators manage only roles below their own, so
    /// they can neither remove nor create others like them.
    pub(crate) fn manages(&self, role: Role) -> Result<(), ApiError> {
        self.administers()?;
        if self.role == Role::Owner || role < self.role {
            Ok(())
        } else {
            Err(ApiError::Forbidden)
        }
    }
}

/// Proof that the account may read a collection. Handlers that touch records or keys
/// require it, and only this module can create it.
pub(crate) struct Collection {
    id: Uuid,
    organization: Option<Uuid>,
    key_version: i64,
    writes: bool,
    shares: bool,
    manages: bool,
    recovered: bool,
    workspace: bool,
}

impl Collection {
    /// Collections someone may not use are reported as missing.
    pub(crate) async fn to_read(
        connection: &mut PgConnection,
        account: &Member,
        collection: Uuid,
    ) -> Result<Self, ApiError> {
        let row = sqlx::query(
            "SELECT c.organization_id, c.key_version,
                c.owner_account_id IS NOT NULL OR a.writes AS writes,
                c.owner_account_id IS NULL AND a.shares AS shares,
                c.owner_account_id IS NULL AND a.manages AS manages,
                c.owner_account_id IS NULL AND a.recovered AS recovered,
                c.workspace_of IS NOT NULL AS workspace
             FROM collections c LEFT JOIN effective_access a
                ON a.collection_id = c.id AND a.account_id = $2
             WHERE c.id = $1 AND (c.owner_account_id = $2 OR a.account_id = $2)",
        )
        .bind(collection)
        .bind(account.id)
        .fetch_optional(connection)
        .await?
        .ok_or(ApiError::NotFound)?;
        Ok(Self {
            id: collection,
            organization: row.try_get("organization_id")?,
            key_version: row.try_get("key_version")?,
            writes: row.try_get("writes")?,
            shares: row.try_get("shares")?,
            manages: row.try_get("manages")?,
            recovered: row.try_get("recovered")?,
            workspace: row.try_get("workspace")?,
        })
    }

    pub(crate) async fn to_write(
        connection: &mut PgConnection,
        account: &Member,
        collection: Uuid,
    ) -> Result<Self, ApiError> {
        // Waits for changes of access and makes them wait, so that the rights are still
        // the present ones when the transaction ends.
        sqlx::query(
            "SELECT 1 FROM organizations
             WHERE id = (SELECT organization_id FROM collections WHERE id = $1) FOR SHARE",
        )
        .bind(collection)
        .execute(&mut *connection)
        .await?;
        let access = Self::to_read(connection, account, collection).await?;
        if access.writes {
            Ok(access)
        } else {
            Err(ApiError::Forbidden)
        }
    }

    /// May hand the key to those who should have it, and replace it. Never succeeds for
    /// personal vaults. Returns the organization as well.
    pub(crate) async fn to_share(
        connection: &mut PgConnection,
        account: &Member,
        collection: Uuid,
    ) -> Result<(Self, Uuid), ApiError> {
        let access = Self::to_read(connection, account, collection).await?;
        match access.organization {
            Some(organization) if access.shares => Ok((access, organization)),
            _ => Err(ApiError::Forbidden),
        }
    }

    /// May decide who else has access. Never succeeds for workspaces, or for a trustee with
    /// limited time.
    pub(crate) async fn to_manage(
        connection: &mut PgConnection,
        account: &Member,
        collection: Uuid,
    ) -> Result<(Self, Uuid), ApiError> {
        let (access, organization) = Self::to_share(connection, account, collection).await?;
        if access.manages {
            Ok((access, organization))
        } else {
            Err(ApiError::Forbidden)
        }
    }

    /// Whether a new or changed record may be stored there. What is in a personal vault can
    /// always be read, moved and deleted, but not grow when a rule prohibits it.
    pub(crate) async fn accepts_records(
        &self,
        connection: &mut PgConnection,
        account: &Member,
    ) -> Result<(), ApiError> {
        let allowed: bool = self.organization.is_some()
            || sqlx::query_scalar("SELECT personal_vault_allowed($1)")
                .bind(account.id)
                .fetch_one(connection)
                .await?;
        if allowed {
            Ok(())
        } else {
            Err(ApiError::PersonalVaultDisabled)
        }
    }

    pub(crate) fn manages(&self) -> bool {
        self.manages
    }

    /// Whether only the limited time of a trustee allows to change it.
    pub(crate) fn recovered(&self) -> bool {
        self.recovered
    }

    pub(crate) fn is_workspace(&self) -> bool {
        self.workspace
    }

    pub(crate) fn id(&self) -> Uuid {
        self.id
    }

    pub(crate) fn organization(&self) -> Option<Uuid> {
        self.organization
    }

    pub(crate) fn key_version(&self) -> i64 {
        self.key_version
    }
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
struct Rights {
    reads: bool,
    writes: bool,
    shares: bool,
}

impl Rights {
    fn include(self, other: Self) -> bool {
        self.reads >= other.reads && self.writes >= other.writes && self.shares >= other.shares
    }

    /// What is new compared with `before`.
    fn beyond(self, before: Self) -> Self {
        Self {
            reads: self.reads && !before.reads,
            writes: self.writes && !before.writes,
            shares: self.shares && !before.shares,
        }
    }
}

/// Everyone who has the key of a collection and stands for sharing it in a list, and
/// whether they can do so now. Others may be suspended, disabled or read-only.
type Managers = BTreeMap<Uuid, BTreeMap<Uuid, bool>>;

async fn managers(connection: &mut PgConnection, organization: Uuid) -> Result<Managers, ApiError> {
    let rows = sqlx::query(
        "SELECT DISTINCT c.id, m.account_id, NOT k.unusable AND EXISTS (
            SELECT 1 FROM effective_access a
            WHERE a.collection_id = c.id AND a.account_id = m.account_id AND a.shares) AS active
         FROM collections c
         JOIN grants g ON g.collection_id = access_source(c.id) AND g.shares
         LEFT JOIN group_members gm ON gm.group_id = g.group_id
         JOIN members m ON m.organization_id = c.organization_id
            AND m.account_id = coalesce(g.account_id, gm.account_id)
         JOIN collection_keys k ON k.collection_id = c.id AND k.account_id = m.account_id
         WHERE c.organization_id = $1",
    )
    .bind(organization)
    .fetch_all(connection)
    .await?;
    let mut managers = Managers::new();
    for row in &rows {
        managers
            .entry(row.try_get("id")?)
            .or_default()
            .insert(row.try_get("account_id")?, row.try_get("active")?);
    }
    Ok(managers)
}

type Snapshot = BTreeMap<(Uuid, Uuid), Rights>;

async fn snapshot(connection: &mut PgConnection, organization: Uuid) -> Result<Snapshot, ApiError> {
    sqlx::query(
        "SELECT collection_id, account_id, writes, shares FROM effective_access
         WHERE organization_id = $1",
    )
    .bind(organization)
    .fetch_all(connection)
    .await?
    .iter()
    .map(|row| {
        let place = (row.try_get("collection_id")?, row.try_get("account_id")?);
        let rights = Rights {
            reads: true,
            writes: row.try_get("writes")?,
            shares: row.try_get("shares")?,
        };
        Ok((place, rights))
    })
    .collect()
}

/// Who may approve that others gain access.
#[derive(Clone, Copy)]
pub(crate) enum Approval {
    /// Someone who manages the collections: they may pass on what they hold.
    Sharing(Uuid),
    /// Someone who manages people. The rights themselves were granted by others, so
    /// they may pass them on to everyone but themselves.
    ManagingPeople(Uuid),
    /// Someone who manages people linked a group with a directory, which now names others.
    /// The same limits apply to them.
    Link(Uuid),
}

/// What the person who makes a change knows about its effect.
pub(crate) enum Seen {
    /// Removing a group or a member. Whoever gains something by that is only reported.
    NotNeeded,
    /// Everything somebody gains, as shown before. Anything else has to be shown first.
    Entries(Vec<AccessEntry>),
}

/// A change of access under way. Compares the effective rights of the whole
/// organization before and after, so that indirect effects cannot be missed.
pub(crate) struct Change {
    organization: Uuid,
    before: Snapshot,
    managers: Managers,
}

impl Change {
    /// Other changes in the organization wait until the transaction ends.
    pub(crate) async fn begin(
        connection: &mut PgConnection,
        organization: Uuid,
    ) -> Result<Self, ApiError> {
        lock_organization(connection, organization).await?;
        let before = snapshot(connection, organization).await?;
        let managers = managers(connection, organization).await?;
        Ok(Self {
            organization,
            before,
            managers,
        })
    }

    /// Fails if the change is not allowed, and records it otherwise. The caller must
    /// only commit if the result says `applied`.
    pub(crate) async fn finish(
        self,
        connection: &mut PgConnection,
        approval: Approval,
        seen: Seen,
    ) -> Result<AccessChange, ApiError> {
        let after = snapshot(connection, self.organization).await?;
        let rights = |snapshot: &Snapshot, place| snapshot.get(&place).copied().unwrap_or_default();
        let places: BTreeSet<_> = self.before.keys().chain(after.keys()).copied().collect();
        let (mut gained, mut lost) = (Vec::new(), Vec::new());
        for place @ (collection, account) in places {
            let (old, new) = (rights(&self.before, place), rights(&after, place));
            let entry = AccessEntry {
                collection,
                account,
                reads: new.reads,
                writes: new.writes,
                shares: new.shares,
            };
            if !old.include(new) {
                let allowed = match approval {
                    Approval::Sharing(actor) => {
                        let held = rights(&self.before, (collection, actor));
                        held.shares && held.include(new.beyond(old))
                    }
                    Approval::ManagingPeople(actor) | Approval::Link(actor) => account != actor,
                };
                if !allowed {
                    return Err(ApiError::Forbidden);
                }
                gained.push(entry.clone());
            }
            if !new.include(old) {
                lost.push(entry);
            }
        }
        self.keep_managers(connection).await?;
        let applied = match seen {
            Seen::NotNeeded => true,
            Seen::Entries(seen) => gained.iter().all(|entry| seen.contains(entry)),
        };
        if applied {
            let event = |kind| match approval {
                Approval::Sharing(actor) | Approval::ManagingPeople(actor) => {
                    Event::by(actor, kind)
                }
                Approval::Link(_) => Event::on_server(kind),
            };
            for (kind, entries) in [(Kind::AccessGained, &gained), (Kind::AccessLost, &lost)] {
                for entry in entries {
                    let rights = [
                        (entry.reads, "read"),
                        (entry.writes, "write"),
                        (entry.shares, "share"),
                    ];
                    let names: Vec<_> = rights.iter().filter(|r| r.0).map(|r| r.1).collect();
                    event(kind)
                        .organization(self.organization)
                        .collection(entry.collection)
                        .subject(entry.account)
                        .detail(&names.join(" "))
                        .record(connection)
                        .await?;
                }
            }
        }
        Ok(AccessChange {
            gained,
            lost,
            applied,
        })
    }

    /// Without anyone who has the key and can share it, nobody could ever get it again.
    /// Pausing the last one is possible, because their rights can be given back. Taking
    /// them out of the lists is not, also while they are paused.
    async fn keep_managers(&self, connection: &mut PgConnection) -> Result<(), ApiError> {
        let after = managers(connection, self.organization).await?;
        let nobody = BTreeMap::new();
        let orphaned = self.managers.iter().any(|(collection, before)| {
            let after = after.get(collection).unwrap_or(&nobody);
            !after.values().any(|active| *active)
                && before.keys().any(|account| !after.contains_key(account))
        });
        if orphaned {
            Err(ApiError::LastManager)
        } else {
            Ok(())
        }
    }
}

/// Makes changes to an organization wait for each other.
pub(crate) async fn lock_organization(
    connection: &mut PgConnection,
    organization: Uuid,
) -> Result<(), ApiError> {
    sqlx::query("SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE")
        .bind(organization)
        .fetch_optional(connection)
        .await?
        .map(|_| ())
        .ok_or(ApiError::NotFound)
}
