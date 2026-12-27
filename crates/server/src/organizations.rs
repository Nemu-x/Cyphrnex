//! Organizations, their members and invitations.
//!
//! The server decides who belongs to an organization and with which role. It cannot
//! vouch for anyone's keys: clients check invitations and certificates themselves.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use cyphrnex_protocol::{
    AcceptInvitation, AccessChange, AccessReason, ChangeMember, CollectionEntry, CollectionGrant,
    ConfirmMember, CreateOrganization, Duties, Grant, Group, IDENTITY_VERSION, InvitationDetails,
    InviteMember, KeyFor, MemberEntry, MemberInvitation, OpenInvitation, OrganizationDetails,
    OrganizationRules, PersonalVaultUse, Rename, Role, normalize_email,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Row, postgres::PgRow};
use uuid::Uuid;

use crate::{
    AppState,
    access::{
        Administrator, Approval, Change, Member, Membership, Seen, export_rule_from,
        export_rule_name, kind_from, lock_organization, role_from, role_name,
    },
    company,
    error::ApiError,
    events::{Event, Kind},
    policies,
    session::ConfirmedAccount,
};

/// Format, encapsulated key, ciphertext and signature.
pub(crate) const SEALED_KEY_LEN: usize = 145;
const WRAPPED_KEY_LEN: usize = 73;

pub(crate) fn check_lengths(values: &[(&[u8], usize)]) -> Result<(), ApiError> {
    let valid = values.iter().all(|(value, length)| value.len() == *length);
    valid.then_some(()).ok_or(ApiError::BadRequest)
}

pub(crate) fn check_name(name: &str) -> Result<&str, ApiError> {
    let name = name.trim();
    let valid = !name.is_empty() && name.chars().count() <= 100 && !name.contains(char::is_control);
    valid.then_some(name).ok_or(ApiError::BadRequest)
}

/// Creating organizations is reserved for administrators of the server, because
/// organizations may invite people who have no account yet.
pub(crate) async fn create(
    State(state): State<AppState>,
    administrator: Administrator,
    Json(body): Json<CreateOrganization>,
) -> Result<StatusCode, ApiError> {
    let name = check_name(&body.name)?;
    check_lengths(&[
        (&body.wrapped_signing_key.0, WRAPPED_KEY_LEN),
        (&body.management_key.0, SEALED_KEY_LEN),
        (&body.pin.0, WRAPPED_KEY_LEN),
        (&body.certificate.0, 64),
    ])?;
    let account = administrator.id();
    let mut transaction = state.pool.begin().await?;
    // The key of the organization is encrypted with the account key, which must not be
    // replaced until the membership exists.
    sqlx::query("SELECT 1 FROM accounts WHERE id = $1 AND key_version = $2 FOR SHARE")
        .bind(account)
        .bind(i64::from(body.key_version))
        .fetch_optional(&mut *transaction)
        .await?
        .ok_or(ApiError::Conflict)?;
    let created = sqlx::query(
        // Not the identifier of a deleted one either: its events are still there.
        "INSERT INTO organizations (id, name, wrapped_signing_key, workspaces, personal_vaults)
         SELECT $1, $2, $3, profile = 'enterprise', profile <> 'enterprise' FROM policies
         WHERE NOT EXISTS (SELECT 1 FROM events WHERE organization_id = $1)
         ON CONFLICT DO NOTHING",
    )
    .bind(body.id)
    .bind(name)
    .bind(body.wrapped_signing_key.0)
    .execute(&mut *transaction)
    .await?;
    if created.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    sqlx::query(
        "INSERT INTO members (organization_id, account_id, role, pin) VALUES ($1, $2, 'owner', $3)",
    )
    .bind(body.id)
    .bind(account)
    .bind(body.pin.0)
    .execute(&mut *transaction)
    .await?;
    insert_certificate(&mut transaction, body.id, account, &body.certificate.0).await?;
    sqlx::query(
        "INSERT INTO management_keys (organization_id, account_id, sender_id, sealed_key)
         VALUES ($1, $2, $2, $3)",
    )
    .bind(body.id)
    .bind(account)
    .bind(body.management_key.0)
    .execute(&mut *transaction)
    .await?;
    Event::by(account, Kind::OrganizationCreated)
        .subject(body.id)
        .name(name)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::CREATED)
}

/// The certified keys are those the account has now. A client that signed others
/// produces a certificate that nobody accepts.
async fn insert_certificate(
    connection: &mut PgConnection,
    organization: Uuid,
    account: Uuid,
    signature: &[u8],
) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO certificates (organization_id, account_id, key_version, email,
            sealing_public_key, signing_public_key, signature)
         SELECT $1, id, $4, email, sealing_public_key, signing_public_key, $3
         FROM accounts WHERE id = $2
         ON CONFLICT (organization_id, account_id, key_version)
            DO UPDATE SET signature = excluded.signature",
    )
    .bind(organization)
    .bind(account)
    .bind(signature)
    .bind(i64::from(IDENTITY_VERSION))
    .execute(connection)
    .await?;
    Ok(())
}

pub(crate) async fn rename(
    State(state): State<AppState>,
    member: Member,
    Path(organization): Path<Uuid>,
    Json(body): Json<Rename>,
) -> Result<StatusCode, ApiError> {
    let name = check_name(&body.name)?;
    let mut transaction = state.pool.begin().await?;
    Membership::load(&mut transaction, &member, organization)
        .await?
        .at_least(Role::Owner)?;
    sqlx::query("UPDATE organizations SET name = $2 WHERE id = $1")
        .bind(organization)
        .bind(name)
        .execute(&mut *transaction)
        .await?;
    Event::by(member.id, Kind::OrganizationRenamed)
        .organization(organization)
        .name(name)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Every member lives by them, so every member may read them.
pub(crate) async fn rules(
    State(state): State<AppState>,
    member: Member,
    Path(organization): Path<Uuid>,
) -> Result<Json<OrganizationRules>, ApiError> {
    let mut connection = state.pool.acquire().await?;
    Membership::load(&mut connection, &member, organization).await?;
    load_rules(&mut connection, organization).await.map(Json)
}

async fn load_rules(
    connection: &mut PgConnection,
    organization: Uuid,
) -> Result<OrganizationRules, ApiError> {
    let row = sqlx::query(
        "SELECT export_rule, workspaces, personal_vaults FROM organizations WHERE id = $1",
    )
    .bind(organization)
    .fetch_one(connection)
    .await?;
    Ok(OrganizationRules {
        export_rule: export_rule_from(row.try_get("export_rule")?)?,
        workspaces: row.try_get("workspaces")?,
        personal_vaults: row.try_get("personal_vaults")?,
    })
}

/// Needs the master password: loosening a rule would outlast a stolen session. Never moves
/// or converts a record: what is in a personal vault stays there and stays readable.
pub(crate) async fn set_rules(
    State(state): State<AppState>,
    member: Member,
    _: ConfirmedAccount,
    Path(organization): Path<Uuid>,
    Json(body): Json<OrganizationRules>,
) -> Result<StatusCode, ApiError> {
    if !body.personal_vaults && !body.workspaces {
        return Err(ApiError::BadRequest);
    }
    let mut transaction = state.pool.begin().await?;
    lock_organization(&mut transaction, organization).await?;
    Membership::load(&mut transaction, &member, organization)
        .await?
        .sets_rules()?;
    let before = load_rules(&mut transaction, organization).await?;
    let rule = export_rule_name(body.export_rule);
    sqlx::query(
        "UPDATE organizations SET export_rule = $2, workspaces = $3, personal_vaults = $4
         WHERE id = $1",
    )
    .bind(organization)
    .bind(rule)
    .bind(body.workspaces)
    .bind(body.personal_vaults)
    .execute(&mut *transaction)
    .await?;
    let switch = |on: bool| if on { "on" } else { "off" };
    let mut changes = Vec::new();
    if before.export_rule != body.export_rule {
        changes.push(format!("export={rule}"));
    }
    if before.workspaces != body.workspaces {
        changes.push(format!("workspaces={}", switch(body.workspaces)));
    }
    if before.personal_vaults != body.personal_vaults {
        changes.push(format!("personalVaults={}", switch(body.personal_vaults)));
    }
    Event::by(member.id, Kind::RulesChanged)
        .organization(organization)
        .detail(&changes.join(" "))
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// How many members keep records in a personal vault, before a rule prohibits it.
pub(crate) async fn personal_vaults(
    State(state): State<AppState>,
    member: Member,
    Path(organization): Path<Uuid>,
) -> Result<Json<PersonalVaultUse>, ApiError> {
    let mut connection = state.pool.acquire().await?;
    Membership::load(&mut connection, &member, organization)
        .await?
        .sets_rules()?;
    policies::personal_vaults(&mut connection, Some(organization))
        .await
        .map(Json)
}

/// Only owners give tasks, also to themselves.
pub(crate) async fn set_duties(
    State(state): State<AppState>,
    member: Member,
    _: ConfirmedAccount,
    Path((organization, account)): Path<(Uuid, Uuid)>,
    Json(body): Json<Duties>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    lock_organization(&mut transaction, organization).await?;
    Membership::load(&mut transaction, &member, organization)
        .await?
        .at_least(Role::Owner)?;
    let changed = sqlx::query(
        "UPDATE members SET security_officer = $3, auditor = $4
         WHERE organization_id = $1 AND account_id = $2",
    )
    .bind(organization)
    .bind(account)
    .bind(body.security_officer)
    .bind(body.auditor)
    .execute(&mut *transaction)
    .await?;
    if changed.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    let names: Vec<_> = [
        (body.security_officer, "securityOfficer"),
        (body.auditor, "auditor"),
    ]
    .into_iter()
    .filter_map(|(has, name)| has.then_some(name))
    .collect();
    Event::by(member.id, Kind::DutiesChanged)
        .organization(organization)
        .subject(account)
        .detail(&names.join(" "))
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Erases the organization with all of its records.
pub(crate) async fn delete(
    State(state): State<AppState>,
    member: Member,
    _: ConfirmedAccount,
    Path(organization): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    Membership::load(&mut transaction, &member, organization)
        .await?
        .at_least(Role::Owner)?;
    let name: String = sqlx::query_scalar("DELETE FROM organizations WHERE id = $1 RETURNING name")
        .bind(organization)
        .fetch_one(&mut *transaction)
        .await?;
    Event::by(member.id, Kind::OrganizationDeleted)
        .subject(organization)
        .name(&name)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Inviting the same address again replaces the earlier link.
pub(crate) async fn invite(
    State(state): State<AppState>,
    member: Member,
    _: ConfirmedAccount,
    Path(organization): Path<Uuid>,
    Json(body): Json<InviteMember>,
) -> Result<StatusCode, ApiError> {
    let email = normalize_email(&body.email).ok_or(ApiError::BadRequest)?;
    // The secret is bound to the address as the client wrote it.
    if email != body.email {
        return Err(ApiError::BadRequest);
    }
    check_lengths(&[
        (&body.access_hash.0, 32),
        (&body.wrapped_secret.0, WRAPPED_KEY_LEN),
    ])?;
    let mut transaction = state.pool.begin().await?;
    lock_organization(&mut transaction, organization).await?;
    let membership = Membership::load(&mut transaction, &member, organization).await?;
    membership.manages(body.role)?;
    let belongs: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM members JOIN accounts ON id = account_id
         WHERE organization_id = $1 AND email = $2)",
    )
    .bind(organization)
    .bind(&email)
    .fetch_one(&mut *transaction)
    .await?;
    if belongs {
        return Err(ApiError::EmailTaken);
    }
    let replaced: Option<String> = sqlx::query_scalar(
        "DELETE FROM organization_invitations WHERE organization_id = $1 AND email = $2
         RETURNING role",
    )
    .bind(organization)
    .bind(&email)
    .fetch_optional(&mut *transaction)
    .await?;
    if let Some(role) = replaced {
        membership.manages(role_from(&role)?)?;
    }
    let created = sqlx::query(
        "INSERT INTO organization_invitations
            (id, organization_id, email, role, access_hash, wrapped_secret, inviter_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (id) DO NOTHING",
    )
    .bind(body.id)
    .bind(organization)
    .bind(&email)
    .bind(role_name(body.role))
    .bind(body.access_hash.0)
    .bind(body.wrapped_secret.0)
    .bind(member.id)
    .execute(&mut *transaction)
    .await?;
    if created.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    let mut groups = body.groups;
    groups.sort_unstable();
    groups.dedup();
    let prepared = sqlx::query(
        "INSERT INTO invitation_groups (invitation_id, organization_id, group_id)
         SELECT $1, organization_id, id FROM groups WHERE organization_id = $2 AND id = ANY($3)",
    )
    .bind(body.id)
    .bind(organization)
    .bind(&groups)
    .execute(&mut *transaction)
    .await?;
    if usize::try_from(prepared.rows_affected()) != Ok(groups.len()) {
        return Err(ApiError::BadRequest);
    }
    Event::by(member.id, Kind::MemberInvited)
        .organization(organization)
        .name(&email)
        .detail(role_name(body.role))
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::CREATED)
}

pub(crate) async fn withdraw(
    State(state): State<AppState>,
    member: Member,
    Path((organization, invitation)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    let membership = Membership::load(&mut transaction, &member, organization).await?;
    let row = sqlx::query(
        "DELETE FROM organization_invitations WHERE id = $1 AND organization_id = $2
         RETURNING email, role",
    )
    .bind(invitation)
    .bind(organization)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(ApiError::NotFound)?;
    membership.manages(role_from(row.try_get("role")?)?)?;
    Event::by(member.id, Kind::MemberInvitationWithdrawn)
        .organization(organization)
        .name(row.try_get("email")?)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// An invitation that can still be accepted, if `access` proves that the link is known.
pub(crate) async fn find_invitation(
    connection: &mut PgConnection,
    invitation: Uuid,
    access: &[u8],
) -> Result<PgRow, ApiError> {
    sqlx::query(
        "SELECT i.organization_id, o.name, i.email, i.role
         FROM valid_invitations i JOIN organizations o ON o.id = i.organization_id
         WHERE i.id = $1 AND i.access_hash = $2 AND i.account_id IS NULL",
    )
    .bind(invitation)
    .bind(Sha256::digest(access).as_slice())
    .fetch_optional(connection)
    .await?
    .ok_or(ApiError::NotFound)
}

/// Works without an account. The link itself is the permission.
pub(crate) async fn open_invitation(
    State(state): State<AppState>,
    Json(body): Json<OpenInvitation>,
) -> Result<Json<InvitationDetails>, ApiError> {
    let mut connection = state.pool.acquire().await?;
    let row = find_invitation(&mut connection, body.id, &body.access.0).await?;
    let email: String = row.try_get("email")?;
    let registered = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM accounts WHERE email = $1)")
        .bind(&email)
        .fetch_one(&mut *connection)
        .await?;
    Ok(Json(InvitationDetails {
        organization: row.try_get("organization_id")?,
        name: row.try_get("name")?,
        role: role_from(row.try_get("role")?)?,
        email,
        registered,
    }))
}

pub(crate) async fn accept_invitation(
    State(state): State<AppState>,
    member: Member,
    Path(invitation): Path<Uuid>,
    Json(body): Json<AcceptInvitation>,
) -> Result<StatusCode, ApiError> {
    check_lengths(&[(&body.vouch.0, 32), (&body.pin.0, WRAPPED_KEY_LEN)])?;
    let mut transaction = state.pool.begin().await?;
    let row = find_invitation(&mut transaction, invitation, &body.access.0).await?;
    // Makes a new account key wait, or notices it: the pin is encrypted with the present one.
    sqlx::query("SELECT 1 FROM accounts WHERE id = $1 FOR SHARE")
        .bind(member.id)
        .execute(&mut *transaction)
        .await?;
    // The invitation is personal.
    let accepted = sqlx::query(
        "UPDATE organization_invitations i SET account_id = a.id, vouch = $3, pin = $4
         FROM accounts a
         WHERE i.id = $1 AND a.id = $2 AND a.email = i.email AND a.key_version = $5
           AND i.account_id IS NULL",
    )
    .bind(invitation)
    .bind(member.id)
    .bind(body.vouch.0)
    .bind(body.pin.0)
    .bind(i64::from(body.key_version))
    .execute(&mut *transaction)
    .await?;
    if accepted.rows_affected() == 0 {
        return Err(ApiError::Forbidden);
    }
    Event::by(member.id, Kind::InvitationAccepted)
        .organization(row.try_get("organization_id")?)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Turns an accepted invitation into a membership. The administrator's client has
/// checked the vouch, which the server cannot.
pub(crate) async fn confirm(
    State(state): State<AppState>,
    member: Member,
    Path((organization, invitation)): Path<(Uuid, Uuid)>,
    Json(body): Json<ConfirmMember>,
) -> Result<StatusCode, ApiError> {
    check_lengths(&[(&body.certificate.0, 64)])?;
    if body.key_version != IDENTITY_VERSION {
        return Err(ApiError::BadRequest);
    }
    let mut transaction = state.pool.begin().await?;
    let change = Change::begin(&mut transaction, organization).await?;
    let membership = Membership::load(&mut transaction, &member, organization).await?;
    membership.administers()?;
    // They disappear together with the invitation.
    let groups: Vec<Uuid> =
        sqlx::query_scalar("SELECT group_id FROM invitation_groups WHERE invitation_id = $1")
            .bind(invitation)
            .fetch_all(&mut *transaction)
            .await?;
    let row = sqlx::query(
        "DELETE FROM organization_invitations i USING accounts a
         WHERE i.id = $1 AND i.organization_id = $2 AND a.id = i.account_id
            AND i.id IN (SELECT id FROM valid_invitations)
         RETURNING i.account_id, i.role, i.pin, i.inviter_id",
    )
    .bind(invitation)
    .bind(organization)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(ApiError::NotFound)?;
    let account: Uuid = row.try_get("account_id")?;
    let role: String = row.try_get("role")?;
    let created = sqlx::query(
        "INSERT INTO members (organization_id, account_id, role, pin) VALUES ($1, $2, $3, $4)
         ON CONFLICT DO NOTHING",
    )
    .bind(organization)
    .bind(account)
    .bind(&role)
    .bind(row.try_get::<Vec<u8>, _>("pin")?)
    .execute(&mut *transaction)
    .await?;
    if created.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    insert_certificate(&mut transaction, organization, account, &body.certificate.0).await?;
    Event::by(member.id, Kind::MemberConfirmed)
        .organization(organization)
        .subject(account)
        .detail(&role)
        .record(&mut transaction)
        .await?;
    // Unless a directory says that the person does not belong there.
    sqlx::query(
        "INSERT INTO group_members (organization_id, group_id, account_id)
         SELECT $1, id, $3 FROM groups WHERE organization_id = $1 AND id = ANY($2)
            AND id NOT IN (SELECT group_id FROM group_statements
                WHERE account_id = $3 AND NOT belongs)",
    )
    .bind(organization)
    .bind(&groups)
    .bind(account)
    .execute(&mut *transaction)
    .await?;
    // Whoever sent the invitation chose the groups, and still manages people.
    let inviter = Approval::ManagingPeople(row.try_get("inviter_id")?);
    change
        .finish(&mut transaction, inviter, Seen::NotNeeded)
        .await?;
    transaction.commit().await?;
    company::follow_groups(&state, None, account).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Hands the key of the administrators to another one.
pub(crate) async fn give_management_key(
    State(state): State<AppState>,
    member: Member,
    Path(organization): Path<Uuid>,
    Json(body): Json<KeyFor>,
) -> Result<StatusCode, ApiError> {
    check_lengths(&[(&body.sealed_key.0, SEALED_KEY_LEN)])?;
    let mut transaction = state.pool.begin().await?;
    Membership::load(&mut transaction, &member, organization)
        .await?
        .administers()?;
    // Only replaces a key if the recipient could not open it.
    let stored = sqlx::query(
        "INSERT INTO management_keys AS k (organization_id, account_id, sender_id, sealed_key)
         SELECT organization_id, account_id, $3, $4 FROM members
         WHERE organization_id = $1 AND account_id = $2 AND NOT suspended
            AND role IN ('owner', 'administrator')
         ON CONFLICT (organization_id, account_id) DO UPDATE
            SET sender_id = excluded.sender_id, sealed_key = excluded.sealed_key, unusable = false
            WHERE k.unusable",
    )
    .bind(organization)
    .bind(body.account)
    .bind(member.id)
    .bind(body.sealed_key.0)
    .execute(&mut *transaction)
    .await?;
    if stored.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    Event::by(member.id, Kind::ManagementKeyShared)
        .organization(organization)
        .subject(body.account)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Lets an administrator who cannot open the shared key wait for another one.
pub(crate) async fn report_management_key(
    State(state): State<AppState>,
    member: Member,
    Path(organization): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    Membership::load(&mut transaction, &member, organization)
        .await?
        .administers()?;
    let reported = sqlx::query(
        "UPDATE management_keys SET unusable = true
         WHERE organization_id = $1 AND account_id = $2 AND NOT unusable",
    )
    .bind(organization)
    .bind(member.id)
    .execute(&mut *transaction)
    .await?;
    if reported.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    Event::by(member.id, Kind::KeyUnusable)
        .organization(organization)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The role of a member, and whether they are suspended.
async fn standing(
    connection: &mut PgConnection,
    organization: Uuid,
    account: Uuid,
) -> Result<(Role, bool), ApiError> {
    let row = sqlx::query(
        "SELECT role, suspended FROM members WHERE organization_id = $1 AND account_id = $2",
    )
    .bind(organization)
    .bind(account)
    .fetch_optional(connection)
    .await?
    .ok_or(ApiError::NotFound)?;
    Ok((role_from(row.try_get("role")?)?, row.try_get("suspended")?))
}

/// Fails if nobody could manage the organization any more.
pub(crate) async fn keep_owner(
    connection: &mut PgConnection,
    organization: Uuid,
) -> Result<(), ApiError> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM members JOIN accounts ON id = account_id
         WHERE organization_id = $1 AND role = 'owner' AND NOT suspended AND NOT disabled)",
    )
    .bind(organization)
    .fetch_one(connection)
    .await?;
    if exists {
        Ok(())
    } else {
        Err(ApiError::LastOwner)
    }
}

/// Suspending always works, also for the last manager of a collection: ending access
/// must not wait. The collection keeps its list, so the rights can be given back. Then
/// the lists take effect again, so whoever gains access is shown first.
pub(crate) async fn change_member(
    State(state): State<AppState>,
    member: Member,
    password: Result<ConfirmedAccount, ApiError>,
    Path((organization, account)): Path<(Uuid, Uuid)>,
    Json(body): Json<ChangeMember>,
) -> Result<Json<AccessChange>, ApiError> {
    let mut transaction = state.pool.begin().await?;
    let change = Change::begin(&mut transaction, organization).await?;
    let membership = Membership::load(&mut transaction, &member, organization).await?;
    let (role, suspended) = standing(&mut transaction, organization, account).await?;
    membership.manages(role)?;
    membership.manages(body.role)?;
    if body.role > role || (suspended && !body.suspended) {
        password?;
    }
    sqlx::query(
        "UPDATE members SET role = $3, suspended = $4,
            security_officer = security_officer AND NOT $5, auditor = auditor AND NOT $5
         WHERE organization_id = $1 AND account_id = $2",
    )
    .bind(organization)
    .bind(account)
    .bind(role_name(body.role))
    .bind(body.suspended)
    // Duties do not outlive the role they came with. An owner can give them again.
    .bind(role >= Role::Administrator && body.role < Role::Administrator)
    .execute(&mut *transaction)
    .await?;
    if body.role < Role::Administrator {
        sqlx::query("DELETE FROM management_keys WHERE organization_id = $1 AND account_id = $2")
            .bind(organization)
            .bind(account)
            .execute(&mut *transaction)
            .await?;
    }
    keep_owner(&mut transaction, organization).await?;
    let result = change
        .finish(
            &mut transaction,
            Approval::ManagingPeople(member.id),
            Seen::Entries(body.confirmed),
        )
        .await?;
    if !result.applied {
        return Ok(Json(result));
    }
    let state_name = if body.suspended {
        "suspended"
    } else {
        "active"
    };
    Event::by(member.id, Kind::MemberChanged)
        .organization(organization)
        .subject(account)
        .detail(&format!("{} {state_name}", role_name(body.role)))
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(Json(result))
}

/// Corporate records that only trustees can still open, or will have to once somebody left.
pub(crate) struct Workspaces {
    organization: Uuid,
    recoverable: Vec<Uuid>,
    /// Somebody has a key, although maybe nobody can use it at present.
    held: Vec<Uuid>,
    /// The person has records that nobody could open.
    lost: bool,
}

impl Workspaces {
    /// Belongs before the membership of `leaving` ends.
    pub(crate) async fn before(
        connection: &mut PgConnection,
        organization: Uuid,
        leaving: Uuid,
    ) -> Result<Self, ApiError> {
        let rows = sqlx::query(
            "SELECT c.id, c.workspace_open AS own,
                c.id IN (SELECT id FROM recoverable_collections) AS recoverable,
                c.id IN (SELECT collection_id FROM escrow_holders) AS held
             FROM collections c WHERE c.organization_id = $1 AND c.workspace_of IS NOT NULL
                AND (NOT c.workspace_open OR c.workspace_of = $2)
                AND EXISTS (SELECT 1 FROM records WHERE collection_id = c.id)",
        )
        .bind(organization)
        .bind(leaving)
        .fetch_all(connection)
        .await?;
        let mut workspaces = Self {
            organization,
            recoverable: Vec::new(),
            held: Vec::new(),
            lost: false,
        };
        for row in &rows {
            if row.try_get("held")? {
                workspaces.held.push(row.try_get("id")?);
            }
            if row.try_get("recoverable")? {
                workspaces.recoverable.push(row.try_get("id")?);
            } else if row.try_get("own")? {
                workspaces.lost = true;
            }
        }
        Ok(workspaces)
    }

    /// Fails if records of the organization would be lost, also because a trustee left.
    pub(crate) async fn keep(&self, connection: &mut PgConnection) -> Result<(), ApiError> {
        let kept: bool = sqlx::query_scalar(
            "SELECT $1::uuid[] <@ ARRAY(SELECT id FROM recoverable_collections)
                AND $2::uuid[] <@ ARRAY(SELECT collection_id FROM escrow_holders)",
        )
        .bind(&self.recoverable)
        .bind(&self.held)
        .fetch_one(connection)
        .await?;
        if self.lost || !kept {
            tracing::info!(organization = %self.organization, "kept a workspace from being lost");
            return Err(ApiError::WorkspaceNotRecoverable);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RemovalOptions {
    /// Records in workspaces may be lost for ever. Only owners decide that.
    #[serde(default)]
    losing_workspace: bool,
}

/// Removes someone, or lets a member leave.
pub(crate) async fn remove_member(
    State(state): State<AppState>,
    member: Member,
    Path((organization, account)): Path<(Uuid, Uuid)>,
    Query(options): Query<RemovalOptions>,
) -> Result<Json<AccessChange>, ApiError> {
    let mut transaction = state.pool.begin().await?;
    let change = Change::begin(&mut transaction, organization).await?;
    let membership = Membership::load(&mut transaction, &member, organization).await?;
    let (role, _) = standing(&mut transaction, organization, account).await?;
    if account != member.id {
        membership.manages(role)?;
    }
    if options.losing_workspace {
        membership.at_least(Role::Owner)?;
    }
    let workspaces = Workspaces::before(&mut transaction, organization, account).await?;
    sqlx::query("DELETE FROM members WHERE organization_id = $1 AND account_id = $2")
        .bind(organization)
        .bind(account)
        .execute(&mut *transaction)
        .await?;
    if !options.losing_workspace {
        workspaces.keep(&mut transaction).await?;
    }
    keep_owner(&mut transaction, organization).await?;
    let result = change
        .finish(
            &mut transaction,
            Approval::ManagingPeople(member.id),
            Seen::NotNeeded,
        )
        .await?;
    Event::by(member.id, Kind::MemberRemoved)
        .organization(organization)
        .subject(account)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(Json(result))
}

fn collect<T>(
    rows: &[PgRow],
    read: impl Fn(&PgRow) -> Result<T, ApiError>,
) -> Result<Vec<T>, ApiError> {
    rows.iter().map(read).collect()
}

/// Shows who has access and why. Administrators see everything, others only the
/// collections they manage, together with the people and groups they can choose from.
pub(crate) async fn details(
    State(state): State<AppState>,
    member: Member,
    Path(organization): Path<Uuid>,
) -> Result<Json<OrganizationDetails>, ApiError> {
    let mut transaction = state.pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *transaction)
        .await?;
    let membership = Membership::load(&mut transaction, &member, organization).await?;
    let everything = membership.administers().is_ok() || membership.audits().is_ok();
    let managed: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM collections c WHERE organization_id = $1 AND ($2 OR EXISTS (
            SELECT 1 FROM effective_access a
            WHERE a.collection_id = c.id AND a.account_id = $3 AND a.manages))
         ORDER BY id",
    )
    .bind(organization)
    .bind(everything)
    .bind(member.id)
    .fetch_all(&mut *transaction)
    .await?;
    if !everything && managed.is_empty() {
        return Err(ApiError::Forbidden);
    }

    let members = sqlx::query(
        "SELECT account_id, email, role, suspended, disabled, security_officer, auditor
         FROM members JOIN accounts ON id = account_id WHERE organization_id = $1 ORDER BY email",
    )
    .bind(organization)
    .fetch_all(&mut *transaction)
    .await?;
    let invitations = sqlx::query(
        "SELECT id, email, role, account_id IS NOT NULL AS accepted,
            id NOT IN (SELECT id FROM valid_invitations) AS expired,
            ARRAY(SELECT group_id FROM invitation_groups WHERE invitation_id = id) AS groups
         FROM organization_invitations WHERE organization_id = $1 AND $2 ORDER BY email",
    )
    .bind(organization)
    .bind(everything)
    .fetch_all(&mut *transaction)
    .await?;
    let groups = sqlx::query(
        "SELECT id, name, ARRAY(SELECT account_id FROM group_members WHERE group_id = id
            ORDER BY account_id) AS members
         FROM groups WHERE organization_id = $1 ORDER BY name",
    )
    .bind(organization)
    .fetch_all(&mut *transaction)
    .await?;
    let collections = sqlx::query(
        "SELECT id, parent_id, inherits, workspace_of,
            workspace_of IS NOT NULL AND NOT workspace_open AS closed
         FROM collections WHERE id = ANY($1) ORDER BY id",
    )
    .bind(&managed)
    .fetch_all(&mut *transaction)
    .await?;
    let grants = sqlx::query(
        "SELECT collection_id, account_id, group_id, writes, shares FROM grants
         WHERE collection_id = ANY($1) ORDER BY collection_id, group_id, account_id",
    )
    .bind(&managed)
    .fetch_all(&mut *transaction)
    .await?;
    let reasons = sqlx::query(
        "SELECT collection_id, source_id, account_id, group_id, writes, shares, kind
         FROM access_reasons
         WHERE organization_id = $1 AND collection_id = ANY($2)
         ORDER BY collection_id, account_id, group_id",
    )
    .bind(organization)
    .bind(&managed)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;

    Ok(Json(OrganizationDetails {
        members: collect(&members, |row| {
            Ok(MemberEntry {
                account: row.try_get("account_id")?,
                email: row.try_get("email")?,
                role: role_from(row.try_get("role")?)?,
                suspended: row.try_get("suspended")?,
                disabled: row.try_get("disabled")?,
                duties: Duties {
                    security_officer: row.try_get("security_officer")?,
                    auditor: row.try_get("auditor")?,
                },
            })
        })?,
        invitations: collect(&invitations, |row| {
            Ok(MemberInvitation {
                id: row.try_get("id")?,
                email: row.try_get("email")?,
                role: role_from(row.try_get("role")?)?,
                accepted: row.try_get("accepted")?,
                expired: row.try_get("expired")?,
                groups: row.try_get("groups")?,
            })
        })?,
        groups: collect(&groups, |row| {
            Ok(Group {
                id: row.try_get("id")?,
                name: row.try_get("name")?,
                members: row.try_get("members")?,
            })
        })?,
        collections: collect(&collections, |row| {
            Ok(CollectionEntry {
                id: row.try_get("id")?,
                parent: row.try_get("parent_id")?,
                inherits: row.try_get("inherits")?,
                workspace_of: row.try_get("workspace_of")?,
                closed: row.try_get("closed")?,
            })
        })?,
        grants: collect(&grants, |row| {
            Ok(CollectionGrant {
                collection: row.try_get("collection_id")?,
                grant: Grant {
                    account: row.try_get("account_id")?,
                    group: row.try_get("group_id")?,
                    writes: row.try_get("writes")?,
                    shares: row.try_get("shares")?,
                },
            })
        })?,
        reasons: collect(&reasons, |row| {
            Ok(AccessReason {
                collection: row.try_get("collection_id")?,
                source: row.try_get("source_id")?,
                account: row.try_get("account_id")?,
                group: row.try_get("group_id")?,
                writes: row.try_get("writes")?,
                shares: row.try_get("shares")?,
                kind: kind_from(row.try_get("kind")?)?,
            })
        })?,
    }))
}
