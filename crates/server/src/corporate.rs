//! Corporate access recovery: trustees open one collection of the organization, with a
//! reason, approvals and a time limit. See `docs/adr/0021-ownership-and-corporate-recovery.md`.
//!
//! The server enforces the procedure. It holds no key that opens anything, and there is no
//! sealed key of a personal vault that it could hand out.

use std::collections::BTreeSet;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use cyphrnex_protocol::{
    AccessRecovery, Bytes, CorporateRecovery, EscrowKey, HandOverWorkspace, OpenedLink,
    OwnedCollection, PassOnRecovery, RecoveredKeys, RecoveryLink, RecoveryOverview, RecoveryState,
    Role, SealedKey, SetUpCorporateRecovery, StartAccessRecovery, TrusteeKey,
};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::{
    AppState,
    access::{
        Approval, Change, Collection, Member, Membership, Seen, lock_organization, reason_from,
        reason_name,
    },
    error::ApiError,
    events::{Event, Kind},
    organizations::{SEALED_KEY_LEN, check_lengths},
    session::ConfirmedAccount,
    vault::unsigned,
};

/// A single one could be ill, leave or forget the password, and everything would be lost.
const MIN_TRUSTEES: usize = 2;
const MAX_TRUSTEES: usize = 20;
const MAX_APPROVALS: u8 = 4;
const MAX_HOURS: u8 = 72;

/// Proof that the account may act as a trustee of an organization right now.
struct Trustee {
    id: Uuid,
    recovery: Uuid,
}

impl Trustee {
    async fn load(
        connection: &mut PgConnection,
        member: &Member,
        organization: Uuid,
    ) -> Result<Self, ApiError> {
        Membership::load(&mut *connection, member, organization).await?;
        let row = sqlx::query(
            "SELECT t.recovery_id, f.enrolled FROM able_trustees t
             JOIN second_factors f ON f.account_id = t.account_id
             WHERE t.organization_id = $1 AND t.account_id = $2 AND t.active",
        )
        .bind(organization)
        .bind(member.id)
        .fetch_optional(connection)
        .await?
        .ok_or(ApiError::Forbidden)?;
        // A password alone must not open what belongs to everybody.
        if !row.try_get::<bool, _>("enrolled")? {
            return Err(ApiError::SecondFactorRequired);
        }
        Ok(Self {
            id: member.id,
            recovery: row.try_get("recovery_id")?,
        })
    }
}

/// What every member may know: who the trustees are, and which key they have.
pub(crate) async fn describe(
    connection: &mut PgConnection,
    organization: Uuid,
    account: Uuid,
) -> Result<Option<CorporateRecovery>, ApiError> {
    let row = sqlx::query(
        "SELECT id, public_key, approvals, previous_id, signature,
            ARRAY(SELECT account_id FROM trustees WHERE recovery_id = r.id
                ORDER BY account_id) AS trustees,
            ARRAY(SELECT account_id FROM trustees t WHERE recovery_id = r.id
                AND NOT EXISTS (SELECT 1 FROM able_trustees a
                    WHERE a.recovery_id = r.id AND a.account_id = t.account_id)
                ORDER BY account_id) AS inactive
         FROM corporate_recoveries r WHERE organization_id = $1 AND active",
    )
    .bind(organization)
    .fetch_optional(&mut *connection)
    .await?;
    let Some(row) = row else { return Ok(None) };
    let id: Uuid = row.try_get("id")?;
    let trustees: Vec<Uuid> = row.try_get("trustees")?;
    let inactive: Vec<Uuid> = row.try_get("inactive")?;
    let handovers = sqlx::query(
        "SELECT recovery_id, sender_id, sealed_key FROM able_trustees t
         WHERE organization_id = $1 AND account_id = $2 AND NOT active
            AND recovery_id NOT IN (SELECT id FROM reachable_recoveries)
         ORDER BY recovery_id",
    )
    .bind(organization)
    .bind(account)
    .fetch_all(&mut *connection)
    .await?
    .iter()
    .map(|row| {
        Ok(TrusteeKey {
            recovery: row.try_get("recovery_id")?,
            key: SealedKey {
                sender: row.try_get("sender_id")?,
                sealed_key: Bytes(row.try_get("sealed_key")?),
            },
        })
    })
    .collect::<Result<_, sqlx::Error>>()?;
    let waiting = if trustees.contains(&account) && !inactive.contains(&account) {
        sqlx::query_scalar(
            "SELECT count(*) FROM valid_access_recoveries q
             JOIN collections c ON c.id = q.collection_id
             WHERE q.organization_id = $1 AND q.access_until IS NULL AND CASE WHEN q.approved
                THEN q.requester_id = $2
                ELSE q.requester_id <> $2 AND c.workspace_of IS DISTINCT FROM $2
                    AND NOT EXISTS (SELECT 1 FROM access_recovery_approvals p
                        WHERE p.request_id = q.id AND p.approver_id = $2) END",
        )
        .bind(organization)
        .bind(account)
        .fetch_one(connection)
        .await?
    } else {
        0
    };
    Ok(Some(CorporateRecovery {
        id,
        public_key: Bytes(row.try_get("public_key")?),
        trustees,
        approvals: small(row.try_get("approvals")?)?,
        previous: row.try_get("previous_id")?,
        signature: Bytes(row.try_get("signature")?),
        inactive,
        handovers,
        waiting: unsigned(waiting)?,
    }))
}

fn small(value: i16) -> Result<u8, ApiError> {
    u8::try_from(value).map_err(|_| ApiError::Internal)
}

/// Names trustees. What was sealed for earlier ones stays recoverable only if one of them
/// passes the old key on, so an owner cannot open it by naming new trustees.
pub(crate) async fn set_up(
    State(state): State<AppState>,
    member: Member,
    _: ConfirmedAccount,
    Path(organization): Path<Uuid>,
    Json(body): Json<SetUpCorporateRecovery>,
) -> Result<StatusCode, ApiError> {
    check_lengths(&[(&body.public_key.0, 32), (&body.signature.0, 64)])?;
    for key in &body.keys {
        check_lengths(&[(&key.sealed_key.0, SEALED_KEY_LEN)])?;
    }
    let trustees: BTreeSet<_> = body.keys.iter().map(|key| key.account).collect();
    // One of them asks, so the others have to be enough.
    let enough = trustees.len() >= MIN_TRUSTEES.max(usize::from(body.approvals) + 1);
    if !enough
        || trustees.len() != body.keys.len()
        || trustees.len() > MAX_TRUSTEES
        || body.approvals > MAX_APPROVALS
    {
        return Err(ApiError::BadRequest);
    }
    let mut transaction = state.pool.begin().await?;
    lock_organization(&mut transaction, organization).await?;
    Membership::load(&mut transaction, &member, organization)
        .await?
        .at_least(Role::Owner)?;
    let present: Option<Uuid> = sqlx::query_scalar(
        "UPDATE corporate_recoveries SET active = false WHERE organization_id = $1 AND active
         RETURNING id",
    )
    .bind(organization)
    .fetch_optional(&mut *transaction)
    .await?;
    // Somebody else was faster, and the signature names another version.
    if present != body.previous {
        return Err(ApiError::Conflict);
    }
    let created = sqlx::query(
        "INSERT INTO corporate_recoveries
            (id, organization_id, public_key, approvals, previous_id, signature)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
    )
    .bind(body.id)
    .bind(organization)
    .bind(body.public_key.0)
    .bind(i16::from(body.approvals))
    .bind(body.previous)
    .bind(body.signature.0)
    .execute(&mut *transaction)
    .await?;
    if created.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    for key in &body.keys {
        sqlx::query(
            "INSERT INTO trustees (recovery_id, account_id, sender_id, sealed_key)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(body.id)
        .bind(key.account)
        .bind(member.id)
        .bind(&key.sealed_key.0)
        .execute(&mut *transaction)
        .await?;
    }
    let able: i64 = sqlx::query_scalar("SELECT count(*) FROM able_trustees WHERE recovery_id = $1")
        .bind(body.id)
        .fetch_one(&mut *transaction)
        .await?;
    if usize::try_from(able).ok() != Some(trustees.len()) {
        return Err(ApiError::Conflict);
    }
    for link in body.links {
        pass_on_key(&mut transaction, &member, organization, body.id, link).await?;
    }
    // They were approved by others.
    sqlx::query(
        "UPDATE access_recoveries SET finished_at = now()
         WHERE organization_id = $1 AND finished_at IS NULL",
    )
    .bind(organization)
    .execute(&mut *transaction)
    .await?;
    for trustee in trustees {
        Event::by(member.id, Kind::TrusteeNamed)
            .organization(organization)
            .subject(trustee)
            .detail(&body.approvals.to_string())
            .record(&mut transaction)
            .await?;
    }
    transaction.commit().await?;
    tracing::warn!(by = %member.id, %organization, "named trustees");
    Ok(StatusCode::NO_CONTENT)
}

/// Only trustees of the earlier version have its key.
async fn pass_on_key(
    connection: &mut PgConnection,
    member: &Member,
    organization: Uuid,
    recovery: Uuid,
    link: RecoveryLink,
) -> Result<(), ApiError> {
    check_lengths(&[(&link.sealed_key.0, SEALED_KEY_LEN)])?;
    let stored = sqlx::query(
        "INSERT INTO recovery_links (recovery_id, previous_id, sender_id, sealed_key)
         SELECT r.id, t.recovery_id, t.account_id, $5
         FROM corporate_recoveries r JOIN able_trustees t ON t.organization_id = r.organization_id
         WHERE r.id = $1 AND r.organization_id = $2 AND r.active AND t.recovery_id = $3
            AND t.account_id = $4 AND NOT t.active
            AND t.recovery_id NOT IN (SELECT id FROM reachable_recoveries)
         ON CONFLICT DO NOTHING",
    )
    .bind(recovery)
    .bind(organization)
    .bind(link.previous)
    .bind(member.id)
    .bind(link.sealed_key.0)
    .execute(&mut *connection)
    .await?;
    if stored.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    Event::by(member.id, Kind::RecoveryKeyPassedOn)
        .organization(organization)
        .record(connection)
        .await?;
    Ok(())
}

pub(crate) async fn pass_on(
    State(state): State<AppState>,
    member: Member,
    _: ConfirmedAccount,
    Path(organization): Path<Uuid>,
    Json(body): Json<PassOnRecovery>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    lock_organization(&mut transaction, organization).await?;
    Membership::load(&mut transaction, &member, organization).await?;
    pass_on_key(
        &mut transaction,
        &member,
        organization,
        body.recovery,
        body.link,
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Erases every key that was sealed for trustees. Refused while something would be lost.
pub(crate) async fn turn_off(
    State(state): State<AppState>,
    member: Member,
    _: ConfirmedAccount,
    Path(organization): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    lock_organization(&mut transaction, organization).await?;
    Membership::load(&mut transaction, &member, organization)
        .await?
        .at_least(Role::Owner)?;
    let needed: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM collections c WHERE organization_id = $1
            AND workspace_of IS NOT NULL AND NOT workspace_open
            AND EXISTS (SELECT 1 FROM records WHERE collection_id = c.id))",
    )
    .bind(organization)
    .fetch_one(&mut *transaction)
    .await?;
    if needed {
        return Err(ApiError::NotEmpty);
    }
    let removed = sqlx::query("DELETE FROM corporate_recoveries WHERE organization_id = $1")
        .bind(organization)
        .execute(&mut *transaction)
        .await?;
    if removed.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    Event::by(member.id, Kind::CorporateRecoveryTurnedOff)
        .organization(organization)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Stores a sealed collection key, if the present one is not sealed yet. The caller has
/// checked that the sender may share the collection, and holds the lock.
pub(crate) async fn store_escrow(
    connection: &mut PgConnection,
    sender: Uuid,
    collection: Uuid,
    escrow: EscrowKey,
) -> Result<(), ApiError> {
    check_lengths(&[(&escrow.sealed_key.0, SEALED_KEY_LEN)])?;
    let stored = sqlx::query(
        "INSERT INTO collection_escrows AS e
            (organization_id, collection_id, key_version, recovery_id, sender_id, sealed_key)
         SELECT c.organization_id, c.id, c.key_version, r.id, $4, $5
         FROM collections c JOIN corporate_recoveries r ON r.organization_id = c.organization_id
         WHERE c.id = $1 AND c.key_version = $2 AND r.id = $3 AND r.active
         ON CONFLICT (collection_id) DO UPDATE
            SET key_version = excluded.key_version, recovery_id = excluded.recovery_id,
                sender_id = excluded.sender_id, sealed_key = excluded.sealed_key
            WHERE e.key_version <> excluded.key_version OR e.recovery_id <> excluded.recovery_id",
    )
    .bind(collection)
    .bind(i64::from(escrow.key_version))
    .bind(escrow.recovery)
    .bind(sender)
    .bind(escrow.sealed_key.0)
    .execute(connection)
    .await?;
    if stored.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    Ok(())
}

pub(crate) async fn save_escrow(
    State(state): State<AppState>,
    member: Member,
    Path(collection): Path<Uuid>,
    Json(body): Json<EscrowKey>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    let (_, organization) = Collection::to_share(&mut transaction, &member, collection).await?;
    lock_organization(&mut transaction, organization).await?;
    Collection::to_share(&mut transaction, &member, collection).await?;
    store_escrow(&mut transaction, member.id, collection, body).await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

const OWNED: &str =
    "SELECT c.id, c.workspace_of, c.workspace_of IS NOT NULL AND NOT c.workspace_open AS closed,
        (SELECT count(*) FROM records WHERE collection_id = c.id AND deleted_at IS NULL) AS records,
        c.id IN (SELECT id FROM recoverable_collections) AS recoverable
     FROM collections c WHERE c.organization_id = $1 AND ($2::uuid IS NULL
        OR (c.workspace_of = $2 AND c.workspace_open))
     ORDER BY c.workspace_of, c.id";

/// The collections of an organization, or only the open workspace of one member.
pub(crate) async fn owned(
    connection: &mut PgConnection,
    organization: Uuid,
    person: Option<Uuid>,
) -> Result<Vec<OwnedCollection>, ApiError> {
    sqlx::query(OWNED)
        .bind(organization)
        .bind(person)
        .fetch_all(connection)
        .await?
        .iter()
        .map(|row| {
            Ok(OwnedCollection {
                id: row.try_get("id")?,
                workspace_of: row.try_get("workspace_of")?,
                closed: row.try_get("closed")?,
                records: unsigned(row.try_get("records")?)?,
                recoverable: row.try_get("recoverable")?,
            })
        })
        .collect()
}

/// Trustees, owners and those who audit see everything. Others see what concerns their own
/// workspace, without the note.
pub(crate) async fn overview(
    State(state): State<AppState>,
    member: Member,
    Path(organization): Path<Uuid>,
) -> Result<Json<RecoveryOverview>, ApiError> {
    let mut transaction = state.pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *transaction)
        .await?;
    let membership = Membership::load(&mut transaction, &member, organization).await?;
    let trustee: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM able_trustees
            WHERE organization_id = $1 AND account_id = $2 AND active)",
    )
    .bind(organization)
    .bind(member.id)
    .fetch_one(&mut *transaction)
    .await?;
    let everything = trustee || membership.audits().is_ok();
    let person = (!everything).then_some(member.id);
    let requests = sqlx::query(
        "SELECT q.id, q.collection_id, c.workspace_of, q.requester_id, q.reason, q.note, q.hours,
            r.approvals AS needed, v.approved, q.access_until IS NOT NULL AS opened,
            ARRAY(SELECT p.approver_id FROM access_recovery_approvals p
                WHERE p.request_id = q.id ORDER BY p.at) AS approvals,
            extract(epoch FROM q.created_at)::bigint AS created_at,
            extract(epoch FROM coalesce(q.finished_at, q.access_until, q.expires_at))::bigint
                AS ends_at
         FROM access_recoveries q
         JOIN corporate_recoveries r ON r.id = q.recovery_id
         JOIN collections c ON c.id = q.collection_id
         LEFT JOIN valid_access_recoveries v ON v.id = q.id
         WHERE q.organization_id = $1 AND ($2::uuid IS NULL OR c.workspace_of = $2)
         ORDER BY q.created_at DESC, q.id LIMIT 200",
    )
    .bind(organization)
    .bind(person)
    .fetch_all(&mut *transaction)
    .await?
    .iter()
    .map(|row| {
        let workspace_of: Option<Uuid> = row.try_get("workspace_of")?;
        // The person may be the reason for the request.
        let concerned = workspace_of == Some(member.id);
        Ok(AccessRecovery {
            id: row.try_get("id")?,
            collection: row.try_get("collection_id")?,
            workspace_of,
            requester: row.try_get("requester_id")?,
            reason: reason_from(row.try_get("reason")?)?,
            note: if concerned {
                String::new()
            } else {
                row.try_get("note")?
            },
            hours: small(row.try_get("hours")?)?,
            approvals: row.try_get("approvals")?,
            needed: small(row.try_get("needed")?)?,
            state: match row.try_get::<Option<bool>, _>("approved")? {
                None => RecoveryState::Over,
                Some(false) => RecoveryState::Pending,
                Some(true) if row.try_get("opened")? => RecoveryState::Open,
                Some(true) => RecoveryState::Approved,
            },
            created_at: row.try_get("created_at")?,
            ends_at: row.try_get("ends_at")?,
        })
    })
    .collect::<Result<_, ApiError>>()?;
    let collections = owned(&mut transaction, organization, person).await?;
    transaction.commit().await?;
    Ok(Json(RecoveryOverview {
        collections,
        requests,
    }))
}

/// The person whose workspace it is becomes the subject, so that they hear about it.
async fn log(
    connection: &mut PgConnection,
    actor: Uuid,
    kind: Kind,
    organization: Uuid,
    collection: Uuid,
    detail: &str,
) -> Result<(), ApiError> {
    let person: Option<Uuid> =
        sqlx::query_scalar("SELECT workspace_of FROM collections WHERE id = $1")
            .bind(collection)
            .fetch_one(&mut *connection)
            .await?;
    let mut event = Event::by(actor, kind)
        .organization(organization)
        .collection(collection)
        .detail(detail);
    if let Some(person) = person {
        event = event.subject(person);
    }
    event.record(connection).await?;
    Ok(())
}

/// A trustee asks to open one collection.
pub(crate) async fn start(
    State(state): State<AppState>,
    member: Member,
    _: ConfirmedAccount,
    Path(organization): Path<Uuid>,
    Json(body): Json<StartAccessRecovery>,
) -> Result<StatusCode, ApiError> {
    let note = body.note.trim();
    let valid = (1..=500).contains(&note.chars().count())
        && !note.contains(|c: char| c.is_control() && c != '\n')
        && (1..=MAX_HOURS).contains(&body.hours);
    if !valid {
        return Err(ApiError::BadRequest);
    }
    let mut transaction = state.pool.begin().await?;
    lock_organization(&mut transaction, organization).await?;
    let trustee = Trustee::load(&mut transaction, &member, organization).await?;
    let row = sqlx::query(
        "SELECT workspace_of, id IN (SELECT id FROM recoverable_collections) AS recoverable,
            EXISTS (SELECT 1 FROM effective_access a JOIN collection_keys k
                ON k.collection_id = a.collection_id AND k.account_id = a.account_id
                WHERE a.collection_id = c.id AND a.account_id = $3 AND NOT k.unusable) AS known
         FROM collections c WHERE id = $1 AND organization_id = $2",
    )
    .bind(body.collection)
    .bind(organization)
    .bind(trustee.id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(ApiError::NotFound)?;
    if row.try_get::<Option<Uuid>, _>("workspace_of")? == Some(trustee.id) {
        return Err(ApiError::Forbidden);
    }
    // Nothing to open, or nothing to gain.
    if !row.try_get::<bool, _>("recoverable")? || row.try_get("known")? {
        return Err(ApiError::Conflict);
    }
    sqlx::query(
        "UPDATE access_recoveries SET finished_at = now() WHERE collection_id = $1
            AND finished_at IS NULL AND id NOT IN (SELECT id FROM valid_access_recoveries)",
    )
    .bind(body.collection)
    .execute(&mut *transaction)
    .await?;
    let created = sqlx::query(
        "INSERT INTO access_recoveries
            (id, organization_id, collection_id, recovery_id, requester_id, reason, note, hours)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(organization)
    .bind(body.collection)
    .bind(trustee.recovery)
    .bind(trustee.id)
    .bind(reason_name(body.reason))
    .bind(note)
    .bind(i16::from(body.hours))
    .execute(&mut *transaction)
    .await?;
    if created.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    log(
        &mut transaction,
        trustee.id,
        Kind::AccessRecoveryRequested,
        organization,
        body.collection,
        reason_name(body.reason),
    )
    .await?;
    transaction.commit().await?;
    tracing::warn!(by = %trustee.id, collection = %body.collection, "asked for corporate recovery");
    Ok(StatusCode::CREATED)
}

/// Another trustee agrees.
pub(crate) async fn approve(
    State(state): State<AppState>,
    member: Member,
    _: ConfirmedAccount,
    Path((organization, request)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    lock_organization(&mut transaction, organization).await?;
    let trustee = Trustee::load(&mut transaction, &member, organization).await?;
    let row = sqlx::query(
        "SELECT q.collection_id, q.requester_id, q.approved, c.workspace_of
         FROM valid_access_recoveries q JOIN collections c ON c.id = q.collection_id
         WHERE q.id = $1 AND q.organization_id = $2",
    )
    .bind(request)
    .bind(organization)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(ApiError::NotFound)?;
    let requester: Uuid = row.try_get("requester_id")?;
    if requester == trustee.id
        || row.try_get::<Option<Uuid>, _>("workspace_of")? == Some(trustee.id)
    {
        return Err(ApiError::Forbidden);
    }
    // More approvals than needed would only blur who is responsible.
    if row.try_get("approved")? {
        return Err(ApiError::Conflict);
    }
    let stored = sqlx::query(
        "INSERT INTO access_recovery_approvals (request_id, requester_id, approver_id)
         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(request)
    .bind(requester)
    .bind(trustee.id)
    .execute(&mut *transaction)
    .await?;
    if stored.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    sqlx::query("UPDATE access_recoveries SET expires_at = now() + interval '1 day' WHERE id = $1")
        .bind(request)
        .execute(&mut *transaction)
        .await?;
    let collection = row.try_get("collection_id")?;
    let kind = Kind::AccessRecoveryApproved;
    log(
        &mut transaction,
        trustee.id,
        kind,
        organization,
        collection,
        "",
    )
    .await?;
    transaction.commit().await?;
    tracing::warn!(by = %trustee.id, %collection, "approved corporate recovery");
    Ok(StatusCode::NO_CONTENT)
}

/// An approved request of this trustee.
async fn own_approved(
    connection: &mut PgConnection,
    member: &Member,
    organization: Uuid,
    request: Uuid,
) -> Result<(Trustee, Uuid, bool), ApiError> {
    let trustee = Trustee::load(connection, member, organization).await?;
    let row = sqlx::query(
        "SELECT collection_id, access_until IS NOT NULL AS opened FROM valid_access_recoveries
         WHERE id = $1 AND organization_id = $2 AND requester_id = $3 AND approved",
    )
    .bind(request)
    .bind(organization)
    .bind(trustee.id)
    .fetch_optional(connection)
    .await?
    .ok_or(ApiError::NotFound)?;
    Ok((
        trustee,
        row.try_get("collection_id")?,
        row.try_get("opened")?,
    ))
}

/// Hands out the sealed key of the one collection, and starts the limited time. Works again
/// only until the trustee stored the key for themselves, in case the answer was lost.
pub(crate) async fn open(
    State(state): State<AppState>,
    member: Member,
    _: ConfirmedAccount,
    Path((organization, request)): Path<(Uuid, Uuid)>,
) -> Result<Json<RecoveredKeys>, ApiError> {
    let mut transaction = state.pool.begin().await?;
    lock_organization(&mut transaction, organization).await?;
    let (trustee, collection, opened) =
        own_approved(&mut transaction, &member, organization, request).await?;
    let row = sqlx::query(
        "SELECT e.key_version, e.recovery_id, e.sender_id, e.sealed_key
         FROM collection_escrows e JOIN recoverable_collections c ON c.id = e.collection_id
         WHERE e.collection_id = $1",
    )
    .bind(collection)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(ApiError::Conflict)?;
    let sender: Uuid = row.try_get("sender_id")?;
    let sealed_key: Vec<u8> = row.try_get("sealed_key")?;
    let recovery: Uuid = row.try_get("recovery_id")?;
    // From here on, the trustee may know the key. The row says so also after they lose access,
    // so that the key gets replaced. It is not a key they could use.
    let marked = sqlx::query(
        "INSERT INTO collection_keys AS k (collection_id, account_id, sender_id, sealed_key, unusable)
         VALUES ($1, $2, $3, $4, true) ON CONFLICT (collection_id, account_id) DO UPDATE
            SET unusable = true WHERE k.unusable OR NOT $5",
    )
    .bind(collection)
    .bind(trustee.id)
    .bind(sender)
    .bind(&sealed_key)
    .bind(opened)
    .execute(&mut *transaction)
    .await?;
    if marked.rows_affected() == 0 {
        return Err(ApiError::Conflict);
    }
    if !opened {
        sqlx::query(
            "UPDATE access_recoveries SET access_until = now() + make_interval(hours => hours)
             WHERE id = $1",
        )
        .bind(request)
        .execute(&mut *transaction)
        .await?;
    }
    let trustee_key = sqlx::query(
        "SELECT sender_id, sealed_key FROM able_trustees WHERE recovery_id = $1 AND account_id = $2",
    )
    .bind(trustee.recovery)
    .bind(trustee.id)
    .fetch_one(&mut *transaction)
    .await?;
    let links = way(&mut transaction, trustee.recovery, recovery).await?;
    let kind = Kind::AccessRecoveryOpened;
    log(
        &mut transaction,
        trustee.id,
        kind,
        organization,
        collection,
        "",
    )
    .await?;
    transaction.commit().await?;
    tracing::warn!(by = %trustee.id, %collection, "opened a collection by corporate recovery");
    Ok(Json(RecoveredKeys {
        organization,
        collection,
        key_version: unsigned(row.try_get("key_version")?)?,
        recovery,
        escrow: SealedKey {
            sender,
            sealed_key: Bytes(sealed_key),
        },
        trustee_key: SealedKey {
            sender: trustee_key.try_get("sender_id")?,
            sealed_key: Bytes(trustee_key.try_get("sealed_key")?),
        },
        links,
    }))
}

/// The links that lead from the present recovery key to an earlier one.
async fn way(
    connection: &mut PgConnection,
    from: Uuid,
    to: Uuid,
) -> Result<Vec<OpenedLink>, ApiError> {
    let rows = sqlx::query(
        "WITH RECURSIVE way AS (
            SELECT $1::uuid AS id, ARRAY[$1::uuid] AS steps
            UNION ALL
            SELECT l.previous_id, steps || l.previous_id
            FROM way JOIN recovery_links l ON l.recovery_id = way.id
            WHERE NOT l.previous_id = ANY(steps)),
         found AS (SELECT steps FROM way WHERE id = $2 ORDER BY cardinality(steps) LIMIT 1)
         SELECT l.recovery_id, l.previous_id, l.sender_id, l.sealed_key
         FROM found CROSS JOIN generate_series(1, cardinality(steps) - 1) AS step
         JOIN recovery_links l
            ON l.recovery_id = steps[step] AND l.previous_id = steps[step + 1]
         ORDER BY step",
    )
    .bind(from)
    .bind(to)
    .fetch_all(connection)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(OpenedLink {
                recovery: row.try_get("recovery_id")?,
                previous: row.try_get("previous_id")?,
                key: SealedKey {
                    sender: row.try_get("sender_id")?,
                    sealed_key: Bytes(row.try_get("sealed_key")?),
                },
            })
        })
        .collect()
}

/// The sealed key does not open. If a client that may share the collection comes online, it
/// seals the key again.
pub(crate) async fn report(
    State(state): State<AppState>,
    member: Member,
    Path((organization, request)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    lock_organization(&mut transaction, organization).await?;
    let (trustee, collection, opened) =
        own_approved(&mut transaction, &member, organization, request).await?;
    let unusable: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM collection_keys
            WHERE collection_id = $1 AND account_id = $2 AND unusable)",
    )
    .bind(collection)
    .bind(trustee.id)
    .fetch_one(&mut *transaction)
    .await?;
    if !opened || !unusable {
        return Err(ApiError::Conflict);
    }
    // Kept if nobody else could seal it: another trustee may have a working client.
    sqlx::query(
        "DELETE FROM collection_escrows WHERE collection_id = $1 AND EXISTS (
            SELECT 1 FROM effective_access a JOIN collection_keys k
                ON k.collection_id = a.collection_id AND k.account_id = a.account_id
            WHERE a.collection_id = $1 AND a.shares AND NOT k.unusable)",
    )
    .bind(collection)
    .execute(&mut *transaction)
    .await?;
    let kind = Kind::KeyUnusable;
    log(
        &mut transaction,
        trustee.id,
        kind,
        organization,
        collection,
        "",
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Makes a successor permanently responsible. A closed workspace becomes a shared collection.
pub(crate) async fn hand_over(
    State(state): State<AppState>,
    member: Member,
    _: ConfirmedAccount,
    Path((organization, request)): Path<(Uuid, Uuid)>,
    Json(body): Json<HandOverWorkspace>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    let change = Change::begin(&mut transaction, organization).await?;
    let (trustee, collection, opened) =
        own_approved(&mut transaction, &member, organization, request).await?;
    // Nobody makes their own access permanent.
    if body.account == trustee.id {
        return Err(ApiError::Forbidden);
    }
    // Only where nobody is responsible any more. The successor gets the key from the client
    // of the trustee, who must have it.
    let ready: bool = sqlx::query_scalar(
        "SELECT NOT c.workspace_open AND NOT c.inherits AND EXISTS (SELECT 1 FROM collection_keys k
            WHERE k.collection_id = c.id AND k.account_id = $2 AND NOT k.unusable)
            AND NOT EXISTS (SELECT 1 FROM effective_access a JOIN collection_keys k
                ON k.collection_id = a.collection_id AND k.account_id = a.account_id
                WHERE a.collection_id = c.id AND a.manages AND NOT k.unusable)
         FROM collections c WHERE c.id = $1",
    )
    .bind(collection)
    .bind(trustee.id)
    .fetch_one(&mut *transaction)
    .await?;
    let able: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM members m JOIN accounts a ON a.id = m.account_id
         WHERE m.organization_id = $1 AND m.account_id = $2 AND NOT m.suspended
            AND NOT a.disabled AND m.role <> 'readOnly')",
    )
    .bind(organization)
    .bind(body.account)
    .fetch_one(&mut *transaction)
    .await?;
    if !opened || !ready || !able {
        return Err(ApiError::Conflict);
    }
    // Before the owner changes, while it still says whose workspace it was.
    let kind = Kind::OwnershipHandedOver;
    let successor: String = sqlx::query_scalar("SELECT email FROM accounts WHERE id = $1")
        .bind(body.account)
        .fetch_one(&mut *transaction)
        .await?;
    log(
        &mut transaction,
        trustee.id,
        kind,
        organization,
        collection,
        &successor,
    )
    .await?;
    sqlx::query("UPDATE collections SET workspace_of = NULL WHERE id = $1")
        .bind(collection)
        .execute(&mut *transaction)
        .await?;
    sqlx::query(
        "INSERT INTO grants (organization_id, collection_id, account_id, writes, shares)
         VALUES ($1, $2, $3, true, true)
         ON CONFLICT (collection_id, account_id) DO UPDATE SET writes = true, shares = true",
    )
    .bind(organization)
    .bind(collection)
    .bind(body.account)
    .execute(&mut *transaction)
    .await?;
    change
        .finish(
            &mut transaction,
            Approval::Sharing(trustee.id),
            Seen::NotNeeded,
        )
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Ends a request, whatever its state. Every trustee and owner can do it, because it only
/// takes access away.
pub(crate) async fn finish(
    State(state): State<AppState>,
    member: Member,
    Path((organization, request)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    lock_organization(&mut transaction, organization).await?;
    let membership = Membership::load(&mut transaction, &member, organization).await?;
    if membership.at_least(Role::Owner).is_err() {
        match Trustee::load(&mut transaction, &member, organization).await {
            Ok(_) | Err(ApiError::SecondFactorRequired) => {}
            Err(error) => return Err(error),
        }
    }
    let collection: Uuid = sqlx::query_scalar(
        "UPDATE access_recoveries SET finished_at = now()
         WHERE id = $1 AND organization_id = $2 AND finished_at IS NULL RETURNING collection_id",
    )
    .bind(request)
    .bind(organization)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(ApiError::NotFound)?;
    let kind = Kind::AccessRecoveryEnded;
    log(
        &mut transaction,
        member.id,
        kind,
        organization,
        collection,
        "",
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Erases the account key that a member sealed for the recovery of ADR 0019. Works at any
/// time and needs no confirmation: it only reduces access.
pub(crate) async fn erase_old_agreement(
    State(state): State<AppState>,
    member: Member,
    Path(organization): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    Membership::load(&mut transaction, &member, organization).await?;
    let removed = sqlx::query(
        "DELETE FROM recovery_enrolments WHERE organization_id = $1 AND account_id = $2",
    )
    .bind(organization)
    .bind(member.id)
    .execute(&mut *transaction)
    .await?;
    if removed.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    Event::by(member.id, Kind::RecoveryAgreementWithdrawn)
        .organization(organization)
        .record(&mut transaction)
        .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
