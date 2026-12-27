//! What has to be known before somebody leaves, and which secrets somebody may still know.

use axum::{
    Json,
    extract::{Path, State},
};
use cyphrnex_protocol::{ExposedCollection, ExposureReport, LostAccess, Offboarding, Role};
use sqlx::Row;
use uuid::Uuid;

use crate::{
    AppState,
    access::{Member, Membership, role_from},
    corporate::owned,
    error::ApiError,
    vault::unsigned,
};

/// Everything about one member. Shows no content, only how much there is.
pub(crate) async fn read(
    State(state): State<AppState>,
    member: Member,
    Path((organization, account)): Path<(Uuid, Uuid)>,
) -> Result<Json<Offboarding>, ApiError> {
    let mut transaction = state.pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *transaction)
        .await?;
    Membership::load(&mut transaction, &member, organization)
        .await?
        .administers()?;
    // Collections from the lists, also while the person is suspended or disabled: that is
    // when this is needed most.
    let row = sqlx::query(
        "WITH listed AS (
            SELECT DISTINCT c.id, g.shares FROM collections c
            JOIN grants g ON g.collection_id = access_source(c.id)
            LEFT JOIN group_members gm ON gm.group_id = g.group_id
            WHERE c.organization_id = $1 AND $2 IN (g.account_id, gm.account_id))
         SELECT a.email, m.role, m.suspended, a.disabled,
            (SELECT count(*) FROM sessions WHERE account_id = $2) AS sessions,
            ARRAY(SELECT group_id FROM group_members
                WHERE organization_id = $1 AND account_id = $2 ORDER BY group_id) AS groups,
            ARRAY(SELECT DISTINCT id FROM listed ORDER BY id) AS collections,
            ARRAY(SELECT DISTINCT l.id FROM listed l WHERE l.shares AND NOT EXISTS (
                SELECT 1 FROM effective_access e JOIN collection_keys k
                    ON k.collection_id = e.collection_id AND k.account_id = e.account_id
                WHERE e.collection_id = l.id AND e.account_id <> $2 AND e.manages
                    AND NOT k.unusable) ORDER BY l.id) AS only_manager,
            (SELECT count(*) FROM records r WHERE r.deleted_at IS NULL AND (
                r.collection_id IN (SELECT id FROM listed) OR r.collection_id IN (
                    SELECT id FROM collections WHERE organization_id = $1
                        AND workspace_of = $2 AND workspace_open))) AS records,
            EXISTS (SELECT 1 FROM able_trustees t WHERE t.organization_id = $1
                AND t.account_id = $2 AND t.active) AS trustee,
            -- As in `Workspaces`: nobody else has a key, or too few trustees would be left.
            (SELECT count(*) FROM collections c WHERE c.organization_id = $1
                AND c.workspace_of IS NOT NULL AND NOT c.workspace_open
                AND EXISTS (SELECT 1 FROM records r WHERE r.collection_id = c.id)
                AND ((EXISTS (SELECT 1 FROM escrow_holders h
                        WHERE h.collection_id = c.id AND h.account_id = $2)
                    AND NOT EXISTS (SELECT 1 FROM escrow_holders h
                        WHERE h.collection_id = c.id AND h.account_id <> $2))
                OR (c.id IN (SELECT id FROM recoverable_collections)
                    AND EXISTS (SELECT 1 FROM able_trustees t WHERE t.organization_id = $1
                        AND t.active AND t.account_id = $2)
                    AND (SELECT count(*) FROM able_trustees t WHERE t.organization_id = $1
                        AND t.active AND t.account_id <> $2
                        AND t.account_id IS DISTINCT FROM c.workspace_of)
                    <= (SELECT approvals FROM corporate_recoveries
                        WHERE organization_id = $1 AND active)))) AS needed_for,
            m.role = 'owner' AND NOT EXISTS (
                SELECT 1 FROM members o JOIN accounts oa ON oa.id = o.account_id
                WHERE o.organization_id = $1 AND o.account_id <> $2 AND o.role = 'owner'
                    AND NOT o.suspended AND NOT oa.disabled) AS last_owner
         FROM members m JOIN accounts a ON a.id = m.account_id
         WHERE m.organization_id = $1 AND m.account_id = $2",
    )
    .bind(organization)
    .bind(account)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(ApiError::NotFound)?;
    let workspace = owned(&mut transaction, organization, Some(account)).await?;
    transaction.commit().await?;
    Ok(Json(Offboarding {
        account,
        email: row.try_get("email")?,
        role: role_from(row.try_get("role")?)?,
        suspended: row.try_get("suspended")?,
        disabled: row.try_get("disabled")?,
        sessions: unsigned(row.try_get("sessions")?)?,
        groups: row.try_get("groups")?,
        collections: row.try_get("collections")?,
        only_manager: row.try_get("only_manager")?,
        records: unsigned(row.try_get("records")?)?,
        workspace: workspace.into_iter().next(),
        trustee: row.try_get("trustee")?,
        needed_for: unsigned(row.try_get("needed_for")?)?,
        last_owner: row.try_get("last_owner")?,
    }))
}

/// Which collections have secrets that somebody without access may know. Titles are
/// encrypted, so whoever may read the collection sees the rest in their own report.
pub(crate) async fn exposure(
    State(state): State<AppState>,
    member: Member,
    Path(organization): Path<Uuid>,
) -> Result<Json<ExposureReport>, ApiError> {
    let mut transaction = state.pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *transaction)
        .await?;
    let membership = Membership::load(&mut transaction, &member, organization).await?;
    if membership.audits().is_err() {
        membership.at_least(Role::Administrator)?;
    }
    let collections = sqlx::query(
        "SELECT * FROM (
            SELECT c.id, c.workspace_of,
                (SELECT count(*) FROM records r WHERE r.collection_id = c.id
                    AND r.deleted_at IS NULL
                    AND r.secrets_key_version < c.key_version) AS records,
                EXISTS (SELECT 1 FROM collection_keys k WHERE k.collection_id = c.id
                    AND NOT EXISTS (SELECT 1 FROM effective_access a
                        WHERE a.collection_id = c.id AND a.account_id = k.account_id)) AS outdated
            FROM collections c WHERE c.organization_id = $1) AS found
         -- An empty one has nothing that anybody could know.
         WHERE records > 0 OR (outdated
            AND EXISTS (SELECT 1 FROM records r WHERE r.collection_id = found.id))
         ORDER BY records DESC, id",
    )
    .bind(organization)
    .fetch_all(&mut *transaction)
    .await?
    .iter()
    .map(|row| {
        Ok(ExposedCollection {
            id: row.try_get("id")?,
            workspace_of: row.try_get("workspace_of")?,
            records: unsigned(row.try_get("records")?)?,
            outdated: row.try_get("outdated")?,
        })
    })
    .collect::<Result<Vec<_>, ApiError>>()?;
    let ids: Vec<Uuid> = collections.iter().map(|collection| collection.id).collect();
    let people = sqlx::query(
        "SELECT collection_id, email, extract(epoch FROM max(at))::bigint AS at FROM (
            SELECT collection_id, at,
                CASE kind WHEN 'accessLost' THEN subject ELSE actor END AS email
            FROM events WHERE organization_id = $1 AND collection_id = ANY($2)
                AND kind IN ('accessLost', 'accessRecoveryOpened')) AS lost
         -- Not if they only lost another right, or came back.
         WHERE NOT EXISTS (SELECT 1 FROM effective_access a JOIN accounts x ON x.id = a.account_id
            WHERE a.collection_id = lost.collection_id AND x.email = lost.email)
         GROUP BY collection_id, email ORDER BY at DESC, email LIMIT 500",
    )
    .bind(organization)
    .bind(&ids)
    .fetch_all(&mut *transaction)
    .await?
    .iter()
    .map(|row| {
        Ok(LostAccess {
            collection: row.try_get("collection_id")?,
            email: row.try_get("email")?,
            at: row.try_get("at")?,
        })
    })
    .collect::<Result<_, sqlx::Error>>()?;
    let handled = sqlx::query(
        "SELECT count(DISTINCT subject_id) FILTER (WHERE kind = 'secretsRotated') AS rotated,
            count(DISTINCT subject_id) FILTER (WHERE kind = 'exposureAccepted') AS accepted
         FROM events WHERE organization_id = $1",
    )
    .bind(organization)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(Json(ExposureReport {
        collections,
        people,
        rotated: unsigned(handled.try_get("rotated")?)?,
        accepted: unsigned(handled.try_get("accepted")?)?,
    }))
}
