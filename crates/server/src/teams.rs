//! The part of the vault that comes from organizations.

use std::collections::HashMap;

use cyphrnex_protocol::{
    Bytes, Certificate, Duties, IDENTITY_VERSION, Joining, Organization, OrganizationKeys,
    PreviousKey, Reader, Role, SealedKey, SharedCollection,
};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

use crate::{
    access::{export_rule_from, role_from},
    corporate,
    error::ApiError,
    vault::unsigned,
};

/// Collections the account may read and has the key of.
pub(crate) async fn shared_collections(
    connection: &mut PgConnection,
    account: Uuid,
) -> Result<Vec<SharedCollection>, ApiError> {
    let rows = sqlx::query(
        "SELECT c.id, c.organization_id, c.parent_id, c.key_version, c.name, c.name_revision,
            k.sender_id, k.sealed_key, a.writes, a.shares, c.workspace_of,
            (SELECT extract(epoch FROM q.access_until)::bigint FROM valid_access_recoveries q
             WHERE q.collection_id = c.id AND q.requester_id = $1 AND q.approved) AS recovered_until,
            EXISTS (SELECT 1 FROM collection_escrows e JOIN corporate_recoveries r
                ON r.id = e.recovery_id AND r.active
                WHERE e.collection_id = c.id AND e.key_version = c.key_version) AS sealed,
            -- For all readers: whoever moves a record has to know that its secrets are exposed.
            EXISTS (SELECT 1 FROM collection_keys h WHERE h.collection_id = c.id
                AND NOT EXISTS (SELECT 1 FROM effective_access r
                    WHERE r.collection_id = c.id AND r.account_id = h.account_id)) AS outdated
         FROM effective_access a
         JOIN collections c ON c.id = a.collection_id
         JOIN collection_keys k ON k.collection_id = c.id AND k.account_id = a.account_id
            AND NOT k.unusable
         WHERE a.account_id = $1 ORDER BY c.id",
    )
    .bind(account)
    .fetch_all(&mut *connection)
    .await?;
    let mut all = Vec::with_capacity(rows.len());
    let mut shared = Vec::new();
    for row in &rows {
        let id: Uuid = row.try_get("id")?;
        all.push(id);
        if row.try_get("shares")? {
            shared.push(id);
        }
    }
    let mut previous = previous_keys(connection, &all).await?;
    let mut readers = key_holders(connection, &shared).await?;
    let mut collections = Vec::with_capacity(rows.len());
    for (id, row) in all.into_iter().zip(&rows) {
        collections.push(SharedCollection {
            id,
            organization: row.try_get("organization_id")?,
            parent: row.try_get("parent_id")?,
            key_version: unsigned(row.try_get("key_version")?)?,
            key: SealedKey {
                sender: row.try_get("sender_id")?,
                sealed_key: Bytes(row.try_get("sealed_key")?),
            },
            previous: previous.remove(&id).unwrap_or_default(),
            name: Bytes(row.try_get("name")?),
            name_revision: unsigned(row.try_get("name_revision")?)?,
            writes: row.try_get("writes")?,
            shares: row.try_get("shares")?,
            // Only for those who may share.
            readers: readers.remove(&id).unwrap_or_default(),
            outdated: row.try_get("outdated")?,
            workspace_of: row.try_get("workspace_of")?,
            recovered_until: row.try_get("recovered_until")?,
            sealed_for_recovery: row.try_get("sealed")?,
        });
    }
    Ok(collections)
}

/// Earlier keys of each collection, newest first.
pub(crate) async fn previous_keys(
    connection: &mut PgConnection,
    collections: &[Uuid],
) -> Result<HashMap<Uuid, Vec<PreviousKey>>, ApiError> {
    let rows = sqlx::query(
        "SELECT collection_id, key_version, wrapped_key FROM previous_keys
         WHERE collection_id = ANY($1) ORDER BY key_version DESC",
    )
    .bind(collections)
    .fetch_all(connection)
    .await?;
    let mut keys: HashMap<_, Vec<_>> = HashMap::new();
    for row in &rows {
        let known = keys.entry(row.try_get("collection_id")?).or_default();
        known.push(PreviousKey {
            key_version: unsigned(row.try_get("key_version")?)?,
            wrapped_key: Bytes(row.try_get("wrapped_key")?),
        });
    }
    Ok(keys)
}

/// Who may read each collection.
async fn key_holders(
    connection: &mut PgConnection,
    collections: &[Uuid],
) -> Result<HashMap<Uuid, Vec<Reader>>, ApiError> {
    let rows = sqlx::query(
        "SELECT a.collection_id, a.account_id, coalesce(NOT k.unusable, false) AS has_key
         FROM effective_access a LEFT JOIN collection_keys k
            ON k.collection_id = a.collection_id AND k.account_id = a.account_id
         WHERE a.collection_id = ANY($1) ORDER BY a.account_id",
    )
    .bind(collections)
    .fetch_all(connection)
    .await?;
    let mut readers: HashMap<_, Vec<_>> = HashMap::new();
    for row in &rows {
        let known = readers.entry(row.try_get("collection_id")?).or_default();
        known.push(Reader {
            account: row.try_get("account_id")?,
            has_key: row.try_get("has_key")?,
        });
    }
    Ok(readers)
}

pub(crate) async fn organizations(
    connection: &mut PgConnection,
    account: Uuid,
) -> Result<Vec<Organization>, ApiError> {
    let rows = sqlx::query(
        "SELECT o.id, o.name, o.wrapped_signing_key, o.export_rule, m.role, m.pin,
            m.security_officer, m.auditor, o.workspaces, o.personal_vaults,
            o.workspaces AND m.role <> 'readOnly' AND NOT EXISTS (
                SELECT 1 FROM collections c WHERE c.organization_id = o.id
                    AND c.workspace_of = $1 AND c.workspace_open) AS workspace_missing,
            EXISTS (SELECT 1 FROM recovery_enrolments e
                WHERE e.organization_id = o.id AND e.account_id = $1) AS old_agreement,
            (SELECT count(*) FROM effective_access a
             WHERE a.organization_id = o.id AND a.account_id = $1 AND NOT EXISTS (
                SELECT 1 FROM collection_keys k
                WHERE k.collection_id = a.collection_id AND k.account_id = $1
                    AND NOT k.unusable)) AS waiting
         FROM members m JOIN organizations o ON o.id = m.organization_id
         WHERE m.account_id = $1 AND NOT m.suspended ORDER BY o.name, o.id",
    )
    .bind(account)
    .fetch_all(&mut *connection)
    .await?;
    let mut organizations = Vec::with_capacity(rows.len());
    for row in &rows {
        let id: Uuid = row.try_get("id")?;
        let role = role_from(row.try_get("role")?)?;
        let administration = if role >= Role::Administrator {
            let signing_key = Bytes(row.try_get("wrapped_signing_key")?);
            Some(administration(connection, id, account, signing_key).await?)
        } else {
            None
        };
        organizations.push(Organization {
            id,
            name: row.try_get("name")?,
            role,
            export_rule: export_rule_from(row.try_get("export_rule")?)?,
            pin: Bytes(row.try_get("pin")?),
            certificates: certificates(connection, id).await?,
            waiting: unsigned(row.try_get("waiting")?)?,
            administration,
            duties: Duties {
                security_officer: row.try_get("security_officer")?,
                auditor: row.try_get("auditor")?,
            },
            workspaces: row.try_get("workspaces")?,
            personal_vaults: row.try_get("personal_vaults")?,
            workspace_missing: row.try_get("workspace_missing")?,
            recovery: corporate::describe(connection, id, account).await?,
            old_agreement: row.try_get("old_agreement")?,
        });
    }
    Ok(organizations)
}

async fn certificates(
    connection: &mut PgConnection,
    organization: Uuid,
) -> Result<Vec<Certificate>, ApiError> {
    sqlx::query(
        "SELECT account_id, email, key_version, sealing_public_key, signing_public_key, signature
         FROM certificates WHERE organization_id = $1 ORDER BY account_id, key_version",
    )
    .bind(organization)
    .fetch_all(connection)
    .await?
    .iter()
    .map(|row| {
        Ok(Certificate {
            account: row.try_get("account_id")?,
            email: row.try_get("email")?,
            key_version: unsigned(row.try_get("key_version")?)?,
            sealing_public_key: Bytes(row.try_get("sealing_public_key")?),
            signing_public_key: Bytes(row.try_get("signing_public_key")?),
            signature: Bytes(row.try_get("signature")?),
        })
    })
    .collect()
}

async fn administration(
    connection: &mut PgConnection,
    organization: Uuid,
    account: Uuid,
    wrapped_signing_key: Bytes,
) -> Result<OrganizationKeys, ApiError> {
    let management_key = sqlx::query(
        "SELECT sender_id, sealed_key FROM management_keys
         WHERE organization_id = $1 AND account_id = $2 AND NOT unusable",
    )
    .bind(organization)
    .bind(account)
    .fetch_optional(&mut *connection)
    .await?
    .map(|row| {
        Ok::<_, sqlx::Error>(SealedKey {
            sender: row.try_get("sender_id")?,
            sealed_key: Bytes(row.try_get("sealed_key")?),
        })
    })
    .transpose()?;
    let joining = sqlx::query(
        "SELECT i.id, i.email, i.wrapped_secret, i.vouch, a.id AS account_id,
            a.sealing_public_key, a.signing_public_key
         FROM valid_invitations i JOIN accounts a ON a.id = i.account_id
         WHERE i.organization_id = $1 AND NOT a.disabled ORDER BY i.email",
    )
    .bind(organization)
    .fetch_all(&mut *connection)
    .await?
    .iter()
    .map(|row| {
        Ok(Joining {
            invitation: row.try_get("id")?,
            email: row.try_get("email")?,
            wrapped_secret: Bytes(row.try_get("wrapped_secret")?),
            vouch: Bytes(row.try_get("vouch")?),
            account: row.try_get("account_id")?,
            key_version: IDENTITY_VERSION,
            sealing_public_key: Bytes(row.try_get("sealing_public_key")?),
            signing_public_key: Bytes(row.try_get("signing_public_key")?),
        })
    })
    .collect::<Result<_, ApiError>>()?;
    let lacking = sqlx::query_scalar(
        "SELECT account_id FROM members m WHERE organization_id = $1 AND NOT suspended
            AND role IN ('owner', 'administrator') AND NOT EXISTS (
                SELECT 1 FROM management_keys k
                WHERE k.organization_id = $1 AND k.account_id = m.account_id
                    AND NOT k.unusable)
         ORDER BY account_id",
    )
    .bind(organization)
    .fetch_all(connection)
    .await?;
    Ok(OrganizationKeys {
        wrapped_signing_key,
        management_key,
        joining,
        lacking,
    })
}
