//! Groups that follow a group of a directory or identity provider, see ADR 0022.
//!
//! A provider only says who belongs to its groups. What follows from that is decided here:
//! leaving takes access away and always happens, joining gives access and happens without a
//! question only where an administrator allowed it.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use cyphrnex_protocol::{
    DirectoryGroup, GroupLink, GroupLinks, GroupPerson, LinkGroup, ProviderChoice, SearchGroups,
};
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

use crate::{
    AppState,
    access::{Approval, Change, Member, Membership, Seen},
    company,
    directory::Group,
    error::ApiError,
    events::{Event, Kind},
    session::ConfirmedAccount,
};

/// What a provider said about the groups of one person.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Groups {
    /// Nothing that could be relied on, for example that there are too many. Changes nothing.
    Unknown,
    /// Nothing at all. Means none if the provider names groups otherwise.
    Silent,
    /// All of them.
    All(Vec<String>),
    /// Only these were looked up, with the answer.
    Checked(Vec<(String, bool)>),
}

/// Somebody whom a provider knows by a subject.
pub(crate) struct Person<'a> {
    pub(crate) provider: Uuid,
    pub(crate) subject: &'a str,
    pub(crate) account: Uuid,
}

/// The time in microseconds since 1970, taken before a provider is asked.
pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_micros()).ok())
        .unwrap_or_default()
}

/// Stores what the provider said, unless something newer is known or the person is not linked
/// with this account any more. Changes no group yet.
pub(crate) async fn remember(
    pool: &PgPool,
    &Person {
        provider,
        subject,
        account,
    }: &Person<'_>,
    groups: &Groups,
    asked: i64,
) -> Result<(), sqlx::Error> {
    if *groups == Groups::Unknown {
        return Ok(());
    }
    let mut transaction = pool.begin().await?;
    let connection = &mut *transaction;
    let same = sqlx::query(
        "SELECT 1 FROM identities
         WHERE provider_id = $1 AND subject = $2 AND account_id = $3 FOR SHARE",
    )
    .bind(provider)
    .bind(subject)
    .bind(account)
    .fetch_optional(&mut *connection)
    .await?;
    if same.is_none() {
        return Ok(());
    }
    let (named, known): (Vec<&str>, Option<Vec<&str>>) = match groups {
        Groups::Unknown => return Ok(()),
        Groups::Silent => {
            let names: bool =
                sqlx::query_scalar("SELECT names_groups FROM identity_providers WHERE id = $1")
                    .bind(provider)
                    .fetch_one(&mut *connection)
                    .await?;
            if !names {
                return Ok(());
            }
            (Vec::new(), None)
        }
        Groups::All(groups) => {
            sqlx::query(
                "UPDATE identity_providers SET names_groups = true
                 WHERE id = $1 AND NOT names_groups",
            )
            .bind(provider)
            .execute(&mut *connection)
            .await?;
            (groups.iter().map(String::as_str).collect(), None)
        }
        Groups::Checked(groups) => (
            groups
                .iter()
                .filter_map(|(group, belongs)| belongs.then_some(group.as_str()))
                .collect(),
            Some(groups.iter().map(|(group, _)| group.as_str()).collect()),
        ),
    };
    sqlx::query(
        "INSERT INTO group_statements (group_id, provider_id, account_id, belongs, asked_at)
         SELECT group_id, provider_id, $2, external_id = ANY($3), $5 FROM group_links
         WHERE provider_id = $1 AND ($4::text[] IS NULL OR external_id = ANY($4))
         ON CONFLICT (group_id, account_id) DO UPDATE
         SET belongs = excluded.belongs, asked_at = excluded.asked_at
         WHERE group_statements.asked_at <= excluded.asked_at",
    )
    .bind(provider)
    .bind(account)
    .bind(named)
    .bind(known)
    .bind(asked)
    .execute(connection)
    .await?;
    transaction.commit().await
}

/// Whose groups to bring up to date.
#[derive(Clone, Copy)]
pub(crate) enum Scope {
    Account(Uuid),
    Group(Uuid),
    Provider(Uuid),
}

/// Lets people join and leave as their providers said. What is not possible stays as it is,
/// and the interface shows it.
pub(crate) async fn apply(state: &AppState, scope: Scope) -> Result<(), sqlx::Error> {
    let (account, group, provider) = match scope {
        Scope::Account(id) => (Some(id), None, None),
        Scope::Group(id) => (None, Some(id), None),
        Scope::Provider(id) => (None, None, Some(id)),
    };
    let due = sqlx::query(
        "SELECT organization_id, group_id, account_id FROM due_group_changes
         WHERE ($1::uuid IS NULL OR account_id = $1) AND ($2::uuid IS NULL OR group_id = $2)
           AND ($3::uuid IS NULL
                OR group_id IN (SELECT group_id FROM group_links WHERE provider_id = $3))",
    )
    .bind(account)
    .bind(group)
    .bind(provider)
    .fetch_all(&state.pool)
    .await?;
    for row in &due {
        let (group, account): (Uuid, Uuid) = (row.try_get("group_id")?, row.try_get("account_id")?);
        let changed = settle(state, row.try_get("organization_id")?, group, account).await;
        if let Err(error) = changed {
            // Nobody may join by an own link, and a collection keeps somebody who manages it.
            tracing::warn!(%group, %account, ?error, "a group does not follow its directory");
        }
    }
    Ok(())
}

async fn settle(
    state: &AppState,
    organization: Uuid,
    group: Uuid,
    account: Uuid,
) -> Result<(), ApiError> {
    let mut transaction = state.pool.begin().await?;
    let change = Change::begin(&mut transaction, organization).await?;
    // Again, now that nobody else can change the organization.
    let Some(row) = sqlx::query(
        "SELECT d.linked_by, d.joins, g.name FROM due_group_changes d
         JOIN groups g ON g.id = d.group_id WHERE d.group_id = $1 AND d.account_id = $2",
    )
    .bind(group)
    .bind(account)
    .fetch_optional(&mut *transaction)
    .await?
    else {
        return Ok(());
    };
    let joins: bool = row.try_get("joins")?;
    let statement = if joins {
        "INSERT INTO group_members (organization_id, group_id, account_id) VALUES ($1, $2, $3)"
    } else {
        "DELETE FROM group_members WHERE organization_id = $1 AND group_id = $2 AND account_id = $3"
    };
    sqlx::query(statement)
        .bind(organization)
        .bind(group)
        .bind(account)
        .execute(&mut *transaction)
        .await?;
    let kind = if joins {
        Kind::GroupJoined
    } else {
        Kind::GroupLeft
    };
    Event::on_server(kind)
        .organization(organization)
        .subject(account)
        .detail(row.try_get("name")?)
        .record(&mut transaction)
        .await?;
    let approval = Approval::Link(row.try_get("linked_by")?);
    change
        .finish(&mut transaction, approval, Seen::NotNeeded)
        .await?;
    transaction.commit().await?;
    Ok(())
}

/// Fails if a change by hand contradicts the provider and would soon be undone.
pub(crate) async fn check_members(
    connection: &mut PgConnection,
    group: Uuid,
    before: &[Uuid],
) -> Result<(), ApiError> {
    let contradicts: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM due_group_changes
            WHERE group_id = $1 AND joins = (account_id = ANY($2)))",
    )
    .bind(group)
    .bind(before)
    .fetch_one(connection)
    .await?;
    if contradicts {
        Err(ApiError::GroupLinked)
    } else {
        Ok(())
    }
}

/// Shows where groups follow a provider, and whom it named. People outside the organization
/// are shown only to those who belong to the same company or manage the server.
pub(crate) async fn read(
    State(state): State<AppState>,
    member: Member,
    Path(organization): Path<Uuid>,
) -> Result<Json<GroupLinks>, ApiError> {
    let mut transaction = state.pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *transaction)
        .await?;
    Membership::load(&mut transaction, &member, organization)
        .await?
        .administers()?;
    let providers: Vec<ProviderChoice> = company::choices(&mut transaction).await?;
    let links = sqlx::query(
        "SELECT group_id, provider_id, external_name, automatic, linked_by,
            automatic AND group_id NOT IN (SELECT group_id FROM automatic_links) AS paused
         FROM group_links WHERE organization_id = $1 ORDER BY group_id",
    )
    .bind(organization)
    .fetch_all(&mut *transaction)
    .await?;
    let people = sqlx::query(
        "SELECT s.group_id, s.account_id, s.belongs, a.email, m.account_id IS NOT NULL AS joined
         FROM group_statements s
         JOIN group_links l ON l.group_id = s.group_id
         JOIN accounts a ON a.id = s.account_id
         LEFT JOIN members m
            ON m.organization_id = l.organization_id AND m.account_id = s.account_id
         WHERE l.organization_id = $1 AND NOT a.disabled
            AND (m.account_id IS NOT NULL
                OR (s.belongs AND (
                    EXISTS (SELECT 1 FROM identities i
                        WHERE i.provider_id = l.provider_id AND i.account_id = $2)
                    OR EXISTS (SELECT 1 FROM accounts v WHERE v.id = $2 AND v.administrator))))
         ORDER BY a.email",
    )
    .bind(organization)
    .bind(member.id)
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    let links = links
        .iter()
        .map(|link| {
            let group: Uuid = link.try_get("group_id")?;
            let mut named = Vec::new();
            for person in &people {
                if person.try_get::<Uuid, _>("group_id")? == group {
                    named.push(GroupPerson {
                        account: person.try_get("account_id")?,
                        email: person.try_get("email")?,
                        belongs: person.try_get("belongs")?,
                        joined: person.try_get("joined")?,
                    });
                }
            }
            Ok(GroupLink {
                group,
                provider: link.try_get("provider_id")?,
                external: link.try_get("external_name")?,
                automatic: link.try_get("automatic")?,
                paused: link.try_get("paused")?,
                linked_by: link.try_get("linked_by")?,
                people: named,
            })
        })
        .collect::<Result<_, sqlx::Error>>()?;
    Ok(Json(GroupLinks { providers, links }))
}

/// Finds groups of a directory by a part of their name, for whoever is about to link one.
/// The names tell something about the company, so only people who belong to it may ask, or
/// who manage the server.
pub(crate) async fn search(
    State(state): State<AppState>,
    member: Member,
    Path(organization): Path<Uuid>,
    Json(body): Json<SearchGroups>,
) -> Result<Json<Vec<DirectoryGroup>>, ApiError> {
    let text = body.text.trim();
    if !(2..=100).contains(&text.chars().count()) {
        return Err(ApiError::BadRequest);
    }
    {
        let mut connection = state.pool.acquire().await?;
        Membership::load(&mut connection, &member, organization)
            .await?
            .administers()?;
        let belongs: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM identities WHERE provider_id = $1 AND account_id = $2)
                OR EXISTS (SELECT 1 FROM accounts WHERE id = $2 AND administrator)",
        )
        .bind(body.provider)
        .bind(member.id)
        .fetch_one(&mut *connection)
        .await?;
        if !belongs {
            return Err(ApiError::Forbidden);
        }
    }
    company::search_groups(&state, body.provider, text)
        .await
        .map(Json)
}

/// Links a group, or changes how it follows. Needs the master password: a link to a group
/// that somebody else controls would outlast a stolen session.
pub(crate) async fn save(
    State(state): State<AppState>,
    member: Member,
    _: ConfirmedAccount,
    Path((organization, group)): Path<(Uuid, Uuid)>,
    Json(body): Json<LinkGroup>,
) -> Result<StatusCode, ApiError> {
    let (known, issuer): (Option<String>, String) = {
        // Before anybody can make the server ask a directory.
        let mut connection = state.pool.acquire().await?;
        Membership::load(&mut connection, &member, organization)
            .await?
            .administers()?;
        // The name that the page shows means the group that is linked already, even if another
        // one has this name by now.
        sqlx::query_as(
            "SELECT (SELECT external_id FROM group_links
                WHERE group_id = $1 AND organization_id = $2 AND provider_id = p.id
                    AND external_name = $4), p.issuer
             FROM identity_providers p WHERE p.id = $3 AND p.enabled",
        )
        .bind(group)
        .bind(organization)
        .bind(body.provider)
        .bind(body.external.trim())
        .fetch_optional(&mut *connection)
        .await?
        .ok_or(ApiError::NotFound)?
    };
    let found = match known {
        Some(identifier) => Group {
            identifier,
            name: body.external.trim().to_owned(),
        },
        None => company::find_group(&state, body.provider, &body.external).await?,
    };
    let mut transaction = state.pool.begin().await?;
    crate::access::lock_organization(&mut transaction, organization).await?;
    Membership::load(&mut transaction, &member, organization)
        .await?
        .administers()?;
    // First, like whoever changes the provider. It may point at another address by now, where
    // the group is not known.
    sqlx::query(
        "SELECT 1 FROM identity_providers WHERE id = $1 AND issuer = $2 AND enabled FOR SHARE",
    )
    .bind(body.provider)
    .bind(&issuer)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or(ApiError::Conflict)?;
    // Another group there: what is known about people belongs to the old one.
    sqlx::query(
        "DELETE FROM group_links WHERE group_id = $1 AND organization_id = $2
            AND (provider_id <> $3 OR external_id <> $4)",
    )
    .bind(group)
    .bind(organization)
    .bind(body.provider)
    .bind(&found.identifier)
    .execute(&mut *transaction)
    .await?;
    let saved = sqlx::query(
        "INSERT INTO group_links (group_id, organization_id, provider_id, external_id,
            external_name, automatic, linked_by)
         SELECT g.id, g.organization_id, p.id, $4, $5, $6, $7
         FROM groups g, identity_providers p
         WHERE g.id = $1 AND g.organization_id = $2 AND p.id = $3 AND p.enabled
         ON CONFLICT (group_id) DO UPDATE SET external_name = excluded.external_name,
            automatic = excluded.automatic, linked_by = excluded.linked_by",
    )
    .bind(group)
    .bind(organization)
    .bind(body.provider)
    .bind(&found.identifier)
    .bind(&found.name)
    .bind(body.automatic)
    .bind(member.id)
    .execute(&mut *transaction)
    .await?;
    if saved.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    record(
        &mut transaction,
        member.id,
        Kind::GroupLinked,
        (organization, group),
        &format!(
            "{} ({})",
            found.name,
            if body.automatic {
                "automatic"
            } else {
                "suggest"
            }
        ),
    )
    .await?;
    transaction.commit().await?;
    // The link exists in any case. A directory that does not answer now is asked again later.
    company::compare_group(&state, body.provider, &found.identifier).await;
    apply(&state, Scope::Group(group)).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Everybody stays in the group as it is.
pub(crate) async fn remove(
    State(state): State<AppState>,
    member: Member,
    Path((organization, group)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, ApiError> {
    let mut transaction = state.pool.begin().await?;
    Membership::load(&mut transaction, &member, organization)
        .await?
        .administers()?;
    let removed =
        sqlx::query("DELETE FROM group_links WHERE group_id = $1 AND organization_id = $2")
            .bind(group)
            .bind(organization)
            .execute(&mut *transaction)
            .await?;
    if removed.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    record(
        &mut transaction,
        member.id,
        Kind::GroupUnlinked,
        (organization, group),
        "",
    )
    .await?;
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn record(
    connection: &mut PgConnection,
    actor: Uuid,
    kind: Kind,
    (organization, group): (Uuid, Uuid),
    detail: &str,
) -> Result<(), ApiError> {
    let name: String = sqlx::query_scalar("SELECT name FROM groups WHERE id = $1")
        .bind(group)
        .fetch_one(&mut *connection)
        .await?;
    Event::by(actor, kind)
        .organization(organization)
        .subject(group)
        .name(&name)
        .detail(detail)
        .record(connection)
        .await?;
    Ok(())
}
