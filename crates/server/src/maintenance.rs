//! Regular cleaning up.

use std::time::Duration;

use sqlx::PgPool;

const INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Erases what the policies no longer allow to keep, and what has expired.
pub async fn clean_up(pool: &PgPool) -> Result<(), sqlx::Error> {
    let erased = sqlx::query(
        "DELETE FROM records
         WHERE deleted_at < now() - make_interval(days => (SELECT trash_days FROM policies))",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "DELETE FROM record_revisions old USING records r
         WHERE r.id = old.record_id
           AND old.revision < r.revision - (SELECT history_limit FROM policies)",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "DELETE FROM sessions
         WHERE created_at < now() - interval '12 hours'
            OR last_used_at < now() - make_interval(mins =>
                (SELECT greatest(60, max_lock_minutes) FROM policies))",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "DELETE FROM events
         WHERE at < now() - make_interval(days => (SELECT event_days FROM policies))",
    )
    .execute(pool)
    .await?;
    if erased.rows_affected() > 0 {
        tracing::info!(records = erased.rows_affected(), "emptied the trash");
    }
    Ok(())
}

/// Cleans up now and then every hour. Never returns.
pub async fn run(pool: PgPool) {
    let mut interval = tokio::time::interval(INTERVAL);
    loop {
        interval.tick().await;
        if let Err(error) = clean_up(&pool).await {
            let code = error
                .as_database_error()
                .and_then(sqlx::error::DatabaseError::code);
            tracing::error!(?code, "cleaning up failed");
        }
    }
}
