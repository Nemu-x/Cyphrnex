//! Regular cleaning up.

use std::time::Duration;

use sqlx::PgPool;

use crate::{AppState, attachments, mail, synchronize};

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
        "DELETE FROM record_attachments old USING records r
         WHERE r.id = old.record_id
           AND old.revision < r.revision - (SELECT history_limit FROM policies)",
    )
    .execute(pool)
    .await?;
    // After everything that could have used them.
    let files = attachments::clean_up(pool).await?;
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
    if files > 0 {
        tracing::info!(files, "erased files that nothing uses");
    }
    if erased.rows_affected() > 0 {
        tracing::info!(records = erased.rows_affected(), "emptied the trash");
    }
    Ok(())
}

/// Cleans up and compares accounts with directories now and then every hour. Never returns.
pub async fn run(state: AppState) {
    let mut interval = tokio::time::interval(INTERVAL);
    loop {
        interval.tick().await;
        log("cleaning up failed", clean_up(&state.pool).await);
        if let Some((expires_at, urgency)) = state.certificate.expiry() {
            tracing::warn!(expired = urgency == 3, "the certificate has to be replaced");
            let warned = mail::warn_about_certificate(&state, expires_at, urgency).await;
            log("warning about the certificate failed", warned);
        }
        let state = state.clone();
        // On its own, so that an answer the library cannot handle does not end this loop.
        let compared = tokio::spawn(async move { synchronize(&state).await }).await;
        match compared {
            Ok(result) => log("comparing with directories failed", result),
            Err(_) => tracing::error!("a directory sent an invalid answer"),
        }
    }
}

fn log(message: &str, result: Result<(), sqlx::Error>) {
    if let Err(error) = result {
        let code = error
            .as_database_error()
            .and_then(sqlx::error::DatabaseError::code);
        tracing::error!(?code, "{message}");
    }
}
