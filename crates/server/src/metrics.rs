//! Figures for monitoring, in the text format of Prometheus. Off unless the administrator
//! sets a token. They name nobody and contain nothing from a vault.

use std::{fmt::Display, fmt::Write, time::SystemTime};

use axum::{
    extract::State,
    http::{HeaderMap, header},
    response::IntoResponse,
};
use sha2::{Digest, Sha256};
use sqlx::Row;
use subtle::ConstantTimeEq;

use crate::{AppState, backups, error::ApiError};

/// Collects lines, each with its explanation.
#[derive(Default)]
struct Page(String);

impl Page {
    fn gauge(&mut self, name: &str, help: &str, value: impl Display) {
        self.labelled(name, "", help, value);
    }

    fn labelled(&mut self, name: &str, labels: &str, help: &str, value: impl Display) {
        // Writing to a string cannot fail.
        let _ = writeln!(
            self.0,
            "# HELP cyphrnex_{name} {help}\n# TYPE cyphrnex_{name} gauge\ncyphrnex_{name}{labels} {value}"
        );
    }
}

fn check(state: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    let expected = state.metrics_token.as_deref().ok_or(ApiError::NotFound)?;
    let given = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(ApiError::Unauthenticated)?;
    // Hashes have the same length, so the time says nothing about the token.
    let is_right = Sha256::digest(given).ct_eq(&Sha256::digest(expected));
    if bool::from(is_right) {
        Ok(())
    } else {
        Err(ApiError::Unauthenticated)
    }
}

pub(crate) async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    check(&state, &headers)?;
    let row = sqlx::query(
        "SELECT (SELECT count(*) FROM accounts WHERE NOT disabled) AS accounts,
            (SELECT count(*) FROM accounts WHERE disabled) AS disabled,
            (SELECT count(*) FROM sessions) AS sessions,
            (SELECT failed::int::bigint FROM mail_settings) AS mail_failed,
            pg_database_size(current_database()) AS bytes",
    )
    .fetch_one(&state.pool)
    .await?;
    let mut page = Page::default();
    let version = concat!("{version=\"", env!("CARGO_PKG_VERSION"), "\"}");
    page.labelled("info", version, "Version of the server.", 1);
    for (name, column, help) in [
        ("accounts", "accounts", "Accounts that can sign in."),
        ("accounts_disabled", "disabled", "Disabled accounts."),
        ("sessions", "sessions", "Sessions, also idle ones."),
        ("database_bytes", "bytes", "Size of the database."),
    ] {
        page.gauge(name, help, row.try_get::<i64, _>(column)?);
    }
    if let Some(failed) = row.try_get::<Option<i64>, _>("mail_failed")? {
        page.gauge("mail_failed", "1 if the last email was not sent.", failed);
    }
    if let Some(certificate) = state.certificate.state() {
        let failed = u8::from(certificate.failed);
        let help = "1 if the certificate is unreadable or its renewal failed.";
        page.gauge("certificate_failed", help, failed);
        if let Some(at) = certificate.expires_at {
            let help = "When the certificate expires.";
            page.gauge("certificate_expires_timestamp_seconds", help, at);
        }
    }
    if let Some(backups) = &state.backups {
        // A directory that cannot be read is a failure, not a reason to hide everything else.
        let known = backups::read(backups, SystemTime::now()).await.ok();
        let failed = u8::from(known.as_ref().is_none_or(|known| known.failed));
        let help = "1 if the last backup failed or is overdue.";
        page.gauge("backup_failed", help, failed);
        if let Some(at) = known.and_then(|known| known.latest_at) {
            let help = "When the latest backup was created.";
            page.gauge("backup_latest_timestamp_seconds", help, at);
        }
    }
    let kind = [(header::CONTENT_TYPE, "text/plain; version=0.0.4")];
    Ok((kind, page.0))
}
