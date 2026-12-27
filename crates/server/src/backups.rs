//! Shows administrators whether backups work. `deploy/docker/backup.sh` creates them.

use std::{
    io,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{Json, extract::State};
use cyphrnex_protocol::BackupState;

use crate::{AppState, access::Administrator, error::ApiError};

/// Time for creating a backup and for the pause of the schedule.
const TOLERANCE: Duration = Duration::from_secs(60 * 60);

/// Where backups are expected, and how often.
pub(crate) struct Backups {
    directory: PathBuf,
    /// `None` if the setting is invalid, in which case the schedule does not run.
    interval: Option<Duration>,
    started: SystemTime,
}

impl Backups {
    pub(crate) fn new(directory: PathBuf, hours: Option<u32>) -> Self {
        Self {
            directory,
            interval: hours.map(|hours| Duration::from_secs(u64::from(hours) * 60 * 60)),
            started: SystemTime::now(),
        }
    }

    /// Whether no backup was created although it was time. Notices everything that
    /// also keeps the schedule from reporting its own failure.
    fn overdue(&self, latest: Option<SystemTime>, now: SystemTime) -> bool {
        let Some(interval) = self.interval else {
            return true;
        };
        // After a start, the schedule first needs time to catch up.
        let age = |time| now.duration_since(time).unwrap_or_default();
        age(self.started) > TOLERANCE
            && latest.is_none_or(|latest| age(latest) > interval + TOLERANCE)
    }
}

pub(crate) async fn state(
    State(state): State<AppState>,
    _: Administrator,
) -> Result<Json<BackupState>, ApiError> {
    let Some(backups) = &state.backups else {
        return Ok(Json(BackupState {
            enabled: false,
            latest_at: None,
            count: 0,
            failed: false,
        }));
    };
    read(backups, SystemTime::now())
        .await
        .map(Json)
        .map_err(|error| {
            tracing::error!(%error, "cannot read the backup directory");
            ApiError::Internal
        })
}

pub(crate) async fn read(backups: &Backups, now: SystemTime) -> io::Result<BackupState> {
    let mut state = BackupState {
        enabled: true,
        latest_at: None,
        count: 0,
        failed: false,
    };
    let mut latest = None;
    let mut entries = tokio::fs::read_dir(&backups.directory).await?;
    while let Some(entry) = entries.next_entry().await? {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == "failed" {
            state.failed = true;
        } else if name.starts_with("cyphrnex-") && name.ends_with(".age") {
            latest = latest.max(Some(entry.metadata().await?.modified()?));
            state.count = state.count.saturating_add(1);
        }
    }
    state.latest_at = latest
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .and_then(|time| i64::try_from(time.as_secs()).ok());
    state.failed |= backups.overdue(latest, now);
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn counts_only_complete_backups() {
        let directory = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir(&directory).unwrap();
        let backups = Backups::new(directory.clone(), Some(24));
        let state = read(&backups, SystemTime::now()).await.unwrap();
        assert_eq!(
            (state.latest_at, state.count, state.failed),
            (None, 0, false)
        );
        let names = [
            "cyphrnex-20260101T000000Z.age",
            "cyphrnex-20260101T000000Z.age.sha256",
            "cyphrnex-20260102T000000Z.age.partial",
            "failed",
        ];
        for name in names {
            std::fs::write(directory.join(name), "").unwrap();
        }
        let state = read(&backups, SystemTime::now()).await.unwrap();
        assert!(state.latest_at.is_some() && state.count == 1 && state.failed);
        for name in names {
            std::fs::remove_file(directory.join(name)).unwrap();
        }
        std::fs::remove_dir(&directory).unwrap();
        assert!(read(&backups, SystemTime::now()).await.is_err());
    }

    #[test]
    fn missing_backups_are_a_failure() {
        let hours = |hours: u64| Duration::from_secs(hours * 60 * 60);
        let backups = Backups::new(PathBuf::new(), Some(24));
        let now = backups.started + hours(100);
        assert!(backups.overdue(None, now));
        assert!(backups.overdue(Some(now - hours(26)), now));
        assert!(!backups.overdue(Some(now - hours(24)), now));
        // Shortly after a start, also after a long pause.
        let soon = backups.started + Duration::from_secs(60);
        assert!(!backups.overdue(None, soon));
        assert!(!backups.overdue(Some(soon - hours(500)), soon));
        let invalid = Backups::new(PathBuf::new(), None);
        assert!(invalid.overdue(Some(now), now));
    }
}
