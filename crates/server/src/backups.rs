//! Shows administrators whether backups work. `deploy/docker/backup.sh` creates them.

use std::{io, path::Path, time::UNIX_EPOCH};

use axum::{Json, extract::State};
use cyphrnex_protocol::BackupState;

use crate::{AppState, access::Administrator, error::ApiError};

pub(crate) async fn state(
    State(state): State<AppState>,
    _: Administrator,
) -> Result<Json<BackupState>, ApiError> {
    let Some(directory) = &state.backups else {
        return Ok(Json(BackupState {
            enabled: false,
            latest_at: None,
            count: 0,
            failed: false,
        }));
    };
    read(directory).await.map(Json).map_err(|error| {
        tracing::error!(%error, "cannot read the backup directory");
        ApiError::Internal
    })
}

async fn read(directory: &Path) -> io::Result<BackupState> {
    let mut state = BackupState {
        enabled: true,
        latest_at: None,
        count: 0,
        failed: false,
    };
    let mut entries = tokio::fs::read_dir(directory).await?;
    while let Some(entry) = entries.next_entry().await? {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == "failed" {
            state.failed = true;
        } else if name.starts_with("cyphrnex-") && name.ends_with(".age") {
            let modified = entry.metadata().await?.modified()?;
            let seconds = modified
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|time| i64::try_from(time.as_secs()).ok());
            state.latest_at = state.latest_at.max(seconds);
            state.count = state.count.saturating_add(1);
        }
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn counts_only_complete_backups() {
        let directory = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir(&directory).unwrap();
        let state = read(&directory).await.unwrap();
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
        let state = read(&directory).await.unwrap();
        assert!(state.latest_at.is_some() && state.count == 1 && state.failed);
        for name in names {
            std::fs::remove_file(directory.join(name)).unwrap();
        }
        std::fs::remove_dir(&directory).unwrap();
        assert!(read(&directory).await.is_err());
    }
}
