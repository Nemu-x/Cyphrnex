//! The only place that decides who may use which collection.
//!
//! Everything is denied unless a rule here allows it.

use sqlx::PgPool;
use uuid::Uuid;

use crate::{error::ApiError, session::CurrentAccount};

/// Proof that the account may read and change a collection. Handlers that touch
/// records require it, and only this module can create it.
pub(crate) struct WritableCollection {
    id: Uuid,
    key_version: i64,
}

impl WritableCollection {
    /// Collections someone may not use are reported as missing.
    pub(crate) async fn authorize(
        pool: &PgPool,
        account: &CurrentAccount,
        collection: Uuid,
    ) -> Result<Self, ApiError> {
        let key_version = sqlx::query_scalar(
            "SELECT key_version FROM collections WHERE id = $1 AND owner_account_id = $2",
        )
        .bind(collection)
        .bind(account.id)
        .fetch_optional(pool)
        .await?
        .ok_or(ApiError::NotFound)?;
        Ok(Self {
            id: collection,
            key_version,
        })
    }

    pub(crate) fn id(&self) -> Uuid {
        self.id
    }

    pub(crate) fn key_version(&self) -> i64 {
        self.key_version
    }
}
