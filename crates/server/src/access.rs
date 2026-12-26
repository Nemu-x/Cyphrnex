//! The only place that decides who may use which collection.
//!
//! Everything is denied unless a rule here allows it.

use axum::{extract::FromRequestParts, http::request::Parts};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    AppState,
    error::ApiError,
    session::{ConfirmedAccount, CurrentAccount},
};

/// A signed-in account that satisfies the rules of the server. Only managing the own
/// sign-in works without this proof, so that a missing second factor can be set up.
pub(crate) struct Member {
    pub(crate) id: Uuid,
}

impl FromRequestParts<AppState> for Member {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let account = CurrentAccount::from_request_parts(parts, state).await?;
        sqlx::query_scalar(
            "SELECT account_id FROM second_factors
             WHERE account_id = $1 AND (enrolled OR NOT required)",
        )
        .bind(account.id)
        .fetch_optional(&state.pool)
        .await?
        .map(|id| Self { id })
        .ok_or(ApiError::SecondFactorRequired)
    }
}

/// Proof that the account manages the server. This never includes vaults.
pub(crate) struct Administrator {
    id: Uuid,
}

impl Administrator {
    pub(crate) fn id(&self) -> Uuid {
        self.id
    }
}

impl FromRequestParts<AppState> for Administrator {
    type Rejection = ApiError;

    /// Read from the database every time, so withdrawn rights end at once.
    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let account = Member::from_request_parts(parts, state).await?;
        sqlx::query_scalar("SELECT id FROM accounts WHERE id = $1 AND administrator")
            .bind(account.id)
            .fetch_optional(&state.pool)
            .await?
            .map(|id| Self { id })
            .ok_or(ApiError::NotFound)
    }
}

/// An administrator who also proved recently that they know the master password.
/// Needed for changes that would outlast a stolen session.
pub(crate) struct ConfirmedAdministrator {
    id: Uuid,
}

impl ConfirmedAdministrator {
    pub(crate) fn id(&self) -> Uuid {
        self.id
    }
}

impl FromRequestParts<AppState> for ConfirmedAdministrator {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let Administrator { id } = Administrator::from_request_parts(parts, state).await?;
        ConfirmedAccount::from_request_parts(parts, state).await?;
        Ok(Self { id })
    }
}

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
        account: &Member,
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
