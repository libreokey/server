//! Persistence seam (`AuthStore`), PostgreSQL adapter, and in-memory adapter for tests.

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::RwLock;

use chrono::{DateTime, Utc};
use sqlx::FromRow;
use thiserror::Error;
use uuid::Uuid;

use crate::db::DatabasePool;

/// Convenience alias for boxed `Send` futures returned by [`AuthStore`] methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// PostgreSQL error code for unique constraint violations (`unique_violation`).
const PG_UNIQUE_VIOLATION: &str = "23505";

/// Persisted email-less user account row matching the `accounts` table schema.
#[derive(Debug, Clone, PartialEq)]
pub struct AccountRecord {
    /// Stable UUID primary key (`accounts.id`).
    pub id: Uuid,
    /// Canonical trimmed username preserving caller casing (`accounts.username`).
    pub username: String,
    /// Lowercase normalized username enforcing case-insensitive uniqueness.
    pub username_normalized: String,
    /// Argon2id PHC hash of the account password (`accounts.password_hash`).
    pub password_hash: String,
    /// Argon2id PHC hash of the active one-time recovery code (`accounts.recovery_code_hash`).
    pub recovery_code_hash: String,
    /// SHA-256 hash of the account's most recent device fingerprint, if any.
    pub device_fingerprint_hash: Option<String>,
    /// Last authenticated activity timestamp (drives inactive-account purge).
    pub last_active_at: DateTime<Utc>,
    /// Account creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Anti-cheat trust score in `[0.0, 1.0]`.
    pub trust_score: f64,
    /// Whether the account is currently routed to the shadow matchmaking queue.
    pub is_shadow_queued: bool,
    /// Count of completed clean unranked/training matches.
    pub clean_training_matches: i32,
}

/// Input parameters for creating a new [`AccountRecord`].
#[derive(Debug, Clone)]
pub struct NewAccount {
    /// Pre-generated UUID for the new account.
    pub id: Uuid,
    /// Canonical display username.
    pub username: String,
    /// Lowercase normalized username.
    pub username_normalized: String,
    /// Argon2id PHC password hash.
    pub password_hash: String,
    /// Argon2id PHC hash of the generated one-time recovery code.
    pub recovery_code_hash: String,
    /// SHA-256 hash of the registering client's device fingerprint.
    pub device_fingerprint_hash: Option<String>,
    /// Creation and initial `last_active_at` timestamp.
    pub now: DateTime<Utc>,
}

/// Persisted authenticated session row matching the `sessions` table schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    /// Session UUID primary key (`sessions.id`).
    pub id: Uuid,
    /// Owning account identifier (`sessions.account_id`).
    pub account_id: Uuid,
    /// Domain-separated SHA-256 hash of the bearer token (`sessions.token_hash`).
    pub token_hash: String,
    /// SHA-256 hash of the device fingerprint bound to this session.
    pub device_fingerprint_hash: String,
    /// Client IP address observed when the session was issued.
    pub last_ip: Option<IpAddr>,
    /// Timestamp when this session expires.
    pub expires_at: DateTime<Utc>,
    /// Timestamp when this session was explicitly revoked, if revoked.
    pub revoked_at: Option<DateTime<Utc>>,
    /// Session creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Input parameters for persisting a new [`SessionRecord`].
#[derive(Debug, Clone)]
pub struct NewSession {
    /// Pre-generated UUID for the new session.
    pub id: Uuid,
    /// Account that owns this session.
    pub account_id: Uuid,
    /// Domain-separated SHA-256 hash of the raw bearer token.
    pub token_hash: String,
    /// SHA-256 hash of the client device fingerprint bound to this session.
    pub device_fingerprint_hash: String,
    /// Client IP address at session creation.
    pub last_ip: Option<IpAddr>,
    /// Expiration timestamp for the session.
    pub expires_at: DateTime<Utc>,
    /// Creation timestamp for the session.
    pub now: DateTime<Utc>,
}

/// Errors returned by [`AuthStore`] implementations.
#[derive(Debug, Error)]
pub enum AuthStoreError {
    /// Attempted to insert an account whose `username` or `username_normalized` already exists.
    #[error("username is already registered")]
    UsernameTaken,
    /// Target account identifier could not be found.
    #[error("account not found")]
    AccountNotFound,
    /// Underlying PostgreSQL / SQLx query failure.
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

/// Asynchronous persistence interface for accounts and sessions.
///
/// Decoupling authentication logic behind [`AuthStore`] enables full end-to-end unit and live
/// WebSocket integration tests via [`InMemoryAuthStore`] without requiring a running PostgreSQL
/// server, while production deployments execute parameterized queries through
/// [`PostgresAuthStore`].
pub trait AuthStore: Send + Sync {
    /// Inserts a new account row, returning [`AuthStoreError::UsernameTaken`] on uniqueness conflicts.
    fn create_account(
        &self,
        account: NewAccount,
    ) -> BoxFuture<'_, Result<AccountRecord, AuthStoreError>>;

    /// Finds an account by its lowercase normalized username.
    fn find_account_by_username<'a>(
        &'a self,
        username_normalized: &'a str,
    ) -> BoxFuture<'a, Result<Option<AccountRecord>, AuthStoreError>>;

    /// Finds an account by its UUID primary key.
    fn find_account_by_id(
        &self,
        account_id: Uuid,
    ) -> BoxFuture<'_, Result<Option<AccountRecord>, AuthStoreError>>;

    /// Returns `true` if `username_normalized` is already registered.
    fn is_username_taken<'a>(
        &'a self,
        username_normalized: &'a str,
    ) -> BoxFuture<'a, Result<bool, AuthStoreError>>;

    /// Persists a newly issued session record.
    fn create_session(
        &self,
        session: NewSession,
    ) -> BoxFuture<'_, Result<SessionRecord, AuthStoreError>>;

    /// Looks up a non-revoked, non-expired session matching `token_hash` at `now`.
    fn find_valid_session<'a>(
        &'a self,
        token_hash: &'a str,
        now: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<Option<SessionRecord>, AuthStoreError>>;

    /// Marks the session matching `token_hash` as revoked; returns `true` if a row was updated.
    fn revoke_session<'a>(
        &'a self,
        token_hash: &'a str,
        now: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<bool, AuthStoreError>>;

    /// Revokes all currently active sessions owned by `account_id`, returning the count revoked.
    fn revoke_all_account_sessions(
        &self,
        account_id: Uuid,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<u64, AuthStoreError>>;

    /// Atomically updates an account's password hash, rotates its recovery code hash, updates
    /// `last_active_at`, and revokes all prior active sessions for that account.
    fn update_password_and_rotate_recovery(
        &self,
        account_id: Uuid,
        new_password_hash: String,
        new_recovery_code_hash: String,
        device_fingerprint_hash: Option<String>,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<AccountRecord, AuthStoreError>>;

    /// Updates `last_active_at` (and optionally `device_fingerprint_hash`) for an active account.
    fn touch_account_activity(
        &self,
        account_id: Uuid,
        device_fingerprint_hash: Option<String>,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<(), AuthStoreError>>;

    /// Permanently deletes all accounts whose `last_active_at < cutoff` (cascading to sessions)
    /// and returns the number of removed accounts.
    fn purge_inactive_accounts(
        &self,
        cutoff: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<u64, AuthStoreError>>;

    /// Increments `accounts.clean_training_matches` by `delta` and returns the updated total.
    fn increment_clean_training_matches(
        &self,
        account_id: Uuid,
        delta: u32,
    ) -> BoxFuture<'_, Result<u32, AuthStoreError>>;

    /// Finds the most recent non-revoked, non-expired session owned by `account_id` at `now`.
    fn find_latest_valid_session_for_account(
        &self,
        account_id: Uuid,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<Option<SessionRecord>, AuthStoreError>>;

    /// Updates `accounts.trust_score` (clamped to `[0.0, 1.0]`) and `accounts.is_shadow_queued`
    /// for `account_id`, returning the updated [`AccountRecord`].
    fn update_account_trust_state(
        &self,
        account_id: Uuid,
        trust_score: f64,
        is_shadow_queued: bool,
    ) -> BoxFuture<'_, Result<AccountRecord, AuthStoreError>>;
}

/// Parameterized SQL statements executed by [`PostgresAuthStore`].
pub(crate) mod sql {
    pub const INSERT_ACCOUNT: &str = r#"
        INSERT INTO accounts (
            id,
            username,
            username_normalized,
            password_hash,
            recovery_code_hash,
            device_fingerprint_hash,
            last_active_at,
            created_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
        RETURNING
            id,
            username,
            username_normalized,
            password_hash,
            recovery_code_hash,
            device_fingerprint_hash,
            last_active_at,
            created_at,
            trust_score,
            is_shadow_queued,
            clean_training_matches
    "#;

    pub const SELECT_ACCOUNT_BY_USERNAME: &str = r#"
        SELECT
            id,
            username,
            username_normalized,
            password_hash,
            recovery_code_hash,
            device_fingerprint_hash,
            last_active_at,
            created_at,
            trust_score,
            is_shadow_queued,
            clean_training_matches
        FROM accounts
        WHERE username_normalized = $1
    "#;

    pub const SELECT_ACCOUNT_BY_ID: &str = r#"
        SELECT
            id,
            username,
            username_normalized,
            password_hash,
            recovery_code_hash,
            device_fingerprint_hash,
            last_active_at,
            created_at,
            trust_score,
            is_shadow_queued,
            clean_training_matches
        FROM accounts
        WHERE id = $1
    "#;

    pub const EXISTS_USERNAME: &str = r#"
        SELECT EXISTS(
            SELECT 1 FROM accounts WHERE username_normalized = $1
        )
    "#;

    pub const INSERT_SESSION: &str = r#"
        INSERT INTO sessions (
            id,
            account_id,
            token_hash,
            device_fingerprint_hash,
            last_ip,
            expires_at,
            created_at
        )
        VALUES ($1, $2, $3, $4, $5::inet, $6, $7)
        RETURNING
            id,
            account_id,
            token_hash,
            device_fingerprint_hash,
            HOST(last_ip) AS last_ip,
            expires_at,
            revoked_at,
            created_at
    "#;

    pub const SELECT_VALID_SESSION: &str = r#"
        SELECT
            id,
            account_id,
            token_hash,
            device_fingerprint_hash,
            HOST(last_ip) AS last_ip,
            expires_at,
            revoked_at,
            created_at
        FROM sessions
        WHERE token_hash = $1
          AND revoked_at IS NULL
          AND expires_at > $2
    "#;

    pub const REVOKE_SESSION: &str = r#"
        UPDATE sessions
        SET revoked_at = $2
        WHERE token_hash = $1
          AND revoked_at IS NULL
    "#;

    pub const REVOKE_ALL_ACCOUNT_SESSIONS: &str = r#"
        UPDATE sessions
        SET revoked_at = $2
        WHERE account_id = $1
          AND revoked_at IS NULL
    "#;

    pub const UPDATE_PASSWORD_AND_RECOVERY: &str = r#"
        UPDATE accounts
        SET password_hash = $2,
            recovery_code_hash = $3,
            device_fingerprint_hash = COALESCE($4, device_fingerprint_hash),
            last_active_at = $5
        WHERE id = $1
        RETURNING
            id,
            username,
            username_normalized,
            password_hash,
            recovery_code_hash,
            device_fingerprint_hash,
            last_active_at,
            created_at,
            trust_score,
            is_shadow_queued,
            clean_training_matches
    "#;

    pub const TOUCH_ACCOUNT_ACTIVITY: &str = r#"
        UPDATE accounts
        SET last_active_at = $2,
            device_fingerprint_hash = COALESCE($3, device_fingerprint_hash)
        WHERE id = $1
    "#;

    pub const PURGE_INACTIVE_ACCOUNTS: &str = r#"
        DELETE FROM accounts
        WHERE last_active_at < $1
    "#;

    pub const INCREMENT_CLEAN_TRAINING_MATCHES: &str = r#"
        UPDATE accounts
        SET clean_training_matches = clean_training_matches + $2
        WHERE id = $1
        RETURNING clean_training_matches
    "#;

    pub const SELECT_LATEST_VALID_SESSION_FOR_ACCOUNT: &str = r#"
        SELECT
            id,
            account_id,
            token_hash,
            device_fingerprint_hash,
            host(last_ip) AS last_ip,
            expires_at,
            revoked_at,
            created_at
        FROM sessions
        WHERE account_id = $1
          AND revoked_at IS NULL
          AND expires_at > $2
        ORDER BY created_at DESC
        LIMIT 1
    "#;

    pub const UPDATE_ACCOUNT_TRUST_STATE: &str = r#"
        UPDATE accounts
        SET trust_score = $2,
            is_shadow_queued = $3
        WHERE id = $1
        RETURNING
            id,
            username,
            username_normalized,
            password_hash,
            recovery_code_hash,
            device_fingerprint_hash,
            last_active_at,
            created_at,
            trust_score,
            is_shadow_queued,
            clean_training_matches
    "#;
}

#[derive(Debug, FromRow)]
struct AccountRow {
    id: Uuid,
    username: String,
    username_normalized: String,
    password_hash: String,
    recovery_code_hash: String,
    device_fingerprint_hash: Option<String>,
    last_active_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
    trust_score: f64,
    is_shadow_queued: bool,
    clean_training_matches: i32,
}

impl From<AccountRow> for AccountRecord {
    fn from(row: AccountRow) -> Self {
        Self {
            id: row.id,
            username: row.username,
            username_normalized: row.username_normalized,
            password_hash: row.password_hash,
            recovery_code_hash: row.recovery_code_hash,
            device_fingerprint_hash: row.device_fingerprint_hash,
            last_active_at: row.last_active_at,
            created_at: row.created_at,
            trust_score: row.trust_score,
            is_shadow_queued: row.is_shadow_queued,
            clean_training_matches: row.clean_training_matches,
        }
    }
}

#[derive(Debug, FromRow)]
struct SessionRow {
    id: Uuid,
    account_id: Uuid,
    token_hash: String,
    device_fingerprint_hash: String,
    last_ip: Option<String>,
    expires_at: DateTime<Utc>,
    revoked_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl From<SessionRow> for SessionRecord {
    fn from(row: SessionRow) -> Self {
        let last_ip = row
            .last_ip
            .as_deref()
            .and_then(|raw| raw.parse::<IpAddr>().ok());
        Self {
            id: row.id,
            account_id: row.account_id,
            token_hash: row.token_hash,
            device_fingerprint_hash: row.device_fingerprint_hash,
            last_ip,
            expires_at: row.expires_at,
            revoked_at: row.revoked_at,
            created_at: row.created_at,
        }
    }
}

/// Production PostgreSQL implementation of [`AuthStore`] backed by [`DatabasePool`].
#[derive(Debug, Clone)]
pub struct PostgresAuthStore {
    db: DatabasePool,
}

impl PostgresAuthStore {
    /// Creates a new [`PostgresAuthStore`] wrapping `db`.
    pub fn new(db: DatabasePool) -> Self {
        Self { db }
    }
}

fn map_insert_account_error(err: sqlx::Error) -> AuthStoreError {
    if let sqlx::Error::Database(db_err) = &err
        && db_err.code().as_deref() == Some(PG_UNIQUE_VIOLATION)
    {
        return AuthStoreError::UsernameTaken;
    }
    AuthStoreError::Database(err)
}

impl AuthStore for PostgresAuthStore {
    fn create_account(
        &self,
        account: NewAccount,
    ) -> BoxFuture<'_, Result<AccountRecord, AuthStoreError>> {
        Box::pin(async move {
            let row = sqlx::query_as::<_, AccountRow>(sql::INSERT_ACCOUNT)
                .bind(account.id)
                .bind(account.username)
                .bind(account.username_normalized)
                .bind(account.password_hash)
                .bind(account.recovery_code_hash)
                .bind(account.device_fingerprint_hash)
                .bind(account.now)
                .fetch_one(self.db.pool())
                .await
                .map_err(map_insert_account_error)?;
            Ok(row.into())
        })
    }

    fn find_account_by_username<'a>(
        &'a self,
        username_normalized: &'a str,
    ) -> BoxFuture<'a, Result<Option<AccountRecord>, AuthStoreError>> {
        Box::pin(async move {
            let row = sqlx::query_as::<_, AccountRow>(sql::SELECT_ACCOUNT_BY_USERNAME)
                .bind(username_normalized)
                .fetch_optional(self.db.pool())
                .await?;
            Ok(row.map(Into::into))
        })
    }

    fn find_account_by_id(
        &self,
        account_id: Uuid,
    ) -> BoxFuture<'_, Result<Option<AccountRecord>, AuthStoreError>> {
        Box::pin(async move {
            let row = sqlx::query_as::<_, AccountRow>(sql::SELECT_ACCOUNT_BY_ID)
                .bind(account_id)
                .fetch_optional(self.db.pool())
                .await?;
            Ok(row.map(Into::into))
        })
    }

    fn is_username_taken<'a>(
        &'a self,
        username_normalized: &'a str,
    ) -> BoxFuture<'a, Result<bool, AuthStoreError>> {
        Box::pin(async move {
            let exists = sqlx::query_scalar::<_, bool>(sql::EXISTS_USERNAME)
                .bind(username_normalized)
                .fetch_one(self.db.pool())
                .await?;
            Ok(exists)
        })
    }

    fn create_session(
        &self,
        session: NewSession,
    ) -> BoxFuture<'_, Result<SessionRecord, AuthStoreError>> {
        Box::pin(async move {
            let ip_text = session.last_ip.map(|ip| ip.to_string());
            let row = sqlx::query_as::<_, SessionRow>(sql::INSERT_SESSION)
                .bind(session.id)
                .bind(session.account_id)
                .bind(session.token_hash)
                .bind(session.device_fingerprint_hash)
                .bind(ip_text)
                .bind(session.expires_at)
                .bind(session.now)
                .fetch_one(self.db.pool())
                .await?;
            Ok(row.into())
        })
    }

    fn find_valid_session<'a>(
        &'a self,
        token_hash: &'a str,
        now: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<Option<SessionRecord>, AuthStoreError>> {
        Box::pin(async move {
            let row = sqlx::query_as::<_, SessionRow>(sql::SELECT_VALID_SESSION)
                .bind(token_hash)
                .bind(now)
                .fetch_optional(self.db.pool())
                .await?;
            Ok(row.map(Into::into))
        })
    }

    fn revoke_session<'a>(
        &'a self,
        token_hash: &'a str,
        now: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<bool, AuthStoreError>> {
        Box::pin(async move {
            let result = sqlx::query(sql::REVOKE_SESSION)
                .bind(token_hash)
                .bind(now)
                .execute(self.db.pool())
                .await?;
            Ok(result.rows_affected() > 0)
        })
    }

    fn revoke_all_account_sessions(
        &self,
        account_id: Uuid,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<u64, AuthStoreError>> {
        Box::pin(async move {
            let result = sqlx::query(sql::REVOKE_ALL_ACCOUNT_SESSIONS)
                .bind(account_id)
                .bind(now)
                .execute(self.db.pool())
                .await?;
            Ok(result.rows_affected())
        })
    }

    fn update_password_and_rotate_recovery(
        &self,
        account_id: Uuid,
        new_password_hash: String,
        new_recovery_code_hash: String,
        device_fingerprint_hash: Option<String>,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<AccountRecord, AuthStoreError>> {
        Box::pin(async move {
            let mut tx = self.db.pool().begin().await?;
            let row = sqlx::query_as::<_, AccountRow>(sql::UPDATE_PASSWORD_AND_RECOVERY)
                .bind(account_id)
                .bind(new_password_hash)
                .bind(new_recovery_code_hash)
                .bind(device_fingerprint_hash)
                .bind(now)
                .fetch_optional(&mut *tx)
                .await?;

            let Some(account_row) = row else {
                tx.rollback().await?;
                return Err(AuthStoreError::AccountNotFound);
            };

            sqlx::query(sql::REVOKE_ALL_ACCOUNT_SESSIONS)
                .bind(account_id)
                .bind(now)
                .execute(&mut *tx)
                .await?;

            tx.commit().await?;
            Ok(account_row.into())
        })
    }

    fn touch_account_activity(
        &self,
        account_id: Uuid,
        device_fingerprint_hash: Option<String>,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<(), AuthStoreError>> {
        Box::pin(async move {
            sqlx::query(sql::TOUCH_ACCOUNT_ACTIVITY)
                .bind(account_id)
                .bind(now)
                .bind(device_fingerprint_hash)
                .execute(self.db.pool())
                .await?;
            Ok(())
        })
    }

    fn purge_inactive_accounts(
        &self,
        cutoff: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<u64, AuthStoreError>> {
        Box::pin(async move {
            let result = sqlx::query(sql::PURGE_INACTIVE_ACCOUNTS)
                .bind(cutoff)
                .execute(self.db.pool())
                .await?;
            Ok(result.rows_affected())
        })
    }

    fn increment_clean_training_matches(
        &self,
        account_id: Uuid,
        delta: u32,
    ) -> BoxFuture<'_, Result<u32, AuthStoreError>> {
        Box::pin(async move {
            let delta_i32 = i32::try_from(delta).unwrap_or(i32::MAX);
            let updated = sqlx::query_scalar::<_, i32>(sql::INCREMENT_CLEAN_TRAINING_MATCHES)
                .bind(account_id)
                .bind(delta_i32)
                .fetch_optional(self.db.pool())
                .await?;
            let Some(total) = updated else {
                return Err(AuthStoreError::AccountNotFound);
            };
            Ok(u32::try_from(total).unwrap_or(0))
        })
    }

    fn find_latest_valid_session_for_account(
        &self,
        account_id: Uuid,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<Option<SessionRecord>, AuthStoreError>> {
        Box::pin(async move {
            let row = sqlx::query_as::<_, SessionRow>(sql::SELECT_LATEST_VALID_SESSION_FOR_ACCOUNT)
                .bind(account_id)
                .bind(now)
                .fetch_optional(self.db.pool())
                .await?;
            Ok(row.map(Into::into))
        })
    }

    fn update_account_trust_state(
        &self,
        account_id: Uuid,
        trust_score: f64,
        is_shadow_queued: bool,
    ) -> BoxFuture<'_, Result<AccountRecord, AuthStoreError>> {
        Box::pin(async move {
            let clamped = trust_score.clamp(0.0, 1.0);
            let row = sqlx::query_as::<_, AccountRow>(sql::UPDATE_ACCOUNT_TRUST_STATE)
                .bind(account_id)
                .bind(clamped)
                .bind(is_shadow_queued)
                .fetch_optional(self.db.pool())
                .await?;
            let Some(account_row) = row else {
                return Err(AuthStoreError::AccountNotFound);
            };
            Ok(account_row.into())
        })
    }
}

#[derive(Debug, Default)]
struct InMemoryState {
    accounts_by_id: HashMap<Uuid, AccountRecord>,
    username_index: HashMap<String, Uuid>,
    sessions_by_token_hash: HashMap<String, SessionRecord>,
}

/// Thread-safe in-memory [`AuthStore`] adapter for zero-dependency unit and integration tests.
#[derive(Debug, Default)]
pub struct InMemoryAuthStore {
    state: RwLock<InMemoryState>,
}

impl InMemoryAuthStore {
    /// Creates an empty [`InMemoryAuthStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the total number of stored accounts (helper for assertions in tests).
    pub fn account_count(&self) -> usize {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.accounts_by_id.len()
    }

    /// Returns the total number of stored sessions (helper for assertions in tests).
    pub fn session_count(&self) -> usize {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.sessions_by_token_hash.len()
    }

    /// Overrides `clean_training_matches` for `account_id` (helper for tests and admin seeding).
    pub fn set_clean_training_matches(&self, account_id: Uuid, count: u32) -> bool {
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(account) = guard.accounts_by_id.get_mut(&account_id) {
            account.clean_training_matches = i32::try_from(count).unwrap_or(i32::MAX);
            true
        } else {
            false
        }
    }

    /// Overrides `last_active_at` for `account_id` to simulate aged/inactive accounts in tests.
    pub fn set_account_last_active_at(&self, account_id: Uuid, timestamp: DateTime<Utc>) -> bool {
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(account) = guard.accounts_by_id.get_mut(&account_id) {
            account.last_active_at = timestamp;
            true
        } else {
            false
        }
    }
}

impl AuthStore for InMemoryAuthStore {
    fn create_account(
        &self,
        account: NewAccount,
    ) -> BoxFuture<'_, Result<AccountRecord, AuthStoreError>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            if guard
                .username_index
                .contains_key(&account.username_normalized)
            {
                return Err(AuthStoreError::UsernameTaken);
            }

            let record = AccountRecord {
                id: account.id,
                username: account.username,
                username_normalized: account.username_normalized.clone(),
                password_hash: account.password_hash,
                recovery_code_hash: account.recovery_code_hash,
                device_fingerprint_hash: account.device_fingerprint_hash,
                last_active_at: account.now,
                created_at: account.now,
                trust_score: 1.0,
                is_shadow_queued: false,
                clean_training_matches: 0,
            };

            guard
                .username_index
                .insert(account.username_normalized, account.id);
            guard.accounts_by_id.insert(account.id, record.clone());
            Ok(record)
        })
    }

    fn find_account_by_username<'a>(
        &'a self,
        username_normalized: &'a str,
    ) -> BoxFuture<'a, Result<Option<AccountRecord>, AuthStoreError>> {
        Box::pin(async move {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let account = guard
                .username_index
                .get(username_normalized)
                .and_then(|id| guard.accounts_by_id.get(id))
                .cloned();
            Ok(account)
        })
    }

    fn find_account_by_id(
        &self,
        account_id: Uuid,
    ) -> BoxFuture<'_, Result<Option<AccountRecord>, AuthStoreError>> {
        Box::pin(async move {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Ok(guard.accounts_by_id.get(&account_id).cloned())
        })
    }

    fn is_username_taken<'a>(
        &'a self,
        username_normalized: &'a str,
    ) -> BoxFuture<'a, Result<bool, AuthStoreError>> {
        Box::pin(async move {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Ok(guard.username_index.contains_key(username_normalized))
        })
    }

    fn create_session(
        &self,
        session: NewSession,
    ) -> BoxFuture<'_, Result<SessionRecord, AuthStoreError>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !guard.accounts_by_id.contains_key(&session.account_id) {
                return Err(AuthStoreError::AccountNotFound);
            }
            let record = SessionRecord {
                id: session.id,
                account_id: session.account_id,
                token_hash: session.token_hash.clone(),
                device_fingerprint_hash: session.device_fingerprint_hash,
                last_ip: session.last_ip,
                expires_at: session.expires_at,
                revoked_at: None,
                created_at: session.now,
            };
            guard
                .sessions_by_token_hash
                .insert(session.token_hash, record.clone());
            Ok(record)
        })
    }

    fn find_valid_session<'a>(
        &'a self,
        token_hash: &'a str,
        now: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<Option<SessionRecord>, AuthStoreError>> {
        Box::pin(async move {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let session = guard
                .sessions_by_token_hash
                .get(token_hash)
                .filter(|s| s.revoked_at.is_none() && s.expires_at > now)
                .cloned();
            Ok(session)
        })
    }

    fn revoke_session<'a>(
        &'a self,
        token_hash: &'a str,
        now: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<bool, AuthStoreError>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(session) = guard.sessions_by_token_hash.get_mut(token_hash)
                && session.revoked_at.is_none()
            {
                session.revoked_at = Some(now);
                return Ok(true);
            }
            Ok(false)
        })
    }

    fn revoke_all_account_sessions(
        &self,
        account_id: Uuid,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<u64, AuthStoreError>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut revoked = 0_u64;
            for session in guard.sessions_by_token_hash.values_mut() {
                if session.account_id == account_id && session.revoked_at.is_none() {
                    session.revoked_at = Some(now);
                    revoked += 1;
                }
            }
            Ok(revoked)
        })
    }

    fn update_password_and_rotate_recovery(
        &self,
        account_id: Uuid,
        new_password_hash: String,
        new_recovery_code_hash: String,
        device_fingerprint_hash: Option<String>,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<AccountRecord, AuthStoreError>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(account) = guard.accounts_by_id.get_mut(&account_id) else {
                return Err(AuthStoreError::AccountNotFound);
            };
            account.password_hash = new_password_hash;
            account.recovery_code_hash = new_recovery_code_hash;
            if let Some(fp) = device_fingerprint_hash {
                account.device_fingerprint_hash = Some(fp);
            }
            account.last_active_at = now;
            let updated = account.clone();

            for session in guard.sessions_by_token_hash.values_mut() {
                if session.account_id == account_id && session.revoked_at.is_none() {
                    session.revoked_at = Some(now);
                }
            }

            Ok(updated)
        })
    }

    fn touch_account_activity(
        &self,
        account_id: Uuid,
        device_fingerprint_hash: Option<String>,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<(), AuthStoreError>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(account) = guard.accounts_by_id.get_mut(&account_id) {
                account.last_active_at = now;
                if let Some(fp) = device_fingerprint_hash {
                    account.device_fingerprint_hash = Some(fp);
                }
            }
            Ok(())
        })
    }

    fn purge_inactive_accounts(
        &self,
        cutoff: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<u64, AuthStoreError>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            let expired_ids: Vec<(Uuid, String)> = guard
                .accounts_by_id
                .values()
                .filter(|acc| acc.last_active_at < cutoff)
                .map(|acc| (acc.id, acc.username_normalized.clone()))
                .collect();

            let count = u64::try_from(expired_ids.len()).unwrap_or(u64::MAX);
            for (id, normalized) in &expired_ids {
                guard.accounts_by_id.remove(id);
                guard.username_index.remove(normalized);
            }
            if !expired_ids.is_empty() {
                let state = &mut *guard;
                state
                    .sessions_by_token_hash
                    .retain(|_, session| state.accounts_by_id.contains_key(&session.account_id));
            }

            Ok(count)
        })
    }

    fn increment_clean_training_matches(
        &self,
        account_id: Uuid,
        delta: u32,
    ) -> BoxFuture<'_, Result<u32, AuthStoreError>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(account) = guard.accounts_by_id.get_mut(&account_id) else {
                return Err(AuthStoreError::AccountNotFound);
            };
            let current = u32::try_from(account.clean_training_matches).unwrap_or(0);
            let next = current.saturating_add(delta);
            account.clean_training_matches = i32::try_from(next).unwrap_or(i32::MAX);
            Ok(next)
        })
    }

    fn find_latest_valid_session_for_account(
        &self,
        account_id: Uuid,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<Option<SessionRecord>, AuthStoreError>> {
        Box::pin(async move {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let latest = guard
                .sessions_by_token_hash
                .values()
                .filter(|s| {
                    s.account_id == account_id && s.revoked_at.is_none() && s.expires_at > now
                })
                .max_by_key(|s| s.created_at)
                .cloned();
            Ok(latest)
        })
    }

    fn update_account_trust_state(
        &self,
        account_id: Uuid,
        trust_score: f64,
        is_shadow_queued: bool,
    ) -> BoxFuture<'_, Result<AccountRecord, AuthStoreError>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(account) = guard.accounts_by_id.get_mut(&account_id) else {
                return Err(AuthStoreError::AccountNotFound);
            };
            account.trust_score = trust_score.clamp(0.0, 1.0);
            account.is_shadow_queued = is_shadow_queued;
            Ok(account.clone())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::MIGRATOR;

    #[test]
    fn postgres_queries_reference_schema_tables_and_columns() {
        let initial_sql = MIGRATOR
            .iter()
            .find(|m| m.version == 1)
            .expect("initial migration must exist")
            .sql
            .as_ref();

        for query in [
            sql::INSERT_ACCOUNT,
            sql::SELECT_ACCOUNT_BY_USERNAME,
            sql::SELECT_ACCOUNT_BY_ID,
            sql::EXISTS_USERNAME,
            sql::UPDATE_PASSWORD_AND_RECOVERY,
            sql::TOUCH_ACCOUNT_ACTIVITY,
            sql::PURGE_INACTIVE_ACCOUNTS,
            sql::INCREMENT_CLEAN_TRAINING_MATCHES,
            sql::UPDATE_ACCOUNT_TRUST_STATE,
        ] {
            assert!(
                query.contains("accounts"),
                "expected accounts table in query"
            );
            assert!(
                !query.contains("email"),
                "email-less accounts schema must never reference email columns"
            );
        }

        for query in [
            sql::INSERT_SESSION,
            sql::SELECT_VALID_SESSION,
            sql::REVOKE_SESSION,
            sql::REVOKE_ALL_ACCOUNT_SESSIONS,
            sql::SELECT_LATEST_VALID_SESSION_FOR_ACCOUNT,
        ] {
            assert!(
                query.contains("sessions"),
                "expected sessions table in query"
            );
        }

        for col in [
            "username_normalized",
            "password_hash",
            "recovery_code_hash",
            "device_fingerprint_hash",
            "last_active_at",
            "token_hash",
            "last_ip",
            "expires_at",
            "revoked_at",
            "clean_training_matches",
        ] {
            assert!(
                initial_sql.contains(col),
                "schema migration must define `{col}`"
            );
        }
    }

    #[tokio::test]
    async fn in_memory_store_enforces_uniqueness_and_cascades_purge() {
        let store = InMemoryAuthStore::new();
        let now = Utc::now();
        let id1 = Uuid::new_v4();

        let created = store
            .create_account(NewAccount {
                id: id1,
                username: "Ahmet".to_owned(),
                username_normalized: "ahmet".to_owned(),
                password_hash: "$argon2id$dummy1".to_owned(),
                recovery_code_hash: "$argon2id$rec1".to_owned(),
                device_fingerprint_hash: Some("fp1".to_owned()),
                now,
            })
            .await
            .expect("first account insert should succeed");
        assert_eq!(created.id, id1);

        let dup = store
            .create_account(NewAccount {
                id: Uuid::new_v4(),
                username: "AHMET".to_owned(),
                username_normalized: "ahmet".to_owned(),
                password_hash: "$argon2id$dummy2".to_owned(),
                recovery_code_hash: "$argon2id$rec2".to_owned(),
                device_fingerprint_hash: Some("fp2".to_owned()),
                now,
            })
            .await;
        assert!(matches!(dup, Err(AuthStoreError::UsernameTaken)));

        store
            .create_session(NewSession {
                id: Uuid::new_v4(),
                account_id: id1,
                token_hash: "tok1".to_owned(),
                device_fingerprint_hash: "fp1".to_owned(),
                last_ip: None,
                expires_at: now + chrono::Duration::hours(24),
                now,
            })
            .await
            .expect("session should persist");
        assert_eq!(store.session_count(), 1);

        // Age account beyond cutoff and verify purge cascades to sessions.
        store.set_account_last_active_at(id1, now - chrono::Duration::days(181));
        let purged = store
            .purge_inactive_accounts(now - chrono::Duration::days(180))
            .await
            .expect("purge should succeed");
        assert_eq!(purged, 1);
        assert_eq!(store.account_count(), 0);
        assert_eq!(store.session_count(), 0);
    }
}
