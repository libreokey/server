//! Persistence seam ([`AntiCheatStore`]), PostgreSQL adapter ([`PostgresAntiCheatStore`]), and
//! zero-dependency in-memory adapter ([`InMemoryAntiCheatStore`]) for anti-cheat audit events
//! and self-healing Shadow Queue recovery state (`0003_anomaly_shadow_queue.sql`).

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::RwLock;

use chrono::{DateTime, TimeZone, Utc};
use libreokey_protocol::TableId;
use libreokey_telemetry::{AntiCheatEvent, AntiCheatSeverity, AntiCheatSignalKind};
use sqlx::FromRow;
use thiserror::Error;
use uuid::Uuid;

use crate::anti_cheat::detectors::{datetime_to_unix_ms, uuid_to_account_id};
use crate::db::DatabasePool;

/// Convenience alias for boxed `Send` futures returned by [`AntiCheatStore`] methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors returned by [`AntiCheatStore`] implementations.
#[derive(Debug, Error)]
pub enum AntiCheatStoreError {
    /// Underlying PostgreSQL / SQLx query error.
    #[error("anti-cheat store database error: {0}")]
    Database(#[from] sqlx::Error),
    /// Invalid or malformed domain payload.
    #[error("anti-cheat store invalid data: {0}")]
    InvalidData(String),
}

/// Persisted trust-recovery and continuous-play session state (`account_trust_recovery`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustRecoveryRecord {
    /// Owning account UUID primary key.
    pub account_id: Uuid,
    /// Consecutive clean online matches completed since the last anomaly signal.
    pub consecutive_clean_matches: u32,
    /// Start timestamp of the player's current unbroken continuous play window.
    pub session_window_started_at: Option<DateTime<Utc>>,
    /// Timestamp of the player's most recent online match/telemetry activity.
    pub last_activity_at: Option<DateTime<Utc>>,
    /// Last modification timestamp.
    pub updated_at: DateTime<Utc>,
}

/// Asynchronous persistence seam for anti-cheat audit events and trust-recovery state.
pub trait AntiCheatStore: Send + Sync {
    /// Persists one or more structured [`AntiCheatEvent`] audit records.
    fn record_events<'a>(
        &'a self,
        events: &'a [AntiCheatEvent],
    ) -> BoxFuture<'a, Result<(), AntiCheatStoreError>>;

    /// Loads up to `limit` most recent [`AntiCheatEvent`] rows for `account_id`.
    fn list_events_for_account(
        &self,
        account_id: Uuid,
        limit: usize,
    ) -> BoxFuture<'_, Result<Vec<AntiCheatEvent>, AntiCheatStoreError>>;

    /// Loads the persisted [`TrustRecoveryRecord`] for `account_id`, if any.
    fn get_recovery_state(
        &self,
        account_id: Uuid,
    ) -> BoxFuture<'_, Result<Option<TrustRecoveryRecord>, AntiCheatStoreError>>;

    /// Inserts or updates the [`TrustRecoveryRecord`] for `record.account_id`.
    fn upsert_recovery_state(
        &self,
        record: TrustRecoveryRecord,
    ) -> BoxFuture<'_, Result<(), AntiCheatStoreError>>;
}

/// Returns the canonical snake_case database token for an [`AntiCheatSignalKind`].
pub const fn signal_kind_as_str(kind: AntiCheatSignalKind) -> &'static str {
    match kind {
        AntiCheatSignalKind::LowTimingVariance => "low_timing_variance",
        AntiCheatSignalKind::ContinuousPlayDuration => "continuous_play_duration",
        AntiCheatSignalKind::DesktopLinearityAnomaly => "desktop_linearity_anomaly",
        AntiCheatSignalKind::MobileTouchEntropyAnomaly => "mobile_touch_entropy_anomaly",
        AntiCheatSignalKind::RngHealthAnomaly => "rng_health_anomaly",
        AntiCheatSignalKind::WinRateOrFinishAnomaly => "win_rate_or_finish_anomaly",
        AntiCheatSignalKind::CollusionGraphEdge => "collusion_graph_edge",
        AntiCheatSignalKind::SameNetworkOrDeviceAttempt => "same_network_or_device_attempt",
    }
}

/// Parses a snake_case database token back into an [`AntiCheatSignalKind`].
pub fn parse_signal_kind(raw: &str) -> Option<AntiCheatSignalKind> {
    match raw {
        "low_timing_variance" => Some(AntiCheatSignalKind::LowTimingVariance),
        "continuous_play_duration" => Some(AntiCheatSignalKind::ContinuousPlayDuration),
        "desktop_linearity_anomaly" => Some(AntiCheatSignalKind::DesktopLinearityAnomaly),
        "mobile_touch_entropy_anomaly" => Some(AntiCheatSignalKind::MobileTouchEntropyAnomaly),
        "rng_health_anomaly" => Some(AntiCheatSignalKind::RngHealthAnomaly),
        "win_rate_or_finish_anomaly" => Some(AntiCheatSignalKind::WinRateOrFinishAnomaly),
        "collusion_graph_edge" => Some(AntiCheatSignalKind::CollusionGraphEdge),
        "same_network_or_device_attempt" => Some(AntiCheatSignalKind::SameNetworkOrDeviceAttempt),
        _ => None,
    }
}

/// Returns the canonical snake_case database token for an [`AntiCheatSeverity`].
pub const fn severity_as_str(severity: AntiCheatSeverity) -> &'static str {
    match severity {
        AntiCheatSeverity::Info => "info",
        AntiCheatSeverity::Low => "low",
        AntiCheatSeverity::Medium => "medium",
        AntiCheatSeverity::High => "high",
        AntiCheatSeverity::Critical => "critical",
    }
}

/// Parses a snake_case database token back into an [`AntiCheatSeverity`].
pub fn parse_severity(raw: &str) -> Option<AntiCheatSeverity> {
    match raw {
        "info" => Some(AntiCheatSeverity::Info),
        "low" => Some(AntiCheatSeverity::Low),
        "medium" => Some(AntiCheatSeverity::Medium),
        "high" => Some(AntiCheatSeverity::High),
        "critical" => Some(AntiCheatSeverity::Critical),
        _ => None,
    }
}

/// Parameterized SQL statements executed by [`PostgresAntiCheatStore`] against
/// `0003_anomaly_shadow_queue.sql`.
pub(crate) mod sql {
    pub const INSERT_ANTI_CHEAT_EVENT: &str = r#"
        INSERT INTO anti_cheat_events (
            event_id,
            account_id,
            match_id,
            table_id,
            kind,
            severity,
            confidence,
            trust_delta,
            metrics_json,
            occurred_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        ON CONFLICT (event_id) DO NOTHING
    "#;

    pub const SELECT_EVENTS_FOR_ACCOUNT: &str = r#"
        SELECT
            event_id,
            account_id,
            match_id,
            table_id,
            kind,
            severity,
            confidence,
            trust_delta,
            metrics_json,
            occurred_at
        FROM anti_cheat_events
        WHERE account_id = $1
        ORDER BY occurred_at DESC
        LIMIT $2
    "#;

    pub const SELECT_RECOVERY_STATE: &str = r#"
        SELECT
            account_id,
            consecutive_clean_matches,
            session_window_started_at,
            last_activity_at,
            updated_at
        FROM account_trust_recovery
        WHERE account_id = $1
    "#;

    pub const UPSERT_RECOVERY_STATE: &str = r#"
        INSERT INTO account_trust_recovery (
            account_id,
            consecutive_clean_matches,
            session_window_started_at,
            last_activity_at,
            updated_at
        )
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (account_id) DO UPDATE
        SET
            consecutive_clean_matches = EXCLUDED.consecutive_clean_matches,
            session_window_started_at = EXCLUDED.session_window_started_at,
            last_activity_at = EXCLUDED.last_activity_at,
            updated_at = EXCLUDED.updated_at
    "#;
}

#[derive(Debug, FromRow)]
struct AntiCheatEventSqlRow {
    event_id: String,
    account_id: Uuid,
    match_id: Option<String>,
    table_id: Option<Uuid>,
    kind: String,
    severity: String,
    confidence: f64,
    trust_delta: f64,
    metrics_json: sqlx::types::Json<BTreeMap<String, f64>>,
    occurred_at: DateTime<Utc>,
}

impl TryFrom<AntiCheatEventSqlRow> for AntiCheatEvent {
    type Error = AntiCheatStoreError;

    fn try_from(row: AntiCheatEventSqlRow) -> Result<Self, Self::Error> {
        let kind = parse_signal_kind(&row.kind).ok_or_else(|| {
            AntiCheatStoreError::InvalidData(format!("unknown anti_cheat kind '{}'", row.kind))
        })?;
        let severity = parse_severity(&row.severity).ok_or_else(|| {
            AntiCheatStoreError::InvalidData(format!(
                "unknown anti_cheat severity '{}'",
                row.severity
            ))
        })?;
        let table_id = row
            .table_id
            .map(|id| TableId::new(id.to_string()).expect("UUID is always a valid TableId"));

        Ok(Self {
            event_id: row.event_id,
            account_id: uuid_to_account_id(row.account_id),
            match_id: row.match_id,
            table_id,
            kind,
            severity,
            confidence: row.confidence,
            trust_delta: row.trust_delta,
            occurred_at_ms: datetime_to_unix_ms(row.occurred_at),
            metrics: row.metrics_json.0,
        })
    }
}

#[derive(Debug, FromRow)]
struct TrustRecoverySqlRow {
    account_id: Uuid,
    consecutive_clean_matches: i32,
    session_window_started_at: Option<DateTime<Utc>>,
    last_activity_at: Option<DateTime<Utc>>,
    updated_at: DateTime<Utc>,
}

impl From<TrustRecoverySqlRow> for TrustRecoveryRecord {
    fn from(row: TrustRecoverySqlRow) -> Self {
        Self {
            account_id: row.account_id,
            consecutive_clean_matches: u32::try_from(row.consecutive_clean_matches).unwrap_or(0),
            session_window_started_at: row.session_window_started_at,
            last_activity_at: row.last_activity_at,
            updated_at: row.updated_at,
        }
    }
}

/// Production PostgreSQL implementation of [`AntiCheatStore`] backed by [`DatabasePool`].
#[derive(Debug, Clone)]
pub struct PostgresAntiCheatStore {
    db: DatabasePool,
}

impl PostgresAntiCheatStore {
    /// Creates a new [`PostgresAntiCheatStore`] wrapping `db`.
    pub fn new(db: DatabasePool) -> Self {
        Self { db }
    }
}

impl AntiCheatStore for PostgresAntiCheatStore {
    fn record_events<'a>(
        &'a self,
        events: &'a [AntiCheatEvent],
    ) -> BoxFuture<'a, Result<(), AntiCheatStoreError>> {
        Box::pin(async move {
            if events.is_empty() {
                return Ok(());
            }
            let mut tx = self.db.pool().begin().await?;
            for event in events {
                let account_uuid = Uuid::parse_str(event.account_id.as_str()).map_err(|err| {
                    AntiCheatStoreError::InvalidData(format!(
                        "event account_id '{}' is not a valid UUID: {err}",
                        event.account_id
                    ))
                })?;
                let table_uuid = event
                    .table_id
                    .as_ref()
                    .and_then(|tid| Uuid::parse_str(tid.as_str()).ok());
                let occurred_at = i64::try_from(event.occurred_at_ms)
                    .ok()
                    .and_then(|ms| Utc.timestamp_millis_opt(ms).single())
                    .unwrap_or_else(Utc::now);

                sqlx::query(sql::INSERT_ANTI_CHEAT_EVENT)
                    .bind(&event.event_id)
                    .bind(account_uuid)
                    .bind(event.match_id.as_deref())
                    .bind(table_uuid)
                    .bind(signal_kind_as_str(event.kind))
                    .bind(severity_as_str(event.severity))
                    .bind(event.confidence)
                    .bind(event.trust_delta)
                    .bind(sqlx::types::Json(&event.metrics))
                    .bind(occurred_at)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            Ok(())
        })
    }

    fn list_events_for_account(
        &self,
        account_id: Uuid,
        limit: usize,
    ) -> BoxFuture<'_, Result<Vec<AntiCheatEvent>, AntiCheatStoreError>> {
        Box::pin(async move {
            let limit_i64 = i64::try_from(limit).unwrap_or(100);
            let rows = sqlx::query_as::<_, AntiCheatEventSqlRow>(sql::SELECT_EVENTS_FOR_ACCOUNT)
                .bind(account_id)
                .bind(limit_i64)
                .fetch_all(self.db.pool())
                .await?;
            rows.into_iter().map(AntiCheatEvent::try_from).collect()
        })
    }

    fn get_recovery_state(
        &self,
        account_id: Uuid,
    ) -> BoxFuture<'_, Result<Option<TrustRecoveryRecord>, AntiCheatStoreError>> {
        Box::pin(async move {
            let row = sqlx::query_as::<_, TrustRecoverySqlRow>(sql::SELECT_RECOVERY_STATE)
                .bind(account_id)
                .fetch_optional(self.db.pool())
                .await?;
            Ok(row.map(Into::into))
        })
    }

    fn upsert_recovery_state(
        &self,
        record: TrustRecoveryRecord,
    ) -> BoxFuture<'_, Result<(), AntiCheatStoreError>> {
        Box::pin(async move {
            let clean = i32::try_from(record.consecutive_clean_matches).unwrap_or(i32::MAX);
            sqlx::query(sql::UPSERT_RECOVERY_STATE)
                .bind(record.account_id)
                .bind(clean)
                .bind(record.session_window_started_at)
                .bind(record.last_activity_at)
                .bind(record.updated_at)
                .execute(self.db.pool())
                .await?;
            Ok(())
        })
    }
}

#[derive(Debug, Default)]
struct InMemoryAntiCheatState {
    events_by_account: HashMap<Uuid, Vec<AntiCheatEvent>>,
    recovery_by_account: HashMap<Uuid, TrustRecoveryRecord>,
}

/// Thread-safe in-memory [`AntiCheatStore`] adapter for zero-PostgreSQL unit and integration tests.
#[derive(Debug, Default)]
pub struct InMemoryAntiCheatStore {
    state: RwLock<InMemoryAntiCheatState>,
}

impl InMemoryAntiCheatStore {
    /// Creates an empty [`InMemoryAntiCheatStore`].
    pub fn new() -> Self {
        Self::default()
    }
}

impl AntiCheatStore for InMemoryAntiCheatStore {
    fn record_events<'a>(
        &'a self,
        events: &'a [AntiCheatEvent],
    ) -> BoxFuture<'a, Result<(), AntiCheatStoreError>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for event in events {
                let account_uuid = Uuid::parse_str(event.account_id.as_str()).map_err(|err| {
                    AntiCheatStoreError::InvalidData(format!(
                        "event account_id '{}' is not a valid UUID: {err}",
                        event.account_id
                    ))
                })?;
                let bucket = guard.events_by_account.entry(account_uuid).or_default();
                if !bucket
                    .iter()
                    .any(|existing| existing.event_id == event.event_id)
                {
                    bucket.push(event.clone());
                }
            }
            Ok(())
        })
    }

    fn list_events_for_account(
        &self,
        account_id: Uuid,
        limit: usize,
    ) -> BoxFuture<'_, Result<Vec<AntiCheatEvent>, AntiCheatStoreError>> {
        Box::pin(async move {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut events = guard
                .events_by_account
                .get(&account_id)
                .cloned()
                .unwrap_or_default();
            events.sort_by_key(|a| std::cmp::Reverse(a.occurred_at_ms));
            events.truncate(limit);
            Ok(events)
        })
    }

    fn get_recovery_state(
        &self,
        account_id: Uuid,
    ) -> BoxFuture<'_, Result<Option<TrustRecoveryRecord>, AntiCheatStoreError>> {
        Box::pin(async move {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Ok(guard.recovery_by_account.get(&account_id).cloned())
        })
    }

    fn upsert_recovery_state(
        &self,
        record: TrustRecoveryRecord,
    ) -> BoxFuture<'_, Result<(), AntiCheatStoreError>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.recovery_by_account.insert(record.account_id, record);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::MIGRATOR;

    #[test]
    fn signal_kind_and_severity_tokens_round_trip_all_variants() {
        for kind in AntiCheatSignalKind::ALL {
            assert_eq!(parse_signal_kind(signal_kind_as_str(kind)), Some(kind));
        }
        for sev in AntiCheatSeverity::ALL {
            assert_eq!(parse_severity(severity_as_str(sev)), Some(sev));
        }
    }

    #[test]
    fn postgres_anti_cheat_queries_match_migration_0003_schema() {
        let migration_sql = MIGRATOR
            .iter()
            .find(|m| m.version == 3)
            .expect("0003_anomaly_shadow_queue.sql must exist")
            .sql
            .as_ref();

        for query in [sql::INSERT_ANTI_CHEAT_EVENT, sql::SELECT_EVENTS_FOR_ACCOUNT] {
            assert!(query.contains("anti_cheat_events"));
        }
        for query in [sql::SELECT_RECOVERY_STATE, sql::UPSERT_RECOVERY_STATE] {
            assert!(query.contains("account_trust_recovery"));
        }

        for required in [
            "CREATE TABLE anti_cheat_events",
            "CREATE TABLE account_trust_recovery",
            "event_id",
            "metrics_json",
            "trust_delta",
            "consecutive_clean_matches",
            "session_window_started_at",
            "last_activity_at",
        ] {
            assert!(
                migration_sql.contains(required),
                "0003_anomaly_shadow_queue.sql must define `{required}`"
            );
        }
    }
}
