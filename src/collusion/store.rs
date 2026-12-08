//! Persistence seam ([`CollusionStore`]), PostgreSQL adapter ([`PostgresCollusionStore`]),
//! and zero-Postgres in-memory adapter ([`InMemoryCollusionStore`]) for collusion graph
//! telemetry and active matchmaking pair separations.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::RwLock;

use chrono::{DateTime, Utc};
use sqlx::FromRow;
use thiserror::Error;
use uuid::Uuid;

use crate::collusion::{AccountPair, PairTelemetryEvent, SeparatedPairRecord};
use crate::db::DatabasePool;

/// Convenience alias for boxed `Send` futures returned by [`CollusionStore`] methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors returned by [`CollusionStore`] implementations.
#[derive(Debug, Error)]
pub enum CollusionStoreError {
    /// Underlying PostgreSQL / SQLx query failure.
    #[error("collusion store database error: {0}")]
    Database(#[from] sqlx::Error),
    /// Stored or supplied data violated domain invariants.
    #[error("collusion store invalid data: {0}")]
    InvalidData(String),
}

/// Asynchronous persistence seam for collusion telemetry events and separated pairs.
pub trait CollusionStore: Send + Sync {
    /// Persists a batch of directed per-match [`PairTelemetryEvent`] records.
    fn record_pair_events<'a>(
        &'a self,
        events: &'a [PairTelemetryEvent],
    ) -> BoxFuture<'a, Result<(), CollusionStoreError>>;

    /// Loads all [`PairTelemetryEvent`] records with `played_at >= since`.
    fn load_pair_events_since(
        &self,
        since: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<Vec<PairTelemetryEvent>, CollusionStoreError>>;

    /// Atomically replaces expired records and upserts all active [`SeparatedPairRecord`] entries
    /// produced by a graph analysis pass.
    fn sync_separated_pairs<'a>(
        &'a self,
        pairs: &'a [SeparatedPairRecord],
        now: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<(), CollusionStoreError>>;

    /// Lists all active (non-expired) [`SeparatedPairRecord`] entries at `now`.
    fn list_active_separations(
        &self,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<Vec<SeparatedPairRecord>, CollusionStoreError>>;
}

/// Parameterized SQL statements executed by [`PostgresCollusionStore`] against
/// `0002_collusion_graph.sql`.
pub(crate) mod sql {
    pub const INSERT_PAIR_EVENT: &str = r#"
        INSERT INTO collusion_pair_events (
            id,
            match_id,
            table_kind,
            played_at,
            source_account_id,
            target_account_id,
            discards_to_target,
            isler_tas_fed_to_target,
            discard_pickups_by_target,
            source_lost_to_target,
            decisive_opposing_match
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        ON CONFLICT (id) DO NOTHING
    "#;

    pub const SELECT_PAIR_EVENTS_SINCE: &str = r#"
        SELECT
            id,
            match_id,
            table_kind,
            played_at,
            source_account_id,
            target_account_id,
            discards_to_target,
            isler_tas_fed_to_target,
            discard_pickups_by_target,
            source_lost_to_target,
            decisive_opposing_match
        FROM collusion_pair_events
        WHERE played_at >= $1
        ORDER BY played_at ASC
    "#;

    pub const DELETE_EXPIRED_SEPARATIONS: &str = r#"
        DELETE FROM collusion_separated_pairs
        WHERE expires_at <= $1
    "#;

    pub const UPSERT_SEPARATED_PAIR: &str = r#"
        INSERT INTO collusion_separated_pairs (
            account_a,
            account_b,
            risk_score,
            co_seating_score,
            feeding_score,
            one_sided_loss_score,
            shared_matches,
            cluster_size,
            detected_at,
            expires_at,
            updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        ON CONFLICT (account_a, account_b) DO UPDATE
        SET risk_score = EXCLUDED.risk_score,
            co_seating_score = EXCLUDED.co_seating_score,
            feeding_score = EXCLUDED.feeding_score,
            one_sided_loss_score = EXCLUDED.one_sided_loss_score,
            shared_matches = EXCLUDED.shared_matches,
            cluster_size = EXCLUDED.cluster_size,
            expires_at = GREATEST(collusion_separated_pairs.expires_at, EXCLUDED.expires_at),
            updated_at = EXCLUDED.updated_at
    "#;

    pub const SELECT_ACTIVE_SEPARATIONS: &str = r#"
        SELECT
            account_a,
            account_b,
            risk_score,
            co_seating_score,
            feeding_score,
            one_sided_loss_score,
            shared_matches,
            cluster_size,
            detected_at,
            expires_at,
            updated_at
        FROM collusion_separated_pairs
        WHERE expires_at > $1
        ORDER BY risk_score DESC, account_a ASC, account_b ASC
    "#;
}

#[derive(Debug, FromRow)]
struct PairEventRow {
    id: Uuid,
    match_id: Uuid,
    table_kind: String,
    played_at: DateTime<Utc>,
    source_account_id: Uuid,
    target_account_id: Uuid,
    discards_to_target: i32,
    isler_tas_fed_to_target: i32,
    discard_pickups_by_target: i32,
    source_lost_to_target: bool,
    decisive_opposing_match: bool,
}

impl PairEventRow {
    fn into_event(self) -> PairTelemetryEvent {
        PairTelemetryEvent {
            id: self.id,
            match_id: self.match_id,
            table_kind: self.table_kind,
            played_at: self.played_at,
            source_account_id: self.source_account_id,
            target_account_id: self.target_account_id,
            discards_to_target: u32::try_from(self.discards_to_target).unwrap_or(0),
            isler_tas_fed_to_target: u32::try_from(self.isler_tas_fed_to_target).unwrap_or(0),
            discard_pickups_by_target: u32::try_from(self.discard_pickups_by_target).unwrap_or(0),
            source_lost_to_target: self.source_lost_to_target,
            decisive_opposing_match: self.decisive_opposing_match,
        }
    }
}

#[derive(Debug, FromRow)]
struct SeparatedPairRow {
    account_a: Uuid,
    account_b: Uuid,
    risk_score: f64,
    co_seating_score: f64,
    feeding_score: f64,
    one_sided_loss_score: f64,
    shared_matches: i32,
    cluster_size: i32,
    detected_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl SeparatedPairRow {
    fn into_record(self) -> Result<SeparatedPairRecord, CollusionStoreError> {
        let pair = AccountPair::canonical(self.account_a, self.account_b).ok_or_else(|| {
            CollusionStoreError::InvalidData(
                "collusion_separated_pairs row had identical account_a and account_b".to_owned(),
            )
        })?;
        Ok(SeparatedPairRecord {
            pair,
            risk_score: self.risk_score,
            co_seating_score: self.co_seating_score,
            feeding_score: self.feeding_score,
            one_sided_loss_score: self.one_sided_loss_score,
            shared_matches: u32::try_from(self.shared_matches).unwrap_or(0),
            cluster_size: u32::try_from(self.cluster_size).unwrap_or(2),
            detected_at: self.detected_at,
            expires_at: self.expires_at,
            updated_at: self.updated_at,
        })
    }
}

/// Production PostgreSQL implementation of [`CollusionStore`] using parameterized SQLx queries.
#[derive(Debug, Clone)]
pub struct PostgresCollusionStore {
    db: DatabasePool,
}

impl PostgresCollusionStore {
    /// Wraps an authoritative [`DatabasePool`].
    pub fn new(db: DatabasePool) -> Self {
        Self { db }
    }
}

impl CollusionStore for PostgresCollusionStore {
    fn record_pair_events<'a>(
        &'a self,
        events: &'a [PairTelemetryEvent],
    ) -> BoxFuture<'a, Result<(), CollusionStoreError>> {
        Box::pin(async move {
            if events.is_empty() {
                return Ok(());
            }

            let mut tx = self.db.pool().begin().await?;
            for event in events {
                let discards = i32::try_from(event.discards_to_target).unwrap_or(i32::MAX);
                let isler = i32::try_from(event.isler_tas_fed_to_target).unwrap_or(i32::MAX);
                let pickups = i32::try_from(event.discard_pickups_by_target).unwrap_or(i32::MAX);
                sqlx::query(sql::INSERT_PAIR_EVENT)
                    .bind(event.id)
                    .bind(event.match_id)
                    .bind(&event.table_kind)
                    .bind(event.played_at)
                    .bind(event.source_account_id)
                    .bind(event.target_account_id)
                    .bind(discards)
                    .bind(isler)
                    .bind(pickups)
                    .bind(event.source_lost_to_target)
                    .bind(event.decisive_opposing_match)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            Ok(())
        })
    }

    fn load_pair_events_since(
        &self,
        since: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<Vec<PairTelemetryEvent>, CollusionStoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_as::<_, PairEventRow>(sql::SELECT_PAIR_EVENTS_SINCE)
                .bind(since)
                .fetch_all(self.db.pool())
                .await?;
            Ok(rows.into_iter().map(PairEventRow::into_event).collect())
        })
    }

    fn sync_separated_pairs<'a>(
        &'a self,
        pairs: &'a [SeparatedPairRecord],
        now: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<(), CollusionStoreError>> {
        Box::pin(async move {
            let mut tx = self.db.pool().begin().await?;
            sqlx::query(sql::DELETE_EXPIRED_SEPARATIONS)
                .bind(now)
                .execute(&mut *tx)
                .await?;

            for record in pairs {
                let shared = i32::try_from(record.shared_matches).unwrap_or(i32::MAX);
                let cluster = i32::try_from(record.cluster_size.max(2)).unwrap_or(i32::MAX);
                sqlx::query(sql::UPSERT_SEPARATED_PAIR)
                    .bind(record.pair.account_a)
                    .bind(record.pair.account_b)
                    .bind(record.risk_score)
                    .bind(record.co_seating_score)
                    .bind(record.feeding_score)
                    .bind(record.one_sided_loss_score)
                    .bind(shared)
                    .bind(cluster)
                    .bind(record.detected_at)
                    .bind(record.expires_at)
                    .bind(record.updated_at)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            Ok(())
        })
    }

    fn list_active_separations(
        &self,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<Vec<SeparatedPairRecord>, CollusionStoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_as::<_, SeparatedPairRow>(sql::SELECT_ACTIVE_SEPARATIONS)
                .bind(now)
                .fetch_all(self.db.pool())
                .await?;
            rows.into_iter()
                .map(SeparatedPairRow::into_record)
                .collect()
        })
    }
}

#[derive(Default)]
struct InMemoryState {
    events: Vec<PairTelemetryEvent>,
    separations: HashMap<AccountPair, SeparatedPairRecord>,
}

/// Thread-safe zero-Postgres in-memory [`CollusionStore`] for tests and standalone mode.
#[derive(Default)]
pub struct InMemoryCollusionStore {
    state: RwLock<InMemoryState>,
}

impl InMemoryCollusionStore {
    /// Creates an empty [`InMemoryCollusionStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the total number of stored [`PairTelemetryEvent`] rows.
    pub fn event_count(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .events
            .len()
    }
}

impl CollusionStore for InMemoryCollusionStore {
    fn record_pair_events<'a>(
        &'a self,
        events: &'a [PairTelemetryEvent],
    ) -> BoxFuture<'a, Result<(), CollusionStoreError>> {
        Box::pin(async move {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            for event in events {
                if !guard.events.iter().any(|existing| existing.id == event.id) {
                    guard.events.push(event.clone());
                }
            }
            Ok(())
        })
    }

    fn load_pair_events_since(
        &self,
        since: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<Vec<PairTelemetryEvent>, CollusionStoreError>> {
        Box::pin(async move {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            let mut out: Vec<PairTelemetryEvent> = guard
                .events
                .iter()
                .filter(|e| e.played_at >= since)
                .cloned()
                .collect();
            out.sort_by_key(|e| e.played_at);
            Ok(out)
        })
    }

    fn sync_separated_pairs<'a>(
        &'a self,
        pairs: &'a [SeparatedPairRecord],
        now: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<(), CollusionStoreError>> {
        Box::pin(async move {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            guard
                .separations
                .retain(|_, record| record.expires_at > now);
            for record in pairs {
                guard
                    .separations
                    .entry(record.pair)
                    .and_modify(|existing| {
                        existing.risk_score = record.risk_score;
                        existing.co_seating_score = record.co_seating_score;
                        existing.feeding_score = record.feeding_score;
                        existing.one_sided_loss_score = record.one_sided_loss_score;
                        existing.shared_matches = record.shared_matches;
                        existing.cluster_size = record.cluster_size;
                        if record.expires_at > existing.expires_at {
                            existing.expires_at = record.expires_at;
                        }
                        existing.updated_at = record.updated_at;
                    })
                    .or_insert_with(|| record.clone());
            }
            Ok(())
        })
    }

    fn list_active_separations(
        &self,
        now: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<Vec<SeparatedPairRecord>, CollusionStoreError>> {
        Box::pin(async move {
            let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
            let mut active: Vec<SeparatedPairRecord> = guard
                .separations
                .values()
                .filter(|record| record.expires_at > now)
                .cloned()
                .collect();
            active.sort_by(|a, b| {
                b.risk_score
                    .total_cmp(&a.risk_score)
                    .then_with(|| a.pair.cmp(&b.pair))
            });
            Ok(active)
        })
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;
    use crate::db::MIGRATOR;

    #[test]
    fn postgres_collusion_queries_match_migration_schema() {
        let migration = MIGRATOR
            .iter()
            .find(|m| m.version == 2)
            .expect("0002_collusion_graph.sql must be embedded");
        let schema = migration.sql.as_ref();

        for query in [sql::INSERT_PAIR_EVENT, sql::SELECT_PAIR_EVENTS_SINCE] {
            assert!(query.contains("collusion_pair_events"));
            assert!(schema.contains("CREATE TABLE collusion_pair_events"));
            for col in [
                "match_id",
                "table_kind",
                "played_at",
                "source_account_id",
                "target_account_id",
                "discards_to_target",
                "isler_tas_fed_to_target",
                "discard_pickups_by_target",
                "source_lost_to_target",
                "decisive_opposing_match",
            ] {
                assert!(query.contains(col), "query missing column {col}");
                assert!(schema.contains(col), "schema missing column {col}");
            }
        }

        for query in [
            sql::DELETE_EXPIRED_SEPARATIONS,
            sql::UPSERT_SEPARATED_PAIR,
            sql::SELECT_ACTIVE_SEPARATIONS,
        ] {
            assert!(query.contains("collusion_separated_pairs"));
            assert!(schema.contains("CREATE TABLE collusion_separated_pairs"));
        }
    }

    #[tokio::test]
    async fn in_memory_store_records_filters_and_expires_separations() {
        let store = InMemoryCollusionStore::new();
        let now = Utc::now();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();

        let old_event = PairTelemetryEvent {
            id: Uuid::new_v4(),
            match_id: Uuid::new_v4(),
            table_kind: "ranked".to_owned(),
            played_at: now - Duration::days(40),
            source_account_id: a,
            target_account_id: b,
            discards_to_target: 5,
            isler_tas_fed_to_target: 1,
            discard_pickups_by_target: 2,
            source_lost_to_target: true,
            decisive_opposing_match: true,
        };
        let recent_event = PairTelemetryEvent {
            id: Uuid::new_v4(),
            played_at: now - Duration::hours(2),
            ..old_event.clone()
        };

        store
            .record_pair_events(&[old_event, recent_event.clone()])
            .await
            .unwrap();
        let loaded = store
            .load_pair_events_since(now - Duration::days(30))
            .await
            .unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, recent_event.id);

        let pair = AccountPair::canonical(a, b).unwrap();
        let record = SeparatedPairRecord {
            pair,
            risk_score: 0.92,
            co_seating_score: 0.9,
            feeding_score: 0.95,
            one_sided_loss_score: 0.9,
            shared_matches: 6,
            cluster_size: 2,
            detected_at: now,
            expires_at: now + Duration::hours(24),
            updated_at: now,
        };
        store.sync_separated_pairs(&[record], now).await.unwrap();
        assert_eq!(store.list_active_separations(now).await.unwrap().len(), 1);
        assert!(
            store
                .list_active_separations(now + Duration::hours(25))
                .await
                .unwrap()
                .is_empty()
        );
    }
}
