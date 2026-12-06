//! Persistence seam ([`AchievementStore`]), PostgreSQL adapter, and in-memory adapter for
//! server-verified online achievements and active-player prevalence calculations.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::RwLock;

use chrono::{DateTime, Utc};
use libreokey_achievements::{AchievementId, UnlockRate};
use sqlx::FromRow;
use thiserror::Error;
use tracing::warn;
use uuid::Uuid;

use crate::db::DatabasePool;

/// Convenience alias for boxed `Send` futures returned by [`AchievementStore`] methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors returned by [`AchievementStore`] implementations.
#[derive(Debug, Error)]
pub enum AchievementStoreError {
    /// Underlying PostgreSQL / SQLx query failure.
    #[error("achievement store database error: {0}")]
    Database(#[from] sqlx::Error),
}

/// Active-player achievement prevalence snapshot across accounts active within the retention TTL.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActiveAchievementPrevalence {
    /// Total number of accounts whose `last_active_at` falls within the active-player window.
    pub active_player_count: u64,
    /// Number of active accounts who have unlocked each server-verified online achievement.
    pub unlock_counts: BTreeMap<AchievementId, u64>,
}

impl ActiveAchievementPrevalence {
    /// Converts exact active-player counts into [`UnlockRate`] entries suitable for
    /// [`libreokey_achievements::select_rarest_online_badge`].
    pub fn to_unlock_rates(&self) -> BTreeMap<AchievementId, UnlockRate> {
        self.unlock_counts
            .iter()
            .map(|(&id, &count)| (id, UnlockRate::from_counts(count, self.active_player_count)))
            .collect()
    }
}

/// Asynchronous persistence interface for server-verified online achievements and active-player
/// prevalence queries.
///
/// Decoupling achievement persistence behind [`AchievementStore`] allows unit and live WebSocket
/// integration tests to run without a PostgreSQL daemon via [`InMemoryAchievementStore`], while
/// production deployments execute parameterized queries against `account_achievements` and
/// `accounts` via [`PostgresAchievementStore`].
pub trait AchievementStore: Send + Sync {
    /// Loads all server-verified achievements unlocked by `account_id`.
    fn get_unlocked_achievements(
        &self,
        account_id: Uuid,
    ) -> BoxFuture<'_, Result<BTreeSet<AchievementId>, AchievementStoreError>>;

    /// Idempotently persists `unlocks` for `account_id`, returning the subset of identifiers that
    /// were newly inserted (never re-reporting already-persisted unlocks).
    fn record_unlocks<'a>(
        &'a self,
        account_id: Uuid,
        unlocks: &'a [AchievementId],
        match_id: Option<Uuid>,
        unlocked_at: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<Vec<AchievementId>, AchievementStoreError>>;

    /// Counts active accounts (`last_active_at >= active_since`) and per-achievement unlock counts
    /// strictly across those active accounts.
    fn get_active_prevalence(
        &self,
        active_since: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<ActiveAchievementPrevalence, AchievementStoreError>>;

    /// Hints that `account_id` was active at `now`.
    ///
    /// [`PostgresAchievementStore`] leaves this as a no-op because PostgreSQL reads directly from
    /// `accounts.last_active_at`; [`InMemoryAchievementStore`] uses it to maintain an accurate
    /// active-player cohort in tests without requiring PostgreSQL.
    fn touch_active_account(&self, _account_id: Uuid, _now: DateTime<Utc>) {}
}

/// Parameterized SQL statements executed by [`PostgresAchievementStore`].
pub(crate) mod sql {
    pub const SELECT_ACCOUNT_ACHIEVEMENTS: &str = r#"
        SELECT achievement_id
        FROM account_achievements
        WHERE account_id = $1
    "#;

    pub const INSERT_ACCOUNT_ACHIEVEMENT: &str = r#"
        INSERT INTO account_achievements (
            account_id,
            achievement_id,
            unlocked_at,
            match_id
        )
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (account_id, achievement_id) DO NOTHING
        RETURNING achievement_id
    "#;

    pub const COUNT_ACTIVE_ACCOUNTS: &str = r#"
        SELECT COUNT(*)::BIGINT
        FROM accounts
        WHERE last_active_at >= $1
    "#;

    pub const SELECT_ACTIVE_ACHIEVEMENT_COUNTS: &str = r#"
        SELECT
            aa.achievement_id,
            COUNT(*)::BIGINT AS unlock_count
        FROM account_achievements aa
        INNER JOIN accounts a ON a.id = aa.account_id
        WHERE a.last_active_at >= $1
        GROUP BY aa.achievement_id
    "#;
}

#[derive(Debug, FromRow)]
struct AchievementCountRow {
    achievement_id: String,
    unlock_count: i64,
}

/// Production PostgreSQL implementation of [`AchievementStore`] backed by [`DatabasePool`].
#[derive(Debug, Clone)]
pub struct PostgresAchievementStore {
    db: DatabasePool,
}

impl PostgresAchievementStore {
    /// Creates a new [`PostgresAchievementStore`] wrapping `db`.
    pub fn new(db: DatabasePool) -> Self {
        Self { db }
    }
}

impl AchievementStore for PostgresAchievementStore {
    fn get_unlocked_achievements(
        &self,
        account_id: Uuid,
    ) -> BoxFuture<'_, Result<BTreeSet<AchievementId>, AchievementStoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_scalar::<_, String>(sql::SELECT_ACCOUNT_ACHIEVEMENTS)
                .bind(account_id)
                .fetch_all(self.db.pool())
                .await?;

            let mut unlocked = BTreeSet::new();
            for slug in rows {
                match AchievementId::from_str(&slug) {
                    Ok(id) if id.definition().scope.is_online_eligible() => {
                        unlocked.insert(id);
                    }
                    Ok(local_id) => {
                        warn!(
                            account_id = %account_id,
                            achievement_id = %local_id,
                            "ignoring non-online achievement row loaded from database"
                        );
                    }
                    Err(_) => {
                        warn!(
                            account_id = %account_id,
                            achievement_slug = %slug,
                            "ignoring unknown achievement slug loaded from database"
                        );
                    }
                }
            }
            Ok(unlocked)
        })
    }

    fn record_unlocks<'a>(
        &'a self,
        account_id: Uuid,
        unlocks: &'a [AchievementId],
        match_id: Option<Uuid>,
        unlocked_at: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<Vec<AchievementId>, AchievementStoreError>> {
        Box::pin(async move {
            let mut newly_inserted = Vec::new();
            if unlocks.is_empty() {
                return Ok(newly_inserted);
            }

            let mut tx = self.db.pool().begin().await?;
            for &id in unlocks {
                if !id.definition().scope.is_online_eligible() {
                    continue;
                }
                let inserted = sqlx::query_scalar::<_, String>(sql::INSERT_ACCOUNT_ACHIEVEMENT)
                    .bind(account_id)
                    .bind(id.as_str())
                    .bind(unlocked_at)
                    .bind(match_id)
                    .fetch_optional(&mut *tx)
                    .await?;

                if inserted.is_some() {
                    newly_inserted.push(id);
                }
            }
            tx.commit().await?;
            Ok(newly_inserted)
        })
    }

    fn get_active_prevalence(
        &self,
        active_since: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<ActiveAchievementPrevalence, AchievementStoreError>> {
        Box::pin(async move {
            let active_count_raw = sqlx::query_scalar::<_, i64>(sql::COUNT_ACTIVE_ACCOUNTS)
                .bind(active_since)
                .fetch_one(self.db.pool())
                .await?;
            let active_player_count = u64::try_from(active_count_raw).unwrap_or(0);

            let rows =
                sqlx::query_as::<_, AchievementCountRow>(sql::SELECT_ACTIVE_ACHIEVEMENT_COUNTS)
                    .bind(active_since)
                    .fetch_all(self.db.pool())
                    .await?;

            let mut unlock_counts = BTreeMap::new();
            for row in rows {
                if let Ok(id) = AchievementId::from_str(&row.achievement_id)
                    && id.definition().scope.is_online_eligible()
                {
                    let count = u64::try_from(row.unlock_count).unwrap_or(0);
                    unlock_counts.insert(id, count);
                }
            }

            Ok(ActiveAchievementPrevalence {
                active_player_count,
                unlock_counts,
            })
        })
    }
}

#[derive(Debug, Default)]
struct InMemoryAchievementState {
    unlocked_by_account: HashMap<Uuid, BTreeSet<AchievementId>>,
    active_accounts: HashMap<Uuid, DateTime<Utc>>,
}

/// Thread-safe in-memory [`AchievementStore`] adapter for zero-PostgreSQL unit and live WebSocket
/// integration tests.
#[derive(Debug, Default)]
pub struct InMemoryAchievementStore {
    state: RwLock<InMemoryAchievementState>,
}

impl InMemoryAchievementStore {
    /// Creates an empty [`InMemoryAchievementStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Explicitly sets `last_active_at` for `account_id` (useful for simulating active vs dormant
    /// player cohorts in unit and integration tests).
    pub fn set_account_last_active_at(&self, account_id: Uuid, timestamp: DateTime<Utc>) {
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.active_accounts.insert(account_id, timestamp);
    }

    /// Seeds an already-unlocked achievement directly for `account_id` (helper for test setup).
    ///
    /// Ignores non-online achievements so tests mirror server invariants.
    pub fn seed_unlock(&self, account_id: Uuid, id: AchievementId, active_at: DateTime<Utc>) {
        if !id.definition().scope.is_online_eligible() {
            return;
        }
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.active_accounts.entry(account_id).or_insert(active_at);
        guard
            .unlocked_by_account
            .entry(account_id)
            .or_default()
            .insert(id);
    }

    /// Returns the number of tracked active accounts whose `last_active_at >= active_since`.
    pub fn active_account_count_since(&self, active_since: DateTime<Utc>) -> u64 {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let count = guard
            .active_accounts
            .values()
            .filter(|&&ts| ts >= active_since)
            .count();
        u64::try_from(count).unwrap_or(u64::MAX)
    }
}

impl AchievementStore for InMemoryAchievementStore {
    fn get_unlocked_achievements(
        &self,
        account_id: Uuid,
    ) -> BoxFuture<'_, Result<BTreeSet<AchievementId>, AchievementStoreError>> {
        Box::pin(async move {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Ok(guard
                .unlocked_by_account
                .get(&account_id)
                .cloned()
                .unwrap_or_default())
        })
    }

    fn record_unlocks<'a>(
        &'a self,
        account_id: Uuid,
        unlocks: &'a [AchievementId],
        _match_id: Option<Uuid>,
        unlocked_at: DateTime<Utc>,
    ) -> BoxFuture<'a, Result<Vec<AchievementId>, AchievementStoreError>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .active_accounts
                .entry(account_id)
                .or_insert(unlocked_at);

            let entry = guard.unlocked_by_account.entry(account_id).or_default();
            let mut inserted = Vec::new();
            for &id in unlocks {
                if !id.definition().scope.is_online_eligible() {
                    continue;
                }
                if entry.insert(id) {
                    inserted.push(id);
                }
            }
            Ok(inserted)
        })
    }

    fn get_active_prevalence(
        &self,
        active_since: DateTime<Utc>,
    ) -> BoxFuture<'_, Result<ActiveAchievementPrevalence, AchievementStoreError>> {
        Box::pin(async move {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            let mut active_player_count = 0_u64;
            let mut unlock_counts: BTreeMap<AchievementId, u64> = BTreeMap::new();

            for (&account_id, &last_active_at) in &guard.active_accounts {
                if last_active_at < active_since {
                    continue;
                }
                active_player_count = active_player_count.saturating_add(1);
                if let Some(unlocked) = guard.unlocked_by_account.get(&account_id) {
                    for &id in unlocked {
                        if id.definition().scope.is_online_eligible() {
                            *unlock_counts.entry(id).or_insert(0) += 1;
                        }
                    }
                }
            }

            Ok(ActiveAchievementPrevalence {
                active_player_count,
                unlock_counts,
            })
        })
    }

    fn touch_active_account(&self, account_id: Uuid, now: DateTime<Utc>) {
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.active_accounts.insert(account_id, now);
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;
    use crate::db::MIGRATOR;

    #[test]
    fn postgres_achievement_queries_reference_schema_tables_and_columns() {
        let initial_sql = MIGRATOR
            .iter()
            .find(|m| m.version == 1)
            .expect("initial migration must exist")
            .sql
            .as_ref();

        for query in [
            sql::SELECT_ACCOUNT_ACHIEVEMENTS,
            sql::INSERT_ACCOUNT_ACHIEVEMENT,
            sql::SELECT_ACTIVE_ACHIEVEMENT_COUNTS,
        ] {
            assert!(
                query.contains("account_achievements"),
                "expected account_achievements table in query"
            );
        }
        assert!(sql::COUNT_ACTIVE_ACCOUNTS.contains("accounts"));
        assert!(sql::COUNT_ACTIVE_ACCOUNTS.contains("last_active_at"));
        assert!(sql::SELECT_ACTIVE_ACHIEVEMENT_COUNTS.contains("INNER JOIN accounts"));
        assert!(sql::SELECT_ACTIVE_ACHIEVEMENT_COUNTS.contains("last_active_at"));

        for col in [
            "account_achievements",
            "account_id",
            "achievement_id",
            "unlocked_at",
            "match_id",
            "last_active_at",
        ] {
            assert!(
                initial_sql.contains(col),
                "schema migration must define `{col}`"
            );
        }
    }

    #[tokio::test]
    async fn in_memory_store_enforces_idempotency_online_scope_and_active_cohort_prevalence() {
        let store = InMemoryAchievementStore::new();
        let now = Utc::now();
        let active_a = Uuid::new_v4();
        let active_b = Uuid::new_v4();
        let dormant_c = Uuid::new_v4();

        store.set_account_last_active_at(active_a, now);
        store.set_account_last_active_at(active_b, now - Duration::days(30));
        store.set_account_last_active_at(dormant_c, now - Duration::days(200));

        // Attempt to record both online-eligible and local-only achievements.
        let inserted = store
            .record_unlocks(
                active_a,
                &[
                    AchievementId::OnlineFirstVictory,
                    AchievementId::FirstClassicWin,
                    AchievementId::SingleplayerHardAiWin,
                    AchievementId::TutorialGraduate,
                ],
                None,
                now,
            )
            .await
            .unwrap();
        assert_eq!(
            inserted,
            vec![
                AchievementId::OnlineFirstVictory,
                AchievementId::FirstClassicWin
            ]
        );

        // Recording again is strictly idempotent.
        let dup = store
            .record_unlocks(
                active_a,
                &[
                    AchievementId::OnlineFirstVictory,
                    AchievementId::ClassicPairsFinish,
                ],
                None,
                now,
            )
            .await
            .unwrap();
        assert_eq!(dup, vec![AchievementId::ClassicPairsFinish]);

        // Dormant player also has FirstClassicWin, but must be excluded from active cohort!
        store.seed_unlock(
            dormant_c,
            AchievementId::FirstClassicWin,
            now - Duration::days(200),
        );
        store.seed_unlock(
            active_b,
            AchievementId::FirstClassicWin,
            now - Duration::days(30),
        );

        let prevalence = store
            .get_active_prevalence(now - Duration::days(180))
            .await
            .unwrap();
        assert_eq!(prevalence.active_player_count, 2);
        assert_eq!(
            prevalence
                .unlock_counts
                .get(&AchievementId::FirstClassicWin),
            Some(&2)
        );
        assert_eq!(
            prevalence
                .unlock_counts
                .get(&AchievementId::ClassicPairsFinish),
            Some(&1)
        );
        assert!(
            !prevalence
                .unlock_counts
                .contains_key(&AchievementId::SingleplayerHardAiWin)
        );
    }
}
