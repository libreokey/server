//! Persistence seam ([`RankedStore`]), PostgreSQL adapter ([`PostgresRankedStore`]), and
//! zero-dependency in-memory adapter ([`InMemoryRankedStore`]) for OpenSkill ratings,
//! ranked match history, and rolling 7/30/365-day leaderboards.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::RwLock;

use chrono::{DateTime, Utc};
use libreokey_core::Seat;
use sqlx::FromRow;
use thiserror::Error;
use tracing::warn;
use uuid::Uuid;

use crate::db::DatabasePool;
use crate::ranked::ladder::RankedLadder;
use crate::ranked::leaderboard::{
    LadderRatingRecord, LeaderboardPage, LeaderboardQuery, LeaderboardRow,
};
use crate::ranked::openskill::{DEFAULT_MU, DEFAULT_SIGMA, SkillRating};

/// Convenience alias for boxed `Send` futures returned by [`RankedStore`] methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors returned by [`RankedStore`] implementations.
#[derive(Debug, Error)]
pub enum RankedStoreError {
    /// Underlying PostgreSQL / SQLx query failure.
    #[error("ranked store database error: {0}")]
    Database(#[from] sqlx::Error),
    /// Stored or supplied data violated domain invariants.
    #[error("ranked store invalid data: {0}")]
    InvalidData(String),
}

/// Single seat's persisted participation record for a completed ranked match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedRankedParticipantRecord {
    /// Table seat occupied during the match (`0..=3`).
    pub seat: Seat,
    /// Stable account UUID if owned by a human account.
    pub account_id: Option<Uuid>,
    /// Canonical display username (used to populate in-memory leaderboard profiles).
    pub username: Option<String>,
    /// `true` only if the seat was a permanent AI bot (human seats remain `false`).
    pub is_ai: bool,
    /// Optional network prefix (`CIDR` string) for anti-collusion auditing (`server#6`/`#7`).
    pub ip_prefix: Option<String>,
    /// Optional hashed device fingerprint for anti-collusion auditing (`server#6`/`#7`).
    pub device_fingerprint_hash: Option<String>,
    /// Pure game points delta for this round (higher is strictly better across all variants).
    pub score_delta: i32,
    /// Whether this seat (or its partnership team) won the round.
    pub won: bool,
}

/// Completed ranked match record persisted into `matches` and `match_participants`.
#[derive(Debug, Clone, PartialEq)]
pub struct CompletedRankedMatchRecord {
    /// Unique match UUID (`matches.id`).
    pub match_id: Uuid,
    /// Originating in-memory table UUID (stored inside `summary_json` metadata).
    pub table_id: Option<Uuid>,
    /// Ranked ladder this match belonged to (`matches.ladder_key`).
    pub ladder: RankedLadder,
    /// Match start timestamp (`matches.started_at`).
    pub started_at: DateTime<Utc>,
    /// Match completion timestamp (`matches.finished_at`).
    pub finished_at: DateTime<Utc>,
    /// Optional structured JSON round summary (`matches.summary_json`).
    pub summary_json: Option<serde_json::Value>,
    /// All 4 seat participation records.
    pub participants: Vec<CompletedRankedParticipantRecord>,
}

/// Post-match OpenSkill rating update persisted into `ratings`.
#[derive(Debug, Clone, PartialEq)]
pub struct RatingUpdate {
    /// Account UUID whose ladder rating changed.
    pub account_id: Uuid,
    /// Target ranked ladder (`ratings.ladder_key`).
    pub ladder: RankedLadder,
    /// Updated OpenSkill `(mu, sigma)`.
    pub rating: SkillRating,
    /// Number of completed ranked matches to add (normally `1`).
    pub matches_played_delta: i32,
    /// Update timestamp (`ratings.updated_at`).
    pub updated_at: DateTime<Utc>,
}

/// Asynchronous persistence seam for OpenSkill ratings, ranked matches, and rolling leaderboards.
///
/// Decoupling persistence behind [`RankedStore`] enables fast zero-Postgres unit and live
/// HTTP/WebSocket integration tests via [`InMemoryRankedStore`] while production deployments
/// execute parameterized SQLx queries via [`PostgresRankedStore`].
pub trait RankedStore: Send + Sync {
    /// Loads the persisted OpenSkill rating for `(account_id, ladder)`, or `None` if unrated.
    fn get_rating(
        &self,
        account_id: Uuid,
        ladder: RankedLadder,
    ) -> BoxFuture<'_, Result<Option<LadderRatingRecord>, RankedStoreError>>;

    /// Loads all persisted ladder ratings for `account_id`.
    fn get_all_ratings(
        &self,
        account_id: Uuid,
    ) -> BoxFuture<'_, Result<Vec<LadderRatingRecord>, RankedStoreError>>;

    /// Atomically persists a completed ranked match, its 4 participants, and all OpenSkill rating
    /// updates.
    fn record_match_and_ratings<'a>(
        &'a self,
        completed_match: CompletedRankedMatchRecord,
        rating_updates: &'a [RatingUpdate],
    ) -> BoxFuture<'a, Result<(), RankedStoreError>>;

    /// Queries a mode-scoped rolling 7 / 30 / 365-day high-score leaderboard, enforcing
    /// `matches_played >= window.min_matches()` and excluding shadow-queued accounts
    /// (`is_shadow_queued = FALSE`).
    fn query_leaderboard(
        &self,
        query: LeaderboardQuery,
    ) -> BoxFuture<'_, Result<LeaderboardPage, RankedStoreError>>;

    /// Synchronizes an account's `is_shadow_queued` flag for leaderboard filtering.
    ///
    /// PostgreSQL queries join `accounts.is_shadow_queued` directly so the production adapter is a
    /// no-op, whereas [`InMemoryRankedStore`] updates its cached account profile so silent
    /// leaderboard exclusion/restoration behaves identically in tests and in-memory deployments.
    fn sync_account_shadow_queued(
        &self,
        account_id: Uuid,
        is_shadow_queued: bool,
    ) -> BoxFuture<'_, Result<(), RankedStoreError>> {
        let _ = (account_id, is_shadow_queued);
        Box::pin(async { Ok(()) })
    }
}

/// Parameterized SQL statements executed by [`PostgresRankedStore`] against `0001_initial_schema.sql`.
pub(crate) mod sql {
    pub const SELECT_RATING_BY_LADDER: &str = r#"
        SELECT
            account_id,
            ladder_key,
            mu,
            sigma,
            matches_played,
            updated_at
        FROM ratings
        WHERE account_id = $1 AND ladder_key = $2
    "#;

    pub const SELECT_ALL_RATINGS_FOR_ACCOUNT: &str = r#"
        SELECT
            account_id,
            ladder_key,
            mu,
            sigma,
            matches_played,
            updated_at
        FROM ratings
        WHERE account_id = $1
        ORDER BY ladder_key ASC
    "#;

    pub const INSERT_MATCH: &str = r#"
        INSERT INTO matches (
            id,
            table_id,
            kind,
            variant_id,
            play_mode,
            ladder_key,
            started_at,
            finished_at,
            summary_json
        )
        VALUES ($1, NULL, 'ranked', $2, $3, $4, $5, $6, $7)
    "#;

    pub const INSERT_MATCH_PARTICIPANT: &str = r#"
        INSERT INTO match_participants (
            match_id,
            seat,
            account_id,
            is_ai,
            ip_prefix,
            device_fingerprint_hash,
            score_delta,
            won
        )
        VALUES ($1, $2, $3, $4, $5::cidr, $6, $7, $8)
    "#;

    pub const UPSERT_RATING: &str = r#"
        INSERT INTO ratings (
            account_id,
            ladder_key,
            mu,
            sigma,
            matches_played,
            updated_at
        )
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (account_id, ladder_key) DO UPDATE
        SET
            mu = EXCLUDED.mu,
            sigma = EXCLUDED.sigma,
            matches_played = ratings.matches_played + EXCLUDED.matches_played,
            updated_at = EXCLUDED.updated_at
    "#;

    pub const COUNT_LEADERBOARD_ELIGIBLE: &str = r#"
        SELECT COUNT(*)::BIGINT
        FROM (
            SELECT a.id
            FROM match_participants mp
            INNER JOIN matches m ON m.id = mp.match_id
            INNER JOIN accounts a ON a.id = mp.account_id
            WHERE m.kind = 'ranked'
              AND m.ladder_key = $1
              AND m.finished_at IS NOT NULL
              AND m.finished_at >= $2
              AND m.finished_at <= $3
              AND mp.account_id IS NOT NULL
              AND mp.is_ai = FALSE
              AND a.is_shadow_queued = FALSE
            GROUP BY a.id
            HAVING COUNT(mp.match_id) >= $4
        ) eligible
    "#;

    pub const SELECT_LEADERBOARD_PAGE: &str = r#"
        SELECT
            a.id AS account_id,
            a.username AS username,
            COUNT(mp.match_id)::BIGINT AS matches_played,
            COUNT(*) FILTER (WHERE mp.won)::BIGINT AS wins,
            COALESCE(SUM(mp.score_delta), 0)::BIGINT AS net_game_points,
            COALESCE(r.mu, $4) AS rating_mu,
            COALESCE(r.sigma, $5) AS rating_sigma
        FROM match_participants mp
        INNER JOIN matches m ON m.id = mp.match_id
        INNER JOIN accounts a ON a.id = mp.account_id
        LEFT JOIN ratings r ON r.account_id = a.id AND r.ladder_key = $1
        WHERE m.kind = 'ranked'
          AND m.ladder_key = $1
          AND m.finished_at IS NOT NULL
          AND m.finished_at >= $2
          AND m.finished_at <= $3
          AND mp.account_id IS NOT NULL
          AND mp.is_ai = FALSE
          AND a.is_shadow_queued = FALSE
        GROUP BY a.id, a.username, r.mu, r.sigma
        HAVING COUNT(mp.match_id) >= $6
        ORDER BY
            (COALESCE(r.mu, $4) - 3.0 * COALESCE(r.sigma, $5)) DESC,
            COALESCE(SUM(mp.score_delta), 0) DESC,
            COUNT(*) FILTER (WHERE mp.won) DESC,
            a.id ASC
        LIMIT $7 OFFSET $8
    "#;
}

#[derive(Debug, FromRow)]
struct RatingSqlRow {
    account_id: Uuid,
    ladder_key: String,
    mu: f64,
    sigma: f64,
    matches_played: i32,
    updated_at: DateTime<Utc>,
}

impl RatingSqlRow {
    fn into_record(self) -> Option<LadderRatingRecord> {
        let ladder = match RankedLadder::from_str(&self.ladder_key) {
            Ok(l) => l,
            Err(_) => {
                warn!(
                    account_id = %self.account_id,
                    ladder_key = %self.ladder_key,
                    "ignoring unknown ladder_key loaded from ratings table"
                );
                return None;
            }
        };
        Some(LadderRatingRecord {
            account_id: self.account_id,
            ladder,
            rating: SkillRating::new(self.mu, self.sigma),
            matches_played: u32::try_from(self.matches_played).unwrap_or(0),
            updated_at: self.updated_at,
        })
    }
}

#[derive(Debug, FromRow)]
struct LeaderboardSqlRow {
    account_id: Uuid,
    username: String,
    matches_played: i64,
    wins: i64,
    net_game_points: i64,
    rating_mu: f64,
    rating_sigma: f64,
}

impl From<LeaderboardSqlRow> for LeaderboardRow {
    fn from(row: LeaderboardSqlRow) -> Self {
        Self {
            account_id: row.account_id,
            username: row.username,
            matches_played: u64::try_from(row.matches_played).unwrap_or(0),
            wins: u64::try_from(row.wins).unwrap_or(0),
            net_game_points: row.net_game_points,
            rating_mu: row.rating_mu,
            rating_sigma: row.rating_sigma,
        }
    }
}

/// Production PostgreSQL implementation of [`RankedStore`] backed by [`DatabasePool`].
#[derive(Debug, Clone)]
pub struct PostgresRankedStore {
    db: DatabasePool,
}

impl PostgresRankedStore {
    /// Creates a new [`PostgresRankedStore`] wrapping `db`.
    pub fn new(db: DatabasePool) -> Self {
        Self { db }
    }
}

impl RankedStore for PostgresRankedStore {
    fn get_rating(
        &self,
        account_id: Uuid,
        ladder: RankedLadder,
    ) -> BoxFuture<'_, Result<Option<LadderRatingRecord>, RankedStoreError>> {
        Box::pin(async move {
            let row = sqlx::query_as::<_, RatingSqlRow>(sql::SELECT_RATING_BY_LADDER)
                .bind(account_id)
                .bind(ladder.ladder_key())
                .fetch_optional(self.db.pool())
                .await?;
            Ok(row.and_then(RatingSqlRow::into_record))
        })
    }

    fn get_all_ratings(
        &self,
        account_id: Uuid,
    ) -> BoxFuture<'_, Result<Vec<LadderRatingRecord>, RankedStoreError>> {
        Box::pin(async move {
            let rows = sqlx::query_as::<_, RatingSqlRow>(sql::SELECT_ALL_RATINGS_FOR_ACCOUNT)
                .bind(account_id)
                .fetch_all(self.db.pool())
                .await?;
            Ok(rows
                .into_iter()
                .filter_map(RatingSqlRow::into_record)
                .collect())
        })
    }

    fn record_match_and_ratings<'a>(
        &'a self,
        completed_match: CompletedRankedMatchRecord,
        rating_updates: &'a [RatingUpdate],
    ) -> BoxFuture<'a, Result<(), RankedStoreError>> {
        Box::pin(async move {
            let mut tx = self.db.pool().begin().await?;
            let play_mode = match completed_match.ladder.play_mode() {
                libreokey_core::PlayMode::Solo => "solo",
                libreokey_core::PlayMode::Partnership => "partnership",
            };

            let summary_json = completed_match.summary_json.map(sqlx::types::Json);

            sqlx::query(sql::INSERT_MATCH)
                .bind(completed_match.match_id)
                .bind(completed_match.ladder.variant_slug())
                .bind(play_mode)
                .bind(completed_match.ladder.ladder_key())
                .bind(completed_match.started_at)
                .bind(completed_match.finished_at)
                .bind(summary_json)
                .execute(&mut *tx)
                .await?;

            for p in &completed_match.participants {
                let seat_i16 = i16::try_from(p.seat.index()).unwrap_or(0);
                sqlx::query(sql::INSERT_MATCH_PARTICIPANT)
                    .bind(completed_match.match_id)
                    .bind(seat_i16)
                    .bind(p.account_id)
                    .bind(p.is_ai)
                    .bind(p.ip_prefix.as_deref())
                    .bind(p.device_fingerprint_hash.as_deref())
                    .bind(p.score_delta)
                    .bind(p.won)
                    .execute(&mut *tx)
                    .await?;
            }

            for upd in rating_updates {
                sqlx::query(sql::UPSERT_RATING)
                    .bind(upd.account_id)
                    .bind(upd.ladder.ladder_key())
                    .bind(upd.rating.mu)
                    .bind(upd.rating.sigma)
                    .bind(upd.matches_played_delta.max(0))
                    .bind(upd.updated_at)
                    .execute(&mut *tx)
                    .await?;
            }

            tx.commit().await?;
            Ok(())
        })
    }

    fn query_leaderboard(
        &self,
        query: LeaderboardQuery,
    ) -> BoxFuture<'_, Result<LeaderboardPage, RankedStoreError>> {
        Box::pin(async move {
            let window_start = query.window.window_start(query.now);
            let min_matches = i64::from(query.window.min_matches());
            let limit = i64::try_from(query.limit).unwrap_or(50);
            let offset = i64::try_from(query.offset).unwrap_or(0);

            let total_raw = sqlx::query_scalar::<_, i64>(sql::COUNT_LEADERBOARD_ELIGIBLE)
                .bind(query.ladder.ladder_key())
                .bind(window_start)
                .bind(query.now)
                .bind(min_matches)
                .fetch_one(self.db.pool())
                .await?;
            let total_eligible = u64::try_from(total_raw).unwrap_or(0);

            let sql_rows = sqlx::query_as::<_, LeaderboardSqlRow>(sql::SELECT_LEADERBOARD_PAGE)
                .bind(query.ladder.ladder_key())
                .bind(window_start)
                .bind(query.now)
                .bind(DEFAULT_MU)
                .bind(DEFAULT_SIGMA)
                .bind(min_matches)
                .bind(limit)
                .bind(offset)
                .fetch_all(self.db.pool())
                .await?;

            let rows = sql_rows.into_iter().map(LeaderboardRow::from).collect();
            Ok(LeaderboardPage {
                rows,
                total_eligible,
            })
        })
    }
}

#[derive(Debug, Default)]
struct InMemoryAccountProfile {
    username: String,
    is_shadow_queued: bool,
}

#[derive(Debug, Default)]
struct InMemoryRankedState {
    ratings: HashMap<(Uuid, RankedLadder), LadderRatingRecord>,
    matches: Vec<CompletedRankedMatchRecord>,
    accounts: HashMap<Uuid, InMemoryAccountProfile>,
}

/// Thread-safe in-memory [`RankedStore`] adapter for fast zero-PostgreSQL unit and live
/// HTTP/WebSocket integration tests.
#[derive(Debug, Default)]
pub struct InMemoryRankedStore {
    state: RwLock<InMemoryRankedState>,
}

impl InMemoryRankedStore {
    /// Creates an empty [`InMemoryRankedStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or updates an account's display username in the in-memory profile table.
    pub fn set_account_username(&self, account_id: Uuid, username: impl Into<String>) {
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.accounts.entry(account_id).or_default().username = username.into();
    }

    /// Marks or clears `is_shadow_queued` for `account_id` (simulating `accounts.is_shadow_queued`
    /// for `server#8` leaderboard exclusion tests).
    pub fn set_account_shadow_queued(&self, account_id: Uuid, is_shadow_queued: bool) {
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .accounts
            .entry(account_id)
            .or_default()
            .is_shadow_queued = is_shadow_queued;
    }

    /// Directly seeds a rating record for `(account_id, ladder)` in tests.
    pub fn seed_rating(
        &self,
        account_id: Uuid,
        ladder: RankedLadder,
        rating: SkillRating,
        matches_played: u32,
        updated_at: DateTime<Utc>,
    ) {
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.ratings.insert(
            (account_id, ladder),
            LadderRatingRecord {
                account_id,
                ladder,
                rating,
                matches_played,
                updated_at,
            },
        );
    }

    /// Returns the total number of completed ranked matches recorded in memory.
    pub fn recorded_match_count(&self) -> usize {
        let guard = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.matches.len()
    }
}

impl RankedStore for InMemoryRankedStore {
    fn get_rating(
        &self,
        account_id: Uuid,
        ladder: RankedLadder,
    ) -> BoxFuture<'_, Result<Option<LadderRatingRecord>, RankedStoreError>> {
        Box::pin(async move {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Ok(guard.ratings.get(&(account_id, ladder)).cloned())
        })
    }

    fn get_all_ratings(
        &self,
        account_id: Uuid,
    ) -> BoxFuture<'_, Result<Vec<LadderRatingRecord>, RankedStoreError>> {
        Box::pin(async move {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut results: Vec<LadderRatingRecord> = RankedLadder::ALL
                .into_iter()
                .filter_map(|ladder| guard.ratings.get(&(account_id, ladder)).cloned())
                .collect();
            results.sort_by_key(|r| r.ladder);
            Ok(results)
        })
    }

    fn record_match_and_ratings<'a>(
        &'a self,
        completed_match: CompletedRankedMatchRecord,
        rating_updates: &'a [RatingUpdate],
    ) -> BoxFuture<'a, Result<(), RankedStoreError>> {
        Box::pin(async move {
            let mut guard = self
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            for p in &completed_match.participants {
                if let Some(account_id) = p.account_id {
                    let profile = guard.accounts.entry(account_id).or_default();
                    if let Some(name) = &p.username
                        && !name.is_empty()
                    {
                        profile.username = name.clone();
                    }
                }
            }

            guard.matches.push(completed_match);

            for upd in rating_updates {
                let delta = u32::try_from(upd.matches_played_delta.max(0)).unwrap_or(0);
                let entry = guard
                    .ratings
                    .entry((upd.account_id, upd.ladder))
                    .or_insert_with(|| LadderRatingRecord {
                        account_id: upd.account_id,
                        ladder: upd.ladder,
                        rating: upd.rating,
                        matches_played: 0,
                        updated_at: upd.updated_at,
                    });
                entry.rating = upd.rating;
                entry.matches_played = entry.matches_played.saturating_add(delta);
                entry.updated_at = upd.updated_at;
            }

            Ok(())
        })
    }

    fn query_leaderboard(
        &self,
        query: LeaderboardQuery,
    ) -> BoxFuture<'_, Result<LeaderboardPage, RankedStoreError>> {
        Box::pin(async move {
            let guard = self
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            let window_start = query.window.window_start(query.now);
            let min_matches = u64::from(query.window.min_matches());

            struct Aggregate {
                matches_played: u64,
                wins: u64,
                net_game_points: i64,
            }

            let mut aggregates: HashMap<Uuid, Aggregate> = HashMap::new();

            for record in &guard.matches {
                if record.ladder != query.ladder {
                    continue;
                }
                if record.finished_at < window_start || record.finished_at > query.now {
                    continue;
                }
                for p in &record.participants {
                    let Some(account_id) = p.account_id else {
                        continue;
                    };
                    if p.is_ai {
                        continue;
                    }
                    if guard
                        .accounts
                        .get(&account_id)
                        .is_some_and(|acc| acc.is_shadow_queued)
                    {
                        continue;
                    }
                    let agg = aggregates.entry(account_id).or_insert(Aggregate {
                        matches_played: 0,
                        wins: 0,
                        net_game_points: 0,
                    });
                    agg.matches_played = agg.matches_played.saturating_add(1);
                    if p.won {
                        agg.wins = agg.wins.saturating_add(1);
                    }
                    agg.net_game_points =
                        agg.net_game_points.saturating_add(i64::from(p.score_delta));
                }
            }

            let mut eligible: Vec<LeaderboardRow> = aggregates
                .into_iter()
                .filter(|(_, agg)| agg.matches_played >= min_matches)
                .map(|(account_id, agg)| {
                    let rating = guard
                        .ratings
                        .get(&(account_id, query.ladder))
                        .map(|r| r.rating)
                        .unwrap_or_default();
                    let username = guard
                        .accounts
                        .get(&account_id)
                        .filter(|acc| !acc.username.is_empty())
                        .map(|acc| acc.username.clone())
                        .unwrap_or_else(|| account_id.to_string());
                    LeaderboardRow {
                        account_id,
                        username,
                        matches_played: agg.matches_played,
                        wins: agg.wins,
                        net_game_points: agg.net_game_points,
                        rating_mu: rating.mu,
                        rating_sigma: rating.sigma,
                    }
                })
                .collect();

            eligible.sort_by(|a, b| {
                let ord_a = a.skill_rating().ordinal();
                let ord_b = b.skill_rating().ordinal();
                ord_b
                    .partial_cmp(&ord_a)
                    .unwrap_or(Ordering::Equal)
                    .then_with(|| b.net_game_points.cmp(&a.net_game_points))
                    .then_with(|| b.wins.cmp(&a.wins))
                    .then_with(|| a.account_id.cmp(&b.account_id))
            });

            let total_eligible = u64::try_from(eligible.len()).unwrap_or(u64::MAX);
            let rows = eligible
                .into_iter()
                .skip(query.offset)
                .take(query.limit)
                .collect();

            Ok(LeaderboardPage {
                rows,
                total_eligible,
            })
        })
    }

    fn sync_account_shadow_queued(
        &self,
        account_id: Uuid,
        is_shadow_queued: bool,
    ) -> BoxFuture<'_, Result<(), RankedStoreError>> {
        self.set_account_shadow_queued(account_id, is_shadow_queued);
        Box::pin(async { Ok(()) })
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;
    use crate::db::MIGRATOR;
    use crate::ranked::leaderboard::LeaderboardWindow;

    #[test]
    fn postgres_ranked_queries_reference_initial_schema_tables_and_columns() {
        let initial_sql = MIGRATOR
            .iter()
            .find(|m| m.version == 1)
            .expect("0001_initial_schema.sql must exist")
            .sql
            .as_ref();

        for query in [
            sql::SELECT_RATING_BY_LADDER,
            sql::SELECT_ALL_RATINGS_FOR_ACCOUNT,
            sql::UPSERT_RATING,
        ] {
            assert!(query.contains("ratings"));
            assert!(query.contains("ladder_key"));
        }

        assert!(sql::INSERT_MATCH.contains("matches"));
        assert!(sql::INSERT_MATCH_PARTICIPANT.contains("match_participants"));
        assert!(sql::SELECT_LEADERBOARD_PAGE.contains("is_shadow_queued = FALSE"));
        assert!(sql::COUNT_LEADERBOARD_ELIGIBLE.contains("is_shadow_queued = FALSE"));
        assert!(sql::SELECT_LEADERBOARD_PAGE.contains("HAVING COUNT(mp.match_id) >= $6"));

        for required in [
            "CREATE TABLE ratings",
            "CREATE TABLE matches",
            "CREATE TABLE match_participants",
            "CREATE TABLE accounts",
            "ladder_key",
            "score_delta",
            "is_shadow_queued",
            "finished_at",
            "matches_played",
        ] {
            assert!(
                initial_sql.contains(required),
                "0001_initial_schema.sql must define `{required}`"
            );
        }
    }

    #[tokio::test]
    async fn in_memory_store_enforces_rolling_windows_thresholds_ladder_scope_and_shadow_exclusion()
    {
        let store = InMemoryRankedStore::new();
        let now = Utc::now();
        let p_top = Uuid::new_v4();
        let p_mid = Uuid::new_v4();
        let p_shadow = Uuid::new_v4();
        let p_other = Uuid::new_v4();

        store.set_account_username(p_top, "TopPlayer");
        store.set_account_username(p_mid, "MidPlayer");
        store.set_account_username(p_shadow, "ShadowPlayer");
        store.set_account_username(p_other, "OtherPlayer");
        store.set_account_shadow_queued(p_shadow, true);

        let record_match = |ladder: RankedLadder, finished_at: DateTime<Utc>, winner: Uuid| {
            CompletedRankedMatchRecord {
                match_id: Uuid::new_v4(),
                table_id: None,
                ladder,
                started_at: finished_at - Duration::minutes(10),
                finished_at,
                summary_json: None,
                participants: vec![
                    CompletedRankedParticipantRecord {
                        seat: Seat::South,
                        account_id: Some(p_top),
                        username: Some("TopPlayer".to_owned()),
                        is_ai: false,
                        ip_prefix: None,
                        device_fingerprint_hash: None,
                        score_delta: if winner == p_top { 4 } else { -2 },
                        won: winner == p_top,
                    },
                    CompletedRankedParticipantRecord {
                        seat: Seat::East,
                        account_id: Some(p_mid),
                        username: Some("MidPlayer".to_owned()),
                        is_ai: false,
                        ip_prefix: None,
                        device_fingerprint_hash: None,
                        score_delta: if winner == p_mid { 4 } else { -2 },
                        won: winner == p_mid,
                    },
                    CompletedRankedParticipantRecord {
                        seat: Seat::North,
                        account_id: Some(p_shadow),
                        username: Some("ShadowPlayer".to_owned()),
                        is_ai: false,
                        ip_prefix: None,
                        device_fingerprint_hash: None,
                        score_delta: 8,
                        won: true,
                    },
                    CompletedRankedParticipantRecord {
                        seat: Seat::West,
                        account_id: Some(p_other),
                        username: Some("OtherPlayer".to_owned()),
                        is_ai: false,
                        ip_prefix: None,
                        device_fingerprint_hash: None,
                        score_delta: -2,
                        won: false,
                    },
                ],
            }
        };

        // 3 recent matches inside 7d -> meets 7d threshold (3), not 30d (10) yet.
        for d in 1..=3 {
            store
                .record_match_and_ratings(
                    record_match(RankedLadder::ClassicSolo, now - Duration::days(d), p_top),
                    &[],
                )
                .await
                .unwrap();
        }
        // 7 more matches aged 10..=16 days -> now total 10 inside 30d (meets 30d threshold),
        // still only 3 inside 7d.
        for d in 10..=16 {
            store
                .record_match_and_ratings(
                    record_match(RankedLadder::ClassicSolo, now - Duration::days(d), p_mid),
                    &[],
                )
                .await
                .unwrap();
        }
        // 20 more matches aged 40..=59 days -> total 30 inside 365d (meets 365d threshold).
        for d in 40..=59 {
            store
                .record_match_and_ratings(
                    record_match(RankedLadder::ClassicSolo, now - Duration::days(d), p_top),
                    &[],
                )
                .await
                .unwrap();
        }
        // 5 matches older than 365 days -> must be excluded from ALL windows.
        for d in 370..=374 {
            store
                .record_match_and_ratings(
                    record_match(RankedLadder::ClassicSolo, now - Duration::days(d), p_top),
                    &[],
                )
                .await
                .unwrap();
        }

        store.seed_rating(
            p_top,
            RankedLadder::ClassicSolo,
            SkillRating::new(34.0, 4.0),
            35,
            now,
        );
        store.seed_rating(
            p_mid,
            RankedLadder::ClassicSolo,
            SkillRating::new(28.0, 5.0),
            35,
            now,
        );
        store.seed_rating(
            p_shadow,
            RankedLadder::ClassicSolo,
            SkillRating::new(45.0, 2.0),
            35,
            now,
        );

        let page_7d = store
            .query_leaderboard(LeaderboardQuery::at(
                RankedLadder::ClassicSolo,
                LeaderboardWindow::Days7,
                50,
                0,
                now,
            ))
            .await
            .unwrap();
        assert_eq!(
            page_7d.total_eligible, 3,
            "shadow-queued player must be excluded"
        );
        assert!(page_7d.rows.iter().all(|r| r.account_id != p_shadow));
        assert_eq!(page_7d.rows[0].account_id, p_top);
        assert_eq!(page_7d.rows[0].matches_played, 3);
        assert_eq!(page_7d.rows[0].wins, 3);

        let page_30d = store
            .query_leaderboard(LeaderboardQuery::at(
                RankedLadder::ClassicSolo,
                LeaderboardWindow::Days30,
                50,
                0,
                now,
            ))
            .await
            .unwrap();
        assert_eq!(page_30d.total_eligible, 3);
        assert_eq!(page_30d.rows[0].matches_played, 10);

        let page_365d = store
            .query_leaderboard(LeaderboardQuery::at(
                RankedLadder::ClassicSolo,
                LeaderboardWindow::Days365,
                50,
                0,
                now,
            ))
            .await
            .unwrap();
        assert_eq!(page_365d.total_eligible, 3);
        assert_eq!(
            page_365d.rows[0].matches_played, 30,
            "matches older than 365 days must be excluded"
        );

        // Other ladders remain strictly isolated.
        let page_101 = store
            .query_leaderboard(LeaderboardQuery::at(
                RankedLadder::Okey101Solo,
                LeaderboardWindow::Days7,
                50,
                0,
                now,
            ))
            .await
            .unwrap();
        assert_eq!(page_101.total_eligible, 0);
        assert!(page_101.rows.is_empty());
    }
}
