//! Rolling 7 / 30 / 365-day high-score leaderboard models and window thresholds.
//!
//! Each of the 4 [`RankedLadder`] ladders maintains 3 independent rolling leaderboards
//! (12 leaderboards total) with minimum completed match thresholds:
//! - [`LeaderboardWindow::Days7`]: rolling last 7 days, minimum `3` matches
//! - [`LeaderboardWindow::Days30`]: rolling last 30 days, minimum `10` matches
//! - [`LeaderboardWindow::Days365`]: rolling last 365 days, minimum `30` matches

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Duration, Utc};
use libreokey_achievements::RarestBadgeSelection;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::ranked::ladder::RankedLadder;
use crate::ranked::openskill::SkillRating;

/// Default page size when `limit` is omitted from leaderboard queries.
pub const DEFAULT_LEADERBOARD_LIMIT: usize = 50;

/// Maximum page size allowed for a single leaderboard request.
pub const MAX_LEADERBOARD_LIMIT: usize = 100;

/// Error returned when parsing an unknown leaderboard time window.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown leaderboard window '{0}' (expected one of: 7d, 30d, 365d)")]
pub struct ParseLeaderboardWindowError(pub String);

/// Rolling time window for mode-scoped ranked high-score leaderboards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum LeaderboardWindow {
    /// Rolling last 7 days (minimum `3` ranked matches on the target ladder).
    #[serde(rename = "7d")]
    Days7,
    /// Rolling last 30 days (minimum `10` ranked matches on the target ladder).
    #[serde(rename = "30d")]
    Days30,
    /// Rolling last 365 days (minimum `30` ranked matches on the target ladder).
    #[serde(rename = "365d")]
    Days365,
}

impl LeaderboardWindow {
    /// All three rolling windows in ascending duration order.
    pub const ALL: [Self; 3] = [Self::Days7, Self::Days30, Self::Days365];

    /// Stable API window key (`"7d"`, `"30d"`, `"365d"`).
    pub const fn window_key(self) -> &'static str {
        match self {
            Self::Days7 => "7d",
            Self::Days30 => "30d",
            Self::Days365 => "365d",
        }
    }

    /// Rolling window duration in days (`7`, `30`, or `365`).
    pub const fn days(self) -> u32 {
        match self {
            Self::Days7 => 7,
            Self::Days30 => 30,
            Self::Days365 => 365,
        }
    }

    /// Minimum completed ranked matches required within the window to appear on this leaderboard.
    pub const fn min_matches(self) -> u32 {
        match self {
            Self::Days7 => 3,
            Self::Days30 => 10,
            Self::Days365 => 30,
        }
    }

    /// Computes the inclusive start timestamp (`now - days`) for this rolling window.
    pub fn window_start(self, now: DateTime<Utc>) -> DateTime<Utc> {
        now - Duration::days(i64::from(self.days()))
    }
}

impl fmt::Display for LeaderboardWindow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.window_key())
    }
}

impl FromStr for LeaderboardWindow {
    type Err = ParseLeaderboardWindowError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "7d" | "7" | "days7" | "days_7" | "weekly" => Ok(Self::Days7),
            "30d" | "30" | "days30" | "days_30" | "monthly" => Ok(Self::Days30),
            "365d" | "365" | "days365" | "days_365" | "yearly" => Ok(Self::Days365),
            _ => Err(ParseLeaderboardWindowError(raw.to_owned())),
        }
    }
}

/// Parameters for querying a single ladder × window leaderboard slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaderboardQuery {
    /// Target ranked ladder (`classic_solo`, `classic_partnership`, `okey101_solo`, `okey101_partnership`).
    pub ladder: RankedLadder,
    /// Target rolling window (`7d`, `30d`, `365d`).
    pub window: LeaderboardWindow,
    /// Maximum number of entries to return (`1..=MAX_LEADERBOARD_LIMIT`).
    pub limit: usize,
    /// Number of ranked entries to skip for pagination.
    pub offset: usize,
    /// Evaluation timestamp defining the rolling window boundary `[now - days, now]`.
    pub now: DateTime<Utc>,
}

impl LeaderboardQuery {
    /// Constructs a [`LeaderboardQuery`] at `Utc::now()` with clamped `limit`.
    pub fn new(
        ladder: RankedLadder,
        window: LeaderboardWindow,
        limit: usize,
        offset: usize,
    ) -> Self {
        Self::at(ladder, window, limit, offset, Utc::now())
    }

    /// Deterministic clock-injected constructor for [`LeaderboardQuery`].
    pub fn at(
        ladder: RankedLadder,
        window: LeaderboardWindow,
        limit: usize,
        offset: usize,
        now: DateTime<Utc>,
    ) -> Self {
        Self {
            ladder,
            window,
            limit: limit.clamp(1, MAX_LEADERBOARD_LIMIT),
            offset,
            now,
        }
    }
}

/// Raw leaderboard aggregate row returned by [`crate::ranked::store::RankedStore`] prior to
/// rarest achievement badge enrichment.
#[derive(Debug, Clone, PartialEq)]
pub struct LeaderboardRow {
    /// Stable account UUID.
    pub account_id: Uuid,
    /// Canonical display username.
    pub username: String,
    /// Ranked matches completed by this account on the target ladder inside the rolling window.
    pub matches_played: u64,
    /// Ranked match wins recorded inside the rolling window.
    pub wins: u64,
    /// Cumulative pure game points earned inside the rolling window (higher is better).
    pub net_game_points: i64,
    /// Current OpenSkill mean (`mu`) on the target ladder.
    pub rating_mu: f64,
    /// Current OpenSkill uncertainty (`sigma`) on the target ladder.
    pub rating_sigma: f64,
}

impl LeaderboardRow {
    /// Returns the account's current [`SkillRating`] on this ladder.
    pub fn skill_rating(&self) -> SkillRating {
        SkillRating::new(self.rating_mu, self.rating_sigma)
    }

    /// Converts this row into a public [`LeaderboardEntry`] with assigned 1-based `rank` and
    /// optional `rarest_badge`.
    pub fn into_entry(
        self,
        rank: u64,
        rarest_badge: Option<RarestBadgeSelection>,
    ) -> LeaderboardEntry {
        let rating = self.skill_rating();
        LeaderboardEntry {
            rank,
            account_id: self.account_id,
            username: self.username,
            matches_played: self.matches_played,
            wins: self.wins,
            net_game_points: self.net_game_points,
            rating_mu: rating.mu,
            rating_sigma: rating.sigma,
            ordinal: rating.ordinal(),
            display_mmr: rating.display_mmr(),
            rarest_badge,
        }
    }
}

/// Page returned by [`crate::ranked::store::RankedStore::query_leaderboard`].
#[derive(Debug, Clone, PartialEq)]
pub struct LeaderboardPage {
    /// Ordered slice of eligible accounts for the requested `offset..offset + limit`.
    pub rows: Vec<LeaderboardRow>,
    /// Total number of non-shadow-queued accounts meeting `matches_played >= window.min_matches()`.
    pub total_eligible: u64,
}

/// Public ranked leaderboard entry returned by `GET /api/v1/ranked/leaderboards/{ladder}/{window}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LeaderboardEntry {
    /// 1-based global rank on this ladder × window leaderboard.
    pub rank: u64,
    /// Account UUID.
    pub account_id: Uuid,
    /// Canonical display username.
    pub username: String,
    /// Completed ranked matches on this ladder within the rolling window.
    pub matches_played: u64,
    /// Wins on this ladder within the rolling window.
    pub wins: u64,
    /// Cumulative pure game points within the rolling window (higher is better).
    pub net_game_points: i64,
    /// Current OpenSkill mean skill (`mu`).
    pub rating_mu: f64,
    /// Current OpenSkill uncertainty (`sigma`).
    pub rating_sigma: f64,
    /// Conservative OpenSkill ordinal (`mu - 3 * sigma`).
    pub ordinal: f64,
    /// Integer display MMR (`round(1000 + ordinal * 40)`).
    pub display_mmr: i32,
    /// Account's rarest server-verified online achievement badge, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rarest_badge: Option<RarestBadgeSelection>,
}

/// JSON payload returned by `GET /api/v1/ranked/leaderboards/{ladder}/{window}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LeaderboardResponse {
    /// Ranked ladder this leaderboard belongs to.
    pub ladder: RankedLadder,
    /// Rolling window key (`"7d"`, `"30d"`, `"365d"`).
    pub window: LeaderboardWindow,
    /// Rolling window duration in days (`7`, `30`, or `365`).
    pub window_days: u32,
    /// Minimum completed matches required within the rolling window (`3`, `10`, or `30`).
    pub min_matches_required: u32,
    /// Requested page size limit.
    pub limit: usize,
    /// Requested page offset.
    pub offset: usize,
    /// Total eligible accounts on this leaderboard.
    pub total_eligible: u64,
    /// Server timestamp when this leaderboard snapshot was computed.
    pub generated_at: DateTime<Utc>,
    /// Ordered leaderboard entries for this page.
    pub entries: Vec<LeaderboardEntry>,
}

/// Persisted OpenSkill rating row for a single `(account_id, ladder)` pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LadderRatingRecord {
    /// Account UUID.
    pub account_id: Uuid,
    /// Ranked ladder.
    pub ladder: RankedLadder,
    /// Current OpenSkill Bayesian rating.
    pub rating: SkillRating,
    /// Lifetime completed ranked matches on this ladder.
    pub matches_played: u32,
    /// Timestamp of the last rating update.
    pub updated_at: DateTime<Utc>,
}

/// Per-ladder rating summary returned inside [`AccountRatingsResponse`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccountLadderRating {
    /// Ranked ladder identifier.
    pub ladder: RankedLadder,
    /// Current OpenSkill mean (`mu`).
    pub mu: f64,
    /// Current OpenSkill uncertainty (`sigma`).
    pub sigma: f64,
    /// Conservative OpenSkill ordinal (`mu - 3 * sigma`).
    pub ordinal: f64,
    /// Integer display MMR (`round(1000 + ordinal * 40)`).
    pub display_mmr: i32,
    /// Lifetime completed ranked matches on this ladder (`0` if unrated).
    pub matches_played: u32,
    /// Last rating update timestamp, or `None` if unrated on this ladder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
}

impl AccountLadderRating {
    /// Builds an [`AccountLadderRating`] from an optional persisted [`LadderRatingRecord`].
    pub fn from_record(ladder: RankedLadder, record: Option<&LadderRatingRecord>) -> Self {
        match record {
            Some(rec) => Self {
                ladder,
                mu: rec.rating.mu,
                sigma: rec.rating.sigma,
                ordinal: rec.rating.ordinal(),
                display_mmr: rec.rating.display_mmr(),
                matches_played: rec.matches_played,
                updated_at: Some(rec.updated_at),
            },
            None => {
                let default = SkillRating::default();
                Self {
                    ladder,
                    mu: default.mu,
                    sigma: default.sigma,
                    ordinal: default.ordinal(),
                    display_mmr: default.display_mmr(),
                    matches_played: 0,
                    updated_at: None,
                }
            }
        }
    }
}

/// JSON payload returned by `GET /api/v1/ranked/ratings/{account_id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccountRatingsResponse {
    /// Account UUID queried.
    pub account_id: Uuid,
    /// Ratings across all 4 ranked ladders in canonical [`RankedLadder::ALL`] order.
    pub ratings: Vec<AccountLadderRating>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaderboard_windows_enforce_exact_days_and_minimum_match_thresholds() {
        assert_eq!(LeaderboardWindow::Days7.days(), 7);
        assert_eq!(LeaderboardWindow::Days7.min_matches(), 3);
        assert_eq!(LeaderboardWindow::Days7.window_key(), "7d");

        assert_eq!(LeaderboardWindow::Days30.days(), 30);
        assert_eq!(LeaderboardWindow::Days30.min_matches(), 10);
        assert_eq!(LeaderboardWindow::Days30.window_key(), "30d");

        assert_eq!(LeaderboardWindow::Days365.days(), 365);
        assert_eq!(LeaderboardWindow::Days365.min_matches(), 30);
        assert_eq!(LeaderboardWindow::Days365.window_key(), "365d");

        for w in LeaderboardWindow::ALL {
            assert_eq!(LeaderboardWindow::from_str(w.window_key()).unwrap(), w);
            assert_eq!(
                LeaderboardWindow::from_str(&w.days().to_string()).unwrap(),
                w
            );
        }
        assert!(LeaderboardWindow::from_str("90d").is_err());
    }
}
