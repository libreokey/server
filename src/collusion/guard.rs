//! Automatic matchmaking pool separation guard ([`CollusionSeparationGuard`]).
//!
//! Plugs directly into [`crate::ranked::RankedQueue`] via [`MatchmakingGuard`] so any account
//! pair flagged by the background `petgraph` collusion analyzer is:
//! 1. Blocked from entering a partnership ladder together as a pre-made [`QueueEntry::Duo`].
//! 2. Automatically separated during 4-seat table assembly (`allow_match`), ensuring flagged
//!    pairs are never seated at the same ranked match while still allowing each account to match
//!    independently with non-flagged opponents.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::collusion::{AccountPair, SeparatedPairRecord};
use crate::ranked::{MatchmakingGuard, QueueEntry, QueuedPlayer, RankedLadder, RankedQueueError};

/// Stable machine-readable rejection code returned when a pre-made Duo pair is separated.
///
/// Intentionally neutral so the server never leaks internal anti-cheat detection thresholds.
pub const COLLUSION_SEPARATED_ERROR_CODE: &str = "matchmaking_restricted";

/// Thread-safe [`MatchmakingGuard`] enforcing automatic matchmaking separation for account pairs
/// flagged by [`crate::collusion::analyze_collusion_graph`].
#[derive(Debug, Default, Clone)]
pub struct CollusionSeparationGuard {
    separated_pairs: Arc<RwLock<HashMap<AccountPair, SeparatedPairRecord>>>,
}

impl CollusionSeparationGuard {
    /// Creates an empty [`CollusionSeparationGuard`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the in-memory separation cache with the latest active records from storage,
    /// discarding any records already expired at `now`.
    pub fn refresh_separations(&self, records: Vec<SeparatedPairRecord>, now: DateTime<Utc>) {
        let mut guard = self
            .separated_pairs
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.clear();
        for record in records {
            if record.is_active_at(now) {
                guard.insert(record.pair, record);
            }
        }
    }

    /// Inserts or updates a single [`SeparatedPairRecord`] directly (useful in tests or
    /// immediate policy updates).
    pub fn upsert_separation(&self, record: SeparatedPairRecord) {
        let mut guard = self
            .separated_pairs
            .write()
            .unwrap_or_else(|e| e.into_inner());
        guard.insert(record.pair, record);
    }

    /// Returns `true` if `first` and `second` are actively separated at `now`.
    pub fn is_separated_at(&self, first: Uuid, second: Uuid, now: DateTime<Utc>) -> bool {
        let Some(pair) = AccountPair::canonical(first, second) else {
            return false;
        };
        let guard = self
            .separated_pairs
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .get(&pair)
            .is_some_and(|record| record.is_active_at(now))
    }

    /// Returns the number of currently active (non-expired) separated pairs at `now`.
    pub fn active_pair_count(&self, now: DateTime<Utc>) -> usize {
        let guard = self
            .separated_pairs
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .filter(|record| record.is_active_at(now))
            .count()
    }

    /// Returns a snapshot of all active separated pairs at `now`.
    pub fn active_pairs(&self, now: DateTime<Utc>) -> Vec<SeparatedPairRecord> {
        let guard = self
            .separated_pairs
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .filter(|record| record.is_active_at(now))
            .cloned()
            .collect()
    }
}

impl MatchmakingGuard for CollusionSeparationGuard {
    fn validate_entry(
        &self,
        _ladder: RankedLadder,
        entry: &QueueEntry,
    ) -> Result<(), RankedQueueError> {
        if let QueueEntry::Duo {
            primary, partner, ..
        } = entry
            && self.is_separated_at(primary.account_id, partner.account_id, Utc::now())
        {
            return Err(RankedQueueError::GuardRejected {
                code: COLLUSION_SEPARATED_ERROR_CODE.to_owned(),
                reason: "selected partner cannot be paired in ranked matchmaking at this time"
                    .to_owned(),
            });
        }
        Ok(())
    }

    fn allow_match(&self, _ladder: RankedLadder, seats: &[&QueuedPlayer; 4]) -> bool {
        let now = Utc::now();
        let guard = self
            .separated_pairs
            .read()
            .unwrap_or_else(|e| e.into_inner());
        if guard.is_empty() {
            return true;
        }

        for i in 0..4 {
            for j in (i + 1)..4 {
                if let Some(pair) = AccountPair::canonical(seats[i].account_id, seats[j].account_id)
                    && guard
                        .get(&pair)
                        .is_some_and(|record| record.is_active_at(now))
                {
                    return false;
                }
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;
    use crate::ranked::{MatchmakingWindowConfig, RankedQueue, SkillRating};

    fn make_record(a: Uuid, b: Uuid, expires_at: DateTime<Utc>) -> SeparatedPairRecord {
        let now = Utc::now();
        SeparatedPairRecord {
            pair: AccountPair::canonical(a, b).unwrap(),
            risk_score: 0.92,
            co_seating_score: 0.9,
            feeding_score: 0.95,
            one_sided_loss_score: 0.9,
            shared_matches: 6,
            cluster_size: 2,
            detected_at: now,
            expires_at,
            updated_at: now,
        }
    }

    #[test]
    fn separates_flagged_pair_into_distinct_tables_and_blocks_duo() {
        let guard = Arc::new(CollusionSeparationGuard::new());
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let others: Vec<Uuid> = (0..6).map(|_| Uuid::new_v4()).collect();

        guard.refresh_separations(
            vec![make_record(a, b, Utc::now() + Duration::hours(24))],
            Utc::now(),
        );

        let queue = RankedQueue::new(
            MatchmakingWindowConfig::default(),
            Arc::clone(&guard) as Arc<dyn MatchmakingGuard>,
        );
        let now = Utc::now();

        // Pre-made Duo with separated partner is rejected.
        let duo_err = queue
            .enqueue(
                RankedLadder::Okey101Partnership,
                QueueEntry::duo(
                    QueuedPlayer::new(a, "alpha", SkillRating::default()),
                    QueuedPlayer::new(b, "beta", SkillRating::default()),
                    now,
                ),
            )
            .expect_err("separated pair must not be allowed to duo queue");
        assert!(matches!(
            duo_err,
            RankedQueueError::GuardRejected { ref code, .. }
                if code == COLLUSION_SEPARATED_ERROR_CODE
        ));

        // Enqueue a, b, and 6 clean players -> queue must form two matches without seating a & b together.
        let mut all_ids = vec![a, b];
        all_ids.extend(others);
        for (idx, id) in all_ids.into_iter().enumerate() {
            queue
                .enqueue(
                    RankedLadder::Okey101Solo,
                    QueueEntry::solo(
                        QueuedPlayer::new(id, format!("p{idx}"), SkillRating::default()),
                        now,
                    ),
                )
                .unwrap();
        }

        let popped = queue.try_match_all(now);
        assert_eq!(popped.len(), 2, "expected 2 matches for 8 queued players");

        for m in &popped {
            let has_a = m.seats.iter().any(|s| s.account_id == a);
            let has_b = m.seats.iter().any(|s| s.account_id == b);
            assert!(
                !(has_a && has_b),
                "colluding pair (a, b) must never be seated in the same match"
            );
        }
    }

    #[test]
    fn expired_separation_allows_match_again() {
        let guard = CollusionSeparationGuard::new();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let c = Uuid::new_v4();
        let d = Uuid::new_v4();

        guard.upsert_separation(make_record(a, b, Utc::now() - Duration::seconds(10)));

        let pa = QueuedPlayer::new(a, "a", SkillRating::default());
        let pb = QueuedPlayer::new(b, "b", SkillRating::default());
        let pc = QueuedPlayer::new(c, "c", SkillRating::default());
        let pd = QueuedPlayer::new(d, "d", SkillRating::default());

        assert!(guard.allow_match(RankedLadder::ClassicSolo, &[&pa, &pb, &pc, &pd]));
    }
}
