//! Authoritative online achievement evaluation and rarest active-player badge service.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use libreokey_101::{Okey101Event, Okey101RoundSummary};
use libreokey_achievements::{
    AchievementId, AchievementUnlock, MatchContext, MatchScope, PlayerProgressState,
    RarestBadgeSelection, evaluate_classic_round, evaluate_okey101_round,
    select_rarest_online_badge,
};
use libreokey_classic::{ClassicEvent, ClassicRoundSummary};
use libreokey_core::{PlayMode, Seat};
use libreokey_protocol::{AccountId, TableKind};
use tracing::debug;
use uuid::Uuid;

use crate::achievements::store::{
    AchievementStore, AchievementStoreError, ActiveAchievementPrevalence, InMemoryAchievementStore,
};

/// Default active-account window in days when constructing an in-memory [`AchievementService`].
pub const DEFAULT_ACTIVE_WINDOW_DAYS: u32 = 180;

/// Authoritative variant-specific events and summary from a completed online round.
#[derive(Debug, Clone)]
pub enum CompletedRoundSnapshot {
    /// Completed Klasik (Düz) Okey round.
    Classic {
        /// Complete ordered domain events emitted during the round.
        events: Vec<ClassicEvent>,
        /// Authoritative round summary produced by `libreokey-classic`.
        summary: ClassicRoundSummary,
    },
    /// Completed 101 Okey round.
    Okey101 {
        /// Complete ordered domain events emitted during the round.
        events: Vec<Okey101Event>,
        /// Authoritative round summary produced by `libreokey-101`.
        summary: Okey101RoundSummary,
    },
}

/// Evaluation result for a single human player at the end of an online round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoundAchievementOutcome {
    /// Seat occupied by the human player during the round.
    pub seat: Seat,
    /// Stable account identifier of the human player.
    pub account_id: AccountId,
    /// Newly unlocked server-verified online achievements (empty when none unlocked).
    pub unlocks: Vec<AchievementUnlock>,
    /// Player's recalculated rarest server-verified online achievement badge after this round.
    pub updated_rarest_badge: Option<RarestBadgeSelection>,
}

/// Maps a server [`TableKind`] to its corresponding server-verified online [`MatchScope`].
///
/// Every server-hosted table strictly resolves to an online scope (`MatchScope::is_online() == true`),
/// ensuring local-only single-player achievements can never unlock on the authoritative server.
pub const fn table_kind_to_match_scope(kind: TableKind) -> MatchScope {
    match kind {
        TableKind::PublicCasual => MatchScope::OnlineCasual,
        TableKind::FriendTable => MatchScope::OnlineFriendTable,
        TableKind::Ranked => MatchScope::OnlineRanked,
    }
}

/// Coordinates per-account online achievement progress, idempotent persistence, and rarest
/// active-player badge selection.
#[derive(Clone)]
pub struct AchievementService {
    store: Arc<dyn AchievementStore>,
    inactive_account_ttl_days: u32,
    progress: Arc<Mutex<HashMap<Uuid, PlayerProgressState>>>,
}

impl AchievementService {
    /// Creates an [`AchievementService`] backed by `store` using `inactive_account_ttl_days` as
    /// the active-player cohort window for unlock prevalence calculations.
    pub fn new(store: Arc<dyn AchievementStore>, inactive_account_ttl_days: u32) -> Self {
        Self {
            store,
            inactive_account_ttl_days: inactive_account_ttl_days.max(1),
            progress: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Creates a self-contained in-memory [`AchievementService`] for tests.
    pub fn in_memory(inactive_account_ttl_days: u32) -> Self {
        Self::new(
            Arc::new(InMemoryAchievementStore::new()),
            inactive_account_ttl_days,
        )
    }

    /// Returns a reference to the backing [`AchievementStore`].
    pub fn store(&self) -> &Arc<dyn AchievementStore> {
        &self.store
    }

    /// Returns the configured active-player cohort window in days.
    pub fn inactive_account_ttl_days(&self) -> u32 {
        self.inactive_account_ttl_days
    }

    /// Records account activity at `Utc::now()` for active-player prevalence cohorts.
    pub fn touch_active_account(&self, account_id: Uuid) {
        self.store.touch_active_account(account_id, Utc::now());
    }

    /// Loads all server-verified online achievements unlocked by `account_id`.
    pub async fn unlocked_achievements(
        &self,
        account_id: Uuid,
    ) -> Result<BTreeSet<AchievementId>, AchievementStoreError> {
        self.store.get_unlocked_achievements(account_id).await
    }

    /// Computes active-player achievement prevalence across accounts active within
    /// `inactive_account_ttl_days` of `Utc::now()`.
    pub async fn active_prevalence(
        &self,
    ) -> Result<ActiveAchievementPrevalence, AchievementStoreError> {
        self.active_prevalence_at(Utc::now()).await
    }

    /// Deterministic clock-injected variant of [`Self::active_prevalence`].
    pub async fn active_prevalence_at(
        &self,
        now: DateTime<Utc>,
    ) -> Result<ActiveAchievementPrevalence, AchievementStoreError> {
        let active_since = now - Duration::days(i64::from(self.inactive_account_ttl_days));
        self.store.get_active_prevalence(active_since).await
    }

    /// Computes `account_id`'s rarest server-verified online achievement badge at `Utc::now()`.
    pub async fn rarest_badge_for_account(
        &self,
        account_id: Uuid,
    ) -> Result<Option<RarestBadgeSelection>, AchievementStoreError> {
        self.rarest_badge_for_account_at(account_id, Utc::now())
            .await
    }

    /// Deterministic clock-injected variant of [`Self::rarest_badge_for_account`].
    pub async fn rarest_badge_for_account_at(
        &self,
        account_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<Option<RarestBadgeSelection>, AchievementStoreError> {
        let unlocked = self.store.get_unlocked_achievements(account_id).await?;
        if unlocked.is_empty() {
            return Ok(None);
        }
        let prevalence = self.active_prevalence_at(now).await?;
        let unlock_rates = prevalence.to_unlock_rates();
        Ok(select_rarest_online_badge(&unlocked, &unlock_rates))
    }

    /// Evaluates a completed online round for all eligible seated human `participants`, persists
    /// newly unlocked server-verified achievements, and recalculates each participant's rarest
    /// active-player online badge.
    pub async fn evaluate_online_round(
        &self,
        table_kind: TableKind,
        play_mode: PlayMode,
        round: &CompletedRoundSnapshot,
        participants: &[(Seat, AccountId)],
        match_id: Option<Uuid>,
    ) -> Result<Vec<RoundAchievementOutcome>, AchievementStoreError> {
        self.evaluate_online_round_at(
            table_kind,
            play_mode,
            round,
            participants,
            match_id,
            Utc::now(),
        )
        .await
    }

    /// Deterministic clock-injected variant of [`Self::evaluate_online_round`].
    pub async fn evaluate_online_round_at(
        &self,
        table_kind: TableKind,
        play_mode: PlayMode,
        round: &CompletedRoundSnapshot,
        participants: &[(Seat, AccountId)],
        match_id: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> Result<Vec<RoundAchievementOutcome>, AchievementStoreError> {
        let scope = table_kind_to_match_scope(table_kind);
        debug_assert!(
            scope.is_online(),
            "server match scope must always be online"
        );

        struct PendingParticipant {
            seat: Seat,
            account_id: AccountId,
            account_uuid: Uuid,
            unlocks: Vec<AchievementUnlock>,
        }

        let mut pending = Vec::with_capacity(participants.len());

        // Pass 1: evaluate every seated human player and persist all new unlocks before computing
        // updated active-player prevalence so all players see consistent post-round rarity rates.
        for (seat, account_id) in participants {
            let Ok(account_uuid) = Uuid::parse_str(account_id.as_str()) else {
                debug!(
                    account_id = %account_id,
                    "skipping achievement evaluation for non-UUID synthetic account"
                );
                continue;
            };

            self.store.touch_active_account(account_uuid, now);
            let persisted_unlocked = self.store.get_unlocked_achievements(account_uuid).await?;

            let evaluated_unlocks: Vec<AchievementUnlock> = {
                let mut progress_map = self
                    .progress
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let progress = progress_map.entry(account_uuid).or_default();
                for id in persisted_unlocked {
                    progress.unlocked.insert(id);
                }

                let context = MatchContext::new(scope.clone(), play_mode, *seat);
                let raw_unlocks = match round {
                    CompletedRoundSnapshot::Classic { events, summary } => {
                        evaluate_classic_round(&context, events, summary, progress)
                    }
                    CompletedRoundSnapshot::Okey101 { events, summary } => {
                        evaluate_okey101_round(&context, events, summary, progress)
                    }
                };

                // Defense-in-depth: never allow local-only single-player achievements on server.
                raw_unlocks
                    .into_iter()
                    .filter(|unlock| {
                        unlock.scope.is_online_eligible()
                            && unlock.id.definition().scope.is_online_eligible()
                    })
                    .collect()
            };

            let persisted_new_unlocks = if evaluated_unlocks.is_empty() {
                Vec::new()
            } else {
                let ids: Vec<AchievementId> = evaluated_unlocks.iter().map(|u| u.id).collect();
                let inserted: BTreeSet<AchievementId> = self
                    .store
                    .record_unlocks(account_uuid, &ids, match_id, now)
                    .await?
                    .into_iter()
                    .collect();
                evaluated_unlocks
                    .into_iter()
                    .filter(|u| inserted.contains(&u.id))
                    .collect()
            };

            pending.push(PendingParticipant {
                seat: *seat,
                account_id: account_id.clone(),
                account_uuid,
                unlocks: persisted_new_unlocks,
            });
        }

        // Pass 2: compute active-player prevalence once and select each participant's rarest badge.
        let prevalence = self.active_prevalence_at(now).await?;
        let unlock_rates = prevalence.to_unlock_rates();

        let mut outcomes = Vec::with_capacity(pending.len());
        for entry in pending {
            let unlocked = self
                .store
                .get_unlocked_achievements(entry.account_uuid)
                .await?;
            let updated_rarest_badge = select_rarest_online_badge(&unlocked, &unlock_rates);
            outcomes.push(RoundAchievementOutcome {
                seat: entry.seat,
                account_id: entry.account_id,
                unlocks: entry.unlocks,
                updated_rarest_badge,
            });
        }

        Ok(outcomes)
    }

    /// Returns a snapshot of the in-memory [`PlayerProgressState`] for `account_id`, if tracked.
    pub fn progress_snapshot(&self, account_id: Uuid) -> Option<PlayerProgressState> {
        let guard = self
            .progress
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(&account_id).cloned()
    }
}

#[cfg(test)]
mod tests {
    use libreokey_achievements::{AchievementScope, RarityTier, UnlockRate};
    use libreokey_classic::{
        ClassicRoundSummary, FinishKind as ClassicFinishKind, RoundOutcome as ClassicRoundOutcome,
        WinningHand, win_penalty,
    };
    use libreokey_core::{Team, Tile, TileColor, TileId, TileNumber};

    use super::*;

    fn dummy_tile(id: u8) -> Tile {
        Tile::numbered(TileId(id), TileColor::Red, TileNumber::new(1).unwrap())
    }

    fn classic_win_summary(
        play_mode: PlayMode,
        winner: Seat,
        finish_kind: ClassicFinishKind,
        discarded_okey: bool,
    ) -> ClassicRoundSummary {
        ClassicRoundSummary::new(
            play_mode,
            ClassicRoundOutcome::Won {
                winner,
                winning_team: winner.team(),
                finish_kind,
                discarded_okey,
                discarded_tile: dummy_tile(1),
                winning_hand: WinningHand::Standard(Vec::new()),
                win_penalty: win_penalty(finish_kind, discarded_okey),
            },
            None,
        )
    }

    #[tokio::test]
    async fn evaluates_online_round_unlocks_and_selects_rarest_active_player_badge() {
        let store = Arc::new(InMemoryAchievementStore::new());
        let service = AchievementService::new(Arc::clone(&store) as Arc<dyn AchievementStore>, 180);
        let now = Utc::now();

        // Populate 10 active accounts (9 others + our winner) and 5 dormant accounts (>180 days).
        let winner_uuid = Uuid::new_v4();
        let winner_id = AccountId::new(winner_uuid.to_string()).unwrap();
        store.set_account_last_active_at(winner_uuid, now);

        for _ in 0..9 {
            let other = Uuid::new_v4();
            store.set_account_last_active_at(other, now - Duration::days(10));
            // Everyone else already has FirstClassicWin & OnlineFirstVictory (common),
            // but nobody else has ClassicPairsFinish!
            store.seed_unlock(other, AchievementId::FirstClassicWin, now);
            store.seed_unlock(other, AchievementId::OnlineFirstVictory, now);
        }
        for _ in 0..5 {
            let dormant = Uuid::new_v4();
            store.set_account_last_active_at(dormant, now - Duration::days(200));
            // Dormant players having ClassicPairsFinish MUST NOT dilute active-player rarity!
            store.seed_unlock(
                dormant,
                AchievementId::ClassicPairsFinish,
                now - Duration::days(200),
            );
        }

        let round = CompletedRoundSnapshot::Classic {
            events: Vec::new(),
            summary: classic_win_summary(
                PlayMode::Solo,
                Seat::South,
                ClassicFinishKind::Pairs,
                false,
            ),
        };

        let outcomes = service
            .evaluate_online_round_at(
                TableKind::FriendTable,
                PlayMode::Solo,
                &round,
                &[(Seat::South, winner_id.clone())],
                None,
                now,
            )
            .await
            .unwrap();

        assert_eq!(outcomes.len(), 1);
        let outcome = &outcomes[0];
        let unlocked_ids: BTreeSet<AchievementId> = outcome.unlocks.iter().map(|u| u.id).collect();
        assert!(unlocked_ids.contains(&AchievementId::FirstClassicWin));
        assert!(unlocked_ids.contains(&AchievementId::ClassicPairsFinish));
        assert!(unlocked_ids.contains(&AchievementId::OnlineFirstVictory));
        assert!(unlocked_ids.contains(&AchievementId::OnlineSocialHost));
        assert!(
            outcome
                .unlocks
                .iter()
                .all(|u| u.scope != AchievementScope::LocalSinglePlayer),
            "server must never unlock local-only singleplayer achievements"
        );

        // Among active players (10 total):
        // - FirstClassicWin: 10/10 (100%)
        // - OnlineFirstVictory: 10/10 (100%)
        // - ClassicPairsFinish: 1/10 (10%, Silver)
        // - OnlineSocialHost: 1/10 (10%, Bronze)
        // Tie on 1/10 unlock rate is broken by highest tier -> ClassicPairsFinish (Silver > Bronze)!
        let badge = outcome
            .updated_rarest_badge
            .as_ref()
            .expect("winner must receive rarest badge");
        assert_eq!(badge.achievement_id, AchievementId::ClassicPairsFinish);
        assert_eq!(badge.unlock_rate, UnlockRate::from_counts(1, 10));
        assert_eq!(badge.rarity, RarityTier::Rare);

        // Re-evaluating the same round is idempotent: no duplicate unlocks returned.
        let second = service
            .evaluate_online_round_at(
                TableKind::FriendTable,
                PlayMode::Solo,
                &round,
                &[(Seat::South, winner_id)],
                None,
                now,
            )
            .await
            .unwrap();
        assert!(second[0].unlocks.is_empty());
        assert_eq!(
            second[0]
                .updated_rarest_badge
                .as_ref()
                .map(|b| b.achievement_id),
            Some(AchievementId::ClassicPairsFinish)
        );
    }

    #[tokio::test]
    async fn partnership_win_credits_both_human_partners_and_tracks_win_streaks() {
        let store = Arc::new(InMemoryAchievementStore::new());
        let service = AchievementService::new(Arc::clone(&store) as Arc<dyn AchievementStore>, 180);
        let now = Utc::now();

        let south_uuid = Uuid::new_v4();
        let north_uuid = Uuid::new_v4();
        let south_id = AccountId::new(south_uuid.to_string()).unwrap();
        let north_id = AccountId::new(north_uuid.to_string()).unwrap();

        let summary = classic_win_summary(
            PlayMode::Partnership,
            Seat::South,
            ClassicFinishKind::Standard,
            false,
        );
        assert_eq!(
            match &summary.outcome {
                ClassicRoundOutcome::Won { winning_team, .. } => *winning_team,
                _ => unreachable!(),
            },
            Team::TeamA
        );
        let round = CompletedRoundSnapshot::Classic {
            events: Vec::new(),
            summary,
        };

        for _ in 0..3 {
            let _ = service
                .evaluate_online_round_at(
                    TableKind::PublicCasual,
                    PlayMode::Partnership,
                    &round,
                    &[
                        (Seat::South, south_id.clone()),
                        (Seat::North, north_id.clone()),
                    ],
                    None,
                    now,
                )
                .await
                .unwrap();
        }

        let north_unlocked = service.unlocked_achievements(north_uuid).await.unwrap();
        assert!(north_unlocked.contains(&AchievementId::PartnershipSynergy));
        assert!(north_unlocked.contains(&AchievementId::OnlineFirstVictory));
        assert!(north_unlocked.contains(&AchievementId::OnlineWinStreak3));
        assert!(!north_unlocked.contains(&AchievementId::SingleplayerHardAiWin));
        assert!(!north_unlocked.contains(&AchievementId::TutorialGraduate));
    }
}
