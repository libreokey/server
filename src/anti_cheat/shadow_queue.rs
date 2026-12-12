//! Self-healing silent Shadow Queue coordinator combining bot/anomaly detectors,
//! persistent anti-cheat audit logs, `accounts.trust_score` / `accounts.is_shadow_queued`,
//! and automatic clean-play trust recovery.
//!
//! Design principles:
//! - **Zero bans:** Suspected bots or colluders are never banned; instead, when their trust score
//!   falls at or below `shadow_queue_enter_trust`, `accounts.is_shadow_queued` flips to `true`.
//! - **Strict isolation:** `ShadowQueuePoolGuard` matches shadow-queued accounts exclusively with
//!   other shadow-queued accounts, and `RankedStore` silently excludes them from 7/30/365 public
//!   leaderboards.
//! - **Self-healing recovery:** Completing `trust_recovery_clean_matches` consecutive clean online
//!   matches (with zero anomaly detections and sufficient recovered trust) automatically resets
//!   `is_shadow_queued = false`, silently returning the account to the normal pool and leaderboards.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use libreokey_core::{Indicator, PlayMode};
use libreokey_protocol::TableKind;
use libreokey_telemetry::{
    AntiCheatEvent, AntiCheatSeverity, AntiCheatSignalKind, MAX_TRUST_SCORE, MIN_TRUST_SCORE,
    OnlineMatchTelemetryBatch, QueuePool, TelemetryError, TrustStateSnapshot,
};
use thiserror::Error;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::achievements::CompletedRoundSnapshot;
use crate::anti_cheat::detectors::{
    RngHealthMonitor, RngHealthReport, WinAndFinishTracker, datetime_to_unix_ms,
    evaluate_continuous_play, evaluate_telemetry_batch, extract_round_indicator_and_turns,
    uuid_to_account_id,
};
use crate::anti_cheat::store::{
    AntiCheatStore, AntiCheatStoreError, InMemoryAntiCheatStore, TrustRecoveryRecord,
};
use crate::auth::{AuthStore, AuthStoreError};
use crate::config::AntiCheatSection;
use crate::match_engine::CompletedRoundData;
use crate::ranked::{RankedLadder, RankedStore, RankedStoreError, evaluate_ranked_round};

/// Floating-point tolerance when comparing accumulated trust recovery against `shadow_queue_exit_trust`.
const TRUST_EPSILON: f64 = 1e-9;

/// Errors returned by [`ShadowQueueService`].
#[derive(Debug, Error)]
pub enum ShadowQueueError {
    /// Telemetry payload failed `libreokey-telemetry` schema or range validation.
    #[error("invalid telemetry payload: {0}")]
    InvalidTelemetry(#[from] TelemetryError),
    /// Authentication store lookup or trust-state update failed.
    #[error("account trust store error: {0}")]
    AuthStore(#[from] AuthStoreError),
    /// Anti-cheat audit/recovery persistence failed.
    #[error("anti-cheat store error: {0}")]
    AntiCheatStore(#[from] AntiCheatStoreError),
    /// Ranked store shadow-queue cache sync failed.
    #[error("ranked store sync error: {0}")]
    RankedStore(#[from] RankedStoreError),
}

/// Converts a normalized DB trust score (`[0.0, 1.0]`) to `libreokey-telemetry`'s `[0.0, 100.0]` scale.
pub fn db_trust_to_telemetry(db_trust: f64) -> f64 {
    (db_trust * 100.0).clamp(MIN_TRUST_SCORE, MAX_TRUST_SCORE)
}

/// Converts a `libreokey-telemetry` trust delta (`[-100.0, 100.0]`) to the DB `[0.0, 1.0]` scale.
pub fn telemetry_delta_to_db(delta: f64) -> f64 {
    delta / 100.0
}

/// Authoritative coordinator evaluating online telemetry batches, completed rounds, RNG health,
/// silent Shadow Queue placement, and automatic clean-play trust recovery.
pub struct ShadowQueueService {
    auth_store: Arc<dyn AuthStore>,
    ranked_store: Option<Arc<dyn RankedStore>>,
    anti_cheat_store: Arc<dyn AntiCheatStore>,
    config: AntiCheatSection,
    win_tracker: Mutex<WinAndFinishTracker>,
    rng_monitor: Mutex<RngHealthMonitor>,
    /// Tracks `(account_id, table_id)` pairs that received at least one telemetry anomaly during an
    /// active match so completing that match cannot increment `consecutive_clean_matches`.
    tainted_matches: Mutex<HashSet<(Uuid, String)>>,
}

impl ShadowQueueService {
    /// Creates a new [`ShadowQueueService`] wired to persistence seams and [`AntiCheatSection`].
    pub fn new(
        auth_store: Arc<dyn AuthStore>,
        ranked_store: Option<Arc<dyn RankedStore>>,
        anti_cheat_store: Arc<dyn AntiCheatStore>,
        config: AntiCheatSection,
    ) -> Self {
        let rng_monitor = RngHealthMonitor::from_config(&config.anomaly);
        Self {
            auth_store,
            ranked_store,
            anti_cheat_store,
            config,
            win_tracker: Mutex::new(WinAndFinishTracker::new()),
            rng_monitor: Mutex::new(rng_monitor),
            tainted_matches: Mutex::new(HashSet::new()),
        }
    }

    /// Creates an in-memory [`ShadowQueueService`] backed by [`InMemoryAntiCheatStore`].
    pub fn in_memory(
        auth_store: Arc<dyn AuthStore>,
        ranked_store: Option<Arc<dyn RankedStore>>,
        config: AntiCheatSection,
    ) -> Self {
        Self::new(
            auth_store,
            ranked_store,
            Arc::new(InMemoryAntiCheatStore::new()),
            config,
        )
    }

    /// Returns a reference to the backing [`AntiCheatStore`].
    pub fn store(&self) -> &Arc<dyn AntiCheatStore> {
        &self.anti_cheat_store
    }

    /// Returns the active [`AntiCheatSection`] configuration.
    pub fn config(&self) -> &AntiCheatSection {
        &self.config
    }

    /// Returns the latest server CSPRNG uniformity [`RngHealthReport`].
    pub fn rng_health_report(&self) -> RngHealthReport {
        self.rng_monitor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .report()
    }

    /// Records a single dealt [`Indicator`] directly into the server CSPRNG health monitor.
    pub fn record_rng_deal(&self, indicator: Indicator) -> RngHealthReport {
        self.rng_monitor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record_indicator(indicator)
    }

    /// Evaluates a validated client-submitted [`OnlineMatchTelemetryBatch`] for `account_id` at
    /// `now`, applying any trust penalties and silent Shadow Queue transitions.
    pub async fn ingest_telemetry_batch(
        &self,
        account_id: Uuid,
        batch: &OnlineMatchTelemetryBatch,
        now: DateTime<Utc>,
    ) -> Result<TrustStateSnapshot, ShadowQueueError> {
        batch.validate()?;

        let Some(account) = self.auth_store.find_account_by_id(account_id).await? else {
            return Err(ShadowQueueError::AuthStore(AuthStoreError::AccountNotFound));
        };

        let mut recovery = self
            .anti_cheat_store
            .get_recovery_state(account_id)
            .await?
            .unwrap_or(TrustRecoveryRecord {
                account_id,
                consecutive_clean_matches: 0,
                session_window_started_at: None,
                last_activity_at: None,
                updated_at: now,
            });

        let now_ms = datetime_to_unix_ms(now);
        let mut events = evaluate_telemetry_batch(account_id, batch, &self.config.anomaly, now_ms);

        let (window_start, continuous_event) = evaluate_continuous_play(
            account_id,
            Some(batch.table_id.clone()),
            Some(batch.match_id.clone()),
            recovery.session_window_started_at,
            recovery.last_activity_at,
            now,
            &self.config.anomaly,
        );
        recovery.session_window_started_at = Some(window_start);
        recovery.last_activity_at = Some(now);
        recovery.updated_at = now;
        if let Some(ev) = continuous_event {
            events.push(ev);
        }

        let mut trust_score = account.trust_score;
        let mut is_shadow_queued = account.is_shadow_queued;

        if !events.is_empty() {
            self.tainted_matches
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert((account_id, batch.table_id.as_str().to_owned()));

            let total_delta_db: f64 = events
                .iter()
                .map(|ev| telemetry_delta_to_db(ev.trust_delta))
                .sum();
            trust_score = (trust_score + total_delta_db).clamp(0.0, 1.0);
            recovery.consecutive_clean_matches = 0;

            if self.config.shadow_queue_enabled
                && trust_score <= self.config.anomaly.shadow_queue_enter_trust + TRUST_EPSILON
            {
                if !is_shadow_queued {
                    info!(
                        account_id = %account_id,
                        trust_score,
                        signals = events.len(),
                        "silently routing account to Shadow Queue after bot/anomaly detection"
                    );
                }
                is_shadow_queued = true;
            }

            self.anti_cheat_store.record_events(&events).await?;
            self.persist_trust_state(account_id, trust_score, is_shadow_queued)
                .await?;
        }

        self.anti_cheat_store
            .upsert_recovery_state(recovery.clone())
            .await?;

        build_trust_snapshot(
            account_id,
            trust_score,
            is_shadow_queued,
            recovery.consecutive_clean_matches,
            now,
        )
    }

    /// Processes a completed authoritative online round from [`crate::match_engine::MatchManager`]:
    /// 1. Audits the round's dealt [`Indicator`] against the server CSPRNG uniformity monitor.
    /// 2. Skips per-player anomaly and trust recovery updates for [`TableKind::FriendTable`].
    /// 3. Evaluates win-rate / fast-finish and continuous-play detectors for every eligible human
    ///    seat (excluding permanent AI and temporary `AiTakeover` seats).
    /// 4. Advances clean-play trust recovery for clean matches and automatically exits Shadow Queue
    ///    once `trust_recovery_clean_matches` and `shadow_queue_exit_trust` are both satisfied.
    pub async fn record_completed_round(
        &self,
        completed: &CompletedRoundData,
        finished_at: DateTime<Utc>,
    ) -> Result<(), ShadowQueueError> {
        let now_ms = datetime_to_unix_ms(finished_at);
        let (indicator, round_turns) = extract_round_indicator_and_turns(&completed.round);

        if let Some(ind) = indicator {
            let report = self.record_rng_deal(ind);
            if !report.healthy {
                warn!(
                    table_id = %completed.table_id,
                    sample_deals = report.sample_deals,
                    color_chi_square = report.color_chi_square,
                    number_chi_square = report.number_chi_square,
                    "server CSPRNG uniformity health check detected statistical drift"
                );
                if let Some(first_human) = completed.human_seats.first()
                    && let Ok(account_uuid) = Uuid::parse_str(first_human.account_id.as_str())
                    && let Some(ev) = RngHealthMonitor::build_anomaly_event(
                        &report,
                        account_uuid,
                        Some(completed.table_id.clone()),
                        None,
                        now_ms,
                    )
                {
                    let _ = self.anti_cheat_store.record_events(&[ev]).await;
                }
            }
        }

        if completed.table_kind == TableKind::FriendTable || completed.human_seats.is_empty() {
            return Ok(());
        }

        let ladder = snapshot_ladder(completed.play_mode, &completed.round);
        let seat_evals = evaluate_ranked_round(ladder, &completed.round).seats;
        let table_key = completed.table_id.as_str().to_owned();

        for participant in &completed.human_seats {
            let Ok(account_id) = Uuid::parse_str(participant.account_id.as_str()) else {
                continue;
            };
            let Some(account) = self.auth_store.find_account_by_id(account_id).await? else {
                continue;
            };

            let had_telemetry_anomaly = self
                .tainted_matches
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&(account_id, table_key.clone()));

            let mut recovery = self
                .anti_cheat_store
                .get_recovery_state(account_id)
                .await?
                .unwrap_or(TrustRecoveryRecord {
                    account_id,
                    consecutive_clean_matches: 0,
                    session_window_started_at: None,
                    last_activity_at: None,
                    updated_at: finished_at,
                });

            let mut new_events = Vec::new();
            let (window_start, continuous_ev) = evaluate_continuous_play(
                account_id,
                Some(completed.table_id.clone()),
                None,
                recovery.session_window_started_at,
                recovery.last_activity_at,
                finished_at,
                &self.config.anomaly,
            );
            recovery.session_window_started_at = Some(window_start);
            recovery.last_activity_at = Some(finished_at);
            recovery.updated_at = finished_at;
            if let Some(ev) = continuous_ev {
                new_events.push(ev);
            }

            let won = seat_evals[participant.seat.index()].won;
            let win_ev = self
                .win_tracker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .record_outcome(
                    account_id,
                    Some(completed.table_id.clone()),
                    None,
                    won,
                    round_turns,
                    &self.config.anomaly,
                    now_ms,
                );
            if let Some(ev) = win_ev {
                new_events.push(ev);
            }

            let mut trust_score = account.trust_score;
            let mut is_shadow_queued = account.is_shadow_queued;

            if had_telemetry_anomaly || !new_events.is_empty() {
                if !new_events.is_empty() {
                    let delta_db: f64 = new_events
                        .iter()
                        .map(|ev| telemetry_delta_to_db(ev.trust_delta))
                        .sum();
                    trust_score = (trust_score + delta_db).clamp(0.0, 1.0);
                    self.anti_cheat_store.record_events(&new_events).await?;
                }
                recovery.consecutive_clean_matches = 0;
                if self.config.shadow_queue_enabled
                    && trust_score <= self.config.anomaly.shadow_queue_enter_trust + TRUST_EPSILON
                {
                    is_shadow_queued = true;
                }
                self.persist_trust_state(account_id, trust_score, is_shadow_queued)
                    .await?;
            } else if self.config.anomaly.enabled {
                recovery.consecutive_clean_matches =
                    recovery.consecutive_clean_matches.saturating_add(1);
                let prev_trust = trust_score;
                let prev_shadow = is_shadow_queued;

                if trust_score < 1.0 {
                    trust_score =
                        (trust_score + self.config.anomaly.clean_match_trust_gain).min(1.0);
                }

                if is_shadow_queued
                    && recovery.consecutive_clean_matches
                        >= self.config.trust_recovery_clean_matches
                    && trust_score + TRUST_EPSILON >= self.config.anomaly.shadow_queue_exit_trust
                {
                    is_shadow_queued = false;
                    info!(
                        account_id = %account_id,
                        consecutive_clean_matches = recovery.consecutive_clean_matches,
                        trust_score,
                        "account self-healed out of Shadow Queue after sustained clean play"
                    );
                } else {
                    debug!(
                        account_id = %account_id,
                        consecutive_clean_matches = recovery.consecutive_clean_matches,
                        trust_score,
                        is_shadow_queued,
                        "recorded clean online match toward automatic trust recovery"
                    );
                }

                if (trust_score - prev_trust).abs() > f64::EPSILON
                    || is_shadow_queued != prev_shadow
                {
                    self.persist_trust_state(account_id, trust_score, is_shadow_queued)
                        .await?;
                }
            }

            self.anti_cheat_store
                .upsert_recovery_state(recovery)
                .await?;
        }

        Ok(())
    }

    /// Applies a server-side collusion graph flag (`AntiCheatSignalKind::CollusionGraphEdge`) to
    /// `account_id`, depressing trust score, resetting clean recovery progress, and silently
    /// placing the account into Shadow Queue when `trust_score <= shadow_queue_enter_trust`.
    pub async fn apply_collusion_flag(
        &self,
        account_id: Uuid,
        risk_score: f64,
        shared_matches: u32,
        now: DateTime<Utc>,
    ) -> Result<TrustStateSnapshot, ShadowQueueError> {
        let Some(account) = self.auth_store.find_account_by_id(account_id).await? else {
            return Err(ShadowQueueError::AuthStore(AuthStoreError::AccountNotFound));
        };

        let clamped_risk = risk_score.clamp(0.0, 1.0);
        let trust_delta = -(25.0 + 40.0 * clamped_risk);
        let severity = if clamped_risk >= 0.90 {
            AntiCheatSeverity::Critical
        } else {
            AntiCheatSeverity::High
        };

        let mut metrics = BTreeMap::new();
        metrics.insert("risk_score".to_owned(), clamped_risk);
        metrics.insert("shared_matches".to_owned(), f64::from(shared_matches));

        let event = AntiCheatEvent {
            event_id: format!("evt-{}", Uuid::new_v4()),
            account_id: uuid_to_account_id(account_id),
            match_id: None,
            table_id: None,
            kind: AntiCheatSignalKind::CollusionGraphEdge,
            severity,
            confidence: clamped_risk,
            trust_delta,
            occurred_at_ms: datetime_to_unix_ms(now),
            metrics,
        };
        self.anti_cheat_store.record_events(&[event]).await?;

        let new_trust = (account.trust_score + telemetry_delta_to_db(trust_delta)).clamp(0.0, 1.0);
        let new_shadow = account.is_shadow_queued
            || (self.config.shadow_queue_enabled
                && new_trust <= self.config.anomaly.shadow_queue_enter_trust + TRUST_EPSILON);

        self.persist_trust_state(account_id, new_trust, new_shadow)
            .await?;

        let mut recovery = self
            .anti_cheat_store
            .get_recovery_state(account_id)
            .await?
            .unwrap_or(TrustRecoveryRecord {
                account_id,
                consecutive_clean_matches: 0,
                session_window_started_at: Some(now),
                last_activity_at: Some(now),
                updated_at: now,
            });
        recovery.consecutive_clean_matches = 0;
        recovery.updated_at = now;
        self.anti_cheat_store
            .upsert_recovery_state(recovery)
            .await?;

        build_trust_snapshot(account_id, new_trust, new_shadow, 0, now)
    }

    /// Loads the server-internal validated [`TrustStateSnapshot`] for `account_id`.
    ///
    /// This snapshot is strictly for internal server diagnostics, operators, and tests — it must
    /// never be exposed to players so Shadow Queue isolation remains silent.
    pub async fn trust_state_snapshot(
        &self,
        account_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<TrustStateSnapshot, ShadowQueueError> {
        let Some(account) = self.auth_store.find_account_by_id(account_id).await? else {
            return Err(ShadowQueueError::AuthStore(AuthStoreError::AccountNotFound));
        };
        let clean = self
            .anti_cheat_store
            .get_recovery_state(account_id)
            .await?
            .map(|r| r.consecutive_clean_matches)
            .unwrap_or(0);

        build_trust_snapshot(
            account_id,
            account.trust_score,
            account.is_shadow_queued,
            clean,
            now,
        )
    }

    /// Lists up to `limit` most recent [`AntiCheatEvent`] records persisted for `account_id`.
    pub async fn recent_events(
        &self,
        account_id: Uuid,
        limit: usize,
    ) -> Result<Vec<AntiCheatEvent>, ShadowQueueError> {
        Ok(self
            .anti_cheat_store
            .list_events_for_account(account_id, limit)
            .await?)
    }

    async fn persist_trust_state(
        &self,
        account_id: Uuid,
        trust_score: f64,
        is_shadow_queued: bool,
    ) -> Result<(), ShadowQueueError> {
        self.auth_store
            .update_account_trust_state(account_id, trust_score, is_shadow_queued)
            .await?;
        if let Some(ranked_store) = self.ranked_store.as_ref() {
            ranked_store
                .sync_account_shadow_queued(account_id, is_shadow_queued)
                .await?;
        }
        Ok(())
    }
}

fn build_trust_snapshot(
    account_id: Uuid,
    db_trust: f64,
    is_shadow_queued: bool,
    consecutive_clean_matches: u32,
    now: DateTime<Utc>,
) -> Result<TrustStateSnapshot, ShadowQueueError> {
    let pool = if is_shadow_queued {
        QueuePool::ShadowQueue
    } else {
        QueuePool::Normal
    };
    let snapshot = TrustStateSnapshot {
        account_id: uuid_to_account_id(account_id),
        trust_score: db_trust_to_telemetry(db_trust),
        pool,
        consecutive_clean_matches,
        leaderboard_visible: pool.leaderboard_eligible(),
        updated_at_ms: datetime_to_unix_ms(now),
    };
    snapshot.validate()?;
    Ok(snapshot)
}

fn snapshot_ladder(play_mode: PlayMode, round: &CompletedRoundSnapshot) -> RankedLadder {
    match (round, play_mode) {
        (CompletedRoundSnapshot::Classic { .. }, PlayMode::Solo) => RankedLadder::ClassicSolo,
        (CompletedRoundSnapshot::Classic { .. }, PlayMode::Partnership) => {
            RankedLadder::ClassicPartnership
        }
        (CompletedRoundSnapshot::Okey101 { .. }, PlayMode::Solo) => RankedLadder::Okey101Solo,
        (CompletedRoundSnapshot::Okey101 { .. }, PlayMode::Partnership) => {
            RankedLadder::Okey101Partnership
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;
    use libreokey_classic::{
        ClassicEvent, ClassicRoundSummary, FinishKind, RoundOutcome, WinningHand,
    };
    use libreokey_core::{Indicator, Seat, Tile, TileColor, TileId, TileNumber};
    use libreokey_protocol::TableId;
    use libreokey_telemetry::{
        ClientInputSummary, DesktopPointerSummary, MoveTimingSummary, TELEMETRY_SCHEMA_VERSION,
    };

    use super::*;
    use crate::auth::{InMemoryAuthStore, NewAccount};
    use crate::match_engine::CompletedRoundParticipant;
    use crate::ranked::{CompletedRankedSeat, InMemoryRankedStore};

    async fn create_test_account(store: &InMemoryAuthStore, name: &str) -> Uuid {
        let id = Uuid::new_v4();
        store
            .create_account(NewAccount {
                id,
                username: name.to_owned(),
                username_normalized: name.to_ascii_lowercase(),
                password_hash: "$argon2id$test".to_owned(),
                recovery_code_hash: "$argon2id$rec".to_owned(),
                device_fingerprint_hash: Some(format!("fp-{name}")),
                now: Utc::now(),
            })
            .await
            .unwrap();
        id
    }

    fn robotic_desktop_batch(table_id: &str) -> OnlineMatchTelemetryBatch {
        OnlineMatchTelemetryBatch {
            schema_version: TELEMETRY_SCHEMA_VERSION,
            table_id: TableId::new(table_id).unwrap(),
            match_id: format!("match-{table_id}"),
            seat: Seat::South,
            window_start_turn: 1,
            window_end_turn: 16,
            timing: MoveTimingSummary {
                sample_count: 16,
                min_ms: 140,
                max_ms: 150,
                mean_ms: 145.0,
                stddev_ms: 2.0,
                p50_ms: 145,
                p95_ms: 149,
                sub_threshold_fast_moves: 16,
            },
            input: ClientInputSummary::Desktop(DesktopPointerSummary {
                stroke_count: 12,
                mean_straightness_ratio: 0.999,
                mean_curvature_entropy: 0.0,
                mean_velocity_cv: 0.01,
                zero_jitter_stroke_ratio: 1.0,
            }),
        }
    }

    fn clean_round_for(
        account_id: Uuid,
        table_kind: TableKind,
        winner: Seat,
        now: DateTime<Utc>,
    ) -> CompletedRoundData {
        let ind = Indicator::new(Tile::numbered(
            TileId(1),
            TileColor::Blue,
            TileNumber::new(5).unwrap(),
        ))
        .unwrap();
        let discard = Tile::numbered(TileId(2), TileColor::Red, TileNumber::new(9).unwrap());
        let mut events = vec![ClassicEvent::RoundStarted {
            play_mode: PlayMode::Solo,
            starting_seat: Seat::South,
            indicator: ind,
            stock_remaining: 48,
        }];
        for i in 0..16 {
            events.push(ClassicEvent::TileDiscarded {
                seat: Seat::ALL[i % 4],
                tile: discard,
            });
        }
        let summary = ClassicRoundSummary::new(
            PlayMode::Solo,
            RoundOutcome::Won {
                winner,
                winning_team: winner.team(),
                finish_kind: FinishKind::Standard,
                discarded_okey: false,
                discarded_tile: discard,
                winning_hand: WinningHand::Standard(Vec::new()),
                win_penalty: 2,
            },
            None,
        );

        CompletedRoundData {
            table_id: TableId::new(Uuid::new_v4().to_string()).unwrap(),
            table_kind,
            play_mode: PlayMode::Solo,
            ranked_ladder: if table_kind == TableKind::Ranked {
                Some(RankedLadder::ClassicSolo)
            } else {
                None
            },
            started_at: now - Duration::minutes(5),
            round: CompletedRoundSnapshot::Classic { events, summary },
            human_seats: vec![CompletedRoundParticipant {
                seat: Seat::South,
                account_id: uuid_to_account_id(account_id),
                sender: None,
            }],
            ranked_seats: vec![CompletedRankedSeat {
                seat: Seat::South,
                account_id: Some(uuid_to_account_id(account_id)),
                username: Some("Tester".to_owned()),
                is_permanent_ai: false,
                ip_prefix: None,
                device_fingerprint_hash: None,
            }],
        }
    }

    #[tokio::test]
    async fn bot_telemetry_silently_enters_shadow_queue_and_clean_matches_self_heal() {
        let auth_store = Arc::new(InMemoryAuthStore::new());
        let ranked_store = Arc::new(InMemoryRankedStore::new());
        let account_id = create_test_account(&auth_store, "AutoBot").await;

        let mut anti_cheat = AntiCheatSection {
            trust_recovery_clean_matches: 5,
            ..AntiCheatSection::default()
        };
        anti_cheat.anomaly.clean_match_trust_gain = 0.12;

        let service = ShadowQueueService::in_memory(
            Arc::clone(&auth_store) as Arc<dyn AuthStore>,
            Some(Arc::clone(&ranked_store) as Arc<dyn RankedStore>),
            anti_cheat,
        );

        let t0 = Utc::now();
        // Single robotic desktop batch deducts -30 (timing) + -35 (desktop) = -65 -> trust 0.35 <= 0.40!
        let snap = service
            .ingest_telemetry_batch(account_id, &robotic_desktop_batch("tbl-bot-1"), t0)
            .await
            .expect("telemetry batch should process cleanly");
        assert_eq!(snap.pool, QueuePool::ShadowQueue);
        assert!(!snap.leaderboard_visible);
        assert!(snap.trust_score <= 40.0);
        assert_eq!(snap.consecutive_clean_matches, 0);

        let events = service.recent_events(account_id, 10).await.unwrap();
        assert_eq!(events.len(), 2);

        // FriendTable matches MUST NOT contribute to recovery.
        let friend_round = clean_round_for(account_id, TableKind::FriendTable, Seat::East, t0);
        service
            .record_completed_round(&friend_round, t0 + Duration::minutes(10))
            .await
            .unwrap();
        let after_friend = service.trust_state_snapshot(account_id, t0).await.unwrap();
        assert_eq!(after_friend.pool, QueuePool::ShadowQueue);
        assert_eq!(after_friend.consecutive_clean_matches, 0);

        // 4 clean matches are not enough yet (requires 5).
        for step in 1..=4 {
            let ts = t0 + Duration::hours(step);
            let round = clean_round_for(account_id, TableKind::PublicCasual, Seat::East, ts);
            service.record_completed_round(&round, ts).await.unwrap();
        }
        let after_4 = service.trust_state_snapshot(account_id, t0).await.unwrap();
        assert_eq!(after_4.pool, QueuePool::ShadowQueue);
        assert_eq!(after_4.consecutive_clean_matches, 4);

        // 5th clean match restores trust above 0.75 and automatically heals out of Shadow Queue.
        let t5 = t0 + Duration::hours(5);
        let round5 = clean_round_for(account_id, TableKind::PublicCasual, Seat::East, t5);
        service.record_completed_round(&round5, t5).await.unwrap();

        let healed = service.trust_state_snapshot(account_id, t5).await.unwrap();
        assert_eq!(healed.pool, QueuePool::Normal);
        assert!(healed.leaderboard_visible);
        assert_eq!(healed.consecutive_clean_matches, 5);
        assert!(healed.trust_score >= 75.0);
    }
}
