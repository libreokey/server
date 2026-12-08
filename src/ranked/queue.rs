//! Skill-proximity ranked matchmaking queue for all 4 ladders with widening rating windows,
//! Solo & Duo partnership pairing, balanced 4-solo team splits, and a pluggable
//! [`MatchmakingGuard`] seam for anti-cheat, training-tier, same-network, and shadow-queue rules.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use libreokey_achievements::RarestBadgeSelection;
use libreokey_protocol::{AccountId, ProtocolErrorPayload};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::match_engine::PlayerIdentity;
use crate::ranked::ladder::RankedLadder;
use crate::ranked::openskill::SkillRating;

/// Maximum nearest-skill neighbors examined per anchor entry when searching for a match
/// so matchmaking remains fast even with large queues.
const MAX_NEIGHBOR_CANDIDATES: usize = 20;

/// Rating-proximity widening schedule for [`RankedQueue`].
///
/// Newly queued entries match tightly against nearby skill ratings (`initial_mu_window`);
/// as queue wait time increases, the acceptable rating gap widens linearly at `expansion_per_sec`
/// up to `max_mu_window` so queues never stall.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MatchmakingWindowConfig {
    /// Initial maximum OpenSkill `mu` spread allowed at `0s` queue wait (default `4.0`).
    pub initial_mu_window: f64,
    /// Additional OpenSkill `mu` spread permitted per second waited (default `0.25`).
    pub expansion_per_sec: f64,
    /// Upper bound on permitted OpenSkill `mu` spread (default `60.0`).
    pub max_mu_window: f64,
}

impl Default for MatchmakingWindowConfig {
    fn default() -> Self {
        Self {
            initial_mu_window: 4.0,
            expansion_per_sec: 0.25,
            max_mu_window: 60.0,
        }
    }
}

impl MatchmakingWindowConfig {
    /// Computes the permitted OpenSkill `mu` spread for an entry that has waited `wait_secs`.
    pub fn window_for_wait_secs(&self, wait_secs: f64) -> f64 {
        let elapsed = wait_secs.max(0.0);
        (self.initial_mu_window + self.expansion_per_sec * elapsed).min(self.max_mu_window)
    }
}

/// Errors returned when enqueuing into or validating [`RankedQueue`] operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RankedQueueError {
    /// A Duo partner queue request targeted a 4-player Solo ladder.
    #[error("duo queue entries are only allowed on partnership ladders, not '{0}'")]
    DuoNotAllowedOnSoloLadder(RankedLadder),
    /// A Duo request attempted to pair an account with itself.
    #[error("duo partner must be a different account than the requester")]
    InvalidDuoPartner,
    /// The requesting player is already queued on a ranked ladder.
    #[error("account '{0}' is already in a ranked queue")]
    AlreadyInQueue(Uuid),
    /// The requested duo partner is already queued on a ranked ladder.
    #[error("partner account '{0}' is already in a ranked queue")]
    PartnerAlreadyInQueue(Uuid),
    /// A configured [`MatchmakingGuard`] rejected the queue entry (e.g. insufficient training matches).
    #[error("matchmaking entry rejected by policy guard: {reason}")]
    GuardRejected {
        /// Stable machine-readable rejection code (e.g. `"training_matches_required"`).
        code: String,
        /// Human-readable reason explaining why entry was denied.
        reason: String,
    },
    /// A configured [`MatchmakingGuard`] rejected the queue entry with a localized
    /// [`ProtocolErrorPayload`] (e.g. `TrainingMatchesRequired`, `SameNetworkRankedRestricted`,
    /// `SameDeviceRankedRestricted`).
    #[error("matchmaking entry rejected with protocol error: {}", .0.code)]
    ProtocolRejected(Box<ProtocolErrorPayload>),
}

impl RankedQueueError {
    /// Wraps a localized [`ProtocolErrorPayload`] into [`RankedQueueError::ProtocolRejected`].
    pub fn protocol_rejected(payload: ProtocolErrorPayload) -> Self {
        Self::ProtocolRejected(Box::new(payload))
    }
}

/// Player identity, skill estimate, and policy-guard metadata carried inside [`QueueEntry`].
///
/// The optional network/device/trust metadata fields are intentionally present so `server#6`
/// (10-match training gate + same `/24`/`/64`/device block), `server#7` (collusion pair
/// separation), and `server#8` (Shadow Queue pool isolation) can enforce policies directly
/// via [`MatchmakingGuard`] with zero queue refactoring.
#[derive(Debug, Clone, PartialEq)]
pub struct QueuedPlayer {
    /// Stable account UUID.
    pub account_id: Uuid,
    /// Canonical display username.
    pub username: String,
    /// Current OpenSkill rating on the target ladder.
    pub rating: SkillRating,
    /// Player's rarest server-verified online achievement badge, if any.
    pub rarest_badge: Option<RarestBadgeSelection>,
    /// Observed client IP address (for `server#6` same `/24` / `/64` ranked check).
    pub client_ip: Option<IpAddr>,
    /// Hashed client device fingerprint (for `server#6` same-device ranked check).
    pub device_fingerprint_hash: Option<String>,
    /// Whether the account is routed to the isolated Shadow Queue pool (`server#8`).
    pub is_shadow_queued: bool,
    /// Count of completed clean unranked/training matches (`server#6` training-tier gate).
    pub clean_training_matches: u32,
}

impl QueuedPlayer {
    /// Constructs a [`QueuedPlayer`] with minimal identity and rating (optional metadata empty).
    pub fn new(account_id: Uuid, username: impl Into<String>, rating: SkillRating) -> Self {
        Self {
            account_id,
            username: username.into(),
            rating,
            rarest_badge: None,
            client_ip: None,
            device_fingerprint_hash: None,
            is_shadow_queued: false,
            clean_training_matches: 0,
        }
    }

    /// Converts this queued player into a [`PlayerIdentity`] for [`crate::match_engine::MatchManager`].
    pub fn to_player_identity(&self) -> PlayerIdentity {
        PlayerIdentity {
            account_id: AccountId::new(self.account_id.to_string())
                .expect("UUID string is always a valid AccountId"),
            username: self.username.clone(),
            rarest_badge: self.rarest_badge.clone(),
            client_ip: self.client_ip,
            device_fingerprint_hash: self.device_fingerprint_hash.clone(),
        }
    }
}

/// A single solo player or pre-made duo partner pair waiting in a ranked ladder queue.
#[derive(Debug, Clone, PartialEq)]
pub enum QueueEntry {
    /// Single player queuing for any of the 4 ranked ladders.
    Solo {
        /// Queued player details and rating.
        player: QueuedPlayer,
        /// Timestamp when this entry joined the queue.
        enqueued_at: DateTime<Utc>,
    },
    /// Pre-made 2-player partner pair queuing strictly for a partnership (`Ortili`) ladder.
    Duo {
        /// Primary requesting player (seated at South or East).
        primary: QueuedPlayer,
        /// Pre-made partner (seated directly across at North or West).
        partner: QueuedPlayer,
        /// Combined per-player-scaled rating (`mean mu`, `RMS sigma`).
        combined_rating: SkillRating,
        /// Timestamp when this duo joined the queue.
        enqueued_at: DateTime<Utc>,
    },
}

impl QueueEntry {
    /// Constructs a [`QueueEntry::Solo`] at `enqueued_at`.
    pub fn solo(player: QueuedPlayer, enqueued_at: DateTime<Utc>) -> Self {
        Self::Solo {
            player,
            enqueued_at,
        }
    }

    /// Constructs a [`QueueEntry::Duo`] computing [`SkillRating::combine_for_matchmaking`].
    pub fn duo(primary: QueuedPlayer, partner: QueuedPlayer, enqueued_at: DateTime<Utc>) -> Self {
        let combined_rating =
            SkillRating::combine_for_matchmaking(&[primary.rating, partner.rating]);
        Self::Duo {
            primary,
            partner,
            combined_rating,
            enqueued_at,
        }
    }

    /// Returns the timestamp when this entry entered the queue.
    pub const fn enqueued_at(&self) -> DateTime<Utc> {
        match self {
            Self::Solo { enqueued_at, .. } | Self::Duo { enqueued_at, .. } => *enqueued_at,
        }
    }

    /// Returns the effective matchmaking OpenSkill `mu` for proximity sorting and comparison.
    pub const fn effective_mu(&self) -> f64 {
        match self {
            Self::Solo { player, .. } => player.rating.mu,
            Self::Duo {
                combined_rating, ..
            } => combined_rating.mu,
        }
    }

    /// Returns `true` if this entry is a pre-made [`QueueEntry::Duo`].
    pub const fn is_duo(&self) -> bool {
        matches!(self, Self::Duo { .. })
    }

    /// Returns all account UUIDs contained in this entry (1 for Solo, 2 for Duo).
    pub fn account_ids(&self) -> Vec<Uuid> {
        match self {
            Self::Solo { player, .. } => vec![player.account_id],
            Self::Duo {
                primary, partner, ..
            } => vec![primary.account_id, partner.account_id],
        }
    }
}

/// Pre-match eligibility and policy hook seam for [`RankedQueue`].
///
/// Designed so upcoming anti-cheat / integrity milestones plug directly into [`RankedQueue`]
/// with zero queue refactoring:
/// - `server#6`: 10-match training gate (`validate_entry`) + same `/24`/`/64`/device block (`allow_match`)
/// - `server#7`: collusion pair separation (`allow_match`)
/// - `server#8`: Shadow Queue pool isolation (`allow_match`, also provided out of the box via
///   [`ShadowQueuePoolGuard`])
pub trait MatchmakingGuard: Send + Sync {
    /// Validates whether `entry` is permitted to enter the queue for `ladder`.
    fn validate_entry(
        &self,
        _ladder: RankedLadder,
        _entry: &QueueEntry,
    ) -> Result<(), RankedQueueError> {
        Ok(())
    }

    /// Returns `true` if the proposed 4-seat table `[South, East, North, West]` is allowed to match.
    ///
    /// For partnership ladders, seats `[0, 2]` (`South`, `North`) form `TeamA` and seats `[1, 3]`
    /// (`East`, `West`) form `TeamB`.
    fn allow_match(&self, _ladder: RankedLadder, _seats: &[&QueuedPlayer; 4]) -> bool {
        true
    }
}

/// Permissive [`MatchmakingGuard`] allowing all entries and seat combinations.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllGuard;

impl MatchmakingGuard for AllowAllGuard {}

/// Built-in [`MatchmakingGuard`] isolating shadow-queued accounts (`is_shadow_queued = true`)
/// from standard accounts (`is_shadow_queued = false`), ready for `server#8`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ShadowQueuePoolGuard;

impl MatchmakingGuard for ShadowQueuePoolGuard {
    fn allow_match(&self, _ladder: RankedLadder, seats: &[&QueuedPlayer; 4]) -> bool {
        let pool = seats[0].is_shadow_queued;
        seats.iter().all(|p| p.is_shadow_queued == pool)
    }
}

/// Combines multiple [`MatchmakingGuard`] implementations using logical AND.
#[derive(Default)]
pub struct CompositeGuard {
    guards: Vec<Arc<dyn MatchmakingGuard>>,
}

impl CompositeGuard {
    /// Creates a [`CompositeGuard`] from an ordered list of guards.
    pub fn new(guards: Vec<Arc<dyn MatchmakingGuard>>) -> Self {
        Self { guards }
    }

    /// Appends another guard to the chain.
    pub fn push(&mut self, guard: Arc<dyn MatchmakingGuard>) {
        self.guards.push(guard);
    }
}

impl MatchmakingGuard for CompositeGuard {
    fn validate_entry(
        &self,
        ladder: RankedLadder,
        entry: &QueueEntry,
    ) -> Result<(), RankedQueueError> {
        for guard in &self.guards {
            guard.validate_entry(ladder, entry)?;
        }
        Ok(())
    }

    fn allow_match(&self, ladder: RankedLadder, seats: &[&QueuedPlayer; 4]) -> bool {
        self.guards.iter().all(|g| g.allow_match(ladder, seats))
    }
}

/// A 4-player ranked match popped by [`RankedQueue`], ready to be seated into `MatchManager`.
#[derive(Debug, Clone, PartialEq)]
pub struct PoppedRankedMatch {
    /// Target ranked ladder.
    pub ladder: RankedLadder,
    /// Exact seat assignments in `Seat::ALL` order: `[South, East, North, West]`.
    ///
    /// For partnership ladders:
    /// - `TeamA` sits at `seats[0]` (`South`) and `seats[2]` (`North`).
    /// - `TeamB` sits at `seats[1]` (`East`) and `seats[3]` (`West`).
    pub seats: [QueuedPlayer; 4],
    /// `true` if `TeamA` (`South` & `North`) was formed from a pre-made Duo queue entry.
    pub team_a_duo: bool,
    /// `true` if `TeamB` (`East` & `West`) was formed from a pre-made Duo queue entry.
    pub team_b_duo: bool,
}

/// Point-in-time status of an account currently waiting inside [`RankedQueue`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueStatusSnapshot {
    /// Ladder the player is queued on.
    pub ladder: RankedLadder,
    /// 1-based FIFO position among queued entries on this ladder.
    pub position: usize,
    /// Total number of individual players currently queued on this ladder.
    pub queue_size: usize,
    /// Timestamp when the entry joined the queue.
    pub enqueued_at: DateTime<Utc>,
    /// Elapsed wait time in whole seconds at query time.
    pub wait_secs: u64,
    /// `true` if queued as part of a pre-made Duo.
    pub is_duo: bool,
    /// Partner account UUID if queued as part of a Duo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partner_account_id: Option<Uuid>,
}

#[derive(Debug, Clone)]
struct StoredEntry {
    id: u64,
    entry: QueueEntry,
}

#[derive(Default)]
struct QueueState {
    next_entry_id: u64,
    ladders: HashMap<RankedLadder, Vec<StoredEntry>>,
    account_index: HashMap<Uuid, (RankedLadder, u64)>,
}

/// Thread-safe 4-ladder ranked matchmaking queue.
pub struct RankedQueue {
    window_config: MatchmakingWindowConfig,
    guard: Arc<dyn MatchmakingGuard>,
    state: Mutex<QueueState>,
}

impl Default for RankedQueue {
    fn default() -> Self {
        Self::new(
            MatchmakingWindowConfig::default(),
            Arc::new(ShadowQueuePoolGuard),
        )
    }
}

impl RankedQueue {
    /// Creates a [`RankedQueue`] with explicit [`MatchmakingWindowConfig`] and [`MatchmakingGuard`].
    pub fn new(window_config: MatchmakingWindowConfig, guard: Arc<dyn MatchmakingGuard>) -> Self {
        Self {
            window_config,
            guard,
            state: Mutex::new(QueueState::default()),
        }
    }

    /// Returns the active [`MatchmakingWindowConfig`].
    pub const fn window_config(&self) -> &MatchmakingWindowConfig {
        &self.window_config
    }

    /// Enqueues `entry` onto `ladder`, enforcing solo/duo ladder rules, duplicate-account checks,
    /// and [`MatchmakingGuard::validate_entry`].
    pub fn enqueue(
        &self,
        ladder: RankedLadder,
        entry: QueueEntry,
    ) -> Result<QueueStatusSnapshot, RankedQueueError> {
        self.validate_and_insert(ladder, entry)
    }

    /// Atomically enqueues `entry` onto `ladder` and immediately attempts to pop a skill-matched
    /// 4-player game at `now`.
    ///
    /// Returns `Ok(Ok(popped))` if a match popped immediately, or `Ok(Err(status))` with the
    /// entry's current waiting queue snapshot.
    pub fn enqueue_and_try_match(
        &self,
        ladder: RankedLadder,
        entry: QueueEntry,
        now: DateTime<Utc>,
    ) -> Result<Result<PoppedRankedMatch, QueueStatusSnapshot>, RankedQueueError> {
        let mut state = self.lock_state();
        let entry_id = self.insert_locked(&mut state, ladder, entry)?;

        if let Some(popped) = self.try_pop_locked(&mut state, ladder, now) {
            return Ok(Ok(popped));
        }

        let status = build_status_for_entry(&state, ladder, entry_id, None, now)
            .expect("just-inserted queue entry must exist");
        Ok(Err(status))
    }

    /// Removes `account_id` (and their duo partner, if queued as a Duo) from whichever ladder they
    /// are queued on, returning the ladder they left if they were queued.
    pub fn leave(&self, account_id: Uuid) -> Option<RankedLadder> {
        let mut state = self.lock_state();
        let (ladder, entry_id) = state.account_index.get(&account_id).copied()?;
        if let Some(entries) = state.ladders.get_mut(&ladder)
            && let Some(pos) = entries.iter().position(|e| e.id == entry_id)
        {
            let removed = entries.remove(pos);
            for acc in removed.entry.account_ids() {
                state.account_index.remove(&acc);
            }
            return Some(ladder);
        }
        state.account_index.remove(&account_id);
        None
    }

    /// Attempts to pop a single 4-player match on `ladder` at timestamp `now` (e.g. after wait
    /// times have widened the skill window).
    pub fn try_match_ladder(
        &self,
        ladder: RankedLadder,
        now: DateTime<Utc>,
    ) -> Option<PoppedRankedMatch> {
        let mut state = self.lock_state();
        self.try_pop_locked(&mut state, ladder, now)
    }

    /// Sweeps all 4 ladders and returns every match that can currently pop at `now`.
    pub fn try_match_all(&self, now: DateTime<Utc>) -> Vec<PoppedRankedMatch> {
        let mut state = self.lock_state();
        let mut popped = Vec::new();
        for ladder in RankedLadder::ALL {
            while let Some(m) = self.try_pop_locked(&mut state, ladder, now) {
                popped.push(m);
            }
        }
        popped
    }

    /// Returns the waiting [`QueueStatusSnapshot`] for `account_id` at `now`, if currently queued.
    pub fn status_of(&self, account_id: Uuid, now: DateTime<Utc>) -> Option<QueueStatusSnapshot> {
        let state = self.lock_state();
        let (ladder, entry_id) = state.account_index.get(&account_id).copied()?;
        build_status_for_entry(&state, ladder, entry_id, Some(account_id), now)
    }

    /// Returns the total number of individual players currently queued on `ladder`.
    pub fn player_count(&self, ladder: RankedLadder) -> usize {
        let state = self.lock_state();
        state
            .ladders
            .get(&ladder)
            .map(|entries| {
                entries
                    .iter()
                    .map(|e| if e.entry.is_duo() { 2 } else { 1 })
                    .sum()
            })
            .unwrap_or(0)
    }

    fn validate_and_insert(
        &self,
        ladder: RankedLadder,
        entry: QueueEntry,
    ) -> Result<QueueStatusSnapshot, RankedQueueError> {
        let now = entry.enqueued_at();
        let mut state = self.lock_state();
        let entry_id = self.insert_locked(&mut state, ladder, entry)?;
        Ok(build_status_for_entry(&state, ladder, entry_id, None, now)
            .expect("just-inserted queue entry must exist"))
    }

    fn insert_locked(
        &self,
        state: &mut QueueState,
        ladder: RankedLadder,
        entry: QueueEntry,
    ) -> Result<u64, RankedQueueError> {
        match &entry {
            QueueEntry::Solo { player, .. } => {
                if state.account_index.contains_key(&player.account_id) {
                    return Err(RankedQueueError::AlreadyInQueue(player.account_id));
                }
            }
            QueueEntry::Duo {
                primary, partner, ..
            } => {
                if !ladder.allows_duo() {
                    return Err(RankedQueueError::DuoNotAllowedOnSoloLadder(ladder));
                }
                if primary.account_id == partner.account_id {
                    return Err(RankedQueueError::InvalidDuoPartner);
                }
                if state.account_index.contains_key(&primary.account_id) {
                    return Err(RankedQueueError::AlreadyInQueue(primary.account_id));
                }
                if state.account_index.contains_key(&partner.account_id) {
                    return Err(RankedQueueError::PartnerAlreadyInQueue(partner.account_id));
                }
            }
        }

        self.guard.validate_entry(ladder, &entry)?;

        state.next_entry_id = state.next_entry_id.saturating_add(1);
        let entry_id = state.next_entry_id;
        for acc in entry.account_ids() {
            state.account_index.insert(acc, (ladder, entry_id));
        }
        state.ladders.entry(ladder).or_default().push(StoredEntry {
            id: entry_id,
            entry,
        });

        Ok(entry_id)
    }

    fn try_pop_locked(
        &self,
        state: &mut QueueState,
        ladder: RankedLadder,
        now: DateTime<Utc>,
    ) -> Option<PoppedRankedMatch> {
        let entries = state.ladders.get(&ladder)?;
        let total_players: usize = entries
            .iter()
            .map(|e| if e.entry.is_duo() { 2 } else { 1 })
            .sum();
        if total_players < 4 {
            return None;
        }

        let selection = if ladder.is_partnership() {
            self.select_partnership_match(ladder, entries, now)
        } else {
            self.select_solo_match(ladder, entries, now)
        }?;

        let entries_mut = state.ladders.get_mut(&ladder)?;
        let mut removed_by_id: HashMap<u64, QueueEntry> = HashMap::new();
        entries_mut.retain(|stored| {
            if selection.entry_ids.contains(&stored.id) {
                removed_by_id.insert(stored.id, stored.entry.clone());
                false
            } else {
                true
            }
        });
        for entry in removed_by_id.values() {
            for acc in entry.account_ids() {
                state.account_index.remove(&acc);
            }
        }

        Some(selection.popped)
    }

    fn select_solo_match(
        &self,
        ladder: RankedLadder,
        entries: &[StoredEntry],
        now: DateTime<Utc>,
    ) -> Option<MatchSelection> {
        let solos: Vec<(usize, &StoredEntry, &QueuedPlayer)> = entries
            .iter()
            .enumerate()
            .filter_map(|(idx, stored)| match &stored.entry {
                QueueEntry::Solo { player, .. } => Some((idx, stored, player)),
                QueueEntry::Duo { .. } => None,
            })
            .collect();

        if solos.len() < 4 {
            return None;
        }

        // Sort solo indices by OpenSkill `mu` ascending so tightest skill-proximity groups are
        // adjacent, while still allowing bounded neighbor search when guards exclude adjacent pairs.
        let mut by_mu: Vec<usize> = (0..solos.len()).collect();
        by_mu.sort_by(|&a, &b| {
            solos[a]
                .2
                .rating
                .mu
                .total_cmp(&solos[b].2.rating.mu)
                .then_with(|| {
                    solos[a]
                        .1
                        .entry
                        .enqueued_at()
                        .cmp(&solos[b].1.entry.enqueued_at())
                })
        });

        let mut best: Option<(CandidateScore, [usize; 4])> = None;

        for start in 0..by_mu.len() {
            let end = (start + MAX_NEIGHBOR_CANDIDATES).min(by_mu.len());
            if end - start < 4 {
                break;
            }
            for i1 in (start + 1)..end {
                for i2 in (i1 + 1)..end {
                    for i3 in (i2 + 1)..end {
                        let idxs = [by_mu[start], by_mu[i1], by_mu[i2], by_mu[i3]];
                        let mus = [
                            solos[idxs[0]].2.rating.mu,
                            solos[idxs[1]].2.rating.mu,
                            solos[idxs[2]].2.rating.mu,
                            solos[idxs[3]].2.rating.mu,
                        ];
                        let spread = mus[3] - mus[0]; // sorted ascending by mu
                        let earliest = idxs
                            .iter()
                            .map(|&k| solos[k].1.entry.enqueued_at())
                            .min()
                            .unwrap_or(now);
                        let allowed = self.allowed_window(earliest, now);
                        if spread > allowed {
                            // Since `by_mu` is ascending, increasing i3 only increases spread.
                            break;
                        }

                        let seat_refs = [
                            solos[idxs[0]].2,
                            solos[idxs[1]].2,
                            solos[idxs[2]].2,
                            solos[idxs[3]].2,
                        ];
                        if !self.guard.allow_match(ladder, &seat_refs) {
                            continue;
                        }

                        let score = CandidateScore {
                            team_gap: spread,
                            player_spread: spread,
                            earliest_enqueued_at: earliest,
                        };
                        if best.as_ref().is_none_or(|(b, _)| score.is_better_than(b)) {
                            best = Some((score, idxs));
                        }
                    }
                }
            }
        }

        let (_, idxs) = best?;
        let entry_ids = vec![
            solos[idxs[0]].1.id,
            solos[idxs[1]].1.id,
            solos[idxs[2]].1.id,
            solos[idxs[3]].1.id,
        ];
        let seats = [
            solos[idxs[0]].2.clone(),
            solos[idxs[1]].2.clone(),
            solos[idxs[2]].2.clone(),
            solos[idxs[3]].2.clone(),
        ];

        Some(MatchSelection {
            entry_ids,
            popped: PoppedRankedMatch {
                ladder,
                seats,
                team_a_duo: false,
                team_b_duo: false,
            },
        })
    }

    fn select_partnership_match(
        &self,
        ladder: RankedLadder,
        entries: &[StoredEntry],
        now: DateTime<Utc>,
    ) -> Option<MatchSelection> {
        struct DuoRef<'a> {
            stored: &'a StoredEntry,
            primary: &'a QueuedPlayer,
            partner: &'a QueuedPlayer,
            combined_mu: f64,
        }
        struct SoloRef<'a> {
            stored: &'a StoredEntry,
            player: &'a QueuedPlayer,
        }

        let mut duos = Vec::new();
        let mut solos = Vec::new();
        for stored in entries {
            match &stored.entry {
                QueueEntry::Duo {
                    primary,
                    partner,
                    combined_rating,
                    ..
                } => duos.push(DuoRef {
                    stored,
                    primary,
                    partner,
                    combined_mu: combined_rating.mu,
                }),
                QueueEntry::Solo { player, .. } => solos.push(SoloRef { stored, player }),
            }
        }

        let mut best: Option<(CandidateScore, MatchSelection)> = None;

        // 1. Duo + Duo (TeamA = duo1 at [South, North], TeamB = duo2 at [East, West]).
        for i in 0..duos.len() {
            for j in (i + 1)..duos.len() {
                let d1 = &duos[i];
                let d2 = &duos[j];
                let team_gap = (d1.combined_mu - d2.combined_mu).abs();
                let earliest = d1
                    .stored
                    .entry
                    .enqueued_at()
                    .min(d2.stored.entry.enqueued_at());
                if team_gap > self.allowed_window(earliest, now) {
                    continue;
                }
                let seat_refs = [d1.primary, d2.primary, d1.partner, d2.partner];
                if !self.guard.allow_match(ladder, &seat_refs) {
                    continue;
                }
                let player_spread = max_min_spread(&seat_refs);
                let score = CandidateScore {
                    team_gap,
                    player_spread,
                    earliest_enqueued_at: earliest,
                };
                if best.as_ref().is_none_or(|(b, _)| score.is_better_than(b)) {
                    best = Some((
                        score,
                        MatchSelection {
                            entry_ids: vec![d1.stored.id, d2.stored.id],
                            popped: PoppedRankedMatch {
                                ladder,
                                seats: [
                                    d1.primary.clone(),
                                    d2.primary.clone(),
                                    d1.partner.clone(),
                                    d2.partner.clone(),
                                ],
                                team_a_duo: true,
                                team_b_duo: true,
                            },
                        },
                    ));
                }
            }
        }

        // 2. Duo + 2 Solos (TeamA = duo at [South, North], TeamB = (s1, s2) at [East, West]).
        if !duos.is_empty() && solos.len() >= 2 {
            let solo_limit = solos.len().min(MAX_NEIGHBOR_CANDIDATES);
            for d in &duos {
                // Sort solos by proximity to duo's combined mu to examine best candidates first.
                let mut solo_order: Vec<usize> = (0..solos.len()).collect();
                solo_order.sort_by(|&a, &b| {
                    (solos[a].player.rating.mu - d.combined_mu)
                        .abs()
                        .total_cmp(&(solos[b].player.rating.mu - d.combined_mu).abs())
                        .then_with(|| {
                            solos[a]
                                .stored
                                .entry
                                .enqueued_at()
                                .cmp(&solos[b].stored.entry.enqueued_at())
                        })
                });
                let pool = &solo_order[..solo_limit];

                for a_pos in 0..pool.len() {
                    for b_pos in (a_pos + 1)..pool.len() {
                        let s1 = &solos[pool[a_pos]];
                        let s2 = &solos[pool[b_pos]];
                        let team_b_mu = (s1.player.rating.mu + s2.player.rating.mu) / 2.0;
                        let team_gap = (d.combined_mu - team_b_mu).abs();
                        let solo_pair_gap = (s1.player.rating.mu - s2.player.rating.mu).abs();
                        let earliest = d
                            .stored
                            .entry
                            .enqueued_at()
                            .min(s1.stored.entry.enqueued_at())
                            .min(s2.stored.entry.enqueued_at());
                        let allowed = self.allowed_window(earliest, now);
                        if team_gap > allowed || solo_pair_gap > allowed * 2.0 {
                            continue;
                        }
                        let seat_refs = [d.primary, s1.player, d.partner, s2.player];
                        if !self.guard.allow_match(ladder, &seat_refs) {
                            continue;
                        }
                        let player_spread = max_min_spread(&seat_refs);
                        let score = CandidateScore {
                            team_gap,
                            player_spread,
                            earliest_enqueued_at: earliest,
                        };
                        if best.as_ref().is_none_or(|(b, _)| score.is_better_than(b)) {
                            best = Some((
                                score,
                                MatchSelection {
                                    entry_ids: vec![d.stored.id, s1.stored.id, s2.stored.id],
                                    popped: PoppedRankedMatch {
                                        ladder,
                                        seats: [
                                            d.primary.clone(),
                                            s1.player.clone(),
                                            d.partner.clone(),
                                            s2.player.clone(),
                                        ],
                                        team_a_duo: true,
                                        team_b_duo: false,
                                    },
                                },
                            ));
                        }
                    }
                }
            }
        }

        // 3. 4 Solos with balanced team split minimizing |(mu_a0 + mu_a1) - (mu_b0 + mu_b1)|,
        //    typically (1st + 4th) vs (2nd + 3rd).
        if solos.len() >= 4 {
            let mut by_mu: Vec<usize> = (0..solos.len()).collect();
            by_mu.sort_by(|&a, &b| {
                solos[a]
                    .player
                    .rating
                    .mu
                    .total_cmp(&solos[b].player.rating.mu)
                    .then_with(|| {
                        solos[a]
                            .stored
                            .entry
                            .enqueued_at()
                            .cmp(&solos[b].stored.entry.enqueued_at())
                    })
            });

            for start in 0..by_mu.len() {
                let end = (start + MAX_NEIGHBOR_CANDIDATES).min(by_mu.len());
                if end - start < 4 {
                    break;
                }
                for i1 in (start + 1)..end {
                    for i2 in (i1 + 1)..end {
                        for i3 in (i2 + 1)..end {
                            // Sorted descending: p0 >= p1 >= p2 >= p3.
                            let p0 = &solos[by_mu[i3]];
                            let p1 = &solos[by_mu[i2]];
                            let p2 = &solos[by_mu[i1]];
                            let p3 = &solos[by_mu[start]];

                            let spread = p0.player.rating.mu - p3.player.rating.mu;
                            let earliest = p0
                                .stored
                                .entry
                                .enqueued_at()
                                .min(p1.stored.entry.enqueued_at())
                                .min(p2.stored.entry.enqueued_at())
                                .min(p3.stored.entry.enqueued_at());
                            let allowed = self.allowed_window(earliest, now);
                            if spread > allowed * 2.0 {
                                break;
                            }

                            // Evaluate all 3 unique 2v2 partitions ordered by smallest team rating gap.
                            let mut partitions = [
                                ([p0, p3], [p1, p2]), // (1st + 4th) vs (2nd + 3rd)
                                ([p0, p2], [p1, p3]), // (1st + 3rd) vs (2nd + 4th)
                                ([p0, p1], [p2, p3]), // (1st + 2nd) vs (3rd + 4th)
                            ];
                            partitions.sort_by(|(a1, b1), (a2, b2)| {
                                let gap1 = team_avg_gap(
                                    a1[0].player,
                                    a1[1].player,
                                    b1[0].player,
                                    b1[1].player,
                                );
                                let gap2 = team_avg_gap(
                                    a2[0].player,
                                    a2[1].player,
                                    b2[0].player,
                                    b2[1].player,
                                );
                                gap1.total_cmp(&gap2)
                            });

                            for (team_a, team_b) in partitions {
                                let team_gap = team_avg_gap(
                                    team_a[0].player,
                                    team_a[1].player,
                                    team_b[0].player,
                                    team_b[1].player,
                                );
                                if team_gap > allowed {
                                    continue;
                                }
                                // Seat order: [South=A0, East=B0, North=A1, West=B1].
                                let seat_refs = [
                                    team_a[0].player,
                                    team_b[0].player,
                                    team_a[1].player,
                                    team_b[1].player,
                                ];
                                if !self.guard.allow_match(ladder, &seat_refs) {
                                    continue;
                                }
                                let score = CandidateScore {
                                    team_gap,
                                    player_spread: spread,
                                    earliest_enqueued_at: earliest,
                                };
                                if best.as_ref().is_none_or(|(b, _)| score.is_better_than(b)) {
                                    best = Some((
                                        score,
                                        MatchSelection {
                                            entry_ids: vec![
                                                team_a[0].stored.id,
                                                team_b[0].stored.id,
                                                team_a[1].stored.id,
                                                team_b[1].stored.id,
                                            ],
                                            popped: PoppedRankedMatch {
                                                ladder,
                                                seats: [
                                                    team_a[0].player.clone(),
                                                    team_b[0].player.clone(),
                                                    team_a[1].player.clone(),
                                                    team_b[1].player.clone(),
                                                ],
                                                team_a_duo: false,
                                                team_b_duo: false,
                                            },
                                        },
                                    ));
                                }
                                break; // Best valid partition for this 4-tuple found.
                            }
                        }
                    }
                }
            }
        }

        best.map(|(_, selection)| selection)
    }

    fn allowed_window(&self, earliest_enqueued_at: DateTime<Utc>, now: DateTime<Utc>) -> f64 {
        let wait_ms = (now - earliest_enqueued_at).num_milliseconds().max(0) as f64;
        self.window_config.window_for_wait_secs(wait_ms / 1000.0)
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, QueueState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

struct MatchSelection {
    entry_ids: Vec<u64>,
    popped: PoppedRankedMatch,
}

#[derive(Debug, Clone, Copy)]
struct CandidateScore {
    team_gap: f64,
    player_spread: f64,
    earliest_enqueued_at: DateTime<Utc>,
}

impl CandidateScore {
    fn is_better_than(&self, other: &Self) -> bool {
        const EPS: f64 = 1e-9;
        if (self.team_gap - other.team_gap).abs() > EPS {
            return self.team_gap < other.team_gap;
        }
        if (self.player_spread - other.player_spread).abs() > EPS {
            return self.player_spread < other.player_spread;
        }
        self.earliest_enqueued_at < other.earliest_enqueued_at
    }
}

fn team_avg_gap(a0: &QueuedPlayer, a1: &QueuedPlayer, b0: &QueuedPlayer, b1: &QueuedPlayer) -> f64 {
    let avg_a = (a0.rating.mu + a1.rating.mu) / 2.0;
    let avg_b = (b0.rating.mu + b1.rating.mu) / 2.0;
    (avg_a - avg_b).abs()
}

fn max_min_spread(seats: &[&QueuedPlayer; 4]) -> f64 {
    let min_mu = seats
        .iter()
        .map(|p| p.rating.mu)
        .fold(f64::INFINITY, f64::min);
    let max_mu = seats
        .iter()
        .map(|p| p.rating.mu)
        .fold(f64::NEG_INFINITY, f64::max);
    max_mu - min_mu
}

fn build_status_for_entry(
    state: &QueueState,
    ladder: RankedLadder,
    entry_id: u64,
    perspective_account: Option<Uuid>,
    now: DateTime<Utc>,
) -> Option<QueueStatusSnapshot> {
    let entries = state.ladders.get(&ladder)?;
    let position = entries.iter().position(|e| e.id == entry_id)? + 1;
    let stored = &entries[position - 1];
    let queue_size: usize = entries
        .iter()
        .map(|e| if e.entry.is_duo() { 2 } else { 1 })
        .sum();
    let enqueued_at = stored.entry.enqueued_at();
    let wait_secs = u64::try_from((now - enqueued_at).num_seconds().max(0)).unwrap_or(0);
    let (is_duo, partner_account_id) = match &stored.entry {
        QueueEntry::Solo { .. } => (false, None),
        QueueEntry::Duo {
            primary, partner, ..
        } => {
            let other = match perspective_account {
                Some(acc) if acc == partner.account_id => primary.account_id,
                _ => partner.account_id,
            };
            (true, Some(other))
        }
    };

    Some(QueueStatusSnapshot {
        ladder,
        position,
        queue_size,
        enqueued_at,
        wait_secs,
        is_duo,
        partner_account_id,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::net::{IpAddr, Ipv4Addr};

    use chrono::Duration;
    use libreokey_core::Seat;

    use super::*;

    fn player_with_mu(name: &str, mu: f64) -> QueuedPlayer {
        QueuedPlayer::new(Uuid::new_v4(), name, SkillRating::new(mu, 6.0))
    }

    #[test]
    fn rejects_duo_entries_on_solo_ladders() {
        let queue = RankedQueue::default();
        let now = Utc::now();
        let duo = QueueEntry::duo(player_with_mu("A", 25.0), player_with_mu("B", 25.0), now);

        for solo_ladder in [RankedLadder::ClassicSolo, RankedLadder::Okey101Solo] {
            let err = queue
                .enqueue(solo_ladder, duo.clone())
                .expect_err("duo must be rejected on solo ladder");
            assert_eq!(
                err,
                RankedQueueError::DuoNotAllowedOnSoloLadder(solo_ladder)
            );
        }
    }

    #[test]
    fn solo_queue_matches_skill_proximity_and_widens_window_over_wait_time() {
        let queue = RankedQueue::new(
            MatchmakingWindowConfig {
                initial_mu_window: 3.0,
                expansion_per_sec: 0.5,
                max_mu_window: 40.0,
            },
            Arc::new(AllowAllGuard),
        );
        let t0 = Utc::now();

        // 4 players whose spread is 12.0 > initial 3.0 -> must NOT match immediately at t0.
        let p1 = player_with_mu("P1", 18.0);
        let p2 = player_with_mu("P2", 22.0);
        let p3 = player_with_mu("P3", 26.0);
        let p4 = player_with_mu("P4", 30.0);

        for p in [&p1, &p2, &p3, &p4] {
            let res = queue
                .enqueue_and_try_match(
                    RankedLadder::ClassicSolo,
                    QueueEntry::solo(p.clone(), t0),
                    t0,
                )
                .unwrap();
            assert!(res.is_err(), "spread 12.0 exceeds initial window 3.0");
        }
        assert_eq!(queue.player_count(RankedLadder::ClassicSolo), 4);

        // After 10s, window = 3.0 + 5.0 = 8.0 < 12.0 -> still waiting.
        assert!(
            queue
                .try_match_ladder(RankedLadder::ClassicSolo, t0 + Duration::seconds(10))
                .is_none()
        );

        // After 20s, window = 3.0 + 10.0 = 13.0 >= 12.0 -> match pops!
        let popped = queue
            .try_match_ladder(RankedLadder::ClassicSolo, t0 + Duration::seconds(20))
            .expect("widened window should match after 20s");
        assert_eq!(popped.ladder, RankedLadder::ClassicSolo);
        assert_eq!(queue.player_count(RankedLadder::ClassicSolo), 0);
    }

    #[test]
    fn partnership_four_solos_uses_balanced_1st_4th_vs_2nd_3rd_team_split() {
        let queue = RankedQueue::default();
        let now = Utc::now();

        let p_best = player_with_mu("Best", 30.0);
        let p_second = player_with_mu("Second", 28.0);
        let p_third = player_with_mu("Third", 26.0);
        let p_fourth = player_with_mu("Fourth", 24.0);

        // Enqueue in scrambled order; window = 4.0, spread = 6.0 <= 2*4.0, balanced team gap = 0.0!
        assert!(
            queue
                .enqueue_and_try_match(
                    RankedLadder::ClassicPartnership,
                    QueueEntry::solo(p_second.clone(), now),
                    now
                )
                .unwrap()
                .is_err()
        );
        assert!(
            queue
                .enqueue_and_try_match(
                    RankedLadder::ClassicPartnership,
                    QueueEntry::solo(p_fourth.clone(), now),
                    now
                )
                .unwrap()
                .is_err()
        );
        assert!(
            queue
                .enqueue_and_try_match(
                    RankedLadder::ClassicPartnership,
                    QueueEntry::solo(p_best.clone(), now),
                    now
                )
                .unwrap()
                .is_err()
        );
        let popped = queue
            .enqueue_and_try_match(
                RankedLadder::ClassicPartnership,
                QueueEntry::solo(p_third.clone(), now),
                now,
            )
            .unwrap()
            .expect("4th solo should pop balanced partnership match");

        assert!(!popped.team_a_duo);
        assert!(!popped.team_b_duo);

        // TeamA sits across at South (0) and North (2); TeamB sits across at East (1) and West (3).
        let team_a_ids: HashSet<Uuid> = [
            popped.seats[Seat::South.index()].account_id,
            popped.seats[Seat::North.index()].account_id,
        ]
        .into_iter()
        .collect();
        let team_b_ids: HashSet<Uuid> = [
            popped.seats[Seat::East.index()].account_id,
            popped.seats[Seat::West.index()].account_id,
        ]
        .into_iter()
        .collect();

        let expected_a: HashSet<Uuid> = [p_best.account_id, p_fourth.account_id]
            .into_iter()
            .collect();
        let expected_b: HashSet<Uuid> = [p_second.account_id, p_third.account_id]
            .into_iter()
            .collect();
        assert!(
            (team_a_ids == expected_a && team_b_ids == expected_b)
                || (team_a_ids == expected_b && team_b_ids == expected_a),
            "4 solos must be split as (1st+4th) vs (2nd+3rd)"
        );
    }

    #[test]
    fn partnership_duo_plus_duo_and_duo_plus_two_solos_seat_partners_across() {
        let queue = RankedQueue::default();
        let now = Utc::now();

        // 1. Duo + Duo on Okey101Partnership
        let d1_a = player_with_mu("D1A", 26.0);
        let d1_b = player_with_mu("D1B", 24.0);
        let d2_a = player_with_mu("D2A", 25.5);
        let d2_b = player_with_mu("D2B", 24.5);

        assert!(
            queue
                .enqueue_and_try_match(
                    RankedLadder::Okey101Partnership,
                    QueueEntry::duo(d1_a.clone(), d1_b.clone(), now),
                    now
                )
                .unwrap()
                .is_err()
        );
        let popped = queue
            .enqueue_and_try_match(
                RankedLadder::Okey101Partnership,
                QueueEntry::duo(d2_a.clone(), d2_b.clone(), now),
                now,
            )
            .unwrap()
            .expect("Duo + Duo must match");

        assert!(popped.team_a_duo && popped.team_b_duo);
        assert_eq!(
            popped.seats[Seat::South.index()].account_id,
            d1_a.account_id
        );
        assert_eq!(
            popped.seats[Seat::North.index()].account_id,
            d1_b.account_id
        );
        assert_eq!(popped.seats[Seat::East.index()].account_id, d2_a.account_id);
        assert_eq!(popped.seats[Seat::West.index()].account_id, d2_b.account_id);

        // 2. Duo + 2 Solos on ClassicPartnership
        let da = player_with_mu("DuoA", 25.0);
        let db = player_with_mu("DuoB", 25.0);
        let s1 = player_with_mu("Solo1", 25.2);
        let s2 = player_with_mu("Solo2", 24.8);

        assert!(
            queue
                .enqueue_and_try_match(
                    RankedLadder::ClassicPartnership,
                    QueueEntry::duo(da.clone(), db.clone(), now),
                    now
                )
                .unwrap()
                .is_err()
        );
        assert!(
            queue
                .enqueue_and_try_match(
                    RankedLadder::ClassicPartnership,
                    QueueEntry::solo(s1.clone(), now),
                    now
                )
                .unwrap()
                .is_err()
        );
        let popped = queue
            .enqueue_and_try_match(
                RankedLadder::ClassicPartnership,
                QueueEntry::solo(s2.clone(), now),
                now,
            )
            .unwrap()
            .expect("Duo + 2 Solos must match");

        assert!(popped.team_a_duo && !popped.team_b_duo);
        assert_eq!(popped.seats[Seat::South.index()].account_id, da.account_id);
        assert_eq!(popped.seats[Seat::North.index()].account_id, db.account_id);
        let team_b: HashSet<Uuid> = [
            popped.seats[Seat::East.index()].account_id,
            popped.seats[Seat::West.index()].account_id,
        ]
        .into_iter()
        .collect();
        assert_eq!(team_b, HashSet::from([s1.account_id, s2.account_id]));
    }

    #[test]
    fn custom_matchmaking_guard_plugs_in_for_training_network_and_shadow_isolation() {
        struct SameIpv4SubnetAndTrainingGuard;

        impl MatchmakingGuard for SameIpv4SubnetAndTrainingGuard {
            fn validate_entry(
                &self,
                _ladder: RankedLadder,
                entry: &QueueEntry,
            ) -> Result<(), RankedQueueError> {
                let check = |p: &QueuedPlayer| {
                    if p.clean_training_matches < 10 {
                        Err(RankedQueueError::GuardRejected {
                            code: "training_matches_required".to_owned(),
                            reason: "10 clean training matches required".to_owned(),
                        })
                    } else {
                        Ok(())
                    }
                };
                match entry {
                    QueueEntry::Solo { player, .. } => check(player),
                    QueueEntry::Duo {
                        primary, partner, ..
                    } => {
                        check(primary)?;
                        check(partner)
                    }
                }
            }

            fn allow_match(&self, _ladder: RankedLadder, seats: &[&QueuedPlayer; 4]) -> bool {
                // Block any two players sharing the same IPv4 /24 prefix.
                let mut prefixes = HashSet::new();
                for p in seats {
                    if let Some(IpAddr::V4(v4)) = p.client_ip {
                        let [a, b, c, _] = v4.octets();
                        if !prefixes.insert((a, b, c)) {
                            return false;
                        }
                    }
                }
                true
            }
        }

        let composite = CompositeGuard::new(vec![
            Arc::new(ShadowQueuePoolGuard),
            Arc::new(SameIpv4SubnetAndTrainingGuard),
        ]);
        let queue = RankedQueue::new(MatchmakingWindowConfig::default(), Arc::new(composite));
        let now = Utc::now();

        // Untrained player rejected cleanly at enqueue time.
        let rookie = player_with_mu("Rookie", 25.0);
        let err = queue
            .enqueue(RankedLadder::ClassicSolo, QueueEntry::solo(rookie, now))
            .expect_err("untrained player must be rejected");
        assert!(matches!(err, RankedQueueError::GuardRejected { .. }));

        let trained_player = |name: &str, octet3: u8, shadow: bool| {
            let mut p = player_with_mu(name, 25.0);
            p.clean_training_matches = 10;
            p.client_ip = Some(IpAddr::V4(Ipv4Addr::new(198, 51, octet3, 10)));
            p.is_shadow_queued = shadow;
            p
        };

        // 3 normal players on distinct /24s + 1 duplicate /24 + 1 shadow-queued -> none should match yet!
        for p in [
            trained_player("N1", 1, false),
            trained_player("N2", 2, false),
            trained_player("N3", 3, false),
            trained_player("N4_SameNet", 1, false),
            trained_player("Shadow1", 4, true),
        ] {
            let res = queue
                .enqueue_and_try_match(RankedLadder::ClassicSolo, QueueEntry::solo(p, now), now)
                .unwrap();
            assert!(res.is_err());
        }

        // 4th distinct-network normal player pops N1+N2+N3+N5 while leaving N4_SameNet and Shadow1 queued!
        let popped = queue
            .enqueue_and_try_match(
                RankedLadder::ClassicSolo,
                QueueEntry::solo(trained_player("N5", 5, false), now),
                now,
            )
            .unwrap()
            .expect("distinct-subnet non-shadow quartet must match");
        let names: HashSet<&str> = popped.seats.iter().map(|p| p.username.as_str()).collect();
        assert_eq!(names, HashSet::from(["N1", "N2", "N3", "N5"]));
        assert_eq!(queue.player_count(RankedLadder::ClassicSolo), 2);
    }
}
