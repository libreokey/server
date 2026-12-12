//! PostgreSQL + `petgraph` background collusion graph analysis and automatic matchmaking
//! pair separation (`libreokey/server#7`).
//!
//! Architecture:
//! - [`extractor`]: Extracts directed per-match interaction metrics (co-seating, directed
//!   discards, `işler taş` / real-Okey fouls, discard pickups, and one-sided opposing losses)
//!   from completed [`TableKind::PublicCasual`](libreokey_protocol::TableKind::PublicCasual) and
//!   [`TableKind::Ranked`](libreokey_protocol::TableKind::Ranked) rounds while explicitly
//!   excluding [`TableKind::FriendTable`](libreokey_protocol::TableKind::FriendTable).
//! - [`store`]: Persistence seam ([`CollusionStore`]) backed by PostgreSQL
//!   ([`PostgresCollusionStore`], `0002_collusion_graph.sql`) and an in-memory adapter
//!   ([`InMemoryCollusionStore`]) for zero-Postgres unit and integration testing.
//! - [`graph`]: Rust `petgraph` directed & undirected graph analyzer scoring repeated
//!   co-seating, unusual `işler taş` / discard feeding, one-sided loss transfer, and multi-node
//!   collusion ring clusters (`tarjan_scc` + triangle / connected-component detection), driven
//!   entirely by [`crate::config::AntiCheatSection`] / [`crate::config::CollusionConfig`].
//! - [`guard`]: [`CollusionSeparationGuard`] implementing
//!   [`crate::ranked::MatchmakingGuard`] so detected pairs are automatically routed into
//!   separate matchmaking pools/tables and blocked from pre-made Duo pairing.
//! - [`worker`]: Periodic background Tokio worker ([`spawn_collusion_analysis_worker`] /
//!   [`spawn_collusion_analysis_worker_with_shadow_queue`]) and deterministic single-pass runners
//!   ([`run_collusion_analysis_once`] / [`run_collusion_analysis_with_shadow_queue`]).

pub mod extractor;
pub mod graph;
pub mod guard;
pub mod store;
pub mod worker;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub use extractor::extract_pair_events;
pub use graph::{CollusionAnalysisReport, analyze_collusion_graph};
pub use guard::{COLLUSION_SEPARATED_ERROR_CODE, CollusionSeparationGuard};
pub use store::{
    CollusionStore, CollusionStoreError, InMemoryCollusionStore, PostgresCollusionStore,
};
pub use worker::{
    run_collusion_analysis_once, run_collusion_analysis_with_shadow_queue,
    spawn_collusion_analysis_worker, spawn_collusion_analysis_worker_with_shadow_queue,
};

/// Canonical unordered pair of two distinct account UUIDs (`account_a < account_b`).
///
/// Mirrors PostgreSQL's `CHECK (account_a < account_b)` constraint on
/// `collusion_separated_pairs` so symmetric lookups never miss regardless of argument order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AccountPair {
    /// Lexicographically smaller account UUID.
    pub account_a: Uuid,
    /// Lexicographically larger account UUID.
    pub account_b: Uuid,
}

impl AccountPair {
    /// Constructs a canonical [`AccountPair`], returning `None` if `first == second`.
    pub fn canonical(first: Uuid, second: Uuid) -> Option<Self> {
        if first == second {
            return None;
        }
        if first < second {
            Some(Self {
                account_a: first,
                account_b: second,
            })
        } else {
            Some(Self {
                account_a: second,
                account_b: first,
            })
        }
    }
}

/// Directed per-match interaction record between two human accounts (`source -> target`).
///
/// Persisted into `collusion_pair_events` for every ordered pair of distinct human accounts
/// sharing a non-friend online round (`PublicCasual` or `Ranked`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairTelemetryEvent {
    /// Unique event row UUID (`collusion_pair_events.id`).
    pub id: Uuid,
    /// Unique completed round / match UUID (`collusion_pair_events.match_id`).
    pub match_id: Uuid,
    /// Originating table kind (`"public_casual"` or `"ranked"`).
    pub table_kind: String,
    /// UTC timestamp when the round finished (`collusion_pair_events.played_at`).
    pub played_at: DateTime<Utc>,
    /// Acting / source human account UUID.
    pub source_account_id: Uuid,
    /// Receiving / opposing human account UUID.
    pub target_account_id: Uuid,
    /// Number of discards `source` placed directly onto `target` (`target == source.next()`).
    pub discards_to_target: u32,
    /// Number of `işler taş` playable-tile or non-winning real-Okey fouls `source` discarded
    /// directly onto `target` (`target == source.next()`).
    pub isler_tas_fed_to_target: u32,
    /// Number of discards placed by `source` that `target` picked up from the discard pile.
    pub discard_pickups_by_target: u32,
    /// `true` when `source` and `target` were on opposing sides and `source` finished strictly
    /// behind `target` in pure game points (or lost the decisive finish).
    pub source_lost_to_target: bool,
    /// `true` when `source` and `target` were on opposing sides and the round produced a
    /// non-tied outcome between them.
    pub decisive_opposing_match: bool,
}

/// Active collusion separation record for an account pair (`collusion_separated_pairs`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SeparatedPairRecord {
    /// Canonical unordered account pair (`account_a < account_b`).
    pub pair: AccountPair,
    /// Composite normalized collusion risk score in `[0.0, 1.0]`.
    pub risk_score: f64,
    /// Normalized repeated co-seating anomaly sub-score in `[0.0, 1.0]`.
    pub co_seating_score: f64,
    /// Normalized `işler taş` / discard feeding anomaly sub-score in `[0.0, 1.0]`.
    pub feeding_score: f64,
    /// Normalized one-sided opposing loss anomaly sub-score in `[0.0, 1.0]`.
    pub one_sided_loss_score: f64,
    /// Distinct non-friend matches shared by this pair within the lookback window.
    pub shared_matches: u32,
    /// Detected `petgraph` ring / connected-component size (`2` for isolated pairs, `>= 3` for rings).
    pub cluster_size: u32,
    /// Timestamp when this pair was detected by the analyzer.
    pub detected_at: DateTime<Utc>,
    /// Timestamp after which automatic separation expires unless re-flagged.
    pub expires_at: DateTime<Utc>,
    /// Timestamp when this separation record was last refreshed.
    pub updated_at: DateTime<Utc>,
}

impl SeparatedPairRecord {
    /// Returns `true` if this separation record is still active at `now`.
    pub fn is_active_at(&self, now: DateTime<Utc>) -> bool {
        self.expires_at > now
    }
}
