//! Anti-cheat, bot/anomaly detection, and self-healing Shadow Queue policies for LibreOkey.
//!
//! Submodules:
//! - [`network`]: IPv4 `/24` and IPv6 `/64` (including IPv4-mapped IPv6) subnet normalization,
//!   device fingerprint matching, and table-kind-aware conflict detection (bypassed on
//!   [`libreokey_protocol::TableKind::FriendTable`] so households/LAN friends can play together)
//! - [`training_guard`]: New-account training tier gate (default 10 clean unranked matches before
//!   ranked entry) and same-network/same-device [`crate::ranked::MatchmakingGuard`] implementation
//! - [`detectors`]: Pure bot/anomaly detectors covering move timing variance, 24-hour continuous
//!   play, desktop pointer linearity, mobile touch spatial/temporal entropy, win-rate/fast-finish
//!   outliers, and server CSPRNG chi-square uniformity health monitoring
//! - [`store`]: PostgreSQL and in-memory persistence seam for `anti_cheat_events` and
//!   `account_trust_recovery` (`0003_anomaly_shadow_queue.sql`)
//! - [`shadow_queue`]: Silent Shadow Queue placement (no permanent bans) and automatic clean-play
//!   trust score recovery
//! - [`api`]: Authenticated `POST /api/v1/telemetry/match` Axum endpoint returning neutral
//!   acknowledgements without leaking Shadow Queue status

pub mod api;
pub mod detectors;
pub mod network;
pub mod shadow_queue;
pub mod store;
pub mod training_guard;

pub use api::{
    TelemetryApiError, TelemetryApiErrorBody, TelemetryIngestResponse, telemetry_router,
};
pub use detectors::{
    RngHealthMonitor, RngHealthReport, WinAndFinishTracker, evaluate_continuous_play,
    evaluate_input_summary, evaluate_telemetry_batch, evaluate_timing_summary,
};
pub use network::{
    NetworkConflict, NetworkIdentity, NetworkPrefix, detect_group_conflict,
    detect_incoming_conflict, detect_pair_conflict, table_kind_enforces_network_guard,
};
pub use shadow_queue::{
    ShadowQueueError, ShadowQueueService, db_trust_to_telemetry, telemetry_delta_to_db,
};
pub use store::{
    AntiCheatStore, AntiCheatStoreError, InMemoryAntiCheatStore, PostgresAntiCheatStore,
    TrustRecoveryRecord,
};
pub use training_guard::{
    TrainingAndNetworkGuard, TrainingEligibility, build_default_ranked_guard,
};
