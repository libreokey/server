//! Anti-cheat and matchmaking integrity policies for LibreOkey.
//!
//! Submodules:
//! - [`network`]: IPv4 `/24` and IPv6 `/64` (including IPv4-mapped IPv6) subnet normalization,
//!   device fingerprint matching, and table-kind-aware conflict detection (bypassed on
//!   [`libreokey_protocol::TableKind::FriendTable`] so households/LAN friends can play together)
//! - [`training_guard`]: New-account training tier gate (default 10 clean unranked matches before
//!   ranked entry) and same-network/same-device [`crate::ranked::MatchmakingGuard`] implementation

pub mod network;
pub mod training_guard;

pub use network::{
    NetworkConflict, NetworkIdentity, NetworkPrefix, detect_group_conflict,
    detect_incoming_conflict, detect_pair_conflict, table_kind_enforces_network_guard,
};
pub use training_guard::{
    TrainingAndNetworkGuard, TrainingEligibility, build_default_ranked_guard,
};
