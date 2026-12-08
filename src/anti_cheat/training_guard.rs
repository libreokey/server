//! New-account training tier gate and same-network / same-device ranked [`MatchmakingGuard`].
//!
//! Enforces `libreokey/server#6`:
//! 1. **Training-tier gate**: Accounts must complete at least
//!    `matchmaking.training_matches_required` (default `10`) clean unranked/training matches
//!    before entering any ranked queue (for Duo queues, **both** primary and partner accounts
//!    must satisfy the threshold).
//! 2. **Same-network (`/24` IPv4, `/64` IPv6) & same-device block**: When
//!    `matchmaking.enforce_same_network_ranked_block` is enabled:
//!    - Duo partners sharing a `/24` IPv4, `/64` IPv6, or device fingerprint are rejected
//!      immediately at enqueue time with human-friendly
//!      [`ErrorCode::SameNetworkRankedRestricted`] / [`ErrorCode::SameDeviceRankedRestricted`].
//!    - Solo players sharing a `/24` IPv4, `/64` IPv6, or device fingerprint may queue
//!      independently, but [`MatchmakingGuard::allow_match`] ensures they are never seated at the
//!      same ranked table.

use std::sync::Arc;

use libreokey_protocol::{ErrorCode, ProtocolErrorPayload};
use serde::{Deserialize, Serialize};

use crate::anti_cheat::network::{NetworkIdentity, detect_group_conflict, detect_pair_conflict};
use crate::config::MatchmakingSection;
use crate::ranked::{
    CompositeGuard, MatchmakingGuard, QueueEntry, QueuedPlayer, RankedLadder, RankedQueueError,
    ShadowQueuePoolGuard,
};

/// Training-tier eligibility snapshot for an account attempting to enter Ranked matchmaking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrainingEligibility {
    /// Clean unranked/training matches completed by this account so far.
    pub clean_training_matches: u32,
    /// Required clean training matches configured by the server (default `10`).
    pub training_matches_required: u32,
    /// Remaining clean training matches required (`0` once eligible).
    pub remaining_matches: u32,
    /// `true` once `clean_training_matches >= training_matches_required`.
    pub is_ranked_eligible: bool,
}

impl TrainingEligibility {
    /// Evaluates training-tier progress against `training_matches_required`.
    pub const fn evaluate(clean_training_matches: u32, training_matches_required: u32) -> Self {
        let remaining_matches = training_matches_required.saturating_sub(clean_training_matches);
        Self {
            clean_training_matches,
            training_matches_required,
            remaining_matches,
            is_ranked_eligible: remaining_matches == 0,
        }
    }
}

/// [`MatchmakingGuard`] enforcing the new-account training match requirement and same-network
/// (`/24` IPv4 / `/64` IPv6) / same-device ranked seating block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrainingAndNetworkGuard {
    /// Clean unranked/training matches required before joining any ranked queue (`0` disables).
    pub training_matches_required: u32,
    /// Whether players on the same `/24` IPv4, `/64` IPv6, or device fingerprint are prevented
    /// from matching together in ranked games.
    pub enforce_same_network_block: bool,
}

impl TrainingAndNetworkGuard {
    /// Creates a [`TrainingAndNetworkGuard`] with explicit policy values.
    pub const fn new(training_matches_required: u32, enforce_same_network_block: bool) -> Self {
        Self {
            training_matches_required,
            enforce_same_network_block,
        }
    }

    /// Builds a [`TrainingAndNetworkGuard`] from [`MatchmakingSection`].
    pub const fn from_matchmaking_config(config: &MatchmakingSection) -> Self {
        Self {
            training_matches_required: config.training_matches_required,
            enforce_same_network_block: config.enforce_same_network_ranked_block,
        }
    }

    fn check_training_requirement(
        &self,
        player: &QueuedPlayer,
        target: &'static str,
    ) -> Result<(), RankedQueueError> {
        let eligibility = TrainingEligibility::evaluate(
            player.clean_training_matches,
            self.training_matches_required,
        );
        if eligibility.is_ranked_eligible {
            return Ok(());
        }

        let payload = ProtocolErrorPayload::from_code(ErrorCode::TrainingMatchesRequired)
            .with_detail(
                "required_matches",
                eligibility.training_matches_required.to_string(),
            )
            .with_detail(
                "completed_matches",
                eligibility.clean_training_matches.to_string(),
            )
            .with_detail("remaining_matches", eligibility.remaining_matches.to_string())
            .with_detail("affected_player", target)
            .with_fallback_messages(
                format!(
                    "Sıralamalı masalara katılmak için {} temiz hazırlık maçı tamamlamalısınız (kalan: {}).",
                    eligibility.training_matches_required, eligibility.remaining_matches
                ),
                format!(
                    "You must complete {} clean training matches before joining ranked tables (remaining: {}).",
                    eligibility.training_matches_required, eligibility.remaining_matches
                ),
            );
        Err(RankedQueueError::protocol_rejected(payload))
    }

    fn identity_of(player: &QueuedPlayer) -> NetworkIdentity {
        NetworkIdentity::from_parts(player.client_ip, player.device_fingerprint_hash.clone())
    }
}

impl Default for TrainingAndNetworkGuard {
    fn default() -> Self {
        Self::from_matchmaking_config(&MatchmakingSection::default())
    }
}

impl MatchmakingGuard for TrainingAndNetworkGuard {
    fn validate_entry(
        &self,
        _ladder: RankedLadder,
        entry: &QueueEntry,
    ) -> Result<(), RankedQueueError> {
        match entry {
            QueueEntry::Solo { player, .. } => {
                self.check_training_requirement(player, "self")?;
            }
            QueueEntry::Duo {
                primary, partner, ..
            } => {
                self.check_training_requirement(primary, "self")?;
                self.check_training_requirement(partner, "partner")?;

                if self.enforce_same_network_block {
                    let primary_net = Self::identity_of(primary);
                    let partner_net = Self::identity_of(partner);
                    if let Some(conflict) = detect_pair_conflict(&primary_net, &partner_net) {
                        return Err(RankedQueueError::protocol_rejected(
                            conflict.to_protocol_error(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn allow_match(&self, _ladder: RankedLadder, seats: &[&QueuedPlayer; 4]) -> bool {
        if !self.enforce_same_network_block {
            return true;
        }
        let identities = [
            Self::identity_of(seats[0]),
            Self::identity_of(seats[1]),
            Self::identity_of(seats[2]),
            Self::identity_of(seats[3]),
        ];
        detect_group_conflict(&identities).is_none()
    }
}

/// Builds the default production [`MatchmakingGuard`] chain from [`MatchmakingSection`],
/// combining [`ShadowQueuePoolGuard`] and [`TrainingAndNetworkGuard`].
pub fn build_default_ranked_guard(config: &MatchmakingSection) -> Arc<dyn MatchmakingGuard> {
    Arc::new(CompositeGuard::new(vec![
        Arc::new(ShadowQueuePoolGuard),
        Arc::new(TrainingAndNetworkGuard::from_matchmaking_config(config)),
    ]))
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use uuid::Uuid;

    use crate::ranked::SkillRating;

    use super::*;

    fn player_with(
        name: &str,
        training: u32,
        ip: Option<&str>,
        device_fp: Option<&str>,
    ) -> QueuedPlayer {
        let mut player = QueuedPlayer::new(Uuid::new_v4(), name, SkillRating::default_rating());
        player.clean_training_matches = training;
        player.client_ip = ip.map(|raw| raw.parse().unwrap());
        player.device_fingerprint_hash = device_fp.map(str::to_owned);
        player
    }

    #[test]
    fn rejects_solo_and_duo_entries_below_training_threshold() {
        let guard = TrainingAndNetworkGuard::new(10, true);
        let now = Utc::now();

        let rookie = player_with("rookie", 9, Some("198.51.100.1"), Some("fp-1"));
        let err = guard
            .validate_entry(RankedLadder::ClassicSolo, &QueueEntry::solo(rookie, now))
            .expect_err("9 matches must be rejected when 10 are required");
        match err {
            RankedQueueError::ProtocolRejected(payload) => {
                assert_eq!(payload.code, ErrorCode::TrainingMatchesRequired);
                assert_eq!(
                    payload.details.get("remaining_matches").map(String::as_str),
                    Some("1")
                );
                assert_eq!(
                    payload.details.get("affected_player").map(String::as_str),
                    Some("self")
                );
            }
            other => panic!("expected ProtocolRejected, got {other:?}"),
        }

        let veteran = player_with("vet", 10, Some("198.51.100.1"), Some("fp-vet"));
        let partner_rookie = player_with("newbie", 3, Some("203.0.113.2"), Some("fp-new"));
        let duo_err = guard
            .validate_entry(
                RankedLadder::ClassicPartnership,
                &QueueEntry::duo(veteran, partner_rookie, now),
            )
            .expect_err("duo partner with <10 training matches must be rejected");
        match duo_err {
            RankedQueueError::ProtocolRejected(payload) => {
                assert_eq!(payload.code, ErrorCode::TrainingMatchesRequired);
                assert_eq!(
                    payload.details.get("remaining_matches").map(String::as_str),
                    Some("7")
                );
                assert_eq!(
                    payload.details.get("affected_player").map(String::as_str),
                    Some("partner")
                );
            }
            other => panic!("expected ProtocolRejected, got {other:?}"),
        }
    }

    #[test]
    fn rejects_same_network_and_same_device_duo_at_enqueue_time() {
        let guard = TrainingAndNetworkGuard::new(10, true);
        let now = Utc::now();

        let a = player_with("a", 12, Some("198.51.100.10"), Some("fp-a"));
        let b_same_net = player_with("b", 12, Some("198.51.100.88"), Some("fp-b"));
        let err = guard
            .validate_entry(
                RankedLadder::Okey101Partnership,
                &QueueEntry::duo(a.clone(), b_same_net, now),
            )
            .expect_err("same /24 duo must be rejected immediately");
        match err {
            RankedQueueError::ProtocolRejected(payload) => {
                assert_eq!(payload.code, ErrorCode::SameNetworkRankedRestricted);
                assert_eq!(
                    payload.fallback_tr,
                    "Aynı ağdaki oyuncular sıralamalı masalarda birlikte oynayamaz"
                );
            }
            other => panic!("expected ProtocolRejected, got {other:?}"),
        }

        let c_same_dev = player_with("c", 12, Some("203.0.113.40"), Some("fp-a"));
        let err_dev = guard
            .validate_entry(
                RankedLadder::Okey101Partnership,
                &QueueEntry::duo(a, c_same_dev, now),
            )
            .expect_err("same device duo must be rejected immediately");
        match err_dev {
            RankedQueueError::ProtocolRejected(payload) => {
                assert_eq!(payload.code, ErrorCode::SameDeviceRankedRestricted);
            }
            other => panic!("expected ProtocolRejected, got {other:?}"),
        }
    }

    #[test]
    fn allow_match_blocks_same_subnet_or_device_unless_disabled() {
        let strict = TrainingAndNetworkGuard::new(10, true);
        let relaxed = TrainingAndNetworkGuard::new(10, false);

        let p1 = player_with("p1", 10, Some("198.51.100.1"), Some("fp-1"));
        let p2 = player_with("p2", 10, Some("198.51.101.2"), Some("fp-2"));
        let p3 = player_with("p3", 10, Some("198.51.102.3"), Some("fp-3"));
        let p4 = player_with("p4", 10, Some("198.51.103.4"), Some("fp-4"));
        assert!(strict.allow_match(RankedLadder::ClassicSolo, &[&p1, &p2, &p3, &p4]));

        let p4_same_v4 = player_with("p4_v4", 10, Some("198.51.100.250"), Some("fp-4"));
        assert!(!strict.allow_match(RankedLadder::ClassicSolo, &[&p1, &p2, &p3, &p4_same_v4]));
        assert!(relaxed.allow_match(RankedLadder::ClassicSolo, &[&p1, &p2, &p3, &p4_same_v4]));

        let v6_a = player_with("v6a", 10, Some("2001:db8:1:2::10"), Some("fp-v6a"));
        let v6_b = player_with("v6b", 10, Some("2001:db8:1:2::99"), Some("fp-v6b"));
        assert!(!strict.allow_match(RankedLadder::ClassicSolo, &[&v6_a, &p2, &p3, &v6_b]));

        let same_fp = player_with("same_fp", 10, Some("198.51.109.9"), Some("fp-2"));
        assert!(!strict.allow_match(RankedLadder::ClassicSolo, &[&p1, &p2, &p3, &same_fp]));
    }
}
