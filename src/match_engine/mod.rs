//! Authoritative multiplayer match engine, CSPRNG dealing, zero-leakage fan-out, public table
//! browser, `OKY-XXXX` friend tables, quick chat with cooldown/mute, and disconnect grace / server
//! AI takeover lifecycle for LibreOkey.
//!
//! Submodules:
//! - [`session`]: Per-table authoritative state machine ([`TableSession`]) wrapping
//!   [`libreokey_classic::ClassicState`] and [`libreokey_101::Okey101State`], strict viewer-scoped
//!   projection/event redaction via [`libreokey_view`], zero-leakage AI moves via [`libreokey_ai`],
//!   hashed table passwords, quick-chat cooldown/mute tracking, and round-event capture for
//!   server-verified achievements.
//! - [`manager`]: Concurrent [`MatchManager`] registry coordinating table browser filtering,
//!   collision-checked `OKY-XXXX` room codes, per-seat outbound WebSocket channels, disconnect
//!   grace timers, turn timeouts, background AI turn driving, and post-round achievement & ranked
//!   OpenSkill dispatch.

pub mod manager;
pub mod session;

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libreokey_achievements::RarestBadgeSelection;
use libreokey_ai::AiDifficulty;
use libreokey_core::{GameRng, OsCsprng, SeededRng, VariantId};
use libreokey_protocol::{AccountId, DEFAULT_QUICK_CHAT_COOLDOWN_MS, ServerEnvelope};
use tokio::sync::mpsc;

use crate::config::ServerConfig;

pub use manager::{CreatedRankedMatch, MatchManager};
pub use session::{
    ActiveGameState, CompletedRoundData, CompletedRoundParticipant, HashedTablePassword,
    HumanConnectionState, OutboundDelivery, RankedSeatAssignment, RankedSeatInit,
    RankedStartOutcome, RawRoundEvents, ReconnectOutcome, SeatSlot, TableSession,
    matches_table_browser_filter,
};

/// Default pacing delay between consecutive server-driven AI moves in production.
pub const DEFAULT_AI_STEP_DELAY: Duration = Duration::from_millis(250);

/// Unique server-assigned identifier for a single live WebSocket connection.
///
/// Tracking each socket with a distinct [`ConnectionId`] ensures that a late TCP drop from an
/// older WebSocket never disconnects a player who has already reconnected on a newer socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionId(pub u64);

/// Outbound server-to-client push channel bound to a single connected human seat.
pub type SeatSender = mpsc::UnboundedSender<ServerEnvelope>;

/// Authenticated human player identity passed from the WebSocket layer into [`MatchManager`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlayerIdentity {
    /// Stable account identifier from central authentication.
    pub account_id: AccountId,
    /// Canonical display username shown in table snapshots.
    pub username: String,
    /// Player's rarest server-verified online achievement badge, if any.
    pub rarest_badge: Option<RarestBadgeSelection>,
    /// Observed client IP address (masked to `/24` IPv4 or `/64` IPv6 for anti-collusion seating).
    pub client_ip: Option<IpAddr>,
    /// Hashed client device fingerprint for same-device seating checks on public/ranked tables.
    pub device_fingerprint_hash: Option<String>,
}

impl PlayerIdentity {
    /// Creates a [`PlayerIdentity`] with no rarest badge or network identity attached.
    pub fn new(account_id: AccountId, username: impl Into<String>) -> Self {
        Self {
            account_id,
            username: username.into(),
            rarest_badge: None,
            client_ip: None,
            device_fingerprint_hash: None,
        }
    }

    /// Attaches a computed rarest online achievement badge to this identity.
    pub fn with_rarest_badge(mut self, badge: Option<RarestBadgeSelection>) -> Self {
        self.rarest_badge = badge;
        self
    }

    /// Attaches client IP and hashed device fingerprint metadata for anti-collusion seating checks.
    pub fn with_network_identity(
        mut self,
        client_ip: Option<IpAddr>,
        device_fingerprint_hash: Option<String>,
    ) -> Self {
        self.client_ip = client_ip;
        self.device_fingerprint_hash = device_fingerprint_hash;
        self
    }
}

/// Concrete [`GameRng`] seam for authoritative dealing and server-side AI tie-breaking.
///
/// Production matches MUST use [`MatchRng::OsCsprng`] backed by [`OsCsprng`]. Deterministic
/// [`MatchRng::Seeded`] is intended strictly for reproducible unit and integration tests.
#[derive(Debug, Clone)]
pub enum MatchRng {
    /// Operating-system cryptographically secure RNG (`getrandom`), default in production.
    OsCsprng(OsCsprng),
    /// Deterministic RFC 8439 ChaCha20 RNG for reproducible automated tests.
    Seeded(SeededRng),
}

impl GameRng for MatchRng {
    fn next_u64(&mut self) -> u64 {
        match self {
            Self::OsCsprng(rng) => rng.next_u64(),
            Self::Seeded(rng) => rng.next_u64(),
        }
    }

    fn next_u32(&mut self) -> u32 {
        match self {
            Self::OsCsprng(rng) => rng.next_u32(),
            Self::Seeded(rng) => rng.next_u32(),
        }
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        match self {
            Self::OsCsprng(rng) => rng.fill_bytes(dest),
            Self::Seeded(rng) => rng.fill_bytes(dest),
        }
    }
}

/// Provider supplying a [`MatchRng`] stream whenever a round is dealt or an AI steps.
pub trait MatchRngProvider: Send + Sync {
    /// Produces a [`MatchRng`] stream for an authoritative dealing or AI decision operation.
    fn next_rng(&self) -> MatchRng;
}

/// Production [`MatchRngProvider`] backed exclusively by the OS CSPRNG ([`OsCsprng`]).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsCsprngProvider;

impl MatchRngProvider for OsCsprngProvider {
    fn next_rng(&self) -> MatchRng {
        MatchRng::OsCsprng(OsCsprng::new())
    }
}

/// Deterministic [`MatchRngProvider`] backed by [`SeededRng`] strictly for automated tests.
#[derive(Debug)]
pub struct SeededRngProvider {
    next_seed: AtomicU64,
}

impl SeededRngProvider {
    /// Creates a deterministic RNG provider whose first stream uses `initial_seed` and increments
    /// by `1` for each subsequent call.
    pub const fn new(initial_seed: u64) -> Self {
        Self {
            next_seed: AtomicU64::new(initial_seed),
        }
    }
}

impl MatchRngProvider for SeededRngProvider {
    fn next_rng(&self) -> MatchRng {
        let seed = self.next_seed.fetch_add(1, Ordering::Relaxed);
        MatchRng::Seeded(SeededRng::from_u64(seed))
    }
}

/// Timing and variant policy for [`MatchManager`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchManagerConfig {
    /// Okey variants enabled on this server (enforced on `CreateTable`).
    pub supported_variants: Vec<VariantId>,
    /// Fallback per-turn timeout when a table uses default timing.
    pub default_turn_timeout: Duration,
    /// Optional fixed turn timeout override (intended for fast timeout integration tests).
    pub turn_timeout_override: Option<Duration>,
    /// Disconnect grace window before a disconnected human seat transitions to server AI takeover.
    pub disconnect_grace: Duration,
    /// Delay inserted between consecutive server AI steps so clients can observe transitions.
    pub ai_step_delay: Duration,
    /// Per-player anti-spam cooldown enforced between quick-chat broadcasts.
    pub quick_chat_cooldown: Duration,
    /// Prevents players sharing the same `/24` IPv4, `/64` IPv6, or device fingerprint from
    /// sitting together at `PublicCasual` and `Ranked` tables (always bypassed on `FriendTable`).
    pub enforce_same_network_block: bool,
}

impl MatchManagerConfig {
    /// Builds production [`MatchManagerConfig`] from [`ServerConfig`].
    pub fn from_server_config(config: &ServerConfig) -> Self {
        Self {
            supported_variants: config.server.supported_variants.clone(),
            default_turn_timeout: Duration::from_secs(u64::from(
                config.matchmaking.turn_timeout_secs,
            )),
            turn_timeout_override: None,
            disconnect_grace: Duration::from_secs(config.matchmaking.disconnect_grace_secs),
            ai_step_delay: DEFAULT_AI_STEP_DELAY,
            quick_chat_cooldown: Duration::from_millis(DEFAULT_QUICK_CHAT_COOLDOWN_MS),
            enforce_same_network_block: config.matchmaking.enforce_same_network_ranked_block,
        }
    }

    /// Resolves the effective turn timeout duration for a table configured with `turn_timeout_secs`.
    pub fn effective_turn_timeout(&self, turn_timeout_secs: u16) -> Duration {
        if let Some(override_dur) = self.turn_timeout_override {
            return override_dur;
        }
        if turn_timeout_secs == 0 {
            self.default_turn_timeout
        } else {
            Duration::from_secs(u64::from(turn_timeout_secs))
        }
    }
}

impl Default for MatchManagerConfig {
    fn default() -> Self {
        Self::from_server_config(&ServerConfig::default())
    }
}

/// Parses an optional wire difficulty label (`"easy"`, `"medium"`, `"hard"`) into [`AiDifficulty`].
///
/// Unknown or omitted labels safely default to [`AiDifficulty::Medium`].
pub fn parse_ai_difficulty(label: Option<&str>) -> AiDifficulty {
    match label.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("easy") => AiDifficulty::Easy,
        Some("hard") => AiDifficulty::Hard,
        _ => AiDifficulty::Medium,
    }
}

/// Returns the current Unix epoch timestamp in milliseconds.
pub(crate) fn current_unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur| u64::try_from(dur.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Adds `duration` to `now_ms`, saturating at `u64::MAX`.
pub(crate) fn deadline_ms_after(now_ms: u64, duration: Duration) -> u64 {
    let delta = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
    now_ms.saturating_add(delta)
}
