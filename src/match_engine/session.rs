//! Authoritative per-table match session state machine, zero-leakage projection/redaction,
//! hashed table passwords, quick-chat cooldown/mute, round-event capture for achievements,
//! and disconnect/AI-takeover/reclaim transitions.

use std::collections::BTreeSet;
use std::fmt;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};

use libreokey_101::{
    Okey101, Okey101Action, Okey101Config, Okey101Error, Okey101Event, Okey101State,
};
use libreokey_achievements::RarestBadgeSelection;
use libreokey_ai::{AiDifficulty, AiError, SuggestedAction, choose_action};
use libreokey_classic::{
    ClassicAction, ClassicConfig, ClassicError, ClassicEvent, ClassicOkey, ClassicState,
};
use libreokey_core::{GameRng, OkeyVariant, OsCsprng, PlayMode, Seat, VariantId};
use libreokey_protocol::{
    AccountId, ErrorCode, GameActionPayload, MatchEventsBroadcast, MatchStateSync,
    MuteStateUpdated, PlayerConnectionChanged, ProtocolErrorPayload, QuickChatBroadcast,
    QuickChatPhrase, ROOM_CODE_ALPHABET, ROOM_CODE_PREFIX, ROOM_CODE_SUFFIX_LEN, ReconnectToken,
    Reconnected, RequestId, RoomCode, SeatConnectionStatus, SeatOccupancy, SeatOccupant,
    ServerEnvelope, TableBrowserFilter, TableId, TableJoined, TableKind, TableLeft,
    TableRuleConfig, TableSnapshot, TableSummary, TableUpdated,
};
use libreokey_view::{
    PlayerEvent, PlayerView, filter_classic_events, filter_okey101_events, project_classic_view,
    project_okey101_view,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::task::AbortHandle;
use tracing::warn;

use crate::achievements::CompletedRoundSnapshot;
use crate::anti_cheat::{
    NetworkIdentity, detect_group_conflict, detect_incoming_conflict,
    table_kind_enforces_network_guard,
};
use crate::auth::constant_time_eq;
use crate::match_engine::{
    ConnectionId, MatchRng, PlayerIdentity, SeatSender, deadline_ms_after, parse_ai_difficulty,
};
use crate::ranked::{CompletedRankedSeat, RankedLadder};

/// Number of CSPRNG bytes in a generated single-table reconnect token (256 bits).
pub const RECONNECT_TOKEN_BYTES: usize = 32;

const TABLE_PASSWORD_DOMAIN: &[u8] = b"libreokey:table-password:v1:";
const TABLE_PASSWORD_SALT_BYTES: usize = 16;

/// Salted SHA-256 hash of an optional table join password.
///
/// Plaintext table passwords are never stored in memory or emitted over the wire; [`fmt::Debug`]
/// is redacted so hashes and salts never appear in structured server logs either.
#[derive(Clone, PartialEq, Eq)]
pub struct HashedTablePassword {
    salt: [u8; TABLE_PASSWORD_SALT_BYTES],
    digest: [u8; 32],
}

impl HashedTablePassword {
    /// Hashes `plaintext` with a fresh 128-bit OS CSPRNG salt and domain-separated SHA-256.
    pub fn hash(plaintext: &str) -> Self {
        let mut salt = [0_u8; TABLE_PASSWORD_SALT_BYTES];
        let mut rng = OsCsprng::new();
        rng.fill_bytes(&mut salt);
        let digest = compute_table_password_digest(&salt, plaintext);
        Self { salt, digest }
    }

    /// Verifies `candidate` against this stored salted hash in constant time.
    pub fn verify(&self, candidate: &str) -> bool {
        let computed = compute_table_password_digest(&self.salt, candidate);
        self.digest.ct_eq(&computed).into()
    }
}

impl fmt::Debug for HashedTablePassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HashedTablePassword([REDACTED])")
    }
}

fn compute_table_password_digest(
    salt: &[u8; TABLE_PASSWORD_SALT_BYTES],
    plaintext: &str,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(TABLE_PASSWORD_DOMAIN);
    hasher.update(salt);
    hasher.update(plaintext.as_bytes());
    hasher.finalize().into()
}

/// Single outbound [`ServerEnvelope`] queued for delivery to a connected human WebSocket channel.
#[derive(Debug, Clone)]
pub struct OutboundDelivery {
    /// Target seat's WebSocket outbound channel.
    pub sender: SeatSender,
    /// Protocol envelope scoped strictly to that seat.
    pub envelope: ServerEnvelope,
}

impl OutboundDelivery {
    /// Dispatches this envelope to the seat's outbound channel (ignoring closed receivers).
    pub fn send(self) {
        let _ = self.sender.send(self.envelope);
    }
}

/// Active socket handle currently attached to a human seat.
#[derive(Debug, Clone)]
pub struct ActiveConnection {
    /// Unique identifier of the live WebSocket connection.
    pub conn_id: ConnectionId,
    /// Outbound message channel for pushing server envelopes to the socket.
    pub sender: SeatSender,
}

/// Connection and temporary AI-takeover lifecycle state of a seated human player.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HumanConnectionState {
    /// Human player is actively connected and controls this seat.
    Connected,
    /// Human player disconnected and is within the reconnect grace window before AI takeover.
    DisconnectedGrace {
        /// Unix timestamp in milliseconds when the grace window expires.
        grace_ends_ms: u64,
        /// Monotonic generation guarding against stale grace-timer expirations.
        generation: u64,
    },
    /// Grace window expired and a server-side AI bot temporarily controls this seat.
    AiTakeover {
        /// Difficulty tier of the stand-in AI bot.
        ai_difficulty: AiDifficulty,
    },
}

/// Human participant captured when an online round completes for server-verified achievement
/// evaluation.
#[derive(Debug, Clone)]
pub struct CompletedRoundParticipant {
    /// Seat occupied by the human player.
    pub seat: Seat,
    /// Stable account identifier of the human player.
    pub account_id: AccountId,
    /// Active outbound WebSocket channel at the time the round finished, if connected.
    pub sender: Option<SeatSender>,
}

/// Complete authoritative round payload extracted once per finished round for online achievement
/// evaluation.
#[derive(Debug, Clone)]
pub struct CompletedRoundData {
    /// Table where the round completed.
    pub table_id: TableId,
    /// Table classification (`PublicCasual`, `FriendTable`, or `Ranked`).
    pub table_kind: TableKind,
    /// Play mode (`Solo` or `Partnership`).
    pub play_mode: PlayMode,
    /// Ranked ladder identifier when `table_kind == TableKind::Ranked`.
    pub ranked_ladder: Option<RankedLadder>,
    /// UTC timestamp when the match round started.
    pub started_at: DateTime<Utc>,
    /// Variant-specific complete round events and authoritative round summary.
    pub round: CompletedRoundSnapshot,
    /// Eligible seated human participants (excludes permanent AI bots and `AiTakeover` seats).
    pub human_seats: Vec<CompletedRoundParticipant>,
    /// All 4 seat owners for ranked OpenSkill & leaderboard persistence (includes `AiTakeover`).
    pub ranked_seats: Vec<CompletedRankedSeat>,
}

/// Input seating descriptor for one seat of a newly popped ranked match.
#[derive(Debug, Clone)]
pub struct RankedSeatInit {
    /// Authenticated player identity to seat at this position.
    pub player: PlayerIdentity,
    /// Live WebSocket connection if currently attached on `/ws`.
    pub connection: Option<ActiveConnection>,
}

/// Per-seat assignment and CSPRNG reconnect token returned when a ranked match starts.
#[derive(Debug, Clone)]
pub struct RankedSeatAssignment {
    /// Assigned seat (`South`, `East`, `North`, `West`).
    pub seat: Seat,
    /// Owning human account identifier.
    pub account_id: AccountId,
    /// Single-table CSPRNG reconnect token allowing `/ws` reclaim via `ReconnectTable`.
    pub reconnect_token: ReconnectToken,
}

/// Outcome of creating and immediately starting a 4-player [`TableKind::Ranked`] session.
#[derive(Debug)]
pub struct RankedStartOutcome {
    /// Exact seat assignments in `Seat::ALL` order (`[South, East, North, West]`).
    pub assignments: [RankedSeatAssignment; 4],
    /// Viewer-scoped outbound envelopes for all currently connected WebSocket seats.
    pub deliveries: Vec<OutboundDelivery>,
    /// If `Some((turn_seq, timeout))`, arm a human turn-timeout timer.
    pub schedule_turn_timeout: Option<(u64, Duration)>,
    /// Disconnect-grace timers `(seat, generation)` to arm for seats without a live `/ws` socket.
    pub schedule_graces: Vec<(Seat, u64)>,
    /// If `true`, start the background AI driver.
    pub start_ai_driver: bool,
    /// If `true`, the round concluded immediately.
    pub round_finished: bool,
}

/// Authoritative seat occupancy stored inside a [`TableSession`].
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum SeatSlot {
    /// Seat is currently vacant.
    Empty,
    /// Seat belongs to an authenticated human account (currently connected, in grace, or under
    /// temporary server AI takeover while preserving reclaim rights and mute preferences).
    Human {
        /// Stable account identifier of the seat owner.
        account_id: AccountId,
        /// Public display username of the seat owner.
        username: String,
        /// Player's rarest server-verified online achievement badge, if any.
        rarest_badge: Option<RarestBadgeSelection>,
        /// CSPRNG single-table reconnect token bound strictly to `(table_id, account_id, seat)`.
        reconnect_token: ReconnectToken,
        /// Active WebSocket connection, or `None` while disconnected.
        connection: Option<ActiveConnection>,
        /// Current connection / grace / AI-takeover status.
        status: HumanConnectionState,
        /// Monotonic generation incremented on every disconnect/reconnect transition.
        grace_generation: u64,
        /// Seats muted by this player for quick-chat broadcasts (preserved across reconnects).
        muted_seats: BTreeSet<Seat>,
        /// Monotonic instant of this player's last accepted quick-chat broadcast.
        last_quick_chat_at: Option<Instant>,
        /// Normalized `/24` IPv4 / `/64` IPv6 prefix and hashed device fingerprint.
        network_identity: NetworkIdentity,
    },
    /// Seat is permanently filled by a server-side AI bot (not reclaimable by a human).
    AiBot {
        /// Difficulty tier of the AI bot.
        difficulty: AiDifficulty,
    },
}

impl SeatSlot {
    /// Converts this seat slot into the wire [`SeatOccupant`] representation.
    pub fn to_occupant(&self) -> SeatOccupant {
        match self {
            Self::Empty => SeatOccupant::Empty,
            Self::Human {
                account_id,
                username,
                rarest_badge,
                status,
                ..
            } => match status {
                HumanConnectionState::Connected => SeatOccupant::Human {
                    account_id: account_id.clone(),
                    username: username.clone(),
                    connected: true,
                    rarest_badge: rarest_badge.clone(),
                },
                HumanConnectionState::DisconnectedGrace { .. } => SeatOccupant::Human {
                    account_id: account_id.clone(),
                    username: username.clone(),
                    connected: false,
                    rarest_badge: rarest_badge.clone(),
                },
                HumanConnectionState::AiTakeover { ai_difficulty } => SeatOccupant::AiBot {
                    difficulty: ai_difficulty.as_str().to_owned(),
                    replacing_account_id: Some(account_id.clone()),
                },
            },
            Self::AiBot { difficulty } => SeatOccupant::AiBot {
                difficulty: difficulty.as_str().to_owned(),
                replacing_account_id: None,
            },
        }
    }

    /// Returns `true` if a server-side AI bot should act on this seat's turns right now.
    pub const fn is_ai_controlled(&self) -> bool {
        matches!(
            self,
            Self::AiBot { .. }
                | Self::Human {
                    status: HumanConnectionState::AiTakeover { .. },
                    ..
                }
        )
    }

    /// Returns the AI difficulty for this seat if it is currently AI-controlled.
    pub const fn ai_difficulty(&self) -> Option<AiDifficulty> {
        match self {
            Self::AiBot { difficulty } => Some(*difficulty),
            Self::Human {
                status: HumanConnectionState::AiTakeover { ai_difficulty },
                ..
            } => Some(*ai_difficulty),
            _ => None,
        }
    }

    /// Returns the active outbound channel if a human is currently connected at this seat.
    pub fn active_sender(&self) -> Option<&SeatSender> {
        match self {
            Self::Human {
                connection: Some(conn),
                status: HumanConnectionState::Connected,
                ..
            } => Some(&conn.sender),
            _ => None,
        }
    }

    /// Returns the owning human [`AccountId`], if this seat belongs to a human account.
    pub fn owner_account_id(&self) -> Option<&AccountId> {
        match self {
            Self::Human { account_id, .. } => Some(account_id),
            _ => None,
        }
    }
}

/// Authoritative variant-specific round state held exclusively on the server.
#[derive(Debug, Clone)]
pub enum ActiveGameState {
    /// Authoritative Klasik (Düz) Okey round state.
    Classic(Box<ClassicState>),
    /// Authoritative 101 Okey round state.
    Okey101(Box<Okey101State>),
}

impl ActiveGameState {
    /// Returns the canonical variant slug (`"classic"` or `"okey101"`).
    pub const fn variant_slug(&self) -> &'static str {
        match self {
            Self::Classic(_) => VariantId::CLASSIC,
            Self::Okey101(_) => VariantId::OKEY_101,
        }
    }

    /// Returns the seat whose turn is currently active.
    pub fn current_turn(&self) -> Seat {
        match self {
            Self::Classic(state) => state.current_turn(),
            Self::Okey101(state) => state.current_turn(),
        }
    }

    /// Returns `true` if the active round has concluded.
    pub fn is_finished(&self) -> bool {
        match self {
            Self::Classic(state) => {
                matches!(state.phase(), libreokey_classic::TurnPhase::Finished)
            }
            Self::Okey101(state) => state.is_finished(),
        }
    }

    /// Projects this authoritative state strictly into a zero-leakage [`PlayerView`] for `viewer`.
    pub fn project_view(&self, viewer: Seat) -> PlayerView {
        match self {
            Self::Classic(state) => PlayerView::from(project_classic_view(state, viewer)),
            Self::Okey101(state) => PlayerView::from(project_okey101_view(state, viewer)),
        }
    }

    /// Chooses a legal move for `seat` strictly from its zero-leakage [`PlayerView`].
    ///
    /// Even server-side AI bots and timeout fallbacks never inspect hidden racks or the closed
    /// stock pile.
    pub fn choose_ai_action(
        &self,
        seat: Seat,
        difficulty: AiDifficulty,
        rng: &mut MatchRng,
    ) -> Result<GameActionPayload, AiError> {
        let view = self.project_view(seat);
        let suggested = choose_action(&view, difficulty, rng)?;
        Ok(match suggested {
            SuggestedAction::Classic(action) => GameActionPayload::from(action),
            SuggestedAction::Okey101(action) => GameActionPayload::from(action),
        })
    }

    /// Applies an authoritative gameplay action for `seat`, returning unredacted domain events
    /// ready for per-seat redaction or a typed [`ProtocolErrorPayload`] on rejection.
    pub fn apply_action(
        &mut self,
        seat: Seat,
        payload: GameActionPayload,
    ) -> Result<RawRoundEvents, Box<ProtocolErrorPayload>> {
        if self.is_finished() {
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::MatchAlreadyFinished,
            )));
        }

        match self {
            Self::Classic(state) => {
                let action = ClassicAction::try_from(payload).map_err(|err| {
                    Box::new(
                        ProtocolErrorPayload::from_code(ErrorCode::InvalidActionForVariant)
                            .with_detail("reason", err.to_string())
                            .with_detail("expected_variant", VariantId::CLASSIC),
                    )
                })?;
                let events = ClassicOkey
                    .apply_action(state, seat, action)
                    .map_err(map_classic_error)?;
                Ok(RawRoundEvents::Classic(events))
            }
            Self::Okey101(state) => {
                let action = Okey101Action::try_from(payload).map_err(|err| {
                    Box::new(
                        ProtocolErrorPayload::from_code(ErrorCode::InvalidActionForVariant)
                            .with_detail("reason", err.to_string())
                            .with_detail("expected_variant", VariantId::OKEY_101),
                    )
                })?;
                let events = Okey101
                    .apply_action(state, seat, action)
                    .map_err(map_okey101_error)?;
                Ok(RawRoundEvents::Okey101(events))
            }
        }
    }
}

/// Unredacted server-side domain events produced by starting a round or applying an action.
///
/// MUST always be passed through [`Self::filter_for_seat`] before serialization or transmission.
#[derive(Debug, Clone)]
pub enum RawRoundEvents {
    /// Klasik (Düz) Okey authoritative domain events.
    Classic(Vec<ClassicEvent>),
    /// 101 Okey authoritative domain events.
    Okey101(Vec<Okey101Event>),
}

impl RawRoundEvents {
    /// Redacts private stock-draw tiles for every seat other than the drawing seat via
    /// `libreokey-view`.
    pub fn filter_for_seat(&self, viewer: Seat) -> Vec<PlayerEvent> {
        match self {
            Self::Classic(events) => filter_classic_events(events, viewer)
                .into_iter()
                .map(PlayerEvent::from)
                .collect(),
            Self::Okey101(events) => filter_okey101_events(events, viewer)
                .into_iter()
                .map(PlayerEvent::from)
                .collect(),
        }
    }

    fn extend_from(&mut self, other: &Self) {
        match (self, other) {
            (Self::Classic(dst), Self::Classic(src)) => dst.extend(src.iter().cloned()),
            (Self::Okey101(dst), Self::Okey101(src)) => dst.extend(src.iter().cloned()),
            _ => {}
        }
    }
}

/// Outcome of a match-mutating operation telling [`crate::match_engine::MatchManager`] which
/// outbound frames to push and which timers/AI drivers to schedule.
#[derive(Debug)]
pub struct TransitionOutcome {
    /// Viewer-scoped outbound envelopes to send after releasing table locks.
    pub deliveries: Vec<OutboundDelivery>,
    /// If `Some((turn_seq, timeout))`, schedule a human turn-timeout timer for `turn_seq`.
    pub schedule_turn_timeout: Option<(u64, Duration)>,
    /// If `true`, ensure the background AI driver is running for this table.
    pub start_ai_driver: bool,
    /// If `true`, the active round has now finished.
    pub round_finished: bool,
}

/// Outcome of handling a human WebSocket disconnect on a [`TableSession`].
#[derive(Debug)]
pub struct DisconnectOutcome {
    /// Outbound notifications to push to remaining connected seats.
    pub deliveries: Vec<OutboundDelivery>,
    /// If `Some((seat, generation))`, schedule a disconnect-grace timer for `seat`.
    pub schedule_grace: Option<(Seat, u64)>,
    /// If `true`, the player was removed from a waiting table and their account mapping should be
    /// cleared.
    pub removed_from_waiting: bool,
    /// If `true`, no humans remain at a waiting table and the table should be removed.
    pub remove_table: bool,
}

/// Outcome of handling a `LeaveTable` request on a [`TableSession`].
#[derive(Debug)]
pub struct LeaveOutcome {
    /// Outbound replies and broadcasts to dispatch.
    pub deliveries: Vec<OutboundDelivery>,
    /// If `true`, the table has no remaining human owners and should be deleted.
    pub remove_table: bool,
    /// If `true`, the leaver's seat was handed to an AI bot on its active turn.
    pub start_ai_driver: bool,
}

/// Outcome of handling a `ReconnectTable` request on a [`TableSession`].
#[derive(Debug)]
pub struct ReconnectOutcome {
    /// Outbound `Reconnected`, `PlayerConnectionChanged(Reclaimed)`, and `TableUpdated` frames.
    pub deliveries: Vec<OutboundDelivery>,
    /// If `Some((turn_seq, timeout))`, arm a fresh human turn-timeout timer for the reclaimed seat.
    pub schedule_turn_timeout: Option<(u64, Duration)>,
}

/// Authoritative server-side state of a single lobby table and its active match.
#[derive(Debug)]
pub struct TableSession {
    /// Unique table identifier.
    pub table_id: TableId,
    /// Optional shareable `OKY-XXXX` room code (populated for friend tables).
    pub room_code: Option<RoomCode>,
    /// Display name chosen by the host.
    pub name: String,
    /// Casual, friend, or ranked table classification.
    pub kind: TableKind,
    /// Ranked ladder associated with this table when `kind == TableKind::Ranked`.
    pub ranked_ladder: Option<RankedLadder>,
    /// Normalized variant and gameplay rule configuration.
    pub rules: TableRuleConfig,
    /// UTC timestamp when the active round started, if started.
    pub started_at: Option<DateTime<Utc>>,
    /// Optional salted hash of the join password (plaintext is never stored).
    password_hash: Option<HashedTablePassword>,
    /// Whether the match has started.
    pub in_progress: bool,
    /// Account identifier of the current table host.
    pub host_account_id: AccountId,
    /// Seat occupancy in [`Seat::ALL`] order (`[South, East, North, West]`).
    pub seats: [SeatSlot; 4],
    /// Authoritative game state once [`Self::in_progress`] is `true`.
    pub game: Option<ActiveGameState>,
    /// Accumulated unredacted domain events for the active round (used for achievement evaluation).
    round_events: Option<RawRoundEvents>,
    /// Ensures round-end achievements are evaluated at most once per completed round.
    round_achievements_evaluated: bool,
    /// Monotonically increasing authoritative turn/event sequence number (`0` before start).
    pub turn_seq: u64,
    /// Current human turn deadline in Unix milliseconds, if a human seat is on turn.
    pub active_turn_deadline_ms: Option<u64>,
    /// Whether a background AI driver task is currently active for this table.
    pub ai_driver_active: bool,
    /// Abort handle for the currently armed human turn-timeout timer, if any.
    turn_timer_abort: Option<AbortHandle>,
    /// Per-seat abort handles for pending disconnect-grace timers.
    grace_timer_aborts: [Option<AbortHandle>; 4],
}

impl TableSession {
    /// Creates a new waiting table with `creator` seated at [`Seat::South`].
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        table_id: TableId,
        room_code: Option<RoomCode>,
        name: String,
        kind: TableKind,
        password_hash: Option<HashedTablePassword>,
        rules: TableRuleConfig,
        creator: PlayerIdentity,
        conn_id: ConnectionId,
        sender: SeatSender,
    ) -> (Self, TableJoined) {
        let reconnect_token = generate_reconnect_token();
        let host_account_id = creator.account_id.clone();

        let creator_network =
            NetworkIdentity::from_parts(creator.client_ip, creator.device_fingerprint_hash);
        let seats = [
            SeatSlot::Human {
                account_id: creator.account_id,
                username: creator.username,
                rarest_badge: creator.rarest_badge,
                reconnect_token: reconnect_token.clone(),
                connection: Some(ActiveConnection { conn_id, sender }),
                status: HumanConnectionState::Connected,
                grace_generation: 0,
                muted_seats: BTreeSet::new(),
                last_quick_chat_at: None,
                network_identity: creator_network,
            },
            SeatSlot::Empty,
            SeatSlot::Empty,
            SeatSlot::Empty,
        ];

        let ranked_ladder = if kind == TableKind::Ranked {
            RankedLadder::from_variant_and_mode(rules.variant_id.as_str(), rules.play_mode)
        } else {
            None
        };
        let session = Self {
            table_id,
            room_code,
            name,
            kind,
            ranked_ladder,
            rules,
            started_at: None,
            password_hash,
            in_progress: false,
            host_account_id,
            seats,
            game: None,
            round_events: None,
            round_achievements_evaluated: false,
            turn_seq: 0,
            active_turn_deadline_ms: None,
            ai_driver_active: false,
            turn_timer_abort: None,
            grace_timer_aborts: [None, None, None, None],
        };

        let joined = TableJoined {
            table: session.snapshot(),
            your_seat: Seat::South,
            reconnect_token,
        };
        (session, joined)
    }

    /// Creates a [`TableKind::Ranked`] session with all 4 human players seated at exact positions
    /// `[South, East, North, West]` (respecting `TeamA = [South, North]` and `TeamB = [East, West]`
    /// for partnerships) and immediately deals and starts the authoritative CSPRNG round.
    #[allow(clippy::too_many_arguments)]
    pub fn new_ranked_and_start(
        table_id: TableId,
        ladder: RankedLadder,
        rules: TableRuleConfig,
        seated: [RankedSeatInit; 4],
        enforce_same_network_block: bool,
        rng: &mut MatchRng,
        turn_timeout: Duration,
        disconnect_grace: Duration,
        now_ms: u64,
    ) -> Result<(Self, RankedStartOutcome), Box<ProtocolErrorPayload>> {
        if enforce_same_network_block {
            let identities = [
                NetworkIdentity::from_parts(
                    seated[0].player.client_ip,
                    seated[0].player.device_fingerprint_hash.clone(),
                ),
                NetworkIdentity::from_parts(
                    seated[1].player.client_ip,
                    seated[1].player.device_fingerprint_hash.clone(),
                ),
                NetworkIdentity::from_parts(
                    seated[2].player.client_ip,
                    seated[2].player.device_fingerprint_hash.clone(),
                ),
                NetworkIdentity::from_parts(
                    seated[3].player.client_ip,
                    seated[3].player.device_fingerprint_hash.clone(),
                ),
            ];
            if let Some(conflict) = detect_group_conflict(&identities) {
                return Err(Box::new(conflict.to_protocol_error()));
            }
        }
        let host_account_id = seated[0].player.account_id.clone();
        let mut schedule_graces = Vec::new();
        let mut assignments_vec = Vec::with_capacity(4);
        let mut seat_slots_vec = Vec::with_capacity(4);

        for (idx, init) in seated.into_iter().enumerate() {
            let seat = Seat::from_index(idx).expect("exactly 4 seats");
            let reconnect_token = generate_reconnect_token();
            let account_id = init.player.account_id;
            assignments_vec.push(RankedSeatAssignment {
                seat,
                account_id: account_id.clone(),
                reconnect_token: reconnect_token.clone(),
            });

            let (connection, status, grace_generation) = match init.connection {
                Some(conn) => (Some(conn), HumanConnectionState::Connected, 0),
                None => {
                    let grace_ends_ms = deadline_ms_after(now_ms, disconnect_grace);
                    schedule_graces.push((seat, 1));
                    (
                        None,
                        HumanConnectionState::DisconnectedGrace {
                            grace_ends_ms,
                            generation: 1,
                        },
                        1,
                    )
                }
            };

            let network_identity = NetworkIdentity::from_parts(
                init.player.client_ip,
                init.player.device_fingerprint_hash,
            );
            seat_slots_vec.push(SeatSlot::Human {
                account_id,
                username: init.player.username,
                rarest_badge: init.player.rarest_badge,
                reconnect_token,
                connection,
                status,
                grace_generation,
                muted_seats: BTreeSet::new(),
                last_quick_chat_at: None,
                network_identity,
            });
        }

        let seats: [SeatSlot; 4] = seat_slots_vec
            .try_into()
            .expect("ranked session always has 4 seats");
        let assignments: [RankedSeatAssignment; 4] = assignments_vec
            .try_into()
            .expect("ranked session always has 4 assignments");

        let starting_seat = Seat::ALL[rng.gen_range_u32(4) as usize];
        let (game, raw_events) = start_round_for_rules(&rules, starting_seat, rng)?;

        let mut session = Self {
            table_id,
            room_code: None,
            name: format!("Ranked {}", ladder.display_name_tr()),
            kind: TableKind::Ranked,
            ranked_ladder: Some(ladder),
            rules,
            started_at: Some(Utc::now()),
            password_hash: None,
            in_progress: true,
            host_account_id,
            seats,
            game: Some(game),
            round_events: Some(raw_events.clone()),
            round_achievements_evaluated: false,
            turn_seq: 1,
            active_turn_deadline_ms: None,
            ai_driver_active: false,
            turn_timer_abort: None,
            grace_timer_aborts: [None, None, None, None],
        };

        let (schedule_turn_timeout, start_ai_driver, round_finished) =
            session.refresh_turn_deadline(turn_timeout, now_ms);

        let snapshot = session.snapshot();
        let mut deliveries = Vec::with_capacity(16);
        for seat in Seat::ALL {
            if let Some(sender) = session.seats[seat.index()].active_sender().cloned() {
                deliveries.push(OutboundDelivery {
                    sender,
                    envelope: ServerEnvelope::new(TableJoined {
                        table: snapshot.clone(),
                        your_seat: seat,
                        reconnect_token: assignments[seat.index()].reconnect_token.clone(),
                    }),
                });
            }
        }
        session.push_match_fanout(&raw_events, None, &mut deliveries);

        Ok((
            session,
            RankedStartOutcome {
                assignments,
                deliveries,
                schedule_turn_timeout,
                schedule_graces,
                start_ai_driver,
                round_finished,
            },
        ))
    }

    /// Builds a wire-safe [`TableSnapshot`] for broadcast or direct replies.
    pub fn snapshot(&self) -> TableSnapshot {
        let seats = [
            SeatOccupancy {
                seat: Seat::South,
                occupant: self.seats[0].to_occupant(),
            },
            SeatOccupancy {
                seat: Seat::East,
                occupant: self.seats[1].to_occupant(),
            },
            SeatOccupancy {
                seat: Seat::North,
                occupant: self.seats[2].to_occupant(),
            },
            SeatOccupancy {
                seat: Seat::West,
                occupant: self.seats[3].to_occupant(),
            },
        ];

        TableSnapshot {
            table_id: self.table_id.clone(),
            room_code: self.room_code.clone(),
            name: self.name.clone(),
            kind: self.kind,
            rules: self.rules.clone(),
            has_password: self.password_hash.is_some(),
            in_progress: self.in_progress,
            host_account_id: self.host_account_id.clone(),
            seats,
        }
    }

    /// Returns the resolved [`AiDifficulty`] configured for bots and temporary AI takeover at this
    /// table.
    pub fn configured_ai_difficulty(&self) -> AiDifficulty {
        parse_ai_difficulty(self.rules.ai_difficulty.as_deref())
    }

    /// Returns `true` if a match has started and concluded.
    pub fn is_finished(&self) -> bool {
        self.game.as_ref().is_some_and(ActiveGameState::is_finished)
    }

    /// Finds the [`Seat`] owned by `account_id`, if any (including seats under temporary AI
    /// takeover).
    pub fn seat_of_account(&self, account_id: &AccountId) -> Option<Seat> {
        Seat::ALL
            .into_iter()
            .find(|&seat| self.seats[seat.index()].owner_account_id() == Some(account_id))
    }

    /// Updates the cached rarest online achievement badge for a human seat, returning `true` if
    /// the badge value changed.
    pub fn set_seat_rarest_badge(
        &mut self,
        seat: Seat,
        badge: Option<RarestBadgeSelection>,
    ) -> bool {
        if let SeatSlot::Human { rarest_badge, .. } = &mut self.seats[seat.index()]
            && *rarest_badge != badge
        {
            *rarest_badge = badge;
            return true;
        }
        false
    }

    /// Extracts [`CompletedRoundData`] once when the active round finishes so online achievements
    /// can be evaluated asynchronously outside the table mutex.
    pub fn take_completed_round_data(&mut self) -> Option<CompletedRoundData> {
        if !self.is_finished() || self.round_achievements_evaluated {
            return None;
        }

        let round = match (self.game.as_ref()?, self.round_events.as_ref()) {
            (ActiveGameState::Classic(state), Some(RawRoundEvents::Classic(events))) => {
                let summary = state.summary()?.clone();
                CompletedRoundSnapshot::Classic {
                    events: events.clone(),
                    summary,
                }
            }
            (ActiveGameState::Okey101(state), Some(RawRoundEvents::Okey101(events))) => {
                let summary = state.summary()?.clone();
                CompletedRoundSnapshot::Okey101 {
                    events: events.clone(),
                    summary,
                }
            }
            (ActiveGameState::Classic(state), _) => {
                let summary = state.summary()?.clone();
                CompletedRoundSnapshot::Classic {
                    events: Vec::new(),
                    summary,
                }
            }
            (ActiveGameState::Okey101(state), _) => {
                let summary = state.summary()?.clone();
                CompletedRoundSnapshot::Okey101 {
                    events: Vec::new(),
                    summary,
                }
            }
        };

        let mut human_seats = Vec::new();
        let mut ranked_seats = Vec::with_capacity(4);
        for seat in Seat::ALL {
            match &self.seats[seat.index()] {
                SeatSlot::Human {
                    account_id,
                    username,
                    status,
                    network_identity,
                    ..
                } => {
                    // Ranked ratings always include human owners even if AI temporarily took over.
                    ranked_seats.push(CompletedRankedSeat {
                        seat,
                        account_id: Some(account_id.clone()),
                        username: Some(username.clone()),
                        is_permanent_ai: false,
                        ip_prefix: network_identity.ip_prefix_cidr(),
                        device_fingerprint_hash: network_identity.device_fingerprint_hash.clone(),
                    });
                    // Do not award server-verified achievements to seats controlled by AI takeover.
                    if matches!(status, HumanConnectionState::AiTakeover { .. }) {
                        continue;
                    }
                    human_seats.push(CompletedRoundParticipant {
                        seat,
                        account_id: account_id.clone(),
                        sender: self.seats[seat.index()].active_sender().cloned(),
                    });
                }
                SeatSlot::AiBot { .. } => {
                    ranked_seats.push(CompletedRankedSeat {
                        seat,
                        account_id: None,
                        username: None,
                        is_permanent_ai: true,
                        ip_prefix: None,
                        device_fingerprint_hash: None,
                    });
                }
                SeatSlot::Empty => {}
            }
        }

        self.round_achievements_evaluated = true;

        Some(CompletedRoundData {
            table_id: self.table_id.clone(),
            table_kind: self.kind,
            play_mode: self.rules.play_mode,
            ranked_ladder: self.ranked_ladder,
            started_at: self.started_at.unwrap_or_else(Utc::now),
            round,
            human_seats,
            ranked_seats,
        })
    }

    /// Replaces the active human turn-timeout abort handle, cancelling any previous timer.
    pub fn set_turn_timer(&mut self, abort: Option<AbortHandle>) {
        if let Some(prev) = self.turn_timer_abort.replace_opt(abort) {
            prev.abort();
        }
    }

    /// Cancels the currently armed human turn-timeout timer, if any.
    pub fn cancel_turn_timer(&mut self) {
        if let Some(prev) = self.turn_timer_abort.take() {
            prev.abort();
        }
    }

    /// Replaces the disconnect-grace timer abort handle for `seat`, cancelling any prior timer.
    pub fn set_grace_timer(&mut self, seat: Seat, abort: Option<AbortHandle>) {
        if let Some(prev) = self.grace_timer_aborts[seat.index()].replace_opt(abort) {
            prev.abort();
        }
    }

    /// Cancels the disconnect-grace timer for `seat`, if any.
    pub fn cancel_grace_timer(&mut self, seat: Seat) {
        if let Some(prev) = self.grace_timer_aborts[seat.index()].take() {
            prev.abort();
        }
    }

    /// Cancels all active turn and grace timers on this table.
    pub fn cancel_all_timers(&mut self) {
        self.cancel_turn_timer();
        for seat in Seat::ALL {
            self.cancel_grace_timer(seat);
        }
    }

    /// Returns `true` if `seat` is currently in `DisconnectedGrace` with the exact `generation`.
    pub fn is_in_grace_generation(&self, seat: Seat, expected_generation: u64) -> bool {
        matches!(
            self.seats[seat.index()],
            SeatSlot::Human {
                status: HumanConnectionState::DisconnectedGrace { generation, .. },
                ..
            } if generation == expected_generation
        )
    }

    /// Seats an authenticated player into the first empty seat of a waiting table.
    ///
    /// When `enforce_same_network_block` is `true` and this table is a public or ranked table
    /// (`TableKind::PublicCasual` or `TableKind::Ranked`), players sharing a `/24` IPv4, `/64`
    /// IPv6, or device fingerprint with an already-seated human are rejected with a human-friendly
    /// error (`SameNetworkRankedRestricted` / `SameDeviceRankedRestricted`). Private
    /// `TableKind::FriendTable` rooms bypass this check intentionally.
    #[allow(clippy::too_many_arguments)]
    pub fn join(
        &mut self,
        player: PlayerIdentity,
        password: Option<&str>,
        enforce_same_network_block: bool,
        conn_id: ConnectionId,
        sender: SeatSender,
        request_id: Option<RequestId>,
    ) -> Result<Vec<OutboundDelivery>, Box<ProtocolErrorPayload>> {
        if self.in_progress {
            return Err(Box::new(
                ProtocolErrorPayload::from_code(ErrorCode::TableFull)
                    .with_detail("reason", "match_already_in_progress"),
            ));
        }

        if let Some(expected_hash) = self.password_hash.as_ref() {
            let valid = password.is_some_and(|candidate| expected_hash.verify(candidate));
            if !valid {
                return Err(Box::new(ProtocolErrorPayload::from_code(
                    ErrorCode::WrongTablePassword,
                )));
            }
        }

        if self.seat_of_account(&player.account_id).is_some() {
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::AlreadyInTable,
            )));
        }

        let incoming_network =
            NetworkIdentity::from_parts(player.client_ip, player.device_fingerprint_hash);
        if enforce_same_network_block && table_kind_enforces_network_guard(self.kind) {
            let existing = self.seats.iter().filter_map(|slot| match slot {
                SeatSlot::Human {
                    network_identity, ..
                } => Some(network_identity),
                _ => None,
            });
            if let Some(conflict) = detect_incoming_conflict(&incoming_network, existing) {
                return Err(Box::new(conflict.to_protocol_error()));
            }
        }

        let Some(empty_seat) = Seat::ALL
            .into_iter()
            .find(|&seat| matches!(self.seats[seat.index()], SeatSlot::Empty))
        else {
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::TableFull,
            )));
        };

        let reconnect_token = generate_reconnect_token();
        let joiner_sender = sender.clone();
        self.seats[empty_seat.index()] = SeatSlot::Human {
            account_id: player.account_id,
            username: player.username,
            rarest_badge: player.rarest_badge,
            reconnect_token: reconnect_token.clone(),
            connection: Some(ActiveConnection { conn_id, sender }),
            status: HumanConnectionState::Connected,
            grace_generation: 0,
            muted_seats: BTreeSet::new(),
            last_quick_chat_at: None,
            network_identity: incoming_network,
        };

        let snapshot = self.snapshot();
        let mut deliveries = Vec::with_capacity(4);
        deliveries.push(OutboundDelivery {
            sender: joiner_sender,
            envelope: ServerEnvelope::reply(
                request_id,
                TableJoined {
                    table: snapshot.clone(),
                    your_seat: empty_seat,
                    reconnect_token,
                },
            ),
        });

        for seat in Seat::ALL {
            if seat == empty_seat {
                continue;
            }
            if let Some(other_sender) = self.seats[seat.index()].active_sender() {
                deliveries.push(OutboundDelivery {
                    sender: other_sender.clone(),
                    envelope: ServerEnvelope::new(TableUpdated {
                        table: snapshot.clone(),
                    }),
                });
            }
        }

        Ok(deliveries)
    }

    /// Processes a curated Quick Chat (`Kalıp Sohbet`) broadcast with server-enforced per-player
    /// cooldown and per-seat recipient mute filtering.
    ///
    /// The sender always receives their own `QuickChatBroadcast` (correlated with `request_id`) so
    /// the client UI renders it consistently.
    pub fn send_quick_chat(
        &mut self,
        caller: &AccountId,
        phrase: QuickChatPhrase,
        cooldown: Duration,
        now_instant: Instant,
        now_ms: u64,
        request_id: Option<RequestId>,
    ) -> Result<Vec<OutboundDelivery>, Box<ProtocolErrorPayload>> {
        let Some(from_seat) = self.seat_of_account(caller) else {
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::PlayerNotSeated,
            )));
        };

        let from_username = match &mut self.seats[from_seat.index()] {
            SeatSlot::Human {
                username,
                status: HumanConnectionState::Connected,
                connection: Some(_),
                last_quick_chat_at,
                ..
            } => {
                if !cooldown.is_zero()
                    && let Some(last) = *last_quick_chat_at
                {
                    let elapsed = now_instant.saturating_duration_since(last);
                    if elapsed < cooldown {
                        let remaining = cooldown.saturating_sub(elapsed);
                        let remaining_ms = u64::try_from(remaining.as_millis())
                            .unwrap_or(u64::MAX)
                            .max(1);
                        return Err(Box::new(
                            ProtocolErrorPayload::from_code(ErrorCode::ChatCooldownActive)
                                .with_retry_after_ms(remaining_ms),
                        ));
                    }
                }
                *last_quick_chat_at = Some(now_instant);
                username.clone()
            }
            SeatSlot::Human {
                status: HumanConnectionState::AiTakeover { .. },
                ..
            } => {
                return Err(Box::new(ProtocolErrorPayload::from_code(
                    ErrorCode::SeatReplacedByAi,
                )));
            }
            _ => {
                return Err(Box::new(ProtocolErrorPayload::from_code(
                    ErrorCode::PlayerNotSeated,
                )));
            }
        };

        let broadcast = QuickChatBroadcast {
            table_id: self.table_id.clone(),
            from_seat,
            from_username,
            phrase,
            sent_at_ms: now_ms,
        };

        let mut deliveries = Vec::with_capacity(4);
        for seat in Seat::ALL {
            let SeatSlot::Human {
                connection: Some(conn),
                status: HumanConnectionState::Connected,
                muted_seats,
                ..
            } = &self.seats[seat.index()]
            else {
                continue;
            };

            if seat != from_seat && muted_seats.contains(&from_seat) {
                continue;
            }

            let envelope = if seat == from_seat {
                ServerEnvelope::reply(request_id, broadcast.clone())
            } else {
                ServerEnvelope::new(broadcast.clone())
            };
            deliveries.push(OutboundDelivery {
                sender: conn.sender.clone(),
                envelope,
            });
        }

        Ok(deliveries)
    }

    /// Updates a seated human player's per-table muted seat set (preserved across reconnects) and
    /// returns a deterministic [`MuteStateUpdated`] reply.
    pub fn set_seat_mute(
        &mut self,
        caller: &AccountId,
        target_seat: Seat,
        muted: bool,
        fallback_sender: Option<SeatSender>,
        request_id: Option<RequestId>,
    ) -> Result<Option<OutboundDelivery>, Box<ProtocolErrorPayload>> {
        let Some(caller_seat) = self.seat_of_account(caller) else {
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::PlayerNotSeated,
            )));
        };

        let (sorted_muted, sender) = match &mut self.seats[caller_seat.index()] {
            SeatSlot::Human {
                muted_seats,
                connection,
                ..
            } => {
                if muted {
                    muted_seats.insert(target_seat);
                } else {
                    muted_seats.remove(&target_seat);
                }
                let sorted: Vec<Seat> = Seat::ALL
                    .into_iter()
                    .filter(|s| muted_seats.contains(s))
                    .collect();
                let sender = connection
                    .as_ref()
                    .map(|c| c.sender.clone())
                    .or(fallback_sender);
                (sorted, sender)
            }
            _ => {
                return Err(Box::new(ProtocolErrorPayload::from_code(
                    ErrorCode::PlayerNotSeated,
                )));
            }
        };

        Ok(sender.map(|s| OutboundDelivery {
            sender: s,
            envelope: ServerEnvelope::reply(
                request_id,
                MuteStateUpdated {
                    table_id: self.table_id.clone(),
                    muted_seats: sorted_muted,
                },
            ),
        }))
    }

    /// Processes a voluntary `LeaveTable` request from `account_id`.
    pub fn leave(
        &mut self,
        account_id: &AccountId,
        fallback_sender: Option<SeatSender>,
        request_id: Option<RequestId>,
    ) -> Result<LeaveOutcome, Box<ProtocolErrorPayload>> {
        let Some(seat) = self.seat_of_account(account_id) else {
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::PlayerNotSeated,
            )));
        };

        let leaver_sender = self.seats[seat.index()]
            .active_sender()
            .cloned()
            .or(fallback_sender);

        self.cancel_grace_timer(seat);

        let mut deliveries = Vec::with_capacity(5);
        if let Some(sender) = leaver_sender {
            deliveries.push(OutboundDelivery {
                sender,
                envelope: ServerEnvelope::reply(
                    request_id,
                    TableLeft {
                        table_id: self.table_id.clone(),
                    },
                ),
            });
        }

        if !self.in_progress {
            self.seats[seat.index()] = SeatSlot::Empty;
            let remaining_human = self.first_human_account_id();
            let Some(new_host) = remaining_human else {
                self.cancel_all_timers();
                return Ok(LeaveOutcome {
                    deliveries,
                    remove_table: true,
                    start_ai_driver: false,
                });
            };
            if self.host_account_id == *account_id {
                self.host_account_id = new_host;
            }
            let snapshot = self.snapshot();
            self.push_table_updated(&snapshot, None, &mut deliveries);
            return Ok(LeaveOutcome {
                deliveries,
                remove_table: false,
                start_ai_driver: false,
            });
        }

        // Voluntary leave during or after a started match forfeits reclaim rights.
        let difficulty = self.configured_ai_difficulty();
        self.seats[seat.index()] = SeatSlot::AiBot { difficulty };

        let remaining_human = self.first_human_account_id();
        if let Some(new_host) = remaining_human {
            if self.host_account_id == *account_id {
                self.host_account_id = new_host;
            }
        } else {
            self.cancel_all_timers();
            return Ok(LeaveOutcome {
                deliveries,
                remove_table: true,
                start_ai_driver: false,
            });
        }

        let snapshot = self.snapshot();
        self.push_table_updated(&snapshot, None, &mut deliveries);

        let start_ai_driver = self
            .game
            .as_ref()
            .is_some_and(|game| !game.is_finished() && game.current_turn() == seat);
        if start_ai_driver {
            self.cancel_turn_timer();
            self.active_turn_deadline_ms = None;
        }

        Ok(LeaveOutcome {
            deliveries,
            remove_table: false,
            start_ai_driver,
        })
    }

    /// Starts the authoritative match at this table (host-only), filling empty seats with AI bots
    /// when configured and dealing tiles strictly through `rng`.
    pub fn start_match(
        &mut self,
        caller: &AccountId,
        rng: &mut MatchRng,
        turn_timeout: Duration,
        now_ms: u64,
        request_id: Option<RequestId>,
    ) -> Result<TransitionOutcome, Box<ProtocolErrorPayload>> {
        let Some(caller_seat) = self.seat_of_account(caller) else {
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::PlayerNotSeated,
            )));
        };
        if self.host_account_id != *caller {
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::NotTableHost,
            )));
        }
        if self.in_progress {
            return Err(Box::new(
                ProtocolErrorPayload::from_code(ErrorCode::IllegalMove)
                    .with_detail("reason", "match_already_in_progress"),
            ));
        }

        let ai_difficulty = self.configured_ai_difficulty();
        for seat in Seat::ALL {
            if matches!(self.seats[seat.index()], SeatSlot::Empty) {
                if self.rules.fill_empty_with_ai {
                    self.seats[seat.index()] = SeatSlot::AiBot {
                        difficulty: ai_difficulty,
                    };
                } else {
                    return Err(Box::new(
                        ProtocolErrorPayload::from_code(ErrorCode::SeatNotAvailable)
                            .with_detail("reason", "waiting_for_players"),
                    ));
                }
            }
        }

        let starting_seat = Seat::ALL[rng.gen_range_u32(4) as usize];
        let (game, raw_events) = start_round_for_rules(&self.rules, starting_seat, rng)?;

        self.in_progress = true;
        self.started_at = Some(Utc::now());
        self.turn_seq = 1;
        self.game = Some(game);
        self.round_events = Some(raw_events.clone());
        self.round_achievements_evaluated = false;

        let (schedule_turn_timeout, start_ai_driver, round_finished) =
            self.refresh_turn_deadline(turn_timeout, now_ms);

        let snapshot = self.snapshot();
        let mut deliveries = Vec::with_capacity(12);
        // 1. Send TableUpdated (with request_id correlation for the host).
        self.push_table_updated(&snapshot, Some((caller_seat, request_id)), &mut deliveries);
        // 2. Fan out redacted RoundStarted events + zero-leakage initial PlayerView per seat.
        self.push_match_fanout(&raw_events, None, &mut deliveries);

        Ok(TransitionOutcome {
            deliveries,
            schedule_turn_timeout,
            start_ai_driver,
            round_finished,
        })
    }

    /// Validates and applies a human player's `SubmitAction` request, advancing `turn_seq` and
    /// producing strictly redacted events and viewer-scoped state snapshots.
    #[allow(clippy::too_many_arguments)]
    pub fn submit_action(
        &mut self,
        caller: &AccountId,
        conn_id: ConnectionId,
        submitted_turn_seq: u64,
        action: GameActionPayload,
        turn_timeout: Duration,
        now_ms: u64,
        request_id: Option<RequestId>,
    ) -> Result<TransitionOutcome, Box<ProtocolErrorPayload>> {
        let Some(seat) = self.seat_of_account(caller) else {
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::PlayerNotSeated,
            )));
        };

        match &self.seats[seat.index()] {
            SeatSlot::Human {
                status: HumanConnectionState::AiTakeover { .. },
                ..
            } => {
                return Err(Box::new(ProtocolErrorPayload::from_code(
                    ErrorCode::SeatReplacedByAi,
                )));
            }
            SeatSlot::Human {
                connection: Some(active),
                status: HumanConnectionState::Connected,
                ..
            } if active.conn_id == conn_id => {}
            _ => {
                return Err(Box::new(
                    ProtocolErrorPayload::from_code(ErrorCode::PlayerNotSeated)
                        .with_detail("reason", "reconnect_required"),
                ));
            }
        }

        let Some(game) = self.game.as_mut() else {
            return Err(Box::new(
                ProtocolErrorPayload::from_code(ErrorCode::IllegalMove)
                    .with_detail("reason", "match_not_started"),
            ));
        };

        if game.is_finished() {
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::MatchAlreadyFinished,
            )));
        }

        if action.variant_id() != game.variant_slug() {
            return Err(Box::new(
                ProtocolErrorPayload::from_code(ErrorCode::InvalidActionForVariant)
                    .with_detail("expected_variant", game.variant_slug())
                    .with_detail("received_variant", action.variant_id()),
            ));
        }

        if game.current_turn() != seat {
            return Err(Box::new(
                ProtocolErrorPayload::from_code(ErrorCode::NotYourTurn)
                    .with_detail("expected_seat", game.current_turn().to_string())
                    .with_detail("your_seat", seat.to_string()),
            ));
        }

        if submitted_turn_seq != self.turn_seq {
            return Err(Box::new(
                ProtocolErrorPayload::from_code(ErrorCode::IllegalMove)
                    .with_detail("reason", "stale_turn_seq")
                    .with_detail("expected_turn_seq", self.turn_seq.to_string())
                    .with_detail("received_turn_seq", submitted_turn_seq.to_string()),
            ));
        }

        let raw_events = game.apply_action(seat, action)?;
        if let Some(acc) = self.round_events.as_mut() {
            acc.extend_from(&raw_events);
        } else {
            self.round_events = Some(raw_events.clone());
        }
        self.turn_seq = self.turn_seq.saturating_add(1);
        self.cancel_turn_timer();

        let (schedule_turn_timeout, start_ai_driver, round_finished) =
            self.refresh_turn_deadline(turn_timeout, now_ms);
        if round_finished {
            self.cancel_all_timers();
        }

        let mut deliveries = Vec::with_capacity(8);
        self.push_match_fanout(&raw_events, Some((seat, request_id)), &mut deliveries);

        Ok(TransitionOutcome {
            deliveries,
            schedule_turn_timeout,
            start_ai_driver,
            round_finished,
        })
    }

    /// Executes a single server-side AI step for the currently active seat strictly via
    /// [`ActiveGameState::choose_ai_action`] (`PlayerView` -> `libreokey-ai`).
    ///
    /// Returns `Ok(None)` if the match is not active or `current_turn` is no longer controlled by
    /// an AI seat (unless `allow_human_timeout_fallback` is `true` for a turn-timeout fallback).
    pub fn step_ai_turn(
        &mut self,
        rng: &mut MatchRng,
        turn_timeout: Duration,
        now_ms: u64,
        allow_human_timeout_fallback: bool,
    ) -> Result<Option<TransitionOutcome>, AiError> {
        let Some(game) = self.game.as_ref() else {
            return Ok(None);
        };
        if game.is_finished() {
            return Ok(None);
        }

        let active_seat = game.current_turn();
        let difficulty = match self.seats[active_seat.index()].ai_difficulty() {
            Some(diff) => diff,
            None if allow_human_timeout_fallback => self.configured_ai_difficulty(),
            None => return Ok(None),
        };

        let action = game.choose_ai_action(active_seat, difficulty, rng)?;
        let Some(game_mut) = self.game.as_mut() else {
            return Ok(None);
        };
        let raw_events = match game_mut.apply_action(active_seat, action) {
            Ok(events) => events,
            Err(err) => {
                warn!(
                    table_id = %self.table_id,
                    seat = %active_seat,
                    error = ?err,
                    "AI-chosen action was rejected by authoritative rules engine"
                );
                return Err(AiError::NoLegalAction {
                    reason: "AI action rejected by rules engine",
                });
            }
        };

        if let Some(acc) = self.round_events.as_mut() {
            acc.extend_from(&raw_events);
        } else {
            self.round_events = Some(raw_events.clone());
        }
        self.turn_seq = self.turn_seq.saturating_add(1);
        self.cancel_turn_timer();

        let (schedule_turn_timeout, start_ai_driver, round_finished) =
            self.refresh_turn_deadline(turn_timeout, now_ms);
        if round_finished {
            self.cancel_all_timers();
        }

        let mut deliveries = Vec::with_capacity(8);
        self.push_match_fanout(&raw_events, None, &mut deliveries);

        Ok(Some(TransitionOutcome {
            deliveries,
            schedule_turn_timeout,
            start_ai_driver,
            round_finished,
        }))
    }

    /// Handles a WebSocket disconnect for `account_id` on `conn_id`.
    ///
    /// Ignores stale disconnects whose `conn_id` does not match the seat's currently attached
    /// WebSocket connection.
    pub fn on_player_disconnected(
        &mut self,
        account_id: &AccountId,
        conn_id: ConnectionId,
        disconnect_grace: Duration,
        now_ms: u64,
    ) -> Option<DisconnectOutcome> {
        let seat = self.seat_of_account(account_id)?;

        // Guard against a stale dropped socket disconnecting a newer reconnected socket.
        match &self.seats[seat.index()] {
            SeatSlot::Human {
                connection: Some(active),
                ..
            } if active.conn_id == conn_id => {}
            _ => return None,
        }

        // Waiting lobby table: remove player cleanly and update remaining seats.
        if !self.in_progress {
            self.seats[seat.index()] = SeatSlot::Empty;
            let remaining_human = self.first_human_account_id();
            let Some(new_host) = remaining_human else {
                self.cancel_all_timers();
                return Some(DisconnectOutcome {
                    deliveries: Vec::new(),
                    schedule_grace: None,
                    removed_from_waiting: true,
                    remove_table: true,
                });
            };
            if self.host_account_id == *account_id {
                self.host_account_id = new_host;
            }
            let snapshot = self.snapshot();
            let mut deliveries = Vec::with_capacity(3);
            self.push_table_updated(&snapshot, None, &mut deliveries);
            return Some(DisconnectOutcome {
                deliveries,
                schedule_grace: None,
                removed_from_waiting: true,
                remove_table: false,
            });
        }

        // Match already finished: simply detach socket without starting grace/AI takeover.
        if self.is_finished() {
            if let SeatSlot::Human {
                connection,
                status,
                grace_generation,
                ..
            } = &mut self.seats[seat.index()]
            {
                *connection = None;
                *grace_generation = grace_generation.saturating_add(1);
                *status = HumanConnectionState::DisconnectedGrace {
                    grace_ends_ms: now_ms,
                    generation: *grace_generation,
                };
            }
            let snapshot = self.snapshot();
            let mut deliveries = Vec::with_capacity(3);
            self.push_table_updated(&snapshot, None, &mut deliveries);
            return Some(DisconnectOutcome {
                deliveries,
                schedule_grace: None,
                removed_from_waiting: false,
                remove_table: false,
            });
        }

        // Active match: enter DisconnectedGrace and schedule grace expiration.
        let grace_ends_ms = deadline_ms_after(now_ms, disconnect_grace);
        let generation = match &mut self.seats[seat.index()] {
            SeatSlot::Human {
                connection,
                status,
                grace_generation,
                ..
            } => {
                *connection = None;
                *grace_generation = grace_generation.saturating_add(1);
                let gen_id = *grace_generation;
                *status = HumanConnectionState::DisconnectedGrace {
                    grace_ends_ms,
                    generation: gen_id,
                };
                gen_id
            }
            _ => return None,
        };

        let snapshot = self.snapshot();
        let mut deliveries = Vec::with_capacity(6);
        self.push_connection_changed(
            seat,
            SeatConnectionStatus::DisconnectedGrace { grace_ends_ms },
            None,
            &mut deliveries,
        );
        self.push_table_updated(&snapshot, None, &mut deliveries);

        Some(DisconnectOutcome {
            deliveries,
            schedule_grace: Some((seat, generation)),
            removed_from_waiting: false,
            remove_table: false,
        })
    }

    /// Transitions a seat from `DisconnectedGrace` to `AiTakeover` when its grace timer expires.
    ///
    /// Returns `None` if the player already reconnected (generation mismatch) or the match ended.
    pub fn on_grace_expired(
        &mut self,
        seat: Seat,
        expected_generation: u64,
    ) -> Option<(Vec<OutboundDelivery>, bool)> {
        if !self.in_progress || self.is_finished() {
            return None;
        }

        let ai_difficulty = self.configured_ai_difficulty();
        let SeatSlot::Human { status, .. } = &mut self.seats[seat.index()] else {
            return None;
        };
        let is_expected_grace = matches!(
            status,
            HumanConnectionState::DisconnectedGrace { generation, .. }
                if *generation == expected_generation
        );
        if !is_expected_grace {
            return None;
        }
        *status = HumanConnectionState::AiTakeover { ai_difficulty };

        self.grace_timer_aborts[seat.index()] = None;

        let snapshot = self.snapshot();
        let mut deliveries = Vec::with_capacity(6);
        self.push_connection_changed(
            seat,
            SeatConnectionStatus::AiTakeover {
                ai_difficulty: ai_difficulty.as_str().to_owned(),
            },
            None,
            &mut deliveries,
        );
        self.push_table_updated(&snapshot, None, &mut deliveries);

        let is_active_turn = self
            .game
            .as_ref()
            .is_some_and(|game| !game.is_finished() && game.current_turn() == seat);
        if is_active_turn {
            self.cancel_turn_timer();
            self.active_turn_deadline_ms = None;
        }

        Some((deliveries, is_active_turn))
    }

    /// Validates `reconnect_token` and `account_id`, reclaims the seat from either
    /// `DisconnectedGrace` or `AiTakeover` (preserving per-seat quick-chat mute preferences),
    /// cancels any pending grace timer, broadcasts `PlayerConnectionChanged(Reclaimed)` +
    /// `TableUpdated` to the table, and sends `ServerMessage::Reconnected` with a fresh
    /// zero-leakage [`PlayerView`].
    #[allow(clippy::too_many_arguments)]
    pub fn reconnect(
        &mut self,
        account_id: &AccountId,
        provided_token: &ReconnectToken,
        refreshed_rarest_badge: Option<Option<RarestBadgeSelection>>,
        conn_id: ConnectionId,
        sender: SeatSender,
        turn_timeout: Duration,
        now_ms: u64,
        request_id: Option<RequestId>,
    ) -> Result<ReconnectOutcome, Box<ProtocolErrorPayload>> {
        let Some(seat) = self.seat_of_account(account_id) else {
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::ReconnectTokenInvalid,
            )));
        };

        let token_matches = match &self.seats[seat.index()] {
            SeatSlot::Human {
                reconnect_token, ..
            } => constant_time_eq(reconnect_token.as_str(), provided_token.as_str()),
            _ => false,
        };
        if !token_matches {
            return Err(Box::new(ProtocolErrorPayload::from_code(
                ErrorCode::ReconnectTokenInvalid,
            )));
        }

        if self.game.is_none() {
            return Err(Box::new(
                ProtocolErrorPayload::from_code(ErrorCode::IllegalMove)
                    .with_detail("reason", "match_not_started"),
            ));
        }

        self.cancel_grace_timer(seat);

        let was_ai_takeover = matches!(
            &self.seats[seat.index()],
            SeatSlot::Human {
                status: HumanConnectionState::AiTakeover { .. },
                ..
            }
        );

        let reclaim_sender = sender.clone();
        if let SeatSlot::Human {
            connection,
            status,
            grace_generation,
            rarest_badge,
            ..
        } = &mut self.seats[seat.index()]
        {
            *grace_generation = grace_generation.saturating_add(1);
            *connection = Some(ActiveConnection { conn_id, sender });
            *status = HumanConnectionState::Connected;
            if let Some(updated_badge) = refreshed_rarest_badge {
                *rarest_badge = updated_badge;
            }
        }

        // If the reclaimed human is currently on turn and had no human deadline (e.g. reclaimed
        // from AiTakeover), arm a fresh turn timeout so they have full time to act.
        let mut schedule_turn_timeout = None;
        if let Some(game) = self.game.as_ref()
            && !game.is_finished()
            && game.current_turn() == seat
            && (was_ai_takeover || self.active_turn_deadline_ms.is_none())
        {
            let deadline_ms = deadline_ms_after(now_ms, turn_timeout);
            self.active_turn_deadline_ms = Some(deadline_ms);
            schedule_turn_timeout = Some((self.turn_seq, turn_timeout));
        }

        let snapshot = self.snapshot();
        let view = self
            .game
            .as_ref()
            .expect("game presence checked above")
            .project_view(seat);

        let mut deliveries = Vec::with_capacity(7);
        deliveries.push(OutboundDelivery {
            sender: reclaim_sender,
            envelope: ServerEnvelope::reply(
                request_id,
                Reconnected {
                    table: snapshot.clone(),
                    your_seat: seat,
                    turn_seq: self.turn_seq,
                    view,
                    active_turn_deadline_ms: self.active_turn_deadline_ms,
                },
            ),
        });

        self.push_connection_changed(
            seat,
            SeatConnectionStatus::Reclaimed,
            Some(seat),
            &mut deliveries,
        );
        for other_seat in Seat::ALL {
            if other_seat == seat {
                continue;
            }
            if let Some(other_sender) = self.seats[other_seat.index()].active_sender() {
                deliveries.push(OutboundDelivery {
                    sender: other_sender.clone(),
                    envelope: ServerEnvelope::new(TableUpdated {
                        table: snapshot.clone(),
                    }),
                });
            }
        }

        Ok(ReconnectOutcome {
            deliveries,
            schedule_turn_timeout,
        })
    }

    fn first_human_account_id(&self) -> Option<AccountId> {
        Seat::ALL
            .into_iter()
            .find_map(|seat| self.seats[seat.index()].owner_account_id().cloned())
    }

    fn refresh_turn_deadline(
        &mut self,
        turn_timeout: Duration,
        now_ms: u64,
    ) -> (Option<(u64, Duration)>, bool, bool) {
        let Some(game) = self.game.as_ref() else {
            self.active_turn_deadline_ms = None;
            return (None, false, false);
        };
        if game.is_finished() {
            self.active_turn_deadline_ms = None;
            return (None, false, true);
        }

        let active_seat = game.current_turn();
        if self.seats[active_seat.index()].is_ai_controlled() {
            self.active_turn_deadline_ms = None;
            (None, true, false)
        } else {
            self.active_turn_deadline_ms = Some(deadline_ms_after(now_ms, turn_timeout));
            (Some((self.turn_seq, turn_timeout)), false, false)
        }
    }

    fn push_table_updated(
        &self,
        snapshot: &TableSnapshot,
        reply_seat_and_request: Option<(Seat, Option<RequestId>)>,
        out: &mut Vec<OutboundDelivery>,
    ) {
        for seat in Seat::ALL {
            if let Some(sender) = self.seats[seat.index()].active_sender() {
                let request_id = match reply_seat_and_request {
                    Some((reply_seat, req_id)) if reply_seat == seat => req_id,
                    _ => None,
                };
                out.push(OutboundDelivery {
                    sender: sender.clone(),
                    envelope: ServerEnvelope::reply(
                        request_id,
                        TableUpdated {
                            table: snapshot.clone(),
                        },
                    ),
                });
            }
        }
    }

    fn push_connection_changed(
        &self,
        changed_seat: Seat,
        status: SeatConnectionStatus,
        skip_seat: Option<Seat>,
        out: &mut Vec<OutboundDelivery>,
    ) {
        for seat in Seat::ALL {
            if skip_seat == Some(seat) {
                continue;
            }
            if let Some(sender) = self.seats[seat.index()].active_sender() {
                out.push(OutboundDelivery {
                    sender: sender.clone(),
                    envelope: ServerEnvelope::new(PlayerConnectionChanged {
                        table_id: self.table_id.clone(),
                        seat: changed_seat,
                        status: status.clone(),
                    }),
                });
            }
        }
    }

    fn push_match_fanout(
        &self,
        raw_events: &RawRoundEvents,
        reply_seat_and_request: Option<(Seat, Option<RequestId>)>,
        out: &mut Vec<OutboundDelivery>,
    ) {
        let Some(game) = self.game.as_ref() else {
            return;
        };

        for seat in Seat::ALL {
            let Some(sender) = self.seats[seat.index()].active_sender() else {
                continue;
            };

            let events = raw_events.filter_for_seat(seat);
            let view = game.project_view(seat);

            let request_id = match reply_seat_and_request {
                Some((reply_seat, req_id)) if reply_seat == seat => req_id,
                _ => None,
            };

            out.push(OutboundDelivery {
                sender: sender.clone(),
                envelope: ServerEnvelope::reply(
                    request_id,
                    MatchEventsBroadcast {
                        table_id: self.table_id.clone(),
                        turn_seq: self.turn_seq,
                        events,
                    },
                ),
            });

            out.push(OutboundDelivery {
                sender: sender.clone(),
                envelope: ServerEnvelope::new(MatchStateSync {
                    table_id: self.table_id.clone(),
                    turn_seq: self.turn_seq,
                    view,
                    active_turn_deadline_ms: self.active_turn_deadline_ms,
                }),
            });
        }
    }
}

impl Drop for TableSession {
    fn drop(&mut self) {
        self.cancel_all_timers();
    }
}

/// Evaluates whether a lobby [`TableSummary`] is visible in the public table browser and matches
/// every criterion in `filter`.
///
/// Private [`TableKind::FriendTable`] rooms are strictly invite-by-room-code (`OKY-XXXX`) and are
/// never exposed in public browser listings even if `filter.kind == Some(TableKind::FriendTable)`.
pub fn matches_table_browser_filter(summary: &TableSummary, filter: &TableBrowserFilter) -> bool {
    if summary.kind == TableKind::FriendTable {
        return false;
    }

    match filter.kind {
        None => {
            if summary.kind != TableKind::PublicCasual {
                return false;
            }
        }
        Some(expected_kind) => {
            if summary.kind != expected_kind {
                return false;
            }
        }
    }

    if let Some(ref expected_variant) = filter.variant_id
        && summary.variant_id != *expected_variant
    {
        return false;
    }

    if let Some(expected_mode) = filter.play_mode
        && summary.play_mode != expected_mode
    {
        return false;
    }

    if filter.hide_full && summary.human_count.saturating_add(summary.ai_count) >= 4 {
        return false;
    }

    if filter.hide_in_progress && summary.in_progress {
        return false;
    }

    if filter.hide_password_protected && summary.has_password {
        return false;
    }

    if let Some(ref raw_query) = filter.search_query {
        let query = raw_query.trim().to_lowercase();
        if !query.is_empty() {
            let name_matches = summary.name.to_lowercase().contains(&query);
            let host_matches = summary.host_username.to_lowercase().contains(&query);
            if !name_matches && !host_matches {
                return false;
            }
        }
    }

    true
}

/// Validates and normalizes [`TableRuleConfig`] against the server's supported variants.
pub fn validate_and_normalize_rules(
    mut rules: TableRuleConfig,
    supported_variants: &[VariantId],
    default_turn_timeout: Duration,
) -> Result<TableRuleConfig, Box<ProtocolErrorPayload>> {
    if !supported_variants.contains(&rules.variant_id) {
        return Err(Box::new(
            ProtocolErrorPayload::from_code(ErrorCode::VariantNotSupported)
                .with_detail("variant_id", rules.variant_id.as_str()),
        ));
    }

    if rules.turn_timeout_secs == 0 {
        rules.turn_timeout_secs = u16::try_from(default_turn_timeout.as_secs()).unwrap_or(30);
    }
    if rules.turn_timeout_secs > 300 {
        return Err(Box::new(
            ProtocolErrorPayload::from_code(ErrorCode::MalformedMessage)
                .with_detail("reason", "turn_timeout_secs must be between 1 and 300"),
        ));
    }

    let normalized_diff = parse_ai_difficulty(rules.ai_difficulty.as_deref());
    rules.ai_difficulty = Some(normalized_diff.as_str().to_owned());

    match rules.variant_id.as_str() {
        VariantId::CLASSIC => {
            let mut cfg = rules.classic_config.unwrap_or(ClassicConfig {
                play_mode: rules.play_mode,
                ..ClassicConfig::default()
            });
            if cfg.play_mode != rules.play_mode {
                return Err(Box::new(
                    ProtocolErrorPayload::from_code(ErrorCode::MalformedMessage).with_detail(
                        "reason",
                        "classic_config.play_mode does not match rules.play_mode",
                    ),
                ));
            }
            cfg.validate().map_err(|err| {
                Box::new(
                    ProtocolErrorPayload::from_code(ErrorCode::MalformedMessage)
                        .with_detail("reason", err.to_string()),
                )
            })?;
            cfg.play_mode = rules.play_mode;
            rules.classic_config = Some(cfg);
            rules.okey101_config = None;
            Ok(rules)
        }
        VariantId::OKEY_101 => {
            let cfg = rules.okey101_config.unwrap_or(Okey101Config {
                play_mode: rules.play_mode,
                ..Okey101Config::default()
            });
            if cfg.play_mode != rules.play_mode {
                return Err(Box::new(
                    ProtocolErrorPayload::from_code(ErrorCode::MalformedMessage).with_detail(
                        "reason",
                        "okey101_config.play_mode does not match rules.play_mode",
                    ),
                ));
            }
            cfg.validate().map_err(|err| {
                Box::new(
                    ProtocolErrorPayload::from_code(ErrorCode::MalformedMessage)
                        .with_detail("reason", err.to_string()),
                )
            })?;
            rules.okey101_config = Some(cfg);
            rules.classic_config = None;
            Ok(rules)
        }
        other => Err(Box::new(
            ProtocolErrorPayload::from_code(ErrorCode::VariantNotSupported)
                .with_detail("variant_id", other),
        )),
    }
}

fn start_round_for_rules(
    rules: &TableRuleConfig,
    starting_seat: Seat,
    rng: &mut MatchRng,
) -> Result<(ActiveGameState, RawRoundEvents), Box<ProtocolErrorPayload>> {
    match rules.variant_id.as_str() {
        VariantId::CLASSIC => {
            let cfg = rules.classic_config.clone().unwrap_or(ClassicConfig {
                play_mode: rules.play_mode,
                ..ClassicConfig::default()
            });
            let started = ClassicOkey
                .start_round(&cfg, starting_seat, rng)
                .map_err(map_classic_error)?;
            Ok((
                ActiveGameState::Classic(Box::new(started.state)),
                RawRoundEvents::Classic(started.events),
            ))
        }
        VariantId::OKEY_101 => {
            let cfg = rules.okey101_config.clone().unwrap_or(Okey101Config {
                play_mode: rules.play_mode,
                ..Okey101Config::default()
            });
            let started = Okey101
                .start_round(&cfg, starting_seat, rng)
                .map_err(map_okey101_error)?;
            Ok((
                ActiveGameState::Okey101(Box::new(started.state)),
                RawRoundEvents::Okey101(started.events),
            ))
        }
        other => Err(Box::new(
            ProtocolErrorPayload::from_code(ErrorCode::VariantNotSupported)
                .with_detail("variant_id", other),
        )),
    }
}

fn map_classic_error(err: ClassicError) -> Box<ProtocolErrorPayload> {
    Box::new(match err {
        ClassicError::RoundAlreadyFinished | ClassicError::MatchAlreadyFinished => {
            ProtocolErrorPayload::from_code(ErrorCode::MatchAlreadyFinished)
        }
        ClassicError::NotYourTurn { expected, actual } => {
            ProtocolErrorPayload::from_code(ErrorCode::NotYourTurn)
                .with_detail("expected_seat", expected.to_string())
                .with_detail("your_seat", actual.to_string())
        }
        other => ProtocolErrorPayload::from_code(ErrorCode::IllegalMove)
            .with_detail("reason", other.to_string()),
    })
}

fn map_okey101_error(err: Okey101Error) -> Box<ProtocolErrorPayload> {
    Box::new(match err {
        Okey101Error::RoundFinished => {
            ProtocolErrorPayload::from_code(ErrorCode::MatchAlreadyFinished)
        }
        Okey101Error::NotYourTurn { expected, actual } => {
            ProtocolErrorPayload::from_code(ErrorCode::NotYourTurn)
                .with_detail("expected_seat", expected.to_string())
                .with_detail("your_seat", actual.to_string())
        }
        other => ProtocolErrorPayload::from_code(ErrorCode::IllegalMove)
            .with_detail("reason", other.to_string()),
    })
}

/// Generates a fresh 256-bit OS CSPRNG [`ReconnectToken`] encoded as lowercase hexadecimal.
pub fn generate_reconnect_token() -> ReconnectToken {
    let mut bytes = [0_u8; RECONNECT_TOKEN_BYTES];
    let mut rng = OsCsprng::new();
    rng.fill_bytes(&mut bytes);
    ReconnectToken::new(hex::encode(bytes)).expect("64-char hex string is a valid ReconnectToken")
}

/// Generates an unambiguous friend-table [`RoomCode`] (`OKY-XXXX`) using OS CSPRNG with
/// rejection sampling to avoid modulo bias.
pub fn generate_room_code() -> RoomCode {
    let alphabet = ROOM_CODE_ALPHABET.as_bytes();
    let alphabet_len = alphabet.len();
    let rejection_limit = (256 / alphabet_len) * alphabet_len;

    let mut code = String::with_capacity(ROOM_CODE_PREFIX.len() + ROOM_CODE_SUFFIX_LEN);
    code.push_str(ROOM_CODE_PREFIX);

    let mut rng = OsCsprng::new();
    let mut buf = [0_u8; 16];
    let mut emitted = 0;
    while emitted < ROOM_CODE_SUFFIX_LEN {
        rng.fill_bytes(&mut buf);
        for &byte in &buf {
            if usize::from(byte) < rejection_limit {
                code.push(alphabet[usize::from(byte) % alphabet_len] as char);
                emitted += 1;
                if emitted == ROOM_CODE_SUFFIX_LEN {
                    break;
                }
            }
        }
    }

    RoomCode::parse(&code).expect("generated room code always satisfies OKY-XXXX format")
}

trait OptionReplaceExt<T> {
    fn replace_opt(&mut self, value: Option<T>) -> Option<T>;
}

impl<T> OptionReplaceExt<T> for Option<T> {
    fn replace_opt(&mut self, value: Option<T>) -> Option<T> {
        std::mem::replace(self, value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashed_table_password_uses_unique_salts_verifies_and_redacts_debug() {
        let h1 = HashedTablePassword::hash("SecretRoom42!");
        let h2 = HashedTablePassword::hash("SecretRoom42!");
        assert_ne!(h1, h2, "each table password must receive a unique salt");
        assert!(h1.verify("SecretRoom42!"));
        assert!(h2.verify("SecretRoom42!"));
        assert!(!h1.verify("WrongPassword"));
        assert!(!h1.verify(""));

        let dbg = format!("{h1:?}");
        assert!(!dbg.contains("SecretRoom42!"));
        assert!(dbg.contains("REDACTED"));
    }

    #[test]
    fn table_browser_filter_excludes_friend_tables_and_applies_all_predicates() {
        let casual_classic = TableSummary {
            table_id: TableId::new("t-1").unwrap(),
            room_code: None,
            name: "Anadolu Classic".to_owned(),
            kind: TableKind::PublicCasual,
            variant_id: VariantId::new(VariantId::CLASSIC).unwrap(),
            play_mode: PlayMode::Solo,
            human_count: 2,
            ai_count: 0,
            has_password: false,
            in_progress: false,
            host_username: "AhmetHost".to_owned(),
        };
        let friend_table = TableSummary {
            room_code: Some(generate_room_code()),
            kind: TableKind::FriendTable,
            ..casual_classic.clone()
        };

        assert!(matches_table_browser_filter(
            &casual_classic,
            &TableBrowserFilter::default()
        ));
        assert!(!matches_table_browser_filter(
            &friend_table,
            &TableBrowserFilter::default()
        ));
        assert!(
            !matches_table_browser_filter(
                &friend_table,
                &TableBrowserFilter {
                    kind: Some(TableKind::FriendTable),
                    ..TableBrowserFilter::default()
                }
            ),
            "private FriendTable must never be exposed in public table browser"
        );

        assert!(matches_table_browser_filter(
            &casual_classic,
            &TableBrowserFilter {
                search_query: Some("ahmet".to_owned()),
                ..TableBrowserFilter::default()
            }
        ));
        assert!(!matches_table_browser_filter(
            &casual_classic,
            &TableBrowserFilter {
                search_query: Some("nonexistent".to_owned()),
                ..TableBrowserFilter::default()
            }
        ));
    }
}
