//! Concurrent authoritative [`MatchManager`] coordinating tables, public table browser filtering,
//! collision-checked `OKY-XXXX` friend tables, quick chat cooldown/mute, zero-leakage fan-out,
//! turn timeouts, disconnect grace timers, server-side AI turn execution, and server-verified
//! online achievement dispatch.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use libreokey_achievements::RarestBadgeSelection;
use libreokey_core::Seat;
use libreokey_protocol::{
    AccountId, AchievementsUnlocked, CreateTable, ErrorCode, JoinByRoomCode, JoinTable, LeaveTable,
    ListTables, ProtocolErrorPayload, ReconnectTable, RequestId, RoomCode, SendQuickChat,
    ServerEnvelope, SetSeatMute, StartTableMatch, SubmitAction, TableBrowserFilter, TableId,
    TableKind, TableList, TableRuleConfig, TableSnapshot, TableSummary,
};
use tokio::runtime::Handle;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::achievements::{AchievementService, DEFAULT_ACTIVE_WINDOW_DAYS};
use crate::anti_cheat::ShadowQueueService;
use crate::auth::AuthStore;
use crate::collusion::{CollusionStore, extract_pair_events};
use crate::config::ServerConfig;
use crate::match_engine::session::{
    ActiveConnection, CompletedRoundData, HashedTablePassword, OutboundDelivery,
    RankedSeatAssignment, RankedSeatInit, TableSession, generate_room_code,
    matches_table_browser_filter, validate_and_normalize_rules,
};
use crate::match_engine::{
    ConnectionId, MatchManagerConfig, MatchRngProvider, OsCsprngProvider, PlayerIdentity,
    SeatSender, current_unix_time_ms,
};
use crate::ranked::{RankedLadder, RankedStore, record_completed_ranked_round};

/// Upper bound on sequential AI steps within a single driver invocation to guarantee termination.
const MAX_AI_DRIVER_STEPS: usize = 512;

/// Upper bound on actions taken by a single turn-timeout fallback before yielding control.
const MAX_TIMEOUT_FALLBACK_STEPS: usize = 32;

/// Upper bound on CSPRNG room-code collision retry attempts before failing gracefully.
const MAX_ROOM_CODE_ALLOCATION_ATTEMPTS: usize = 1024;

/// Authoritative coordinator managing active tables, public table browser, `OKY-XXXX` friend
/// tables, quick chat, CSPRNG dealing, zero-leakage fan-out, disconnect grace timers, temporary
/// AI takeover, seat reclaim, and online achievement evaluation.
#[derive(Clone)]
pub struct MatchManager {
    inner: Arc<MatchManagerInner>,
}

/// Details of a newly created and started 4-player [`TableKind::Ranked`] match.
#[derive(Debug, Clone)]
pub struct CreatedRankedMatch {
    /// Authoritative table identifier for the started ranked match.
    pub table_id: TableId,
    /// Ranked ladder this match is playing on.
    pub ladder: RankedLadder,
    /// Exact seat assignments and reconnect tokens in `Seat::ALL` order (`[South, East, North, West]`).
    pub assignments: [RankedSeatAssignment; 4],
}

struct MatchManagerInner {
    config: MatchManagerConfig,
    rng_provider: Arc<dyn MatchRngProvider>,
    achievements: Arc<AchievementService>,
    ranked_store: Option<Arc<dyn RankedStore>>,
    auth_store: Option<Arc<dyn AuthStore>>,
    collusion_store: Option<Arc<dyn CollusionStore>>,
    shadow_queue: Option<Arc<ShadowQueueService>>,
    next_conn_id: AtomicU64,
    registry: Mutex<RegistryState>,
}

#[derive(Default)]
struct RegistryState {
    tables: HashMap<TableId, Arc<Mutex<TableSession>>>,
    account_tables: HashMap<AccountId, TableId>,
    room_code_tables: HashMap<RoomCode, TableId>,
    live_connections: HashMap<AccountId, ActiveConnection>,
}

impl MatchManager {
    /// Creates a production [`MatchManager`] backed by [`OsCsprngProvider`] and an in-memory
    /// [`AchievementService`].
    pub fn new(config: MatchManagerConfig) -> Self {
        Self::with_rng_and_achievements(
            config,
            Arc::new(OsCsprngProvider),
            Arc::new(AchievementService::in_memory(DEFAULT_ACTIVE_WINDOW_DAYS)),
        )
    }

    /// Creates a production [`MatchManager`] configured from [`ServerConfig`] and backed by
    /// [`OsCsprngProvider`].
    pub fn from_server_config(config: &ServerConfig) -> Self {
        Self::with_achievements(
            MatchManagerConfig::from_server_config(config),
            Arc::new(AchievementService::in_memory(
                config.auth.inactive_account_ttl_days,
            )),
        )
    }

    /// Creates a production [`MatchManager`] backed by [`OsCsprngProvider`] and an explicit
    /// [`AchievementService`] (e.g. PostgreSQL-backed in production).
    pub fn with_achievements(
        config: MatchManagerConfig,
        achievements: Arc<AchievementService>,
    ) -> Self {
        Self::with_rng_and_achievements(config, Arc::new(OsCsprngProvider), achievements)
    }

    /// Creates a [`MatchManager`] with an explicit [`MatchRngProvider`] seam.
    ///
    /// Production code MUST use [`Self::new`] / [`Self::from_server_config`] /
    /// [`Self::with_achievements`] (`OsCsprngProvider`). This constructor exists so unit and
    /// integration tests can inject [`crate::match_engine::SeededRngProvider`] for reproducible
    /// deals.
    pub fn with_rng_provider(
        config: MatchManagerConfig,
        rng_provider: Arc<dyn MatchRngProvider>,
    ) -> Self {
        Self::with_rng_and_achievements(
            config,
            rng_provider,
            Arc::new(AchievementService::in_memory(DEFAULT_ACTIVE_WINDOW_DAYS)),
        )
    }

    /// Creates a production [`MatchManager`] backed by [`OsCsprngProvider`], an explicit
    /// [`AchievementService`], and an attached [`RankedStore`] for automatic OpenSkill rating
    /// persistence on [`TableKind::Ranked`] completion.
    pub fn with_achievements_and_ranked(
        config: MatchManagerConfig,
        achievements: Arc<AchievementService>,
        ranked_store: Arc<dyn RankedStore>,
    ) -> Self {
        Self::with_rng_achievements_and_ranked(
            config,
            Arc::new(OsCsprngProvider),
            achievements,
            Some(ranked_store),
        )
    }

    /// Creates a [`MatchManager`] with explicit [`MatchRngProvider`] and [`AchievementService`]
    /// seams for deterministic end-to-end tests.
    pub fn with_rng_and_achievements(
        config: MatchManagerConfig,
        rng_provider: Arc<dyn MatchRngProvider>,
        achievements: Arc<AchievementService>,
    ) -> Self {
        Self::with_rng_achievements_and_ranked(config, rng_provider, achievements, None)
    }

    /// Creates a production [`MatchManager`] backed by [`OsCsprngProvider`], an explicit
    /// [`AchievementService`], a [`RankedStore`], and a [`CollusionStore`] for background
    /// collusion graph telemetry persistence on non-friend completed rounds.
    pub fn with_achievements_ranked_and_collusion(
        config: MatchManagerConfig,
        achievements: Arc<AchievementService>,
        ranked_store: Arc<dyn RankedStore>,
        collusion_store: Arc<dyn CollusionStore>,
    ) -> Self {
        Self::with_rng_achievements_ranked_and_collusion(
            config,
            Arc::new(OsCsprngProvider),
            achievements,
            Some(ranked_store),
            Some(collusion_store),
        )
    }

    /// Creates a [`MatchManager`] with explicit [`MatchRngProvider`], [`AchievementService`],
    /// and optional [`RankedStore`] seams.
    pub fn with_rng_achievements_and_ranked(
        config: MatchManagerConfig,
        rng_provider: Arc<dyn MatchRngProvider>,
        achievements: Arc<AchievementService>,
        ranked_store: Option<Arc<dyn RankedStore>>,
    ) -> Self {
        Self::with_all_seams_and_collusion(
            config,
            rng_provider,
            achievements,
            ranked_store,
            None,
            None,
        )
    }

    /// Creates a [`MatchManager`] with explicit [`MatchRngProvider`], [`AchievementService`],
    /// optional [`RankedStore`], and optional [`CollusionStore`] seams.
    pub fn with_rng_achievements_ranked_and_collusion(
        config: MatchManagerConfig,
        rng_provider: Arc<dyn MatchRngProvider>,
        achievements: Arc<AchievementService>,
        ranked_store: Option<Arc<dyn RankedStore>>,
        collusion_store: Option<Arc<dyn CollusionStore>>,
    ) -> Self {
        Self::with_all_seams_and_collusion(
            config,
            rng_provider,
            achievements,
            ranked_store,
            None,
            collusion_store,
        )
    }

    /// Creates a [`MatchManager`] with persistence seams attached, including [`AuthStore`] so
    /// completed clean unranked (`PublicCasual`) matches automatically increment
    /// `accounts.clean_training_matches`.
    pub fn with_all_seams(
        config: MatchManagerConfig,
        rng_provider: Arc<dyn MatchRngProvider>,
        achievements: Arc<AchievementService>,
        ranked_store: Option<Arc<dyn RankedStore>>,
        auth_store: Option<Arc<dyn AuthStore>>,
    ) -> Self {
        Self::with_all_seams_and_collusion(
            config,
            rng_provider,
            achievements,
            ranked_store,
            auth_store,
            None,
        )
    }

    /// Creates a [`MatchManager`] with every persistence seam attached (`RankedStore`,
    /// `AuthStore`, and `CollusionStore`).
    pub fn with_all_seams_and_collusion(
        config: MatchManagerConfig,
        rng_provider: Arc<dyn MatchRngProvider>,
        achievements: Arc<AchievementService>,
        ranked_store: Option<Arc<dyn RankedStore>>,
        auth_store: Option<Arc<dyn AuthStore>>,
        collusion_store: Option<Arc<dyn CollusionStore>>,
    ) -> Self {
        Self::with_all_seams_and_anti_cheat(
            config,
            rng_provider,
            achievements,
            ranked_store,
            auth_store,
            collusion_store,
            None,
        )
    }

    /// Creates a [`MatchManager`] with every persistence and anti-cheat seam attached
    /// (`RankedStore`, `AuthStore`, `CollusionStore`, and [`ShadowQueueService`]).
    #[allow(clippy::too_many_arguments)]
    pub fn with_all_seams_and_anti_cheat(
        config: MatchManagerConfig,
        rng_provider: Arc<dyn MatchRngProvider>,
        achievements: Arc<AchievementService>,
        ranked_store: Option<Arc<dyn RankedStore>>,
        auth_store: Option<Arc<dyn AuthStore>>,
        collusion_store: Option<Arc<dyn CollusionStore>>,
        shadow_queue: Option<Arc<ShadowQueueService>>,
    ) -> Self {
        Self {
            inner: Arc::new(MatchManagerInner {
                config,
                rng_provider,
                achievements,
                ranked_store,
                auth_store,
                collusion_store,
                shadow_queue,
                next_conn_id: AtomicU64::new(1),
                registry: Mutex::new(RegistryState::default()),
            }),
        }
    }

    /// Returns the immutable runtime configuration of this manager.
    pub fn config(&self) -> &MatchManagerConfig {
        &self.inner.config
    }

    /// Returns the shared [`AchievementService`] wired into this manager.
    pub fn achievements(&self) -> &Arc<AchievementService> {
        &self.inner.achievements
    }

    /// Returns the attached [`RankedStore`], if configured.
    pub fn ranked_store(&self) -> Option<&Arc<dyn RankedStore>> {
        self.inner.ranked_store.as_ref()
    }

    /// Returns the attached [`CollusionStore`], if configured.
    pub fn collusion_store(&self) -> Option<&Arc<dyn CollusionStore>> {
        self.inner.collusion_store.as_ref()
    }

    /// Returns the attached [`ShadowQueueService`], if configured.
    pub fn shadow_queue(&self) -> Option<&Arc<ShadowQueueService>> {
        self.inner.shadow_queue.as_ref()
    }

    /// Registers an authenticated account's live WebSocket session so newly popped ranked matches
    /// can push `TableJoined` and initial `MatchStateSync` frames immediately.
    pub fn register_live_connection(
        &self,
        account_id: AccountId,
        conn_id: ConnectionId,
        sender: SeatSender,
    ) {
        let mut reg = self.lock_registry();
        reg.live_connections
            .insert(account_id, ActiveConnection { conn_id, sender });
    }

    /// Unregisters a live WebSocket session if `conn_id` still matches the active socket.
    pub fn unregister_live_connection(&self, account_id: &AccountId, conn_id: ConnectionId) {
        let mut reg = self.lock_registry();
        if reg
            .live_connections
            .get(account_id)
            .is_some_and(|conn| conn.conn_id == conn_id)
        {
            reg.live_connections.remove(account_id);
        }
    }

    /// Returns `true` if `account_id` is currently seated in an active unfinished table.
    pub fn is_account_in_active_table_public(&self, account_id: &AccountId) -> bool {
        let mut reg = self.lock_registry();
        self.is_account_in_active_table(&mut reg, account_id)
    }

    /// Returns `true` if `table_id` currently exists and has not yet finished.
    pub fn is_table_active(&self, table_id: &TableId) -> bool {
        let Some(table) = self.get_table(table_id) else {
            return false;
        };
        !lock_session(&table).is_finished()
    }

    /// Returns the [`TableKind`] of `table_id` if that table exists in the active registry.
    pub fn table_kind_of(&self, table_id: &TableId) -> Option<TableKind> {
        let table = self.get_table(table_id)?;
        Some(lock_session(&table).kind)
    }

    /// Creates a [`TableKind::Ranked`] match for `ladder`, seats all 4 players in exact
    /// `[South, East, North, West]` order (respecting `TeamA = [South, North]` and
    /// `TeamB = [East, West]` for partnerships), deals via the authoritative CSPRNG (or test RNG),
    /// pushes live match frames to any already-connected WebSocket seats, and arms timers.
    pub fn create_and_start_ranked_match(
        &self,
        ladder: RankedLadder,
        rules: TableRuleConfig,
        players: [PlayerIdentity; 4],
    ) -> Result<CreatedRankedMatch, Box<ProtocolErrorPayload>> {
        let normalized_rules = validate_and_normalize_rules(
            rules,
            &self.inner.config.supported_variants,
            self.inner.config.default_turn_timeout,
        )?;
        let turn_timeout = self
            .inner
            .config
            .effective_turn_timeout(normalized_rules.turn_timeout_secs);
        let disconnect_grace = self.inner.config.disconnect_grace;
        let table_id = TableId::new(Uuid::new_v4().to_string())
            .expect("UUID v4 string is always a valid TableId");
        let mut rng = self.inner.rng_provider.next_rng();
        let now_ms = current_unix_time_ms();

        let (assignments, deliveries, schedule_turn, schedule_graces, spawn_ai, completed_round) = {
            let mut reg = self.lock_registry();
            for player in &players {
                if self.is_account_in_active_table(&mut reg, &player.account_id) {
                    return Err(Box::new(ProtocolErrorPayload::from_code(
                        ErrorCode::AlreadyInTable,
                    )));
                }
            }

            let seated: [RankedSeatInit; 4] = players.map(|player| {
                let connection = reg.live_connections.get(&player.account_id).cloned();
                RankedSeatInit { player, connection }
            });

            let (mut session, outcome) = TableSession::new_ranked_and_start(
                table_id.clone(),
                ladder,
                normalized_rules,
                seated,
                self.inner.config.enforce_same_network_block,
                &mut rng,
                turn_timeout,
                disconnect_grace,
                now_ms,
            )?;

            let spawn_ai = if outcome.start_ai_driver && !session.ai_driver_active {
                session.ai_driver_active = true;
                true
            } else {
                false
            };
            let completed = if outcome.round_finished {
                session.take_completed_round_data()
            } else {
                None
            };

            let account_ids: Vec<AccountId> = outcome
                .assignments
                .iter()
                .map(|a| a.account_id.clone())
                .collect();
            reg.tables
                .insert(table_id.clone(), Arc::new(Mutex::new(session)));
            for account_id in account_ids {
                reg.account_tables.insert(account_id, table_id.clone());
            }

            (
                outcome.assignments,
                outcome.deliveries,
                outcome.schedule_turn_timeout,
                outcome.schedule_graces,
                spawn_ai,
                completed,
            )
        };

        dispatch_all(deliveries);

        if let Some(completed) = completed_round {
            self.spawn_completed_round_evaluation(completed);
        }
        if let Some((turn_seq, timeout)) = schedule_turn {
            self.arm_turn_timeout(table_id.clone(), turn_seq, timeout);
        }
        for (seat, generation) in schedule_graces {
            self.arm_grace_timer(table_id.clone(), seat, generation, disconnect_grace);
        }
        if spawn_ai {
            self.spawn_ai_driver(table_id.clone());
        }

        Ok(CreatedRankedMatch {
            table_id,
            ladder,
            assignments,
        })
    }

    /// Allocates a globally unique [`ConnectionId`] for a newly accepted WebSocket session.
    pub fn allocate_connection_id(&self) -> ConnectionId {
        ConnectionId(self.inner.next_conn_id.fetch_add(1, Ordering::Relaxed))
    }

    /// Returns the current number of active tables tracked in memory.
    pub fn table_count(&self) -> usize {
        self.lock_registry().tables.len()
    }

    /// Returns a current [`TableSnapshot`] for `table_id`, if present.
    pub fn table_snapshot(&self, table_id: &TableId) -> Option<TableSnapshot> {
        let session = self.get_table(table_id)?;
        let guard = lock_session(&session);
        Some(guard.snapshot())
    }

    /// Returns visible public lobby [`TableSummary`] entries matching `filter`, ordered
    /// deterministically (waiting tables first, then most humans, then name and table ID).
    ///
    /// Private [`TableKind::FriendTable`] rooms and finished tables are never returned.
    pub fn list_table_summaries(&self, filter: &TableBrowserFilter) -> Vec<TableSummary> {
        let tables: Vec<Arc<Mutex<TableSession>>> =
            self.lock_registry().tables.values().cloned().collect();

        let mut summaries = Vec::new();
        for table in tables {
            let session = lock_session(&table);
            if session.is_finished() {
                continue;
            }
            let summary = session.snapshot().summary();
            if matches_table_browser_filter(&summary, filter) {
                summaries.push(summary);
            }
        }

        summaries.sort_by(|a, b| {
            a.in_progress
                .cmp(&b.in_progress)
                .then_with(|| b.human_count.cmp(&a.human_count))
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                .then_with(|| a.table_id.as_str().cmp(b.table_id.as_str()))
        });
        summaries
    }

    /// Handles `ClientMessage::ListTables`, replying with `ServerMessage::TableList`.
    pub fn list_tables(&self, sender: SeatSender, req: ListTables, request_id: Option<RequestId>) {
        let tables = self.list_table_summaries(&req.filter);
        let _ = sender.send(ServerEnvelope::reply(request_id, TableList { tables }));
    }

    /// Handles `ClientMessage::CreateTable`, seating the host at [`Seat::South`], hashing any
    /// optional password, and allocating a collision-checked `OKY-XXXX` [`RoomCode`] for
    /// [`TableKind::FriendTable`] rooms.
    pub fn create_table(
        &self,
        player: PlayerIdentity,
        conn_id: ConnectionId,
        sender: SeatSender,
        req: CreateTable,
        request_id: Option<RequestId>,
    ) {
        let name = req.name.trim().to_owned();
        if name.is_empty() {
            let err = ProtocolErrorPayload::from_code(ErrorCode::MalformedMessage)
                .with_detail("reason", "table name must not be empty");
            let _ = sender.send(ServerEnvelope::reply(request_id, err));
            return;
        }

        let rules = match validate_and_normalize_rules(
            req.rules,
            &self.inner.config.supported_variants,
            self.inner.config.default_turn_timeout,
        ) {
            Ok(rules) => rules,
            Err(err) => {
                let _ = sender.send(ServerEnvelope::reply(request_id, *err));
                return;
            }
        };

        let password_hash = req
            .password
            .filter(|pw| !pw.is_empty())
            .map(|pw| HashedTablePassword::hash(&pw));
        let table_id = TableId::new(Uuid::new_v4().to_string())
            .expect("UUID v4 string is always a valid TableId");

        let reply = {
            let mut reg = self.lock_registry();
            if self.is_account_in_active_table(&mut reg, &player.account_id) {
                let err = ProtocolErrorPayload::from_code(ErrorCode::AlreadyInTable);
                let _ = sender.send(ServerEnvelope::reply(request_id, err));
                return;
            }

            let room_code = if req.kind == TableKind::FriendTable {
                let Some(code) = allocate_unique_room_code_with(&mut reg, generate_room_code)
                else {
                    let err = ProtocolErrorPayload::from_code(ErrorCode::RoomCodeInvalid)
                        .with_detail("reason", "unable to allocate unique room code");
                    let _ = sender.send(ServerEnvelope::reply(request_id, err));
                    return;
                };
                Some(code)
            } else {
                None
            };

            let account_id = player.account_id.clone();
            let (session, joined) = TableSession::new(
                table_id.clone(),
                room_code.clone(),
                name,
                req.kind,
                password_hash,
                rules,
                player,
                conn_id,
                sender.clone(),
            );

            reg.tables
                .insert(table_id.clone(), Arc::new(Mutex::new(session)));
            reg.account_tables.insert(account_id, table_id.clone());
            if let Some(code) = room_code {
                reg.room_code_tables.insert(code, table_id);
            }
            ServerEnvelope::reply(request_id, joined)
        };

        let _ = sender.send(reply);
    }

    /// Handles `ClientMessage::JoinTable`, seating the player in the first empty seat and
    /// broadcasting `TableUpdated` to existing seats.
    pub fn join_table(
        &self,
        player: PlayerIdentity,
        conn_id: ConnectionId,
        sender: SeatSender,
        req: JoinTable,
        request_id: Option<RequestId>,
    ) {
        let deliveries = {
            let mut reg = self.lock_registry();
            if self.is_account_in_active_table(&mut reg, &player.account_id) {
                let err = ProtocolErrorPayload::from_code(ErrorCode::AlreadyInTable);
                let _ = sender.send(ServerEnvelope::reply(request_id, err));
                return;
            }

            let Some(table) = reg.tables.get(&req.table_id).cloned() else {
                let err = ProtocolErrorPayload::from_code(ErrorCode::TableNotFound);
                let _ = sender.send(ServerEnvelope::reply(request_id, err));
                return;
            };

            let account_id = player.account_id.clone();
            let mut session = lock_session(&table);
            match session.join(
                player,
                req.password.as_deref(),
                self.inner.config.enforce_same_network_block,
                conn_id,
                sender.clone(),
                request_id,
            ) {
                Ok(deliveries) => {
                    reg.account_tables.insert(account_id, req.table_id);
                    deliveries
                }
                Err(err) => {
                    drop(session);
                    drop(reg);
                    let _ = sender.send(ServerEnvelope::reply(request_id, *err));
                    return;
                }
            }
        };

        dispatch_all(deliveries);
    }

    /// Handles `ClientMessage::JoinByRoomCode`, validating/normalizing the `OKY-XXXX` room code,
    /// enforcing optional password verification and seat capacity, seating the player, and
    /// broadcasting `TableUpdated`.
    pub fn join_by_room_code(
        &self,
        player: PlayerIdentity,
        conn_id: ConnectionId,
        sender: SeatSender,
        req: JoinByRoomCode,
        request_id: Option<RequestId>,
    ) {
        let Ok(room_code) = RoomCode::parse(req.room_code.as_str()) else {
            let err = ProtocolErrorPayload::from_code(ErrorCode::RoomCodeInvalid);
            let _ = sender.send(ServerEnvelope::reply(request_id, err));
            return;
        };

        let deliveries = {
            let mut reg = self.lock_registry();
            if self.is_account_in_active_table(&mut reg, &player.account_id) {
                let err = ProtocolErrorPayload::from_code(ErrorCode::AlreadyInTable);
                let _ = sender.send(ServerEnvelope::reply(request_id, err));
                return;
            }

            let Some(table_id) = reg.room_code_tables.get(&room_code).cloned() else {
                let err = ProtocolErrorPayload::from_code(ErrorCode::RoomCodeInvalid);
                let _ = sender.send(ServerEnvelope::reply(request_id, err));
                return;
            };

            let Some(table) = reg.tables.get(&table_id).cloned() else {
                reg.room_code_tables.remove(&room_code);
                let err = ProtocolErrorPayload::from_code(ErrorCode::RoomCodeInvalid);
                let _ = sender.send(ServerEnvelope::reply(request_id, err));
                return;
            };

            let account_id = player.account_id.clone();
            let mut session = lock_session(&table);
            if session.is_finished() {
                drop(session);
                reg.room_code_tables.remove(&room_code);
                let err = ProtocolErrorPayload::from_code(ErrorCode::RoomCodeInvalid);
                let _ = sender.send(ServerEnvelope::reply(request_id, err));
                return;
            }

            match session.join(
                player,
                req.password.as_deref(),
                self.inner.config.enforce_same_network_block,
                conn_id,
                sender.clone(),
                request_id,
            ) {
                Ok(deliveries) => {
                    reg.account_tables.insert(account_id, table_id);
                    deliveries
                }
                Err(err) => {
                    drop(session);
                    drop(reg);
                    let _ = sender.send(ServerEnvelope::reply(request_id, *err));
                    return;
                }
            }
        };

        dispatch_all(deliveries);
    }

    /// Handles `ClientMessage::SendQuickChat`, enforcing seating, server-side per-player cooldown,
    /// and per-seat recipient mute filtering.
    pub fn send_quick_chat(
        &self,
        account_id: &AccountId,
        sender: SeatSender,
        req: SendQuickChat,
        request_id: Option<RequestId>,
    ) {
        let Some(table) = self.get_table(&req.table_id) else {
            let err = ProtocolErrorPayload::from_code(ErrorCode::TableNotFound);
            let _ = sender.send(ServerEnvelope::reply(request_id, err));
            return;
        };

        let now_instant = Instant::now();
        let now_ms = current_unix_time_ms();
        let cooldown = self.inner.config.quick_chat_cooldown;

        let deliveries = {
            let mut session = lock_session(&table);
            match session.send_quick_chat(
                account_id,
                req.phrase,
                cooldown,
                now_instant,
                now_ms,
                request_id,
            ) {
                Ok(deliveries) => deliveries,
                Err(err) => {
                    drop(session);
                    let _ = sender.send(ServerEnvelope::reply(request_id, *err));
                    return;
                }
            }
        };

        dispatch_all(deliveries);
    }

    /// Handles `ClientMessage::SetSeatMute`, updating the caller's per-table muted seat set and
    /// replying with `ServerMessage::MuteStateUpdated`.
    pub fn set_seat_mute(
        &self,
        account_id: &AccountId,
        sender: SeatSender,
        req: SetSeatMute,
        request_id: Option<RequestId>,
    ) {
        let Some(table) = self.get_table(&req.table_id) else {
            let err = ProtocolErrorPayload::from_code(ErrorCode::TableNotFound);
            let _ = sender.send(ServerEnvelope::reply(request_id, err));
            return;
        };

        let delivery = {
            let mut session = lock_session(&table);
            match session.set_seat_mute(
                account_id,
                req.target_seat,
                req.muted,
                Some(sender.clone()),
                request_id,
            ) {
                Ok(delivery) => delivery,
                Err(err) => {
                    drop(session);
                    let _ = sender.send(ServerEnvelope::reply(request_id, *err));
                    return;
                }
            }
        };

        if let Some(delivery) = delivery {
            delivery.send();
        }
    }

    /// Handles `ClientMessage::LeaveTable`.
    pub fn leave_table(
        &self,
        account_id: &AccountId,
        sender: SeatSender,
        req: LeaveTable,
        request_id: Option<RequestId>,
    ) {
        let (deliveries, start_ai_driver) = {
            let mut reg = self.lock_registry();
            let Some(table) = reg.tables.get(&req.table_id).cloned() else {
                let err = ProtocolErrorPayload::from_code(ErrorCode::TableNotFound);
                let _ = sender.send(ServerEnvelope::reply(request_id, err));
                return;
            };

            let mut session = lock_session(&table);
            let outcome = match session.leave(account_id, Some(sender.clone()), request_id) {
                Ok(outcome) => outcome,
                Err(err) => {
                    drop(session);
                    drop(reg);
                    let _ = sender.send(ServerEnvelope::reply(request_id, *err));
                    return;
                }
            };

            if reg.account_tables.get(account_id) == Some(&req.table_id) {
                reg.account_tables.remove(account_id);
            }

            let should_spawn_ai = if outcome.remove_table {
                let room_code = session.room_code.clone();
                drop(session);
                reg.tables.remove(&req.table_id);
                if let Some(code) = room_code
                    && reg.room_code_tables.get(&code) == Some(&req.table_id)
                {
                    reg.room_code_tables.remove(&code);
                }
                false
            } else if outcome.start_ai_driver && !session.ai_driver_active {
                session.ai_driver_active = true;
                true
            } else {
                false
            };

            (outcome.deliveries, should_spawn_ai)
        };

        dispatch_all(deliveries);
        if start_ai_driver {
            self.spawn_ai_driver(req.table_id);
        }
    }

    /// Handles `ClientMessage::StartTableMatch` (host-only), dealing with server-side CSPRNG
    /// (or injected test RNG) and fanning out strictly viewer-scoped snapshots/events.
    pub fn start_table_match(
        &self,
        account_id: &AccountId,
        sender: SeatSender,
        req: StartTableMatch,
        request_id: Option<RequestId>,
    ) {
        let Some(table) = self.get_table(&req.table_id) else {
            let err = ProtocolErrorPayload::from_code(ErrorCode::TableNotFound);
            let _ = sender.send(ServerEnvelope::reply(request_id, err));
            return;
        };

        let mut rng = self.inner.rng_provider.next_rng();
        let now_ms = current_unix_time_ms();

        let (deliveries, schedule_turn, spawn_ai, completed_round) = {
            let mut session = lock_session(&table);
            let turn_timeout = self
                .inner
                .config
                .effective_turn_timeout(session.rules.turn_timeout_secs);
            let outcome =
                match session.start_match(account_id, &mut rng, turn_timeout, now_ms, request_id) {
                    Ok(outcome) => outcome,
                    Err(err) => {
                        drop(session);
                        let _ = sender.send(ServerEnvelope::reply(request_id, *err));
                        return;
                    }
                };

            let spawn_ai = if outcome.start_ai_driver && !session.ai_driver_active {
                session.ai_driver_active = true;
                true
            } else {
                false
            };
            let completed = if outcome.round_finished {
                session.take_completed_round_data()
            } else {
                None
            };

            (
                outcome.deliveries,
                outcome.schedule_turn_timeout,
                spawn_ai,
                completed,
            )
        };

        dispatch_all(deliveries);

        if let Some(completed) = completed_round {
            self.spawn_completed_round_evaluation(completed);
        }
        if let Some((turn_seq, timeout)) = schedule_turn {
            self.arm_turn_timeout(req.table_id.clone(), turn_seq, timeout);
        }
        if spawn_ai {
            self.spawn_ai_driver(req.table_id);
        }
    }

    /// Handles `ClientMessage::SubmitAction`, validating turn order, `turn_seq`, variant rules,
    /// and fanning out per-seat redacted events and zero-leakage `PlayerView`s.
    ///
    /// When the submitted action concludes the round, online achievements are evaluated
    /// asynchronously if invoked inside a Tokio runtime (for deterministic awaited evaluation in
    /// async callers like the WebSocket loop, prefer [`Self::submit_action_async`]).
    pub fn submit_action(
        &self,
        account_id: &AccountId,
        conn_id: ConnectionId,
        sender: SeatSender,
        req: SubmitAction,
        request_id: Option<RequestId>,
    ) {
        if let Some(completed) =
            self.submit_action_inner(account_id, conn_id, sender, req, request_id)
        {
            self.spawn_completed_round_evaluation(completed);
        }
    }

    /// Async variant of [`Self::submit_action`] that awaits post-round server-verified online
    /// achievement evaluation and `AchievementsUnlocked` dispatch before returning.
    pub async fn submit_action_async(
        &self,
        account_id: &AccountId,
        conn_id: ConnectionId,
        sender: SeatSender,
        req: SubmitAction,
        request_id: Option<RequestId>,
    ) {
        if let Some(completed) =
            self.submit_action_inner(account_id, conn_id, sender, req, request_id)
        {
            self.process_completed_round(completed).await;
        }
    }

    fn submit_action_inner(
        &self,
        account_id: &AccountId,
        conn_id: ConnectionId,
        sender: SeatSender,
        req: SubmitAction,
        request_id: Option<RequestId>,
    ) -> Option<CompletedRoundData> {
        let Some(table) = self.get_table(&req.table_id) else {
            let err = ProtocolErrorPayload::from_code(ErrorCode::TableNotFound);
            let _ = sender.send(ServerEnvelope::reply(request_id, err));
            return None;
        };

        let now_ms = current_unix_time_ms();
        let (deliveries, schedule_turn, spawn_ai, completed_round) = {
            let mut session = lock_session(&table);
            let turn_timeout = self
                .inner
                .config
                .effective_turn_timeout(session.rules.turn_timeout_secs);

            let outcome = match session.submit_action(
                account_id,
                conn_id,
                req.turn_seq,
                req.action,
                turn_timeout,
                now_ms,
                request_id,
            ) {
                Ok(outcome) => outcome,
                Err(err) => {
                    drop(session);
                    let _ = sender.send(ServerEnvelope::reply(request_id, *err));
                    return None;
                }
            };

            let spawn_ai = if outcome.start_ai_driver && !session.ai_driver_active {
                session.ai_driver_active = true;
                true
            } else {
                false
            };
            let completed = if outcome.round_finished {
                session.take_completed_round_data()
            } else {
                None
            };

            (
                outcome.deliveries,
                outcome.schedule_turn_timeout,
                spawn_ai,
                completed,
            )
        };

        dispatch_all(deliveries);

        if let Some((turn_seq, timeout)) = schedule_turn {
            self.arm_turn_timeout(req.table_id.clone(), turn_seq, timeout);
        }
        if spawn_ai {
            self.spawn_ai_driver(req.table_id);
        }

        completed_round
    }

    /// Handles `ClientMessage::ReconnectTable`, validating `(table_id, account_id, reconnect_token)`,
    /// cancelling any pending grace timer, reclaiming control from `DisconnectedGrace` or
    /// `AiTakeover`, broadcasting `Reclaimed` + `TableUpdated`, and sending `Reconnected`.
    pub fn reconnect_table(
        &self,
        account_id: &AccountId,
        conn_id: ConnectionId,
        sender: SeatSender,
        req: ReconnectTable,
        request_id: Option<RequestId>,
    ) {
        self.reconnect_table_with_badge(account_id, None, conn_id, sender, req, request_id);
    }

    /// Handles `ClientMessage::ReconnectTable` while optionally refreshing the reconnecting
    /// player's rarest server-verified online achievement badge in the table snapshot.
    pub fn reconnect_table_with_badge(
        &self,
        account_id: &AccountId,
        refreshed_rarest_badge: Option<Option<RarestBadgeSelection>>,
        conn_id: ConnectionId,
        sender: SeatSender,
        req: ReconnectTable,
        request_id: Option<RequestId>,
    ) {
        let Some(table) = self.get_table(&req.table_id) else {
            let err = ProtocolErrorPayload::from_code(ErrorCode::TableNotFound);
            let _ = sender.send(ServerEnvelope::reply(request_id, err));
            return;
        };

        let now_ms = current_unix_time_ms();
        let outcome = {
            let mut session = lock_session(&table);
            let turn_timeout = self
                .inner
                .config
                .effective_turn_timeout(session.rules.turn_timeout_secs);

            match session.reconnect(
                account_id,
                &req.reconnect_token,
                refreshed_rarest_badge,
                conn_id,
                sender.clone(),
                turn_timeout,
                now_ms,
                request_id,
            ) {
                Ok(outcome) => outcome,
                Err(err) => {
                    drop(session);
                    let _ = sender.send(ServerEnvelope::reply(request_id, *err));
                    return;
                }
            }
        };

        dispatch_all(outcome.deliveries);

        if let Some((turn_seq, timeout)) = outcome.schedule_turn_timeout {
            self.arm_turn_timeout(req.table_id, turn_seq, timeout);
        }
    }

    /// Notifies [`MatchManager`] that a WebSocket connection (`conn_id`) for `account_id` closed
    /// or dropped.
    ///
    /// Safe to invoke on socket drop even if the player has already reconnected on a newer
    /// [`ConnectionId`]: mismatched `conn_id`s are ignored without disturbing the new socket.
    pub fn on_player_disconnected(&self, account_id: &AccountId, conn_id: ConnectionId) {
        let disconnect_grace = self.inner.config.disconnect_grace;
        let now_ms = current_unix_time_ms();

        let (table_id, deliveries, schedule_grace) = {
            let mut reg = self.lock_registry();
            let Some(table_id) = reg.account_tables.get(account_id).cloned() else {
                return;
            };
            let Some(table) = reg.tables.get(&table_id).cloned() else {
                reg.account_tables.remove(account_id);
                return;
            };

            let mut session = lock_session(&table);
            let Some(outcome) =
                session.on_player_disconnected(account_id, conn_id, disconnect_grace, now_ms)
            else {
                return;
            };

            if outcome.removed_from_waiting && reg.account_tables.get(account_id) == Some(&table_id)
            {
                reg.account_tables.remove(account_id);
            }
            if outcome.remove_table {
                let room_code = session.room_code.clone();
                drop(session);
                reg.tables.remove(&table_id);
                if let Some(code) = room_code
                    && reg.room_code_tables.get(&code) == Some(&table_id)
                {
                    reg.room_code_tables.remove(&code);
                }
            }

            (table_id, outcome.deliveries, outcome.schedule_grace)
        };

        dispatch_all(deliveries);

        if let Some((seat, generation)) = schedule_grace {
            self.arm_grace_timer(table_id, seat, generation, disconnect_grace);
        }
    }

    fn spawn_completed_round_evaluation(&self, completed: CompletedRoundData) {
        let Ok(handle) = Handle::try_current() else {
            return;
        };
        let manager = self.clone();
        handle.spawn(async move {
            manager.process_completed_round(completed).await;
        });
    }

    async fn process_completed_round(&self, completed: CompletedRoundData) {
        let finished_at = Utc::now();

        if completed.table_kind == TableKind::Ranked
            && let Some(ladder) = completed.ranked_ladder
            && let Some(ranked_store) = self.inner.ranked_store.as_ref()
        {
            match record_completed_ranked_round(
                ranked_store.as_ref(),
                ladder,
                &completed.table_id,
                completed.started_at,
                finished_at,
                &completed.round,
                &completed.ranked_seats,
            )
            .await
            {
                Ok(updates) => {
                    debug!(
                        table_id = %completed.table_id,
                        ladder = %ladder,
                        updated_players = updates.len(),
                        "persisted ranked match result and updated OpenSkill ratings"
                    );
                }
                Err(err) => {
                    warn!(
                        table_id = %completed.table_id,
                        ladder = %ladder,
                        error = %err,
                        "failed persisting ranked match result and OpenSkill ratings"
                    );
                }
            }
        }

        if let Some(collusion_store) = self.inner.collusion_store.as_ref() {
            let events = extract_pair_events(&completed, Uuid::new_v4(), finished_at);
            if !events.is_empty() {
                if let Err(err) = collusion_store.record_pair_events(&events).await {
                    warn!(
                        table_id = %completed.table_id,
                        event_count = events.len(),
                        error = %err,
                        "failed persisting collusion graph pair telemetry"
                    );
                } else {
                    debug!(
                        table_id = %completed.table_id,
                        event_count = events.len(),
                        "persisted collusion graph pair telemetry"
                    );
                }
            }
        }

        if let Some(shadow_queue) = self.inner.shadow_queue.as_ref()
            && let Err(err) = shadow_queue
                .record_completed_round(&completed, finished_at)
                .await
        {
            warn!(
                table_id = %completed.table_id,
                error = %err,
                "failed recording completed round for anti-cheat anomaly/recovery pipeline"
            );
        }

        if completed.human_seats.is_empty() {
            return;
        }

        if completed.table_kind == TableKind::PublicCasual
            && let Some(auth_store) = self.inner.auth_store.as_ref()
        {
            for participant in &completed.human_seats {
                if let Ok(account_uuid) = Uuid::parse_str(participant.account_id.as_str()) {
                    match auth_store
                        .increment_clean_training_matches(account_uuid, 1)
                        .await
                    {
                        Ok(total) => {
                            debug!(
                                table_id = %completed.table_id,
                                account_id = %account_uuid,
                                clean_training_matches = total,
                                "incremented clean training match count after PublicCasual round"
                            );
                        }
                        Err(err) => {
                            warn!(
                                table_id = %completed.table_id,
                                account_id = %account_uuid,
                                error = %err,
                                "failed incrementing clean_training_matches"
                            );
                        }
                    }
                }
            }
        }

        let participants: Vec<(Seat, AccountId)> = completed
            .human_seats
            .iter()
            .map(|p| (p.seat, p.account_id.clone()))
            .collect();

        let outcomes = match self
            .inner
            .achievements
            .evaluate_online_round(
                completed.table_kind,
                completed.play_mode,
                &completed.round,
                &participants,
                None,
            )
            .await
        {
            Ok(outcomes) => outcomes,
            Err(err) => {
                warn!(
                    table_id = %completed.table_id,
                    error = %err,
                    "failed evaluating online achievements for completed round"
                );
                return;
            }
        };

        let mut fallback_senders: HashMap<Seat, SeatSender> = completed
            .human_seats
            .into_iter()
            .filter_map(|p| p.sender.map(|s| (p.seat, s)))
            .collect();

        let mut deliveries = Vec::new();
        if let Some(table) = self.get_table(&completed.table_id) {
            let mut session = lock_session(&table);
            for outcome in outcomes {
                session.set_seat_rarest_badge(outcome.seat, outcome.updated_rarest_badge.clone());
                if outcome.unlocks.is_empty() {
                    continue;
                }
                let sender = session.seats[outcome.seat.index()]
                    .active_sender()
                    .cloned()
                    .or_else(|| fallback_senders.remove(&outcome.seat));
                if let Some(sender) = sender {
                    deliveries.push(OutboundDelivery {
                        sender,
                        envelope: ServerEnvelope::new(AchievementsUnlocked {
                            table_id: Some(completed.table_id.clone()),
                            unlocks: outcome.unlocks,
                            updated_rarest_badge: outcome.updated_rarest_badge,
                        }),
                    });
                }
            }
        } else {
            for outcome in outcomes {
                if outcome.unlocks.is_empty() {
                    continue;
                }
                if let Some(sender) = fallback_senders.remove(&outcome.seat) {
                    deliveries.push(OutboundDelivery {
                        sender,
                        envelope: ServerEnvelope::new(AchievementsUnlocked {
                            table_id: Some(completed.table_id.clone()),
                            unlocks: outcome.unlocks,
                            updated_rarest_badge: outcome.updated_rarest_badge,
                        }),
                    });
                }
            }
        }

        dispatch_all(deliveries);
    }

    fn arm_grace_timer(
        &self,
        table_id: TableId,
        seat: Seat,
        generation: u64,
        grace_duration: Duration,
    ) {
        let Ok(handle) = Handle::try_current() else {
            return;
        };

        let manager = self.clone();
        let tid = table_id.clone();
        let join_handle = handle.spawn(async move {
            tokio::time::sleep(grace_duration).await;
            manager.handle_grace_expired(tid, seat, generation);
        });

        if let Some(table) = self.get_table(&table_id) {
            let mut session = lock_session(&table);
            if session.is_in_grace_generation(seat, generation) && !session.is_finished() {
                session.set_grace_timer(seat, Some(join_handle.abort_handle()));
            } else {
                join_handle.abort();
            }
        } else {
            join_handle.abort();
        }
    }

    fn handle_grace_expired(&self, table_id: TableId, seat: Seat, generation: u64) {
        let Some(table) = self.get_table(&table_id) else {
            return;
        };

        let (deliveries, spawn_ai) = {
            let mut session = lock_session(&table);
            let Some((deliveries, is_active_turn)) = session.on_grace_expired(seat, generation)
            else {
                return;
            };

            let spawn_ai = if is_active_turn && !session.ai_driver_active {
                session.ai_driver_active = true;
                true
            } else {
                false
            };

            (deliveries, spawn_ai)
        };

        debug!(
            table_id = %table_id,
            seat = %seat,
            spawn_ai,
            "disconnect grace window expired; transitioned seat to temporary AI takeover"
        );

        dispatch_all(deliveries);
        if spawn_ai {
            self.spawn_ai_driver(table_id);
        }
    }

    fn arm_turn_timeout(&self, table_id: TableId, expected_turn_seq: u64, timeout: Duration) {
        let Ok(handle) = Handle::try_current() else {
            return;
        };

        let manager = self.clone();
        let tid = table_id.clone();
        let join_handle = handle.spawn(async move {
            tokio::time::sleep(timeout).await;
            manager.handle_turn_timeout(tid, expected_turn_seq).await;
        });

        if let Some(table) = self.get_table(&table_id) {
            let mut session = lock_session(&table);
            if session.turn_seq == expected_turn_seq && !session.is_finished() {
                session.set_turn_timer(Some(join_handle.abort_handle()));
            } else {
                join_handle.abort();
            }
        } else {
            join_handle.abort();
        }
    }

    async fn handle_turn_timeout(&self, table_id: TableId, expected_turn_seq: u64) {
        let Some(table) = self.get_table(&table_id) else {
            return;
        };

        let mut rng = self.inner.rng_provider.next_rng();
        let now_ms = current_unix_time_ms();

        let (deliveries, schedule_turn, spawn_ai, completed_round) = {
            let mut session = lock_session(&table);
            if !session.in_progress
                || session.is_finished()
                || session.turn_seq != expected_turn_seq
            {
                return;
            }
            let Some(timed_out_seat) = session.game.as_ref().map(|g| g.current_turn()) else {
                return;
            };
            if session.seats[timed_out_seat.index()].is_ai_controlled() {
                return;
            }

            let turn_timeout = self
                .inner
                .config
                .effective_turn_timeout(session.rules.turn_timeout_secs);

            let mut all_deliveries = Vec::new();
            let mut last_schedule = None;
            let mut should_spawn_ai = false;
            let mut round_finished = false;

            for _ in 0..MAX_TIMEOUT_FALLBACK_STEPS {
                let current_seat = match session.game.as_ref() {
                    Some(g) if !g.is_finished() => g.current_turn(),
                    _ => break,
                };
                if current_seat != timed_out_seat {
                    break;
                }

                match session.step_ai_turn(&mut rng, turn_timeout, now_ms, true) {
                    Ok(Some(outcome)) => {
                        all_deliveries.extend(outcome.deliveries);
                        last_schedule = outcome.schedule_turn_timeout;
                        should_spawn_ai = outcome.start_ai_driver;
                        if outcome.round_finished {
                            round_finished = true;
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        warn!(
                            table_id = %table_id,
                            seat = %timed_out_seat,
                            error = %err,
                            "turn-timeout fallback AI could not find a legal move"
                        );
                        break;
                    }
                }
            }

            let spawn_ai = if should_spawn_ai && !session.ai_driver_active {
                session.ai_driver_active = true;
                true
            } else {
                false
            };
            let completed = if round_finished {
                session.take_completed_round_data()
            } else {
                None
            };

            (all_deliveries, last_schedule, spawn_ai, completed)
        };

        if !deliveries.is_empty() {
            debug!(
                table_id = %table_id,
                expected_turn_seq,
                "executed automatic AI fallback move on human turn timeout"
            );
            dispatch_all(deliveries);
        }

        if let Some(completed) = completed_round {
            self.process_completed_round(completed).await;
        }
        if let Some((turn_seq, timeout)) = schedule_turn {
            self.arm_turn_timeout(table_id.clone(), turn_seq, timeout);
        }
        if spawn_ai {
            self.spawn_ai_driver(table_id);
        }
    }

    fn spawn_ai_driver(&self, table_id: TableId) {
        let Ok(handle) = Handle::try_current() else {
            if let Some(table) = self.get_table(&table_id) {
                lock_session(&table).ai_driver_active = false;
            }
            return;
        };

        let manager = self.clone();
        handle.spawn(async move {
            manager.drive_ai_turns(table_id).await;
        });
    }

    async fn drive_ai_turns(&self, table_id: TableId) {
        let step_delay = self.inner.config.ai_step_delay;

        for _ in 0..MAX_AI_DRIVER_STEPS {
            if !step_delay.is_zero() {
                tokio::time::sleep(step_delay).await;
            }

            let Some(table) = self.get_table(&table_id) else {
                return;
            };

            let mut rng = self.inner.rng_provider.next_rng();
            let now_ms = current_unix_time_ms();

            let (deliveries, schedule_turn, keep_going, completed_round) = {
                let mut session = lock_session(&table);
                let turn_timeout = self
                    .inner
                    .config
                    .effective_turn_timeout(session.rules.turn_timeout_secs);

                match session.step_ai_turn(&mut rng, turn_timeout, now_ms, false) {
                    Ok(Some(outcome)) => {
                        let keep_going = !outcome.round_finished && outcome.start_ai_driver;
                        if !keep_going {
                            session.ai_driver_active = false;
                        }
                        let completed = if outcome.round_finished {
                            session.take_completed_round_data()
                        } else {
                            None
                        };
                        (
                            outcome.deliveries,
                            outcome.schedule_turn_timeout,
                            keep_going,
                            completed,
                        )
                    }
                    Ok(None) => {
                        session.ai_driver_active = false;
                        (Vec::new(), None, false, None)
                    }
                    Err(err) => {
                        warn!(
                            table_id = %table_id,
                            error = %err,
                            "AI driver stopped after failing to choose a legal action"
                        );
                        session.ai_driver_active = false;
                        (Vec::new(), None, false, None)
                    }
                }
            };

            dispatch_all(deliveries);

            if let Some(completed) = completed_round {
                self.process_completed_round(completed).await;
            }
            if let Some((turn_seq, timeout)) = schedule_turn {
                self.arm_turn_timeout(table_id.clone(), turn_seq, timeout);
            }

            if !keep_going {
                return;
            }
        }

        if let Some(table) = self.get_table(&table_id) {
            lock_session(&table).ai_driver_active = false;
        }
    }

    fn get_table(&self, table_id: &TableId) -> Option<Arc<Mutex<TableSession>>> {
        self.lock_registry().tables.get(table_id).cloned()
    }

    fn lock_registry(&self) -> std::sync::MutexGuard<'_, RegistryState> {
        self.inner
            .registry
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Checks whether `account_id` is still seated in an unfinished table, pruning stale mappings
    /// for removed or finished tables automatically.
    fn is_account_in_active_table(&self, reg: &mut RegistryState, account_id: &AccountId) -> bool {
        let Some(existing_id) = reg.account_tables.get(account_id).cloned() else {
            return false;
        };
        let Some(existing_table) = reg.tables.get(&existing_id).cloned() else {
            reg.account_tables.remove(account_id);
            return false;
        };
        let is_finished = lock_session(&existing_table).is_finished();
        if is_finished {
            reg.account_tables.remove(account_id);
            false
        } else {
            true
        }
    }
}

fn allocate_unique_room_code_with<F>(reg: &mut RegistryState, mut generator: F) -> Option<RoomCode>
where
    F: FnMut() -> RoomCode,
{
    for _ in 0..MAX_ROOM_CODE_ALLOCATION_ATTEMPTS {
        let candidate = generator();
        let Some(existing_table_id) = reg.room_code_tables.get(&candidate).cloned() else {
            return Some(candidate);
        };
        let is_stale = match reg.tables.get(&existing_table_id) {
            None => true,
            Some(table) => lock_session(table).is_finished(),
        };
        if is_stale {
            reg.room_code_tables.remove(&candidate);
            return Some(candidate);
        }
    }
    None
}

fn lock_session(session: &Arc<Mutex<TableSession>>) -> std::sync::MutexGuard<'_, TableSession> {
    session
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn dispatch_all(deliveries: Vec<OutboundDelivery>) {
    for delivery in deliveries {
        delivery.send();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use libreokey_101::{FoldingMode, Okey101Config};
    use libreokey_classic::{ClassicAction, ClassicConfig};
    use libreokey_core::{Seat, TileId};
    use libreokey_protocol::{
        GameActionPayload, QuickChatPhrase, ServerMessage, TableKind, TableRuleConfig,
    };
    use libreokey_view::{ClassicPlayerEvent, PlayerEvent, PlayerView};
    use tokio::sync::mpsc;

    use super::*;
    use crate::match_engine::SeededRngProvider;

    fn test_player(idx: usize) -> PlayerIdentity {
        PlayerIdentity::new(
            AccountId::new(format!("acc-player-{idx}")).unwrap(),
            format!("Player{idx}"),
        )
    }

    fn fast_test_config() -> MatchManagerConfig {
        MatchManagerConfig {
            disconnect_grace: Duration::from_millis(60),
            turn_timeout_override: None,
            ai_step_delay: Duration::ZERO,
            quick_chat_cooldown: Duration::from_millis(80),
            ..MatchManagerConfig::default()
        }
    }

    #[test]
    fn room_code_allocator_skips_active_collisions_and_reclaims_stale_codes() {
        let mut reg = RegistryState::default();
        let c1 = RoomCode::parse("OKY-ABCD").unwrap();
        let c2 = RoomCode::parse("OKY-EFGH").unwrap();

        let (tx, _rx) = mpsc::unbounded_channel();
        let tid = TableId::new("table-active").unwrap();
        let (session, _) = TableSession::new(
            tid.clone(),
            Some(c1.clone()),
            "Active Friend".to_owned(),
            TableKind::FriendTable,
            None,
            TableRuleConfig::classic(ClassicConfig::solo()),
            test_player(0),
            ConnectionId(1),
            tx,
        );
        reg.tables
            .insert(tid.clone(), Arc::new(Mutex::new(session)));
        reg.room_code_tables.insert(c1.clone(), tid);

        let mut seq = [c1.clone(), c1.clone(), c2.clone()].into_iter();
        let allocated = allocate_unique_room_code_with(&mut reg, || seq.next().unwrap())
            .expect("must skip colliding active code");
        assert_eq!(allocated, c2);

        // Removing the table makes c1 stale and immediately reclaimable.
        reg.tables.clear();
        let reclaimed = allocate_unique_room_code_with(&mut reg, || c1.clone())
            .expect("must reclaim stale room code");
        assert_eq!(reclaimed, c1);
    }

    #[tokio::test]
    async fn quick_chat_cooldown_and_per_seat_mute_enforced_by_manager() {
        let manager = MatchManager::new(fast_test_config());

        let (tx0, mut rx0) = mpsc::unbounded_channel();
        let (tx1, mut rx1) = mpsc::unbounded_channel();
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        let p0 = test_player(0);
        let p1 = test_player(1);
        let p2 = test_player(2);

        manager.create_table(
            p0.clone(),
            manager.allocate_connection_id(),
            tx0.clone(),
            CreateTable {
                name: "Chat Table".to_owned(),
                kind: TableKind::PublicCasual,
                password: None,
                rules: TableRuleConfig::classic(ClassicConfig::solo()),
            },
            Some(RequestId(1)),
        );
        let table_id = match rx0.recv().await.unwrap().message {
            ServerMessage::TableJoined(j) => j.table.table_id,
            other => panic!("expected TableJoined, got {other:?}"),
        };

        for (p, tx) in [(&p1, &tx1), (&p2, &tx2)] {
            manager.join_table(
                p.clone(),
                manager.allocate_connection_id(),
                tx.clone(),
                JoinTable {
                    table_id: table_id.clone(),
                    password: None,
                },
                None,
            );
        }
        for rx in [&mut rx0, &mut rx1, &mut rx2] {
            while rx.try_recv().is_ok() {}
        }

        // First quick chat succeeds and reaches all 3 seated players.
        manager.send_quick_chat(
            &p0.account_id,
            tx0.clone(),
            SendQuickChat {
                table_id: table_id.clone(),
                phrase: QuickChatPhrase::GoodLuck,
            },
            Some(RequestId(10)),
        );
        for rx in [&mut rx0, &mut rx1, &mut rx2] {
            match rx.recv().await.unwrap().message {
                ServerMessage::QuickChatBroadcast(b) => {
                    assert_eq!(b.from_seat, Seat::South);
                    assert_eq!(b.phrase, QuickChatPhrase::GoodLuck);
                }
                other => panic!("expected QuickChatBroadcast, got {other:?}"),
            }
        }

        // Immediate second send is rejected with ChatCooldownActive + retry_after_ms > 0.
        manager.send_quick_chat(
            &p0.account_id,
            tx0.clone(),
            SendQuickChat {
                table_id: table_id.clone(),
                phrase: QuickChatPhrase::NiceMove,
            },
            Some(RequestId(11)),
        );
        match rx0.recv().await.unwrap().message {
            ServerMessage::Error(err) => {
                assert_eq!(err.code, ErrorCode::ChatCooldownActive);
                assert!(err.retry_after_ms.unwrap_or(0) > 0);
            }
            other => panic!("expected ChatCooldownActive error, got {other:?}"),
        }

        // Seat East (p1) mutes Seat South (p0).
        manager.set_seat_mute(
            &p1.account_id,
            tx1.clone(),
            SetSeatMute {
                table_id: table_id.clone(),
                target_seat: Seat::South,
                muted: true,
            },
            Some(RequestId(12)),
        );
        match rx1.recv().await.unwrap().message {
            ServerMessage::MuteStateUpdated(m) => {
                assert_eq!(m.muted_seats, vec![Seat::South]);
            }
            other => panic!("expected MuteStateUpdated, got {other:?}"),
        }

        // After cooldown elapses, p0 sends again: p0 & p2 receive it, p1 does NOT.
        tokio::time::sleep(Duration::from_millis(95)).await;
        manager.send_quick_chat(
            &p0.account_id,
            tx0.clone(),
            SendQuickChat {
                table_id: table_id.clone(),
                phrase: QuickChatPhrase::WellPlayed,
            },
            Some(RequestId(13)),
        );
        assert!(matches!(
            rx0.recv().await.unwrap().message,
            ServerMessage::QuickChatBroadcast(_)
        ));
        assert!(matches!(
            rx2.recv().await.unwrap().message,
            ServerMessage::QuickChatBroadcast(_)
        ));
        assert!(
            rx1.try_recv().is_err(),
            "muted recipient must not receive QuickChatBroadcast from muted seat"
        );
    }

    #[tokio::test]
    async fn os_csprng_deals_unique_valid_racks_without_leaking_opponent_tiles() {
        let manager = MatchManager::new(fast_test_config());

        let mut rxs = Vec::new();
        let mut txs = Vec::new();
        let mut conn_ids = Vec::new();
        let mut players = Vec::new();

        for i in 0..4 {
            let (tx, rx) = mpsc::unbounded_channel();
            txs.push(tx);
            rxs.push(rx);
            conn_ids.push(manager.allocate_connection_id());
            players.push(test_player(i));
        }

        manager.create_table(
            players[0].clone(),
            conn_ids[0],
            txs[0].clone(),
            CreateTable {
                name: "CSPRNG Classic".to_owned(),
                kind: TableKind::PublicCasual,
                password: None,
                rules: TableRuleConfig::classic(ClassicConfig::solo()),
            },
            Some(RequestId(1)),
        );

        let table_id = match rxs[0].recv().await.unwrap().message {
            ServerMessage::TableJoined(joined) => joined.table.table_id,
            other => panic!("expected TableJoined, got {other:?}"),
        };

        for i in 1..4 {
            manager.join_table(
                players[i].clone(),
                conn_ids[i],
                txs[i].clone(),
                JoinTable {
                    table_id: table_id.clone(),
                    password: None,
                },
                Some(RequestId((i + 1) as u64)),
            );
            let joined = rxs[i].recv().await.unwrap();
            assert!(matches!(joined.message, ServerMessage::TableJoined(_)));
        }
        // Drain lobby TableUpdated notifications from earlier seats.
        for rx in &mut rxs {
            while rx.try_recv().is_ok() {}
        }

        manager.start_table_match(
            &players[0].account_id,
            txs[0].clone(),
            StartTableMatch {
                table_id: table_id.clone(),
            },
            Some(RequestId(10)),
        );

        let mut all_rack_ids: Vec<HashSet<TileId>> = Vec::new();
        let mut sync_jsons: Vec<String> = Vec::new();
        let mut starting_seat = None;

        for (i, rx) in rxs.iter_mut().enumerate() {
            let updated = rx.recv().await.unwrap();
            assert!(matches!(updated.message, ServerMessage::TableUpdated(_)));
            let events_msg = rx.recv().await.unwrap();
            assert!(matches!(
                events_msg.message,
                ServerMessage::MatchEventsBroadcast(_)
            ));
            let sync_env = rx.recv().await.unwrap();
            sync_jsons.push(sync_env.to_json().unwrap());
            match sync_env.message {
                ServerMessage::MatchStateSync(sync) => {
                    assert_eq!(sync.turn_seq, 1);
                    let view = sync.view;
                    assert_eq!(view.viewer(), Seat::ALL[i]);
                    starting_seat = Some(view.starting_seat());
                    let expected_len = if view.viewer() == view.starting_seat() {
                        15
                    } else {
                        14
                    };
                    assert_eq!(view.my_rack().tile_count(), expected_len);
                    let ids: HashSet<TileId> = view.my_rack().tiles().map(|t| t.id()).collect();
                    all_rack_ids.push(ids);
                }
                other => panic!("expected MatchStateSync, got {other:?}"),
            }
        }

        // Verify all 4 racks are pairwise disjoint (57 unique dealt tiles).
        let mut union = HashSet::new();
        for ids in &all_rack_ids {
            for &id in ids {
                assert!(union.insert(id), "duplicate tile id {id:?} across racks");
            }
        }
        assert_eq!(union.len(), 57);

        fn collect_tile_ids_in_json(value: &serde_json::Value, out: &mut HashSet<u8>) {
            match value {
                serde_json::Value::Object(map) => {
                    if let Some(id_val) = map.get("id").and_then(|v| v.as_u64())
                        && let Ok(id_u8) = u8::try_from(id_val)
                    {
                        out.insert(id_u8);
                    }
                    for v in map.values() {
                        collect_tile_ids_in_json(v, out);
                    }
                }
                serde_json::Value::Array(arr) => {
                    for item in arr {
                        collect_tile_ids_in_json(item, out);
                    }
                }
                _ => {}
            }
        }

        // Verify no seat's serialized MatchStateSync contains any opponent's tile ID.
        for (viewer_idx, json) in sync_jsons.iter().enumerate() {
            let parsed: serde_json::Value = serde_json::from_str(json).unwrap();
            let mut present_ids = HashSet::new();
            collect_tile_ids_in_json(&parsed, &mut present_ids);

            for (other_idx, other_ids) in all_rack_ids.iter().enumerate() {
                if viewer_idx == other_idx {
                    continue;
                }
                for tile_id in other_ids {
                    assert!(
                        !present_ids.contains(&tile_id.0),
                        "seat {viewer_idx} sync frame leaked opponent {other_idx} tile {tile_id:?}"
                    );
                }
            }
        }

        // Verify stock draw event redacts `tile: None` for non-drawing seats.
        let starter_idx = starting_seat.unwrap().index();
        let discard_tile = *all_rack_ids[starter_idx].iter().next().unwrap();
        manager.submit_action(
            &players[starter_idx].account_id,
            conn_ids[starter_idx],
            txs[starter_idx].clone(),
            SubmitAction {
                table_id: table_id.clone(),
                turn_seq: 1,
                action: GameActionPayload::from(ClassicAction::Discard(discard_tile)),
            },
            Some(RequestId(20)),
        );
        for rx in &mut rxs {
            let _ = rx.recv().await.unwrap(); // MatchEventsBroadcast
            let _ = rx.recv().await.unwrap(); // MatchStateSync
        }

        let next_idx = Seat::ALL[starter_idx].next().index();
        manager.submit_action(
            &players[next_idx].account_id,
            conn_ids[next_idx],
            txs[next_idx].clone(),
            SubmitAction {
                table_id: table_id.clone(),
                turn_seq: 2,
                action: GameActionPayload::from(ClassicAction::DrawFromStock),
            },
            Some(RequestId(21)),
        );

        for (i, rx) in rxs.iter_mut().enumerate() {
            let ev_env = rx.recv().await.unwrap();
            match ev_env.message {
                ServerMessage::MatchEventsBroadcast(b) => {
                    assert_eq!(b.turn_seq, 3);
                    match &b.events[0] {
                        PlayerEvent::Classic(ClassicPlayerEvent::TileDrawnFromStock {
                            seat,
                            tile,
                            ..
                        }) => {
                            assert_eq!(*seat, Seat::ALL[next_idx]);
                            if i == next_idx {
                                assert!(tile.is_some(), "drawing seat must observe drawn tile");
                            } else {
                                assert!(tile.is_none(), "non-drawing seat must receive tile: None");
                            }
                        }
                        other => panic!("expected TileDrawnFromStock, got {other:?}"),
                    }
                }
                other => panic!("expected MatchEventsBroadcast, got {other:?}"),
            }
            let _ = rx.recv().await.unwrap(); // MatchStateSync
        }
    }

    #[tokio::test]
    async fn turn_timeout_executes_legal_ai_fallback_so_table_never_stalls() {
        let mut cfg = fast_test_config();
        cfg.turn_timeout_override = Some(Duration::from_millis(60));
        let manager = MatchManager::with_rng_provider(cfg, Arc::new(SeededRngProvider::new(101)));

        let (tx, mut rx) = mpsc::unbounded_channel();
        let conn = manager.allocate_connection_id();
        let host = test_player(0);

        manager.create_table(
            host.clone(),
            conn,
            tx.clone(),
            CreateTable {
                name: "101 Timeout Table".to_owned(),
                kind: TableKind::PublicCasual,
                password: None,
                rules: TableRuleConfig::okey101(Okey101Config::solo(FoldingMode::NonFolding)),
            },
            Some(RequestId(1)),
        );
        let table_id = match rx.recv().await.unwrap().message {
            ServerMessage::TableJoined(j) => j.table.table_id,
            other => panic!("expected TableJoined, got {other:?}"),
        };

        manager.start_table_match(
            &host.account_id,
            tx.clone(),
            StartTableMatch {
                table_id: table_id.clone(),
            },
            Some(RequestId(2)),
        );

        // Wait until the game progresses past multiple turns solely through timeout fallback + AI.
        let mut observed_max_turn_seq = 0_u64;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline && observed_max_turn_seq < 5 {
            if let Ok(Some(env)) = tokio::time::timeout(Duration::from_millis(250), rx.recv()).await
                && let ServerMessage::MatchStateSync(sync) = env.message
            {
                assert!(matches!(sync.view, PlayerView::Okey101(_)));
                observed_max_turn_seq = observed_max_turn_seq.max(sync.turn_seq);
            }
        }

        assert!(
            observed_max_turn_seq >= 5,
            "expected turn-timeout fallback + AI bots to advance turn_seq >= 5, observed {observed_max_turn_seq}"
        );
    }

    #[tokio::test]
    async fn stale_connection_drop_never_disconnects_newer_reconnected_socket() {
        let manager = MatchManager::with_rng_provider(
            fast_test_config(),
            Arc::new(SeededRngProvider::new(77)),
        );

        let (tx1, mut rx1) = mpsc::unbounded_channel();
        let conn1 = manager.allocate_connection_id();
        let host = test_player(0);

        manager.create_table(
            host.clone(),
            conn1,
            tx1.clone(),
            CreateTable {
                name: "Race Safe".to_owned(),
                kind: TableKind::PublicCasual,
                password: None,
                rules: TableRuleConfig::classic(ClassicConfig::solo()),
            },
            Some(RequestId(1)),
        );
        let joined = match rx1.recv().await.unwrap().message {
            ServerMessage::TableJoined(j) => *j,
            other => panic!("expected TableJoined, got {other:?}"),
        };

        manager.start_table_match(
            &host.account_id,
            tx1.clone(),
            StartTableMatch {
                table_id: joined.table.table_id.clone(),
            },
            Some(RequestId(2)),
        );

        // Reconnect on a NEW socket BEFORE the old socket triggers on_player_disconnected.
        let (tx2, mut rx2) = mpsc::unbounded_channel();
        let conn2 = manager.allocate_connection_id();
        manager.reconnect_table(
            &host.account_id,
            conn2,
            tx2.clone(),
            ReconnectTable {
                table_id: joined.table.table_id.clone(),
                reconnect_token: joined.reconnect_token.clone(),
            },
            Some(RequestId(3)),
        );
        match rx2.recv().await.unwrap().message {
            ServerMessage::Reconnected(rec) => assert_eq!(rec.your_seat, Seat::South),
            other => panic!("expected Reconnected, got {other:?}"),
        }

        // Now simulate the OLD socket finishing TCP teardown.
        manager.on_player_disconnected(&host.account_id, conn1);

        let snap = manager.table_snapshot(&joined.table.table_id).unwrap();
        match &snap.seats[0].occupant {
            libreokey_protocol::SeatOccupant::Human { connected, .. } => {
                assert!(
                    *connected,
                    "stale conn1 disconnect must NOT disconnect active conn2"
                );
            }
            other => panic!("expected Human connected seat, got {other:?}"),
        }
    }
}
