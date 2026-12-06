//! High-level [`RankedService`] coordinator and Axum JSON REST API under `/api/v1/ranked/...`.
//!
//! Public read endpoints:
//! - `GET /api/v1/ranked/leaderboards/{ladder}/{window}?limit=50&offset=0`
//! - `GET /api/v1/ranked/ratings/{account_id}`
//!
//! Authenticated endpoints (`Authorization: Bearer <session_token>`):
//! - `POST /api/v1/ranked/queue/join` (`{ "ladder": "...", "partner_account_id": "..." }`)
//! - `POST /api/v1/ranked/queue/leave`
//! - `GET /api/v1/ranked/queue/status`

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{Extensions, HeaderMap, StatusCode, header::AUTHORIZATION};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use libreokey_achievements::{RarestBadgeSelection, select_rarest_online_badge};
use libreokey_core::Seat;
use libreokey_protocol::{AccountId, ReconnectToken, TableId};
use serde::{Deserialize, Serialize};
use tracing::warn;
use uuid::Uuid;

use crate::achievements::AchievementService;
use crate::app::{AppState, resolve_client_ip};
use crate::auth::{AccountRecord, AuthService, BearerAuthError, SessionRecord};
use crate::match_engine::MatchManager;
use crate::ranked::ladder::RankedLadder;
use crate::ranked::leaderboard::{
    AccountLadderRating, AccountRatingsResponse, DEFAULT_LEADERBOARD_LIMIT, LeaderboardQuery,
    LeaderboardResponse, LeaderboardWindow, MAX_LEADERBOARD_LIMIT,
};
use crate::ranked::openskill::SkillRating;
use crate::ranked::queue::{
    MatchmakingGuard, MatchmakingWindowConfig, QueueEntry, QueuedPlayer, RankedQueue,
    RankedQueueError, ShadowQueuePoolGuard,
};
use crate::ranked::store::{RankedStore, RankedStoreError};

/// Structured JSON error payload returned by `/api/v1/ranked/...` endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RankedApiErrorBody {
    /// Stable machine-readable error code (snake_case).
    pub error: String,
    /// Human-readable error message.
    pub message: String,
}

/// Typed HTTP error returned by [`RankedService`] and Axum handlers.
#[derive(Debug)]
pub struct RankedApiError {
    /// HTTP status code.
    pub status: StatusCode,
    /// Stable machine-readable error code.
    pub code: String,
    /// Human-readable description.
    pub message: String,
}

impl RankedApiError {
    /// Creates a [`RankedApiError`] with status, machine-readable `code`, and `message`.
    pub fn new(status: StatusCode, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
        }
    }

    fn bad_request(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, message)
    }

    fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthorized", message)
    }

    fn conflict(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, message)
    }

    fn not_found(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, code, message)
    }

    fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", message)
    }
}

impl From<RankedStoreError> for RankedApiError {
    fn from(err: RankedStoreError) -> Self {
        warn!(error = %err, "ranked store operation failed");
        Self::internal("ranked persistence error")
    }
}

impl From<RankedQueueError> for RankedApiError {
    fn from(err: RankedQueueError) -> Self {
        match err {
            RankedQueueError::DuoNotAllowedOnSoloLadder(ladder) => Self::bad_request(
                "duo_not_allowed_on_solo_ladder",
                format!("duo queue is only permitted on partnership ladders, not '{ladder}'"),
            ),
            RankedQueueError::InvalidDuoPartner => Self::bad_request(
                "invalid_duo_partner",
                "duo partner must be a different account than the requester",
            ),
            RankedQueueError::AlreadyInQueue(_) => {
                Self::conflict("already_in_queue", "account is already in a ranked queue")
            }
            RankedQueueError::PartnerAlreadyInQueue(_) => Self::conflict(
                "partner_already_in_queue",
                "partner account is already in a ranked queue",
            ),
            RankedQueueError::GuardRejected { code, reason } => {
                Self::new(StatusCode::FORBIDDEN, code, reason)
            }
        }
    }
}

impl IntoResponse for RankedApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(RankedApiErrorBody {
                error: self.code,
                message: self.message,
            }),
        )
            .into_response()
    }
}

/// Request JSON body for `POST /api/v1/ranked/queue/join`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueJoinRequest {
    /// Target ranked ladder (`classic_solo`, `classic_partnership`, `okey101_solo`, `okey101_partnership`).
    pub ladder: RankedLadder,
    /// Optional pre-made duo partner account UUID (only allowed on partnership ladders).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partner_account_id: Option<Uuid>,
}

/// JSON response for `POST /api/v1/ranked/queue/join` and `GET /api/v1/ranked/queue/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum QueueStateResponse {
    /// Player is not currently queued or assigned to an active ranked match.
    Idle,
    /// Player (or duo) is waiting in the ranked matchmaking queue.
    Queued {
        /// Ladder queued on.
        ladder: RankedLadder,
        /// 1-based FIFO position among queued entries on this ladder.
        position: usize,
        /// Total players currently waiting on this ladder.
        queue_size: usize,
        /// Elapsed wait duration in seconds.
        wait_secs: u64,
        /// `true` if queued as a pre-made duo.
        is_duo: bool,
        /// Partner account UUID if queued as a duo.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        partner_account_id: Option<Uuid>,
    },
    /// A 4-player ranked match popped and was created inside `MatchManager`.
    Matched {
        /// Ranked ladder the match belongs to.
        ladder: RankedLadder,
        /// Authoritative table identifier inside `MatchManager`.
        table_id: TableId,
        /// Assigned table seat (`south`, `east`, `north`, `west`).
        seat: Seat,
        /// Single-table CSPRNG reconnect token for attaching via WebSocket `ReconnectTable`.
        reconnect_token: ReconnectToken,
        /// `true` if the player's team was formed from a pre-made duo.
        is_duo: bool,
    },
}

/// JSON response for `POST /api/v1/ranked/queue/leave`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueLeaveResponse {
    /// Static status marker (`"left"`).
    pub status: String,
    /// `true` if the caller (and optional duo partner) was removed from a queue.
    pub removed: bool,
    /// Ladder removed from, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ladder: Option<RankedLadder>,
}

/// Query string parameters for `GET /api/v1/ranked/leaderboards/{ladder}/{window}`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct LeaderboardQueryParams {
    /// Maximum entries per page (default `50`, max `100`).
    pub limit: Option<usize>,
    /// Number of entries to skip (default `0`).
    pub offset: Option<usize>,
}

#[derive(Debug, Clone)]
struct MatchedAssignment {
    ladder: RankedLadder,
    table_id: TableId,
    seat: Seat,
    reconnect_token: ReconnectToken,
    is_duo: bool,
}

/// Coordinator wiring [`RankedStore`], [`RankedQueue`], [`MatchManager`], [`AuthService`], and
/// [`AchievementService`] together for ranked matchmaking, ratings, and leaderboards.
#[derive(Clone)]
pub struct RankedService {
    store: Arc<dyn RankedStore>,
    queue: Arc<RankedQueue>,
    matches: MatchManager,
    auth: Arc<AuthService>,
    achievements: Arc<AchievementService>,
    turn_timeout_secs: u16,
    matched_assignments: Arc<Mutex<HashMap<Uuid, MatchedAssignment>>>,
}

impl RankedService {
    /// Constructs a [`RankedService`] with default widening windows and [`ShadowQueuePoolGuard`].
    pub fn new(
        store: Arc<dyn RankedStore>,
        matches: MatchManager,
        auth: Arc<AuthService>,
        achievements: Arc<AchievementService>,
        turn_timeout_secs: u16,
    ) -> Self {
        Self::with_queue(
            store,
            Arc::new(RankedQueue::new(
                MatchmakingWindowConfig::default(),
                Arc::new(ShadowQueuePoolGuard),
            )),
            matches,
            auth,
            achievements,
            turn_timeout_secs,
        )
    }

    /// Constructs a [`RankedService`] with an explicit [`RankedQueue`] (e.g. custom
    /// [`MatchmakingGuard`] or fast test window config).
    pub fn with_queue(
        store: Arc<dyn RankedStore>,
        queue: Arc<RankedQueue>,
        matches: MatchManager,
        auth: Arc<AuthService>,
        achievements: Arc<AchievementService>,
        turn_timeout_secs: u16,
    ) -> Self {
        Self {
            store,
            queue,
            matches,
            auth,
            achievements,
            turn_timeout_secs,
            matched_assignments: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Helper creating a [`RankedService`] with an injected [`MatchmakingGuard`].
    pub fn with_guard(
        store: Arc<dyn RankedStore>,
        window_config: MatchmakingWindowConfig,
        guard: Arc<dyn MatchmakingGuard>,
        matches: MatchManager,
        auth: Arc<AuthService>,
        achievements: Arc<AchievementService>,
        turn_timeout_secs: u16,
    ) -> Self {
        Self::with_queue(
            store,
            Arc::new(RankedQueue::new(window_config, guard)),
            matches,
            auth,
            achievements,
            turn_timeout_secs,
        )
    }

    /// Returns a reference to the backing [`RankedStore`].
    pub fn store(&self) -> &Arc<dyn RankedStore> {
        &self.store
    }

    /// Returns a reference to the underlying [`RankedQueue`].
    pub fn queue(&self) -> &Arc<RankedQueue> {
        &self.queue
    }

    /// Queries a mode-scoped rolling 7 / 30 / 365-day leaderboard at `Utc::now()`, enriching
    /// entries with each player's rarest active-player online achievement badge.
    pub async fn get_leaderboard(
        &self,
        ladder: RankedLadder,
        window: LeaderboardWindow,
        limit: usize,
        offset: usize,
    ) -> Result<LeaderboardResponse, RankedApiError> {
        self.get_leaderboard_at(ladder, window, limit, offset, Utc::now())
            .await
    }

    /// Deterministic clock-injected variant of [`Self::get_leaderboard`].
    pub async fn get_leaderboard_at(
        &self,
        ladder: RankedLadder,
        window: LeaderboardWindow,
        limit: usize,
        offset: usize,
        now: DateTime<Utc>,
    ) -> Result<LeaderboardResponse, RankedApiError> {
        if limit == 0 {
            return Err(RankedApiError::bad_request(
                "invalid_limit",
                "limit must be between 1 and 100",
            ));
        }
        let clamped_limit = limit.min(MAX_LEADERBOARD_LIMIT);
        let query = LeaderboardQuery::at(ladder, window, clamped_limit, offset, now);
        let page = self.store.query_leaderboard(query).await?;

        // Compute active-player achievement prevalence once for the whole leaderboard page.
        let unlock_rates = match self.achievements.active_prevalence_at(now).await {
            Ok(prevalence) => Some(prevalence.to_unlock_rates()),
            Err(err) => {
                warn!(
                    error = %err,
                    "failed computing active achievement prevalence while building leaderboard"
                );
                None
            }
        };

        let mut entries = Vec::with_capacity(page.rows.len());
        for (idx, row) in page.rows.into_iter().enumerate() {
            let rarest_badge = match &unlock_rates {
                Some(rates) => match self
                    .achievements
                    .unlocked_achievements(row.account_id)
                    .await
                {
                    Ok(unlocked) if !unlocked.is_empty() => {
                        select_rarest_online_badge(&unlocked, rates)
                    }
                    _ => None,
                },
                None => None,
            };
            let rank = u64::try_from(offset)
                .unwrap_or(0)
                .saturating_add(u64::try_from(idx).unwrap_or(0))
                .saturating_add(1);
            entries.push(row.into_entry(rank, rarest_badge));
        }

        Ok(LeaderboardResponse {
            ladder,
            window,
            window_days: window.days(),
            min_matches_required: window.min_matches(),
            limit: clamped_limit,
            offset,
            total_eligible: page.total_eligible,
            generated_at: now,
            entries,
        })
    }

    /// Returns all 4 ranked ladder OpenSkill ratings & matches played for `account_id`.
    pub async fn get_account_ratings(
        &self,
        account_id: Uuid,
    ) -> Result<AccountRatingsResponse, RankedApiError> {
        let records = self.store.get_all_ratings(account_id).await?;
        let by_ladder: HashMap<RankedLadder, _> =
            records.into_iter().map(|r| (r.ladder, r)).collect();

        let ratings = RankedLadder::ALL
            .into_iter()
            .map(|ladder| AccountLadderRating::from_record(ladder, by_ladder.get(&ladder)))
            .collect();

        Ok(AccountRatingsResponse {
            account_id,
            ratings,
        })
    }

    /// Enqueues an authenticated account (or pre-made duo) into `req.ladder` and immediately pops
    /// and starts a `TableKind::Ranked` match inside [`MatchManager`] if a valid 4-player match is
    /// ready.
    pub async fn join_queue(
        &self,
        account: AccountRecord,
        session: SessionRecord,
        client_ip: IpAddr,
        req: QueueJoinRequest,
    ) -> Result<QueueStateResponse, RankedApiError> {
        let now = Utc::now();
        let primary_account_id = uuid_to_account_id(account.id);
        if self
            .matches
            .is_account_in_active_table_public(&primary_account_id)
        {
            return Err(RankedApiError::conflict(
                "already_in_table",
                "account is already seated in an active match",
            ));
        }

        let primary_player = self
            .build_queued_player(
                &account,
                req.ladder,
                Some(client_ip),
                Some(session.device_fingerprint_hash),
            )
            .await?;

        let entry = if let Some(partner_uuid) = req.partner_account_id {
            if !req.ladder.allows_duo() {
                return Err(RankedQueueError::DuoNotAllowedOnSoloLadder(req.ladder).into());
            }
            if partner_uuid == account.id {
                return Err(RankedQueueError::InvalidDuoPartner.into());
            }

            let partner_account = self
                .auth
                .store()
                .find_account_by_id(partner_uuid)
                .await
                .map_err(|err| {
                    warn!(error = %err, partner_id = %partner_uuid, "failed looking up duo partner");
                    RankedApiError::internal("failed looking up duo partner account")
                })?
                .ok_or_else(|| {
                    RankedApiError::not_found(
                        "partner_not_found",
                        "requested duo partner account does not exist",
                    )
                })?;

            let partner_account_id = uuid_to_account_id(partner_account.id);
            if self
                .matches
                .is_account_in_active_table_public(&partner_account_id)
            {
                return Err(RankedApiError::conflict(
                    "partner_already_in_table",
                    "partner account is already seated in an active match",
                ));
            }

            let partner_fp = partner_account.device_fingerprint_hash.clone();
            let partner_player = self
                .build_queued_player(&partner_account, req.ladder, None, partner_fp)
                .await?;

            QueueEntry::duo(primary_player, partner_player, now)
        } else {
            QueueEntry::solo(primary_player, now)
        };

        // Clear any stale finished match assignment for joining accounts.
        {
            let mut assignments = self.lock_assignments();
            for acc_uuid in entry.account_ids() {
                assignments.remove(&acc_uuid);
            }
        }

        match self.queue.enqueue_and_try_match(req.ladder, entry, now)? {
            Ok(popped) => {
                let rules = popped.ladder.to_table_rules(self.turn_timeout_secs);
                let players = [
                    popped.seats[0].to_player_identity(),
                    popped.seats[1].to_player_identity(),
                    popped.seats[2].to_player_identity(),
                    popped.seats[3].to_player_identity(),
                ];

                let created = self
                    .matches
                    .create_and_start_ranked_match(popped.ladder, rules, players)
                    .map_err(|err| {
                        warn!(
                            ladder = %popped.ladder,
                            error = ?err,
                            "failed starting popped ranked match inside MatchManager"
                        );
                        RankedApiError::conflict(
                            "match_creation_failed",
                            "could not start matched ranked table",
                        )
                    })?;

                let mut requester_assignment: Option<MatchedAssignment> = None;
                {
                    let mut assignments = self.lock_assignments();
                    for assignment in &created.assignments {
                        if let Ok(acc_uuid) = Uuid::parse_str(assignment.account_id.as_str()) {
                            let is_duo = match assignment.seat.team() {
                                libreokey_core::Team::TeamA => popped.team_a_duo,
                                libreokey_core::Team::TeamB => popped.team_b_duo,
                            };
                            let record = MatchedAssignment {
                                ladder: created.ladder,
                                table_id: created.table_id.clone(),
                                seat: assignment.seat,
                                reconnect_token: assignment.reconnect_token.clone(),
                                is_duo,
                            };
                            if acc_uuid == account.id {
                                requester_assignment = Some(record.clone());
                            }
                            assignments.insert(acc_uuid, record);
                        }
                    }
                }

                let own = requester_assignment.ok_or_else(|| {
                    RankedApiError::internal("requester missing from popped match assignment")
                })?;

                Ok(QueueStateResponse::Matched {
                    ladder: own.ladder,
                    table_id: own.table_id,
                    seat: own.seat,
                    reconnect_token: own.reconnect_token,
                    is_duo: own.is_duo,
                })
            }
            Err(status) => Ok(QueueStateResponse::Queued {
                ladder: status.ladder,
                position: status.position,
                queue_size: status.queue_size,
                wait_secs: status.wait_secs,
                is_duo: status.is_duo,
                partner_account_id: status.partner_account_id,
            }),
        }
    }

    /// Removes `account_id` (and their duo partner, if queued as a duo) from the ranked queue.
    pub fn leave_queue(&self, account_id: Uuid) -> QueueLeaveResponse {
        let removed_ladder = self.queue.leave(account_id);
        QueueLeaveResponse {
            status: "left".to_owned(),
            removed: removed_ladder.is_some(),
            ladder: removed_ladder,
        }
    }

    /// Returns the caller's current queue position/wait time, active matched table assignment,
    /// or `idle`.
    pub fn queue_status(&self, account_id: Uuid) -> QueueStateResponse {
        let now = Utc::now();
        if let Some(status) = self.queue.status_of(account_id, now) {
            return QueueStateResponse::Queued {
                ladder: status.ladder,
                position: status.position,
                queue_size: status.queue_size,
                wait_secs: status.wait_secs,
                is_duo: status.is_duo,
                partner_account_id: status.partner_account_id,
            };
        }

        let mut assignments = self.lock_assignments();
        if let Some(assigned) = assignments.get(&account_id).cloned() {
            if self.matches.is_table_active(&assigned.table_id) {
                return QueueStateResponse::Matched {
                    ladder: assigned.ladder,
                    table_id: assigned.table_id,
                    seat: assigned.seat,
                    reconnect_token: assigned.reconnect_token,
                    is_duo: assigned.is_duo,
                };
            }
            assignments.remove(&account_id);
        }

        QueueStateResponse::Idle
    }

    async fn build_queued_player(
        &self,
        account: &AccountRecord,
        ladder: RankedLadder,
        client_ip: Option<IpAddr>,
        device_fingerprint_hash: Option<String>,
    ) -> Result<QueuedPlayer, RankedApiError> {
        let rating = self
            .store
            .get_rating(account.id, ladder)
            .await?
            .map(|r| r.rating)
            .unwrap_or_else(SkillRating::default_rating);
        let rarest_badge: Option<RarestBadgeSelection> = self
            .achievements
            .rarest_badge_for_account(account.id)
            .await
            .ok()
            .flatten();

        Ok(QueuedPlayer {
            account_id: account.id,
            username: account.username.clone(),
            rating,
            rarest_badge,
            client_ip,
            device_fingerprint_hash,
            is_shadow_queued: account.is_shadow_queued,
            clean_training_matches: u32::try_from(account.clean_training_matches).unwrap_or(0),
        })
    }

    fn lock_assignments(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, MatchedAssignment>> {
        self.matched_assignments
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Builds the Axum [`Router`] exposing all `/api/v1/ranked/...` endpoints.
pub fn ranked_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/ranked/leaderboards/{ladder}/{window}",
            get(get_leaderboard_handler),
        )
        .route(
            "/api/v1/ranked/ratings/{account_id}",
            get(get_ratings_handler),
        )
        .route("/api/v1/ranked/queue/join", post(join_queue_handler))
        .route("/api/v1/ranked/queue/leave", post(leave_queue_handler))
        .route("/api/v1/ranked/queue/status", get(queue_status_handler))
}

async fn get_leaderboard_handler(
    State(state): State<AppState>,
    Path((ladder_raw, window_raw)): Path<(String, String)>,
    Query(params): Query<LeaderboardQueryParams>,
) -> Result<Json<LeaderboardResponse>, RankedApiError> {
    let ladder = RankedLadder::from_str(&ladder_raw)
        .map_err(|err| RankedApiError::bad_request("invalid_ladder", err.to_string()))?;
    let window = LeaderboardWindow::from_str(&window_raw)
        .map_err(|err| RankedApiError::bad_request("invalid_window", err.to_string()))?;
    let limit = params.limit.unwrap_or(DEFAULT_LEADERBOARD_LIMIT);
    let offset = params.offset.unwrap_or(0);

    let response = state
        .ranked()
        .get_leaderboard(ladder, window, limit, offset)
        .await?;
    Ok(Json(response))
}

async fn get_ratings_handler(
    State(state): State<AppState>,
    Path(account_id_raw): Path<String>,
) -> Result<Json<AccountRatingsResponse>, RankedApiError> {
    let account_id = Uuid::parse_str(&account_id_raw).map_err(|_| {
        RankedApiError::bad_request("invalid_account_id", "account_id must be a valid UUID")
    })?;
    let response = state.ranked().get_account_ratings(account_id).await?;
    Ok(Json(response))
}

async fn join_queue_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
    Json(req): Json<QueueJoinRequest>,
) -> Result<Json<QueueStateResponse>, RankedApiError> {
    let (account, session) = authenticate_request(&state, &headers).await?;
    let peer_addr = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0);
    let client_ip = resolve_client_ip(&headers, peer_addr, state.config().tls.mode);

    let response = state
        .ranked()
        .join_queue(account, session, client_ip, req)
        .await?;
    Ok(Json(response))
}

async fn leave_queue_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<QueueLeaveResponse>, RankedApiError> {
    let (account, _session) = authenticate_request(&state, &headers).await?;
    Ok(Json(state.ranked().leave_queue(account.id)))
}

async fn queue_status_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<QueueStateResponse>, RankedApiError> {
    let (account, _session) = authenticate_request(&state, &headers).await?;
    Ok(Json(state.ranked().queue_status(account.id)))
}

async fn authenticate_request(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(AccountRecord, SessionRecord), RankedApiError> {
    let raw_header = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| RankedApiError::unauthorized("missing Authorization: Bearer token"))?;

    let token = raw_header
        .strip_prefix("Bearer ")
        .or_else(|| raw_header.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| RankedApiError::unauthorized("expected Authorization: Bearer <token>"))?;

    state
        .auth()
        .authenticate_bearer_token(token)
        .await
        .map_err(|err| match err {
            BearerAuthError::Unauthorized => {
                RankedApiError::unauthorized("invalid or expired session token")
            }
            BearerAuthError::Store(store_err) => {
                warn!(error = %store_err, "failed authenticating bearer token");
                RankedApiError::internal("authentication service error")
            }
        })
}

fn uuid_to_account_id(id: Uuid) -> AccountId {
    AccountId::new(id.to_string()).expect("UUID string is always a valid AccountId")
}
