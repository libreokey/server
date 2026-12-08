//! OpenSkill 4-ladder ranked matchmaking queue, pure game-point scoring, and rolling
//! 7 / 30 / 365-day high-score leaderboards.
//!
//! Strictly pure game points + Bayesian OpenSkill ratings — zero betting, chips, or virtual
//! currency exist anywhere in this subsystem.
//!
//! Submodules:
//! - [`openskill`]: Deterministic, zero-unsafe Plackett-Luce OpenSkill engine for 4-player Solo
//!   and 2v2 Partnership modes with tie handling
//! - [`ladder`]: Four independent [`RankedLadder`] definitions (`classic_solo`,
//!   `classic_partnership`, `okey101_solo`, `okey101_partnership`) and rule conversion
//! - [`queue`]: Skill-proximity [`RankedQueue`] with widening rating windows, Solo/Duo pairing,
//!   balanced 4-solo team splits, and pluggable [`MatchmakingGuard`] seam for `server#6`/`#7`/`#8`
//! - [`leaderboard`]: Rolling 7/30/365-day [`LeaderboardWindow`] definitions (`7d: 3`, `30d: 10`,
//!   `365d: 30` minimum matches) and public DTOs
//! - [`store`]: Asynchronous [`RankedStore`] persistence seam with [`PostgresRankedStore`] and
//!   zero-Postgres [`InMemoryRankedStore`]
//! - [`scoring`]: Pure game-point extraction and OpenSkill rating updates on completed ranked rounds
//! - [`api`]: High-level [`RankedService`] coordinator and Axum JSON endpoints under
//!   `/api/v1/ranked/...`

pub mod api;
pub mod ladder;
pub mod leaderboard;
pub mod openskill;
pub mod queue;
pub mod scoring;
pub mod store;

pub use api::{
    LeaderboardQueryParams, QueueJoinRequest, QueueLeaveResponse, QueueStateResponse,
    RankedApiError, RankedApiErrorBody, RankedEligibilityResponse, RankedService, ranked_router,
};
pub use ladder::{ParseRankedLadderError, RankedLadder};
pub use leaderboard::{
    AccountLadderRating, AccountRatingsResponse, DEFAULT_LEADERBOARD_LIMIT, LadderRatingRecord,
    LeaderboardEntry, LeaderboardPage, LeaderboardQuery, LeaderboardResponse, LeaderboardRow,
    LeaderboardWindow, MAX_LEADERBOARD_LIMIT, ParseLeaderboardWindowError,
};
pub use openskill::{
    DEFAULT_BETA, DEFAULT_KAPPA, DEFAULT_MU, DEFAULT_SIGMA, DEFAULT_Z, DISPLAY_MMR_BASE,
    DISPLAY_MMR_SCALE, OpenSkillConfig, SkillRating, ranks_from_scores, rate_teams,
    rate_teams_with_config,
};
pub use queue::{
    AllowAllGuard, CompositeGuard, MatchmakingGuard, MatchmakingWindowConfig, PoppedRankedMatch,
    QueueEntry, QueueStatusSnapshot, QueuedPlayer, RankedQueue, RankedQueueError,
    ShadowQueuePoolGuard,
};
pub use scoring::{
    CompletedRankedSeat, RankedRoundOutcome, SeatRoundPerformance, evaluate_ranked_round,
    record_completed_ranked_round,
};
pub use store::{
    BoxFuture, CompletedRankedMatchRecord, CompletedRankedParticipantRecord, InMemoryRankedStore,
    PostgresRankedStore, RankedStore, RankedStoreError, RatingUpdate,
};
