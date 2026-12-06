//! Server-verified online achievement persistence, round evaluation, and active-player rarity
//! badge calculation.
//!
//! Submodules:
//! - [`store`]: Asynchronous [`AchievementStore`] persistence seam with production
//!   [`PostgresAchievementStore`] and zero-dependency [`InMemoryAchievementStore`].
//! - [`service`]: [`AchievementService`] coordinating per-account progression, online-only scope
//!   enforcement, idempotent unlock persistence, and rarest active-player badge selection via
//!   `libreokey-achievements`.

pub mod service;
pub mod store;

pub use service::{
    AchievementService, CompletedRoundSnapshot, DEFAULT_ACTIVE_WINDOW_DAYS,
    RoundAchievementOutcome, table_kind_to_match_scope,
};
pub use store::{
    AchievementStore, AchievementStoreError, ActiveAchievementPrevalence, BoxFuture,
    InMemoryAchievementStore, PostgresAchievementStore,
};
