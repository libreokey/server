//! Shared application state, health/readiness probes, client IP resolution, and Axum router.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::extract::{ConnectInfo, State, WebSocketUpgrade};
use axum::http::{Extensions, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use libreokey_protocol::PROTOCOL_VERSION;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::achievements::{
    AchievementService, AchievementStore, InMemoryAchievementStore, PostgresAchievementStore,
};
use crate::anti_cheat::{
    AntiCheatStore, InMemoryAntiCheatStore, PostgresAntiCheatStore, ShadowQueueService,
    build_default_ranked_guard, telemetry_router,
};
use crate::auth::{AuthService, AuthStore, InMemoryAuthStore, PostgresAuthStore};
use crate::collusion::{
    CollusionSeparationGuard, CollusionStore, InMemoryCollusionStore, PostgresCollusionStore,
};
use crate::config::{MatchmakingSection, ServerConfig, TlsMode};
use crate::db::DatabasePool;
use crate::match_engine::{MatchManager, MatchManagerConfig, OsCsprngProvider};
use crate::ranked::{
    CompositeGuard, InMemoryRankedStore, MatchmakingGuard, MatchmakingWindowConfig,
    PostgresRankedStore, RankedQueue, RankedService, RankedStore, ranked_router,
};
use crate::ws::{self, SERVER_VERSION};

/// Observed connectivity state of the server's PostgreSQL backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatabaseStatus {
    /// PostgreSQL responded cleanly to a liveness query.
    Connected,
    /// PostgreSQL is configured but currently unreachable or failing health checks.
    Unavailable,
    /// Server is running without a database pool attached (e.g. unit/integration test harness).
    Unconfigured,
}

/// Asynchronous database readiness probe abstraction.
///
/// Decoupling readiness checks behind a trait allows [`build_router`] and `/healthz` / `/readyz`
/// endpoints to be tested thoroughly without requiring a live PostgreSQL daemon.
pub trait DatabaseProbe: Send + Sync {
    /// Probes database availability and returns the observed [`DatabaseStatus`].
    fn check(&self) -> Pin<Box<dyn Future<Output = DatabaseStatus> + Send + '_>>;
}

impl DatabaseProbe for DatabasePool {
    fn check(&self) -> Pin<Box<dyn Future<Output = DatabaseStatus> + Send + '_>> {
        Box::pin(async move {
            match self.health_check().await {
                Ok(()) => DatabaseStatus::Connected,
                Err(err) => {
                    warn!(error = %err, "database health check failed");
                    DatabaseStatus::Unavailable
                }
            }
        })
    }
}

/// Fixed-result [`DatabaseProbe`] useful for unit tests and in-process integration suites.
#[derive(Debug, Clone, Copy)]
pub struct StaticDatabaseProbe(pub DatabaseStatus);

impl DatabaseProbe for StaticDatabaseProbe {
    fn check(&self) -> Pin<Box<dyn Future<Output = DatabaseStatus> + Send + '_>> {
        let status = self.0;
        Box::pin(async move { status })
    }
}

/// RAII guard that decrements the active WebSocket connection counter on drop.
#[derive(Debug)]
pub struct ConnectionGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Shared state passed to all Axum HTTP and WebSocket handlers.
#[derive(Clone)]
pub struct AppState {
    config: Arc<ServerConfig>,
    db: Option<DatabasePool>,
    db_probe: Arc<dyn DatabaseProbe>,
    auth: Arc<AuthService>,
    achievements: Arc<AchievementService>,
    matches: MatchManager,
    ranked: Arc<RankedService>,
    collusion_store: Arc<dyn CollusionStore>,
    collusion_guard: Arc<CollusionSeparationGuard>,
    anti_cheat_store: Arc<dyn AntiCheatStore>,
    shadow_queue: Arc<ShadowQueueService>,
    active_connections: Arc<AtomicUsize>,
}

fn default_ranked_service(
    ranked_store: Arc<dyn RankedStore>,
    matches: MatchManager,
    auth: Arc<AuthService>,
    achievements: Arc<AchievementService>,
    collusion_guard: &Arc<CollusionSeparationGuard>,
    matchmaking_config: MatchmakingSection,
) -> Arc<RankedService> {
    let guard: Arc<dyn MatchmakingGuard> = Arc::new(CompositeGuard::new(vec![
        build_default_ranked_guard(&matchmaking_config),
        Arc::clone(collusion_guard) as Arc<dyn MatchmakingGuard>,
    ]));
    let queue = Arc::new(RankedQueue::new(MatchmakingWindowConfig::default(), guard));
    Arc::new(RankedService::with_queue_and_config(
        ranked_store,
        queue,
        matches,
        auth,
        achievements,
        matchmaking_config,
    ))
}

impl AppState {
    /// Constructs production [`AppState`] backed by a live PostgreSQL [`DatabasePool`].
    pub fn new(config: Arc<ServerConfig>, db: DatabasePool) -> Self {
        let db_probe: Arc<dyn DatabaseProbe> = Arc::new(db.clone());
        let auth_store: Arc<dyn AuthStore> = Arc::new(PostgresAuthStore::new(db.clone()));
        let auth = Arc::new(AuthService::new(auth_store, config.auth.clone()));
        let achievement_store: Arc<dyn AchievementStore> =
            Arc::new(PostgresAchievementStore::new(db.clone()));
        let achievements = Arc::new(AchievementService::new(
            achievement_store,
            config.auth.inactive_account_ttl_days,
        ));
        let ranked_store: Arc<dyn RankedStore> = Arc::new(PostgresRankedStore::new(db.clone()));
        let collusion_store: Arc<dyn CollusionStore> =
            Arc::new(PostgresCollusionStore::new(db.clone()));
        let collusion_guard = Arc::new(CollusionSeparationGuard::new());
        let anti_cheat_store: Arc<dyn AntiCheatStore> =
            Arc::new(PostgresAntiCheatStore::new(db.clone()));
        let shadow_queue = Arc::new(ShadowQueueService::new(
            Arc::clone(auth.store()),
            Some(Arc::clone(&ranked_store)),
            Arc::clone(&anti_cheat_store),
            config.anti_cheat.clone(),
        ));
        let matches = MatchManager::with_all_seams_and_anti_cheat(
            MatchManagerConfig::from_server_config(&config),
            Arc::new(OsCsprngProvider),
            Arc::clone(&achievements),
            Some(Arc::clone(&ranked_store)),
            Some(Arc::clone(auth.store())),
            Some(Arc::clone(&collusion_store)),
            Some(Arc::clone(&shadow_queue)),
        );
        let ranked = default_ranked_service(
            ranked_store,
            matches.clone(),
            Arc::clone(&auth),
            Arc::clone(&achievements),
            &collusion_guard,
            config.matchmaking.clone(),
        );
        Self {
            config,
            db: Some(db),
            db_probe,
            auth,
            achievements,
            matches,
            ranked,
            collusion_store,
            collusion_guard,
            anti_cheat_store,
            shadow_queue,
            active_connections: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Constructs [`AppState`] without a database pool (reports [`DatabaseStatus::Unconfigured`])
    /// using in-memory authentication, achievement, ranked, collusion, and anti-cheat stores.
    pub fn without_database(config: Arc<ServerConfig>) -> Self {
        Self::with_probe(
            config,
            Arc::new(StaticDatabaseProbe(DatabaseStatus::Unconfigured)),
        )
    }

    /// Constructs [`AppState`] with a custom [`DatabaseProbe`] and in-memory authentication,
    /// achievement, ranked, collusion, and anti-cheat stores for testing.
    pub fn with_probe(config: Arc<ServerConfig>, db_probe: Arc<dyn DatabaseProbe>) -> Self {
        let auth_store: Arc<dyn AuthStore> = Arc::new(InMemoryAuthStore::new());
        let auth = Arc::new(AuthService::new(auth_store, config.auth.clone()));
        Self::with_auth(config, db_probe, auth)
    }

    /// Constructs [`AppState`] with a custom [`DatabaseProbe`] and custom [`AuthService`],
    /// sharing in-memory [`AchievementService`], [`RankedStore`], [`CollusionStore`], and
    /// [`ShadowQueueService`] across HTTP/WS and [`MatchManager`].
    pub fn with_auth(
        config: Arc<ServerConfig>,
        db_probe: Arc<dyn DatabaseProbe>,
        auth: Arc<AuthService>,
    ) -> Self {
        let achievement_store: Arc<dyn AchievementStore> =
            Arc::new(InMemoryAchievementStore::new());
        let achievements = Arc::new(AchievementService::new(
            achievement_store,
            config.auth.inactive_account_ttl_days,
        ));
        let ranked_store: Arc<dyn RankedStore> = Arc::new(InMemoryRankedStore::new());
        let collusion_store: Arc<dyn CollusionStore> = Arc::new(InMemoryCollusionStore::new());
        let collusion_guard = Arc::new(CollusionSeparationGuard::new());
        let anti_cheat_store: Arc<dyn AntiCheatStore> = Arc::new(InMemoryAntiCheatStore::new());
        let shadow_queue = Arc::new(ShadowQueueService::new(
            Arc::clone(auth.store()),
            Some(Arc::clone(&ranked_store)),
            Arc::clone(&anti_cheat_store),
            config.anti_cheat.clone(),
        ));
        let matches = MatchManager::with_all_seams_and_anti_cheat(
            MatchManagerConfig::from_server_config(&config),
            Arc::new(OsCsprngProvider),
            Arc::clone(&achievements),
            Some(Arc::clone(&ranked_store)),
            Some(Arc::clone(auth.store())),
            Some(Arc::clone(&collusion_store)),
            Some(Arc::clone(&shadow_queue)),
        );
        let ranked = default_ranked_service(
            ranked_store,
            matches.clone(),
            Arc::clone(&auth),
            Arc::clone(&achievements),
            &collusion_guard,
            config.matchmaking.clone(),
        );
        Self::with_collusion(
            config,
            db_probe,
            auth,
            achievements,
            matches,
            ranked,
            collusion_store,
            collusion_guard,
        )
    }

    /// Constructs [`AppState`] with custom [`DatabaseProbe`], [`AuthService`], and
    /// [`MatchManager`] instances (useful for deterministic or fast-timer integration tests).
    ///
    /// Automatically shares the [`AchievementService`], [`RankedStore`], [`CollusionStore`], and
    /// [`ShadowQueueService`] wired inside `matches`.
    pub fn with_services(
        config: Arc<ServerConfig>,
        db_probe: Arc<dyn DatabaseProbe>,
        auth: Arc<AuthService>,
        matches: MatchManager,
    ) -> Self {
        let achievements = Arc::clone(matches.achievements());
        Self::with_all_services(config, db_probe, auth, achievements, matches)
    }

    /// Constructs [`AppState`] with explicit [`DatabaseProbe`], [`AuthService`],
    /// [`AchievementService`], and [`MatchManager`] instances, reusing any [`RankedStore`],
    /// [`CollusionStore`], and [`ShadowQueueService`] attached to `matches` (or creating fresh
    /// in-memory stores).
    pub fn with_all_services(
        config: Arc<ServerConfig>,
        db_probe: Arc<dyn DatabaseProbe>,
        auth: Arc<AuthService>,
        achievements: Arc<AchievementService>,
        matches: MatchManager,
    ) -> Self {
        let ranked_store = matches
            .ranked_store()
            .cloned()
            .unwrap_or_else(|| Arc::new(InMemoryRankedStore::new()));
        let collusion_store = matches
            .collusion_store()
            .cloned()
            .unwrap_or_else(|| Arc::new(InMemoryCollusionStore::new()));
        let collusion_guard = Arc::new(CollusionSeparationGuard::new());
        let ranked = default_ranked_service(
            ranked_store,
            matches.clone(),
            Arc::clone(&auth),
            Arc::clone(&achievements),
            &collusion_guard,
            config.matchmaking.clone(),
        );
        Self::with_collusion(
            config,
            db_probe,
            auth,
            achievements,
            matches,
            ranked,
            collusion_store,
            collusion_guard,
        )
    }

    /// Constructs [`AppState`] with explicit [`DatabaseProbe`], [`AuthService`],
    /// [`AchievementService`], [`MatchManager`], and [`RankedService`] instances.
    pub fn with_ranked(
        config: Arc<ServerConfig>,
        db_probe: Arc<dyn DatabaseProbe>,
        auth: Arc<AuthService>,
        achievements: Arc<AchievementService>,
        matches: MatchManager,
        ranked: Arc<RankedService>,
    ) -> Self {
        let collusion_store = matches
            .collusion_store()
            .cloned()
            .unwrap_or_else(|| Arc::new(InMemoryCollusionStore::new()));
        let collusion_guard = Arc::new(CollusionSeparationGuard::new());
        Self::with_collusion(
            config,
            db_probe,
            auth,
            achievements,
            matches,
            ranked,
            collusion_store,
            collusion_guard,
        )
    }

    /// Constructs [`AppState`] with explicit collusion persistence and matchmaking separation guard
    /// instances alongside all core services.
    #[allow(clippy::too_many_arguments)]
    pub fn with_collusion(
        config: Arc<ServerConfig>,
        db_probe: Arc<dyn DatabaseProbe>,
        auth: Arc<AuthService>,
        achievements: Arc<AchievementService>,
        matches: MatchManager,
        ranked: Arc<RankedService>,
        collusion_store: Arc<dyn CollusionStore>,
        collusion_guard: Arc<CollusionSeparationGuard>,
    ) -> Self {
        let shadow_queue = matches.shadow_queue().cloned().unwrap_or_else(|| {
            Arc::new(ShadowQueueService::in_memory(
                Arc::clone(auth.store()),
                Some(Arc::clone(ranked.store())),
                config.anti_cheat.clone(),
            ))
        });
        let anti_cheat_store = Arc::clone(shadow_queue.store());
        Self {
            config,
            db: None,
            db_probe,
            auth,
            achievements,
            matches,
            ranked,
            collusion_store,
            collusion_guard,
            anti_cheat_store,
            shadow_queue,
            active_connections: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Returns a reference to the immutable server configuration.
    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    /// Returns the attached PostgreSQL pool, if configured.
    pub fn database(&self) -> Option<&DatabasePool> {
        self.db.as_ref()
    }

    /// Returns a reference to the central authentication service.
    pub fn auth(&self) -> &Arc<AuthService> {
        &self.auth
    }

    /// Returns a reference to the server-verified online achievements service.
    pub fn achievements(&self) -> &Arc<AchievementService> {
        &self.achievements
    }

    /// Returns a reference to the authoritative multiplayer [`MatchManager`].
    pub fn matches(&self) -> &MatchManager {
        &self.matches
    }

    /// Returns a reference to the 4-ladder OpenSkill ranked matchmaking & leaderboard service.
    pub fn ranked(&self) -> &Arc<RankedService> {
        &self.ranked
    }

    /// Returns a reference to the collusion graph telemetry & separation store.
    pub fn collusion_store(&self) -> &Arc<dyn CollusionStore> {
        &self.collusion_store
    }

    /// Returns a reference to the live matchmaking [`CollusionSeparationGuard`].
    pub fn collusion_guard(&self) -> &Arc<CollusionSeparationGuard> {
        &self.collusion_guard
    }

    /// Returns a reference to the anti-cheat audit & trust-recovery store.
    pub fn anti_cheat_store(&self) -> &Arc<dyn AntiCheatStore> {
        &self.anti_cheat_store
    }

    /// Returns a reference to the bot/anomaly detection and self-healing [`ShadowQueueService`].
    pub fn shadow_queue(&self) -> &Arc<ShadowQueueService> {
        &self.shadow_queue
    }

    /// Returns the current number of active WebSocket connections.
    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Acquire)
    }

    /// Atomically reserves a connection slot if below `server.max_connections`.
    pub fn try_acquire_connection(&self) -> Option<ConnectionGuard> {
        let max = self.config.server.max_connections;
        let mut current = self.active_connections.load(Ordering::Acquire);
        loop {
            if current >= max {
                return None;
            }
            match self.active_connections.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(ConnectionGuard {
                        counter: Arc::clone(&self.active_connections),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    /// Executes the configured database readiness probe.
    pub async fn probe_database(&self) -> DatabaseStatus {
        self.db_probe.check().await
    }
}

/// Resolves the effective client IP address for rate limiting and session auditing.
///
/// Security model:
/// - Under [`TlsMode::ReverseProxy`], honors the leftmost valid IP in `X-Forwarded-For`
///   (falling back to `X-Real-IP`), then `peer_addr`.
/// - Under [`TlsMode::Rustls`], ignores forwarding headers completely so untrusted clients
///   cannot spoof their IP address to evade rate limits.
pub fn resolve_client_ip(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    tls_mode: TlsMode,
) -> IpAddr {
    if tls_mode == TlsMode::ReverseProxy {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
            && let Some(first_ip) = xff
                .split(',')
                .next()
                .map(str::trim)
                .and_then(|raw| raw.parse::<IpAddr>().ok())
        {
            return first_ip;
        }
        if let Some(real_ip) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|raw| raw.trim().parse::<IpAddr>().ok())
        {
            return real_ip;
        }
    }

    peer_addr
        .map(|addr| addr.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

/// JSON payload returned by `GET /healthz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    /// Static liveness marker (`"ok"`).
    pub status: String,
    /// Wire protocol version supported by this server (`libreokey_protocol::PROTOCOL_VERSION`).
    pub protocol_version: u16,
    /// Semantic server version string.
    pub server_version: String,
    /// Human-readable server display name from configuration.
    pub server_name: String,
    /// `true` for the official LibreOkey server; `false` for community self-hosted instances.
    pub is_official: bool,
    /// Current active WebSocket client connections.
    pub active_connections: usize,
    /// Current database connectivity status.
    pub database: DatabaseStatus,
}

/// JSON payload returned by `GET /readyz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadyResponse {
    /// `"ready"` when all required dependencies are healthy, otherwise `"not_ready"`.
    pub status: String,
    /// Current database connectivity status.
    pub database: DatabaseStatus,
}

/// Builds the Axum [`Router`] exposing `/healthz`, `/readyz`, `/ws`, `/api/v1/ranked/...`,
/// and `/api/v1/telemetry/match`.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz_handler))
        .route("/readyz", get(readyz_handler))
        .route("/ws", get(ws_upgrade_handler))
        .merge(ranked_router())
        .merge(telemetry_router())
        .with_state(state)
}

async fn healthz_handler(State(state): State<AppState>) -> Json<HealthResponse> {
    let database = state.probe_database().await;
    let cfg = state.config();
    Json(HealthResponse {
        status: "ok".to_owned(),
        protocol_version: PROTOCOL_VERSION,
        server_version: SERVER_VERSION.to_owned(),
        server_name: cfg.server.server_name.clone(),
        is_official: cfg.server.is_official,
        active_connections: state.active_connections(),
        database,
    })
}

async fn readyz_handler(State(state): State<AppState>) -> (StatusCode, Json<ReadyResponse>) {
    let database = state.probe_database().await;
    if database == DatabaseStatus::Connected {
        (
            StatusCode::OK,
            Json(ReadyResponse {
                status: "ready".to_owned(),
                database,
            }),
        )
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ReadyResponse {
                status: "not_ready".to_owned(),
                database,
            }),
        )
    }
}

async fn ws_upgrade_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
    extensions: Extensions,
) -> Response {
    let Some(guard) = state.try_acquire_connection() else {
        warn!(
            max_connections = state.config().server.max_connections,
            "rejecting WebSocket upgrade: server connection capacity reached"
        );
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "server connection capacity reached",
        )
            .into_response();
    };

    let peer_addr = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0);
    let client_ip = resolve_client_ip(&headers, peer_addr, state.config().tls.mode);

    ws.on_upgrade(move |socket| ws::handle_socket(socket, state, client_ip, guard))
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn resolve_client_ip_honors_forwarded_headers_only_in_reverse_proxy_mode() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.42, 10.0.0.1"),
        );
        let peer = Some(SocketAddr::from(([127, 0, 0, 1], 54321)));

        assert_eq!(
            resolve_client_ip(&headers, peer, TlsMode::ReverseProxy),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))
        );
        assert_eq!(
            resolve_client_ip(&headers, peer, TlsMode::Rustls),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
    }
}
