//! Server configuration loading, environment overrides, and strict validation.
//!
//! Configuration supports both the official LibreOkey deployment and community self-hosted
//! instances. Values are loaded in the following precedence order (highest wins):
//! 1. `LIBREOKEY_*` (and fallback `DATABASE_URL`) environment variables
//! 2. TOML configuration file (`--config <path>` or `LIBREOKEY_CONFIG`)
//! 3. Built-in safe defaults

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use libreokey_core::VariantId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default environment variable pointing to a TOML configuration file.
pub const CONFIG_PATH_ENV: &str = "LIBREOKEY_CONFIG";

/// Errors returned while loading, parsing, overriding, or validating [`ServerConfig`].
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Failed to read the TOML configuration file from disk.
    #[error("failed to read configuration file '{path}': {source}")]
    ReadFile {
        /// Path that failed to open or read.
        path: PathBuf,
        /// Underlying filesystem I/O error.
        #[source]
        source: std::io::Error,
    },
    /// Failed to parse TOML content into [`ServerConfig`].
    #[error("failed to parse configuration TOML: {0}")]
    ParseToml(#[from] toml::de::Error),
    /// An environment variable contained an invalid or unparseable value.
    #[error("invalid environment variable '{var}' value '{value}': {reason}")]
    InvalidEnvVar {
        /// Environment variable name.
        var: &'static str,
        /// Raw value provided in the environment.
        value: String,
        /// Human-readable reason why parsing failed.
        reason: String,
    },
    /// One or more semantic configuration invariants failed validation.
    #[error("invalid server configuration: {0}")]
    Validation(String),
}

/// Top-level authoritative server configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ServerConfig {
    /// Network listener, server identity, capacity, and shutdown behavior.
    pub server: ServerSection,
    /// Transport security configuration (direct `rustls` or reverse proxy termination).
    pub tls: TlsSection,
    /// PostgreSQL connection pool and startup migration settings.
    pub database: DatabaseSection,
    /// Account registration PoW, rate limiting, session lifetime, and inactivity TTL.
    pub auth: AuthSection,
    /// Matchmaking timers, training-match gating, and same-network ranked protections.
    pub matchmaking: MatchmakingSection,
    /// Anti-cheat collusion scoring, bot/anomaly detection, and self-healing shadow-queue policy.
    pub anti_cheat: AntiCheatSection,
}

/// General server listener and identity settings (`[server]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerSection {
    /// Socket address (`ip:port`) to bind the HTTP/WebSocket server on.
    pub bind_addr: String,
    /// Human-readable server display name advertised in `ServerHello` and `/healthz`.
    pub server_name: String,
    /// Whether this deployment is an official LibreOkey instance (`false` for self-hosted).
    pub is_official: bool,
    /// Okey variants advertised and enabled on this server (e.g. `classic`, `okey101`).
    pub supported_variants: Vec<VariantId>,
    /// Maximum concurrent WebSocket client connections permitted before returning `503`.
    pub max_connections: usize,
    /// Recommended heartbeat interval in seconds for connected clients.
    pub heartbeat_interval_secs: u64,
    /// Maximum seconds to wait for in-flight connections to drain on SIGINT/SIGTERM.
    pub graceful_shutdown_secs: u64,
}

impl Default for ServerSection {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:8443".to_owned(),
            server_name: "LibreOkey Community Server".to_owned(),
            is_official: false,
            supported_variants: default_supported_variants(),
            max_connections: 2048,
            heartbeat_interval_secs: 30,
            graceful_shutdown_secs: 15,
        }
    }
}

/// TLS termination mode for the authoritative server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    /// Terminate TLS directly inside the Rust server using `rustls` PEM certificate & key files.
    Rustls,
    /// Listen on plain TCP behind a trusted TLS-terminating reverse proxy (Caddy, Nginx, Traefik).
    #[default]
    ReverseProxy,
}

impl FromStr for TlsMode {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "rustls" => Ok(Self::Rustls),
            "reverse_proxy" => Ok(Self::ReverseProxy),
            other => Err(format!(
                "expected 'rustls' or 'reverse_proxy', got '{other}'"
            )),
        }
    }
}

/// Transport-layer security configuration (`[tls]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TlsSection {
    /// Whether TLS is terminated directly via `rustls` or delegated to a reverse proxy.
    pub mode: TlsMode,
    /// Path to PEM-encoded TLS certificate chain (required when `mode = "rustls"`).
    pub cert_path: Option<PathBuf>,
    /// Path to PEM-encoded TLS private key (required when `mode = "rustls"`).
    pub key_path: Option<PathBuf>,
}

/// PostgreSQL connection pool and migration settings (`[database]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DatabaseSection {
    /// PostgreSQL connection URI (`postgres://...` or `postgresql://...`).
    pub url: String,
    /// Maximum number of pooled PostgreSQL connections.
    pub max_connections: u32,
    /// Minimum number of idle connections kept warm in the pool.
    pub min_connections: u32,
    /// Timeout in seconds when acquiring or establishing a PostgreSQL connection.
    pub connect_timeout_secs: u64,
    /// Whether embedded SQLx migrations run automatically on server startup.
    pub run_migrations_on_startup: bool,
}

impl Default for DatabaseSection {
    fn default() -> Self {
        Self {
            url: "postgres://libreokey:libreokey@127.0.0.1:5432/libreokey".to_owned(),
            max_connections: 20,
            min_connections: 2,
            connect_timeout_secs: 10,
            run_migrations_on_startup: true,
        }
    }
}

/// Account authentication, PoW, and retention settings (`[auth]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthSection {
    /// Leading-zero bit difficulty required for registration Proof-of-Work (`0` disables PoW).
    pub pow_difficulty: u8,
    /// Maximum account registrations permitted per IP prefix per hour.
    pub register_rate_limit_per_hour: u32,
    /// Number of inactive days after which dormant accounts are eligible for automated cleanup.
    ///
    /// Defaults to `180` days (6 months) and is configurable for self-hosted servers.
    pub inactive_account_ttl_days: u32,
    /// Authenticated session bearer token lifetime in hours.
    pub session_ttl_hours: u32,
}

impl Default for AuthSection {
    fn default() -> Self {
        Self {
            pow_difficulty: 16,
            register_rate_limit_per_hour: 10,
            inactive_account_ttl_days: 180,
            session_ttl_hours: 720,
        }
    }
}

/// Matchmaking, turn-timer, and ranked-gating settings (`[matchmaking]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MatchmakingSection {
    /// Default per-turn timeout in seconds before automatic play/pass.
    pub turn_timeout_secs: u16,
    /// Grace period in seconds before a disconnected seat is temporarily taken over by AI.
    pub disconnect_grace_secs: u64,
    /// Clean unranked/training matches required before joining Ranked matchmaking.
    pub training_matches_required: u32,
    /// Blocks players on the same network prefix from matching together in Ranked tables.
    pub enforce_same_network_ranked_block: bool,
}

impl Default for MatchmakingSection {
    fn default() -> Self {
        Self {
            turn_timeout_secs: 30,
            disconnect_grace_secs: 60,
            training_matches_required: 10,
            enforce_same_network_ranked_block: true,
        }
    }
}

/// Tunable thresholds, weights, and scheduling for background `petgraph` collusion analysis
/// (`[anti_cheat.collusion]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CollusionConfig {
    /// Enables periodic background collusion graph analysis and automatic matchmaking separation.
    pub enabled: bool,
    /// Interval in seconds between periodic background graph analysis sweeps.
    pub analysis_interval_secs: u64,
    /// Sliding lookback window in days for pair telemetry events analyzed in the graph.
    pub lookback_days: u32,
    /// Minimum shared non-friend matches required before a pair can be flagged for collusion.
    pub min_shared_matches: u32,
    /// Minimum directed discards from `A -> B` required before computing the feeding signal.
    pub min_feeding_discards: u32,
    /// Co-seating ratio (`shared_matches / min(matches(A), matches(B))`) saturating the
    /// co-seating anomaly sub-score at `1.0`.
    pub co_seating_rate_threshold: f64,
    /// Weighted feeding ratio (`(2 * isler_tas_fed + discard_pickups) / discards_to_target`)
    /// saturating the feeding anomaly sub-score at `1.0`.
    pub isler_tas_feed_rate_threshold: f64,
    /// Directional loss rate (`losses / decisive_opposing_matches`) above the `0.50` fair baseline
    /// saturating the one-sided loss sub-score at `1.0`.
    pub one_sided_loss_rate_threshold: f64,
    /// Relative weight of repeated co-seating in the composite collusion risk score.
    pub weight_co_seating: f64,
    /// Relative weight of unusual `işler taş` / discard feeding in the composite risk score.
    pub weight_isler_tas_feeding: f64,
    /// Relative weight of one-sided loss transfer in the composite collusion risk score.
    pub weight_one_sided_loss: f64,
    /// Risk boost added when `petgraph` detects a multi-account ring cluster (`cluster_size >= 3`).
    pub ring_cluster_boost: f64,
    /// Hours a flagged pair remains automatically separated in matchmaking unless re-detected.
    pub separation_ttl_hours: u32,
}

impl Default for CollusionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            analysis_interval_secs: 300,
            lookback_days: 30,
            min_shared_matches: 5,
            min_feeding_discards: 10,
            co_seating_rate_threshold: 0.40,
            isler_tas_feed_rate_threshold: 0.25,
            one_sided_loss_rate_threshold: 0.80,
            weight_co_seating: 0.35,
            weight_isler_tas_feeding: 0.40,
            weight_one_sided_loss: 0.25,
            ring_cluster_boost: 0.10,
            separation_ttl_hours: 168,
        }
    }
}

/// Tunable thresholds for server-side bot/anomaly detection and self-healing Shadow Queue
/// trust transitions (`[anti_cheat.anomaly]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BotAnomalyConfig {
    /// Enables bot/anomaly telemetry evaluation, RNG health checks, and trust-score transitions.
    pub enabled: bool,
    /// Minimum move timing samples in a telemetry batch before evaluating timing variance.
    pub min_timing_samples: u32,
    /// Think-time standard deviation (ms) strictly below which timing is flagged as robotic.
    pub min_timing_stddev_ms: f64,
    /// Ratio of sub-threshold fast moves (`< 250ms`) triggering timing anomaly detection.
    pub max_fast_move_ratio: f64,
    /// Continuous active play hours triggering a marathon automation anomaly.
    pub continuous_play_max_hours: u32,
    /// Idle gap in minutes that cleanly resets the continuous play session streak.
    pub continuous_play_break_mins: u32,
    /// Minimum desktop pointer strokes before evaluating mouse linearity/curvature anomalies.
    pub min_desktop_strokes: u32,
    /// Mean straightness ratio threshold (`0.0..=1.0`) indicative of synthetic linear motion.
    pub desktop_straightness_threshold: f64,
    /// Minimum curvature Shannon entropy (bits) expected from natural human pointer motion.
    pub desktop_min_curvature_entropy: f64,
    /// Maximum velocity coefficient of variation indicative of constant-speed macro motion.
    pub desktop_max_velocity_cv: f64,
    /// Zero-jitter stroke fraction (`0.0..=1.0`) indicative of synthetic cursor trajectories.
    pub desktop_zero_jitter_threshold: f64,
    /// Minimum mobile taps before evaluating touch spatial/temporal entropy anomalies.
    pub min_mobile_taps: u32,
    /// Minimum 2D spatial Shannon entropy (bits) expected from human thumb touches.
    pub mobile_min_spatial_entropy: f64,
    /// Maximum quantized exact-coordinate repeat ratio (`0.0..=1.0`) before flagging autoclickers.
    pub mobile_max_exact_repeat_ratio: f64,
    /// Minimum inter-tap interval standard deviation (ms) expected from human touch cadence.
    pub mobile_min_inter_tap_stddev_ms: f64,
    /// Minimum completed non-friend matches before evaluating win-rate anomalies.
    pub win_rate_min_matches: u32,
    /// Rolling win-rate threshold (`(0.5, 1.0]`) triggering statistical win-rate anomaly detection.
    pub win_rate_anomaly_threshold: f64,
    /// Minimum winning rounds before evaluating suspiciously fast average finish turns.
    pub fast_finish_min_wins: u32,
    /// Maximum average turns-to-win threshold triggering fast-finish anomaly detection.
    pub fast_finish_max_avg_turns: f64,
    /// Sliding window size (number of dealt rounds) for server CSPRNG chi-square health checks.
    pub rng_health_window_deals: u32,
    /// Pearson chi-square critical threshold for 4 tile colors (`df = 3`, `p < 0.001 ~ 16.27`).
    pub rng_color_chi_square_critical: f64,
    /// Pearson chi-square critical threshold for 13 tile numbers (`df = 12`, `p < 0.001 ~ 32.91`).
    pub rng_number_chi_square_critical: f64,
    /// Normalized account trust score (`[0.0, 1.0]`) at or below which Shadow Queue activates.
    pub shadow_queue_enter_trust: f64,
    /// Normalized account trust score (`[0.0, 1.0]`) required with clean matches to exit Shadow Queue.
    pub shadow_queue_exit_trust: f64,
    /// Normalized trust score recovered per clean online match (`(0.0, 1.0]`).
    pub clean_match_trust_gain: f64,
}

impl Default for BotAnomalyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_timing_samples: 8,
            min_timing_stddev_ms: 45.0,
            max_fast_move_ratio: 0.65,
            continuous_play_max_hours: 24,
            continuous_play_break_mins: 30,
            min_desktop_strokes: 6,
            desktop_straightness_threshold: 0.985,
            desktop_min_curvature_entropy: 0.25,
            desktop_max_velocity_cv: 0.08,
            desktop_zero_jitter_threshold: 0.80,
            min_mobile_taps: 8,
            mobile_min_spatial_entropy: 0.50,
            mobile_max_exact_repeat_ratio: 0.75,
            mobile_min_inter_tap_stddev_ms: 25.0,
            win_rate_min_matches: 20,
            win_rate_anomaly_threshold: 0.85,
            fast_finish_min_wins: 8,
            fast_finish_max_avg_turns: 4.0,
            rng_health_window_deals: 100,
            rng_color_chi_square_critical: 16.27,
            rng_number_chi_square_critical: 32.91,
            shadow_queue_enter_trust: 0.40,
            shadow_queue_exit_trust: 0.75,
            clean_match_trust_gain: 0.05,
        }
    }
}

/// Anti-cheat collusion detection, bot/anomaly detection, and shadow-queue settings (`[anti_cheat]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AntiCheatSection {
    /// Normalized collusion risk threshold (`(0.0, 1.0]`) triggering separation / shadow-queue routing.
    pub collusion_threshold: f64,
    /// Enables isolated shadow-queue routing for accounts flagged for bots/collusion/abuse.
    pub shadow_queue_enabled: bool,
    /// Consecutive clean matches required to recover full trust and leave shadow queue.
    pub trust_recovery_clean_matches: u32,
    /// Background `petgraph` collusion graph thresholds, weights, and scheduling parameters.
    #[serde(default)]
    pub collusion: CollusionConfig,
    /// Bot/anomaly detection thresholds, RNG health checks, and self-healing trust policy.
    #[serde(default)]
    pub anomaly: BotAnomalyConfig,
}

impl Default for AntiCheatSection {
    fn default() -> Self {
        Self {
            collusion_threshold: 0.85,
            shadow_queue_enabled: true,
            trust_recovery_clean_matches: 15,
            collusion: CollusionConfig::default(),
            anomaly: BotAnomalyConfig::default(),
        }
    }
}

impl ServerConfig {
    /// Parses a [`ServerConfig`] from raw TOML text without applying environment overrides.
    pub fn from_toml_str(toml_str: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(toml_str)?;
        Ok(config)
    }

    /// Loads a [`ServerConfig`] from a TOML file on disk without applying environment overrides.
    pub fn from_toml_file(path: &Path) -> Result<Self, ConfigError> {
        let contents = std::fs::read_to_string(path).map_err(|source| ConfigError::ReadFile {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&contents)
    }

    /// Loads configuration from an optional TOML file (or `LIBREOKEY_CONFIG`), applies
    /// `LIBREOKEY_*` / `DATABASE_URL` environment variable overrides, and runs [`Self::validate`].
    pub fn load(config_path: Option<&Path>) -> Result<Self, ConfigError> {
        let resolved_path = config_path.map(PathBuf::from).or_else(|| {
            std::env::var(CONFIG_PATH_ENV)
                .ok()
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });

        let mut config = match resolved_path {
            Some(path) => Self::from_toml_file(&path)?,
            None => Self::default(),
        };

        config.apply_env()?;
        config.validate()?;
        Ok(config)
    }

    /// Applies `LIBREOKEY_*` (and fallback `DATABASE_URL`) overrides from the process environment.
    pub fn apply_env(&mut self) -> Result<(), ConfigError> {
        self.apply_env_from(|key| std::env::var(key).ok())
    }

    /// Applies configuration overrides from a caller-provided key lookup closure.
    ///
    /// Accepting a lookup closure keeps environment override handling deterministic and
    /// thread-safe in tests without mutating global process environment state.
    pub fn apply_env_from<F>(&mut self, lookup: F) -> Result<(), ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_BIND_ADDR") {
            self.server.bind_addr = val;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_SERVER_NAME") {
            self.server.server_name = val;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_IS_OFFICIAL") {
            self.server.is_official = parse_bool_env("LIBREOKEY_IS_OFFICIAL", &val)?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_SUPPORTED_VARIANTS") {
            let mut variants = Vec::new();
            for item in val.split(',') {
                let trimmed = item.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let variant =
                    VariantId::new(trimmed).map_err(|err| ConfigError::InvalidEnvVar {
                        var: "LIBREOKEY_SUPPORTED_VARIANTS",
                        value: val.clone(),
                        reason: err.to_string(),
                    })?;
                variants.push(variant);
            }
            self.server.supported_variants = variants;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_MAX_CONNECTIONS") {
            self.server.max_connections = parse_env("LIBREOKEY_MAX_CONNECTIONS", &val)?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_HEARTBEAT_INTERVAL_SECS") {
            self.server.heartbeat_interval_secs =
                parse_env("LIBREOKEY_HEARTBEAT_INTERVAL_SECS", &val)?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_GRACEFUL_SHUTDOWN_SECS") {
            self.server.graceful_shutdown_secs =
                parse_env("LIBREOKEY_GRACEFUL_SHUTDOWN_SECS", &val)?;
        }

        if let Some(val) = non_empty(&lookup, "LIBREOKEY_TLS_MODE") {
            self.tls.mode =
                TlsMode::from_str(&val).map_err(|reason| ConfigError::InvalidEnvVar {
                    var: "LIBREOKEY_TLS_MODE",
                    value: val,
                    reason,
                })?;
        }
        if let Some(val) = lookup("LIBREOKEY_TLS_CERT_PATH") {
            self.tls.cert_path = if val.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            };
        }
        if let Some(val) = lookup("LIBREOKEY_TLS_KEY_PATH") {
            self.tls.key_path = if val.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(val))
            };
        }

        if let Some(val) = non_empty(&lookup, "LIBREOKEY_DATABASE_URL") {
            self.database.url = val;
        } else if let Some(val) = non_empty(&lookup, "DATABASE_URL") {
            self.database.url = val;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_DATABASE_MAX_CONNECTIONS") {
            self.database.max_connections = parse_env("LIBREOKEY_DATABASE_MAX_CONNECTIONS", &val)?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_DATABASE_MIN_CONNECTIONS") {
            self.database.min_connections = parse_env("LIBREOKEY_DATABASE_MIN_CONNECTIONS", &val)?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_DATABASE_CONNECT_TIMEOUT_SECS") {
            self.database.connect_timeout_secs =
                parse_env("LIBREOKEY_DATABASE_CONNECT_TIMEOUT_SECS", &val)?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_DATABASE_RUN_MIGRATIONS") {
            self.database.run_migrations_on_startup =
                parse_bool_env("LIBREOKEY_DATABASE_RUN_MIGRATIONS", &val)?;
        }

        if let Some(val) = non_empty(&lookup, "LIBREOKEY_AUTH_POW_DIFFICULTY") {
            self.auth.pow_difficulty = parse_env("LIBREOKEY_AUTH_POW_DIFFICULTY", &val)?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_AUTH_REGISTER_RATE_LIMIT_PER_HOUR") {
            self.auth.register_rate_limit_per_hour =
                parse_env("LIBREOKEY_AUTH_REGISTER_RATE_LIMIT_PER_HOUR", &val)?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_AUTH_INACTIVE_ACCOUNT_TTL_DAYS") {
            self.auth.inactive_account_ttl_days =
                parse_env("LIBREOKEY_AUTH_INACTIVE_ACCOUNT_TTL_DAYS", &val)?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_AUTH_SESSION_TTL_HOURS") {
            self.auth.session_ttl_hours = parse_env("LIBREOKEY_AUTH_SESSION_TTL_HOURS", &val)?;
        }

        if let Some(val) = non_empty(&lookup, "LIBREOKEY_MATCHMAKING_TURN_TIMEOUT_SECS") {
            self.matchmaking.turn_timeout_secs =
                parse_env("LIBREOKEY_MATCHMAKING_TURN_TIMEOUT_SECS", &val)?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_MATCHMAKING_DISCONNECT_GRACE_SECS") {
            self.matchmaking.disconnect_grace_secs =
                parse_env("LIBREOKEY_MATCHMAKING_DISCONNECT_GRACE_SECS", &val)?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_MATCHMAKING_TRAINING_MATCHES_REQUIRED") {
            self.matchmaking.training_matches_required =
                parse_env("LIBREOKEY_MATCHMAKING_TRAINING_MATCHES_REQUIRED", &val)?;
        }
        if let Some(val) = non_empty(
            &lookup,
            "LIBREOKEY_MATCHMAKING_ENFORCE_SAME_NETWORK_RANKED_BLOCK",
        ) {
            self.matchmaking.enforce_same_network_ranked_block = parse_bool_env(
                "LIBREOKEY_MATCHMAKING_ENFORCE_SAME_NETWORK_RANKED_BLOCK",
                &val,
            )?;
        }

        if let Some(val) = non_empty(&lookup, "LIBREOKEY_ANTI_CHEAT_COLLUSION_THRESHOLD") {
            self.anti_cheat.collusion_threshold =
                parse_env("LIBREOKEY_ANTI_CHEAT_COLLUSION_THRESHOLD", &val)?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_ANTI_CHEAT_SHADOW_QUEUE_ENABLED") {
            self.anti_cheat.shadow_queue_enabled =
                parse_bool_env("LIBREOKEY_ANTI_CHEAT_SHADOW_QUEUE_ENABLED", &val)?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_ANTI_CHEAT_TRUST_RECOVERY_CLEAN_MATCHES") {
            self.anti_cheat.trust_recovery_clean_matches =
                parse_env("LIBREOKEY_ANTI_CHEAT_TRUST_RECOVERY_CLEAN_MATCHES", &val)?;
        }

        if let Some(val) = non_empty(&lookup, "LIBREOKEY_ANTI_CHEAT_COLLUSION_ENABLED") {
            self.anti_cheat.collusion.enabled =
                parse_bool_env("LIBREOKEY_ANTI_CHEAT_COLLUSION_ENABLED", &val)?;
        }
        if let Some(val) = non_empty(
            &lookup,
            "LIBREOKEY_ANTI_CHEAT_COLLUSION_ANALYSIS_INTERVAL_SECS",
        ) {
            self.anti_cheat.collusion.analysis_interval_secs = parse_env(
                "LIBREOKEY_ANTI_CHEAT_COLLUSION_ANALYSIS_INTERVAL_SECS",
                &val,
            )?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_ANTI_CHEAT_COLLUSION_LOOKBACK_DAYS") {
            self.anti_cheat.collusion.lookback_days =
                parse_env("LIBREOKEY_ANTI_CHEAT_COLLUSION_LOOKBACK_DAYS", &val)?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_ANTI_CHEAT_COLLUSION_MIN_SHARED_MATCHES") {
            self.anti_cheat.collusion.min_shared_matches =
                parse_env("LIBREOKEY_ANTI_CHEAT_COLLUSION_MIN_SHARED_MATCHES", &val)?;
        }
        if let Some(val) = non_empty(
            &lookup,
            "LIBREOKEY_ANTI_CHEAT_COLLUSION_MIN_FEEDING_DISCARDS",
        ) {
            self.anti_cheat.collusion.min_feeding_discards =
                parse_env("LIBREOKEY_ANTI_CHEAT_COLLUSION_MIN_FEEDING_DISCARDS", &val)?;
        }
        if let Some(val) = non_empty(
            &lookup,
            "LIBREOKEY_ANTI_CHEAT_COLLUSION_CO_SEATING_RATE_THRESHOLD",
        ) {
            self.anti_cheat.collusion.co_seating_rate_threshold = parse_env(
                "LIBREOKEY_ANTI_CHEAT_COLLUSION_CO_SEATING_RATE_THRESHOLD",
                &val,
            )?;
        }
        if let Some(val) = non_empty(
            &lookup,
            "LIBREOKEY_ANTI_CHEAT_COLLUSION_ISLER_TAS_FEED_RATE_THRESHOLD",
        ) {
            self.anti_cheat.collusion.isler_tas_feed_rate_threshold = parse_env(
                "LIBREOKEY_ANTI_CHEAT_COLLUSION_ISLER_TAS_FEED_RATE_THRESHOLD",
                &val,
            )?;
        }
        if let Some(val) = non_empty(
            &lookup,
            "LIBREOKEY_ANTI_CHEAT_COLLUSION_ONE_SIDED_LOSS_RATE_THRESHOLD",
        ) {
            self.anti_cheat.collusion.one_sided_loss_rate_threshold = parse_env(
                "LIBREOKEY_ANTI_CHEAT_COLLUSION_ONE_SIDED_LOSS_RATE_THRESHOLD",
                &val,
            )?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_ANTI_CHEAT_COLLUSION_WEIGHT_CO_SEATING") {
            self.anti_cheat.collusion.weight_co_seating =
                parse_env("LIBREOKEY_ANTI_CHEAT_COLLUSION_WEIGHT_CO_SEATING", &val)?;
        }
        if let Some(val) = non_empty(
            &lookup,
            "LIBREOKEY_ANTI_CHEAT_COLLUSION_WEIGHT_ISLER_TAS_FEEDING",
        ) {
            self.anti_cheat.collusion.weight_isler_tas_feeding = parse_env(
                "LIBREOKEY_ANTI_CHEAT_COLLUSION_WEIGHT_ISLER_TAS_FEEDING",
                &val,
            )?;
        }
        if let Some(val) = non_empty(
            &lookup,
            "LIBREOKEY_ANTI_CHEAT_COLLUSION_WEIGHT_ONE_SIDED_LOSS",
        ) {
            self.anti_cheat.collusion.weight_one_sided_loss =
                parse_env("LIBREOKEY_ANTI_CHEAT_COLLUSION_WEIGHT_ONE_SIDED_LOSS", &val)?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_ANTI_CHEAT_COLLUSION_RING_CLUSTER_BOOST") {
            self.anti_cheat.collusion.ring_cluster_boost =
                parse_env("LIBREOKEY_ANTI_CHEAT_COLLUSION_RING_CLUSTER_BOOST", &val)?;
        }
        if let Some(val) = non_empty(
            &lookup,
            "LIBREOKEY_ANTI_CHEAT_COLLUSION_SEPARATION_TTL_HOURS",
        ) {
            self.anti_cheat.collusion.separation_ttl_hours =
                parse_env("LIBREOKEY_ANTI_CHEAT_COLLUSION_SEPARATION_TTL_HOURS", &val)?;
        }

        if let Some(val) = non_empty(&lookup, "LIBREOKEY_ANTI_CHEAT_ANOMALY_ENABLED") {
            self.anti_cheat.anomaly.enabled =
                parse_bool_env("LIBREOKEY_ANTI_CHEAT_ANOMALY_ENABLED", &val)?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_ANTI_CHEAT_ANOMALY_MIN_TIMING_SAMPLES") {
            self.anti_cheat.anomaly.min_timing_samples =
                parse_env("LIBREOKEY_ANTI_CHEAT_ANOMALY_MIN_TIMING_SAMPLES", &val)?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_ANTI_CHEAT_ANOMALY_MIN_TIMING_STDDEV_MS") {
            self.anti_cheat.anomaly.min_timing_stddev_ms =
                parse_env("LIBREOKEY_ANTI_CHEAT_ANOMALY_MIN_TIMING_STDDEV_MS", &val)?;
        }
        if let Some(val) = non_empty(&lookup, "LIBREOKEY_ANTI_CHEAT_ANOMALY_MAX_FAST_MOVE_RATIO") {
            self.anti_cheat.anomaly.max_fast_move_ratio =
                parse_env("LIBREOKEY_ANTI_CHEAT_ANOMALY_MAX_FAST_MOVE_RATIO", &val)?;
        }
        if let Some(val) = non_empty(
            &lookup,
            "LIBREOKEY_ANTI_CHEAT_ANOMALY_CONTINUOUS_PLAY_MAX_HOURS",
        ) {
            self.anti_cheat.anomaly.continuous_play_max_hours = parse_env(
                "LIBREOKEY_ANTI_CHEAT_ANOMALY_CONTINUOUS_PLAY_MAX_HOURS",
                &val,
            )?;
        }
        if let Some(val) = non_empty(
            &lookup,
            "LIBREOKEY_ANTI_CHEAT_ANOMALY_CONTINUOUS_PLAY_BREAK_MINS",
        ) {
            self.anti_cheat.anomaly.continuous_play_break_mins = parse_env(
                "LIBREOKEY_ANTI_CHEAT_ANOMALY_CONTINUOUS_PLAY_BREAK_MINS",
                &val,
            )?;
        }
        if let Some(val) = non_empty(
            &lookup,
            "LIBREOKEY_ANTI_CHEAT_ANOMALY_SHADOW_QUEUE_ENTER_TRUST",
        ) {
            self.anti_cheat.anomaly.shadow_queue_enter_trust = parse_env(
                "LIBREOKEY_ANTI_CHEAT_ANOMALY_SHADOW_QUEUE_ENTER_TRUST",
                &val,
            )?;
        }
        if let Some(val) = non_empty(
            &lookup,
            "LIBREOKEY_ANTI_CHEAT_ANOMALY_SHADOW_QUEUE_EXIT_TRUST",
        ) {
            self.anti_cheat.anomaly.shadow_queue_exit_trust =
                parse_env("LIBREOKEY_ANTI_CHEAT_ANOMALY_SHADOW_QUEUE_EXIT_TRUST", &val)?;
        }
        if let Some(val) = non_empty(
            &lookup,
            "LIBREOKEY_ANTI_CHEAT_ANOMALY_CLEAN_MATCH_TRUST_GAIN",
        ) {
            self.anti_cheat.anomaly.clean_match_trust_gain =
                parse_env("LIBREOKEY_ANTI_CHEAT_ANOMALY_CLEAN_MATCH_TRUST_GAIN", &val)?;
        }
        if let Some(val) = non_empty(
            &lookup,
            "LIBREOKEY_ANTI_CHEAT_ANOMALY_RNG_HEALTH_WINDOW_DEALS",
        ) {
            self.anti_cheat.anomaly.rng_health_window_deals =
                parse_env("LIBREOKEY_ANTI_CHEAT_ANOMALY_RNG_HEALTH_WINDOW_DEALS", &val)?;
        }

        Ok(())
    }

    /// Parses [`ServerSection::bind_addr`] into a [`SocketAddr`].
    pub fn bind_socket_addr(&self) -> Result<SocketAddr, ConfigError> {
        self.server.bind_addr.parse::<SocketAddr>().map_err(|err| {
            ConfigError::Validation(format!(
                "server.bind_addr '{}' is not a valid socket address: {err}",
                self.server.bind_addr
            ))
        })
    }

    /// Returns [`AuthSection::inactive_account_ttl_days`] narrowed to `u16` for `ServerHello`.
    ///
    /// Guaranteed lossless after [`Self::validate`] succeeds.
    pub fn inactive_account_ttl_days_u16(&self) -> u16 {
        u16::try_from(self.auth.inactive_account_ttl_days).unwrap_or(u16::MAX)
    }

    /// Validates every section of the configuration, returning a descriptive error on failure.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let _ = self.bind_socket_addr()?;

        if self.server.server_name.trim().is_empty() {
            return Err(ConfigError::Validation(
                "server.server_name must not be empty".to_owned(),
            ));
        }
        if self.server.supported_variants.is_empty() {
            return Err(ConfigError::Validation(
                "server.supported_variants must list at least one variant".to_owned(),
            ));
        }
        if self.server.max_connections == 0 {
            return Err(ConfigError::Validation(
                "server.max_connections must be greater than 0".to_owned(),
            ));
        }
        if self.server.heartbeat_interval_secs == 0 {
            return Err(ConfigError::Validation(
                "server.heartbeat_interval_secs must be greater than 0".to_owned(),
            ));
        }
        if self.server.graceful_shutdown_secs == 0 {
            return Err(ConfigError::Validation(
                "server.graceful_shutdown_secs must be greater than 0".to_owned(),
            ));
        }

        if self.tls.mode == TlsMode::Rustls {
            let has_cert = self
                .tls
                .cert_path
                .as_ref()
                .is_some_and(|p| !p.as_os_str().is_empty());
            let has_key = self
                .tls
                .key_path
                .as_ref()
                .is_some_and(|p| !p.as_os_str().is_empty());
            if !has_cert || !has_key {
                return Err(ConfigError::Validation(
                    "tls.cert_path and tls.key_path are both required when tls.mode = \"rustls\""
                        .to_owned(),
                ));
            }
        }

        let db_url = self.database.url.trim();
        if !(db_url.starts_with("postgres://") || db_url.starts_with("postgresql://")) {
            return Err(ConfigError::Validation(
                "database.url must start with 'postgres://' or 'postgresql://'".to_owned(),
            ));
        }
        if self.database.max_connections == 0 {
            return Err(ConfigError::Validation(
                "database.max_connections must be greater than 0".to_owned(),
            ));
        }
        if self.database.min_connections > self.database.max_connections {
            return Err(ConfigError::Validation(
                "database.min_connections must not exceed database.max_connections".to_owned(),
            ));
        }
        if self.database.connect_timeout_secs == 0 {
            return Err(ConfigError::Validation(
                "database.connect_timeout_secs must be greater than 0".to_owned(),
            ));
        }

        if self.auth.pow_difficulty > 32 {
            return Err(ConfigError::Validation(
                "auth.pow_difficulty must be between 0 and 32 bits".to_owned(),
            ));
        }
        if self.auth.register_rate_limit_per_hour == 0 {
            return Err(ConfigError::Validation(
                "auth.register_rate_limit_per_hour must be greater than 0".to_owned(),
            ));
        }
        if self.auth.inactive_account_ttl_days == 0
            || self.auth.inactive_account_ttl_days > u32::from(u16::MAX)
        {
            return Err(ConfigError::Validation(format!(
                "auth.inactive_account_ttl_days must be between 1 and {}",
                u16::MAX
            )));
        }
        if self.auth.session_ttl_hours == 0 {
            return Err(ConfigError::Validation(
                "auth.session_ttl_hours must be greater than 0".to_owned(),
            ));
        }

        if !(5..=300).contains(&self.matchmaking.turn_timeout_secs) {
            return Err(ConfigError::Validation(
                "matchmaking.turn_timeout_secs must be between 5 and 300 seconds".to_owned(),
            ));
        }
        if self.matchmaking.disconnect_grace_secs < 5 {
            return Err(ConfigError::Validation(
                "matchmaking.disconnect_grace_secs must be at least 5 seconds".to_owned(),
            ));
        }

        if !self.anti_cheat.collusion_threshold.is_finite()
            || self.anti_cheat.collusion_threshold <= 0.0
            || self.anti_cheat.collusion_threshold > 1.0
        {
            return Err(ConfigError::Validation(
                "anti_cheat.collusion_threshold must be a finite number in (0.0, 1.0]".to_owned(),
            ));
        }
        if self.anti_cheat.trust_recovery_clean_matches == 0 {
            return Err(ConfigError::Validation(
                "anti_cheat.trust_recovery_clean_matches must be greater than 0".to_owned(),
            ));
        }

        validate_collusion_config(&self.anti_cheat.collusion)?;
        validate_anomaly_config(&self.anti_cheat.anomaly)?;

        Ok(())
    }
}

fn validate_collusion_config(cfg: &CollusionConfig) -> Result<(), ConfigError> {
    if cfg.analysis_interval_secs == 0 {
        return Err(ConfigError::Validation(
            "anti_cheat.collusion.analysis_interval_secs must be greater than 0".to_owned(),
        ));
    }
    if cfg.lookback_days == 0 {
        return Err(ConfigError::Validation(
            "anti_cheat.collusion.lookback_days must be greater than 0".to_owned(),
        ));
    }
    if cfg.min_shared_matches == 0 {
        return Err(ConfigError::Validation(
            "anti_cheat.collusion.min_shared_matches must be greater than 0".to_owned(),
        ));
    }
    if cfg.min_feeding_discards == 0 {
        return Err(ConfigError::Validation(
            "anti_cheat.collusion.min_feeding_discards must be greater than 0".to_owned(),
        ));
    }
    if !cfg.co_seating_rate_threshold.is_finite()
        || cfg.co_seating_rate_threshold <= 0.0
        || cfg.co_seating_rate_threshold > 1.0
    {
        return Err(ConfigError::Validation(
            "anti_cheat.collusion.co_seating_rate_threshold must be a finite number in (0.0, 1.0]"
                .to_owned(),
        ));
    }
    if !cfg.isler_tas_feed_rate_threshold.is_finite()
        || cfg.isler_tas_feed_rate_threshold <= 0.0
        || cfg.isler_tas_feed_rate_threshold > 1.0
    {
        return Err(ConfigError::Validation(
            "anti_cheat.collusion.isler_tas_feed_rate_threshold must be a finite number in (0.0, 1.0]"
                .to_owned(),
        ));
    }
    if !cfg.one_sided_loss_rate_threshold.is_finite()
        || cfg.one_sided_loss_rate_threshold <= 0.5
        || cfg.one_sided_loss_rate_threshold > 1.0
    {
        return Err(ConfigError::Validation(
            "anti_cheat.collusion.one_sided_loss_rate_threshold must be a finite number in (0.5, 1.0]"
                .to_owned(),
        ));
    }
    for (name, weight) in [
        (
            "anti_cheat.collusion.weight_co_seating",
            cfg.weight_co_seating,
        ),
        (
            "anti_cheat.collusion.weight_isler_tas_feeding",
            cfg.weight_isler_tas_feeding,
        ),
        (
            "anti_cheat.collusion.weight_one_sided_loss",
            cfg.weight_one_sided_loss,
        ),
    ] {
        if !weight.is_finite() || weight < 0.0 {
            return Err(ConfigError::Validation(format!(
                "{name} must be a finite non-negative number"
            )));
        }
    }
    let weight_sum =
        cfg.weight_co_seating + cfg.weight_isler_tas_feeding + cfg.weight_one_sided_loss;
    if !weight_sum.is_finite() || weight_sum <= 0.0 {
        return Err(ConfigError::Validation(
            "anti_cheat.collusion weights must sum to a positive finite value".to_owned(),
        ));
    }
    if !cfg.ring_cluster_boost.is_finite()
        || cfg.ring_cluster_boost < 0.0
        || cfg.ring_cluster_boost > 1.0
    {
        return Err(ConfigError::Validation(
            "anti_cheat.collusion.ring_cluster_boost must be a finite number in [0.0, 1.0]"
                .to_owned(),
        ));
    }
    if cfg.separation_ttl_hours == 0 {
        return Err(ConfigError::Validation(
            "anti_cheat.collusion.separation_ttl_hours must be greater than 0".to_owned(),
        ));
    }
    Ok(())
}

fn validate_anomaly_config(cfg: &BotAnomalyConfig) -> Result<(), ConfigError> {
    for (name, count) in [
        (
            "anti_cheat.anomaly.min_timing_samples",
            cfg.min_timing_samples,
        ),
        (
            "anti_cheat.anomaly.continuous_play_max_hours",
            cfg.continuous_play_max_hours,
        ),
        (
            "anti_cheat.anomaly.continuous_play_break_mins",
            cfg.continuous_play_break_mins,
        ),
        (
            "anti_cheat.anomaly.min_desktop_strokes",
            cfg.min_desktop_strokes,
        ),
        ("anti_cheat.anomaly.min_mobile_taps", cfg.min_mobile_taps),
        (
            "anti_cheat.anomaly.win_rate_min_matches",
            cfg.win_rate_min_matches,
        ),
        (
            "anti_cheat.anomaly.fast_finish_min_wins",
            cfg.fast_finish_min_wins,
        ),
        (
            "anti_cheat.anomaly.rng_health_window_deals",
            cfg.rng_health_window_deals,
        ),
    ] {
        if count == 0 {
            return Err(ConfigError::Validation(format!(
                "{name} must be greater than 0"
            )));
        }
    }

    for (name, value) in [
        (
            "anti_cheat.anomaly.min_timing_stddev_ms",
            cfg.min_timing_stddev_ms,
        ),
        (
            "anti_cheat.anomaly.desktop_min_curvature_entropy",
            cfg.desktop_min_curvature_entropy,
        ),
        (
            "anti_cheat.anomaly.desktop_max_velocity_cv",
            cfg.desktop_max_velocity_cv,
        ),
        (
            "anti_cheat.anomaly.mobile_min_spatial_entropy",
            cfg.mobile_min_spatial_entropy,
        ),
        (
            "anti_cheat.anomaly.mobile_min_inter_tap_stddev_ms",
            cfg.mobile_min_inter_tap_stddev_ms,
        ),
        (
            "anti_cheat.anomaly.fast_finish_max_avg_turns",
            cfg.fast_finish_max_avg_turns,
        ),
        (
            "anti_cheat.anomaly.rng_color_chi_square_critical",
            cfg.rng_color_chi_square_critical,
        ),
        (
            "anti_cheat.anomaly.rng_number_chi_square_critical",
            cfg.rng_number_chi_square_critical,
        ),
    ] {
        if !value.is_finite() || value <= 0.0 {
            return Err(ConfigError::Validation(format!(
                "{name} must be a finite positive number"
            )));
        }
    }

    for (name, ratio) in [
        (
            "anti_cheat.anomaly.max_fast_move_ratio",
            cfg.max_fast_move_ratio,
        ),
        (
            "anti_cheat.anomaly.desktop_straightness_threshold",
            cfg.desktop_straightness_threshold,
        ),
        (
            "anti_cheat.anomaly.desktop_zero_jitter_threshold",
            cfg.desktop_zero_jitter_threshold,
        ),
        (
            "anti_cheat.anomaly.mobile_max_exact_repeat_ratio",
            cfg.mobile_max_exact_repeat_ratio,
        ),
        (
            "anti_cheat.anomaly.clean_match_trust_gain",
            cfg.clean_match_trust_gain,
        ),
    ] {
        if !ratio.is_finite() || ratio <= 0.0 || ratio > 1.0 {
            return Err(ConfigError::Validation(format!(
                "{name} must be a finite number in (0.0, 1.0]"
            )));
        }
    }

    if !cfg.win_rate_anomaly_threshold.is_finite()
        || cfg.win_rate_anomaly_threshold <= 0.5
        || cfg.win_rate_anomaly_threshold > 1.0
    {
        return Err(ConfigError::Validation(
            "anti_cheat.anomaly.win_rate_anomaly_threshold must be a finite number in (0.5, 1.0]"
                .to_owned(),
        ));
    }

    if !cfg.shadow_queue_enter_trust.is_finite()
        || cfg.shadow_queue_enter_trust < 0.0
        || cfg.shadow_queue_enter_trust >= 1.0
    {
        return Err(ConfigError::Validation(
            "anti_cheat.anomaly.shadow_queue_enter_trust must be a finite number in [0.0, 1.0)"
                .to_owned(),
        ));
    }
    if !cfg.shadow_queue_exit_trust.is_finite()
        || cfg.shadow_queue_exit_trust <= cfg.shadow_queue_enter_trust
        || cfg.shadow_queue_exit_trust > 1.0
    {
        return Err(ConfigError::Validation(
            "anti_cheat.anomaly.shadow_queue_exit_trust must be a finite number in (shadow_queue_enter_trust, 1.0]"
                .to_owned(),
        ));
    }

    Ok(())
}

fn default_supported_variants() -> Vec<VariantId> {
    vec![
        VariantId::new(VariantId::CLASSIC).expect("classic is a valid variant id"),
        VariantId::new(VariantId::OKEY_101).expect("okey101 is a valid variant id"),
    ]
}

fn non_empty<F>(lookup: &F, key: &str) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    lookup(key).filter(|val| !val.trim().is_empty())
}

fn parse_env<T>(var: &'static str, raw: &str) -> Result<T, ConfigError>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    raw.trim()
        .parse::<T>()
        .map_err(|err| ConfigError::InvalidEnvVar {
            var,
            value: raw.to_owned(),
            reason: err.to_string(),
        })
}

fn parse_bool_env(var: &'static str, raw: &str) -> Result<bool, ConfigError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(ConfigError::InvalidEnvVar {
            var,
            value: raw.to_owned(),
            reason: "expected a boolean (true/false/1/0/yes/no)".to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::Path;

    use super::*;

    #[test]
    fn default_config_is_valid() {
        let cfg = ServerConfig::default();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.auth.inactive_account_ttl_days, 180);
        assert_eq!(cfg.matchmaking.training_matches_required, 10);
        assert!(cfg.matchmaking.enforce_same_network_ranked_block);
        assert!(cfg.anti_cheat.collusion.enabled);
        assert_eq!(cfg.anti_cheat.collusion.min_shared_matches, 5);
        assert_eq!(cfg.anti_cheat.collusion.separation_ttl_hours, 168);
        assert!(cfg.anti_cheat.anomaly.enabled);
        assert_eq!(cfg.anti_cheat.anomaly.continuous_play_max_hours, 24);
        assert_eq!(cfg.anti_cheat.anomaly.shadow_queue_enter_trust, 0.40);
        assert_eq!(cfg.anti_cheat.anomaly.shadow_queue_exit_trust, 0.75);
    }

    #[test]
    fn config_example_toml_parses_and_validates() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.toml");
        let cfg =
            ServerConfig::from_toml_file(&path).expect("config.example.toml should parse cleanly");
        cfg.validate()
            .expect("config.example.toml should pass strict validation");
        assert_eq!(cfg.auth.inactive_account_ttl_days, 180);
        assert_eq!(cfg.matchmaking.training_matches_required, 10);
        assert!(cfg.anti_cheat.collusion.enabled);
        assert_eq!(cfg.anti_cheat.collusion.analysis_interval_secs, 300);
        assert_eq!(cfg.anti_cheat.collusion.lookback_days, 30);
        assert!(cfg.anti_cheat.anomaly.enabled);
        assert_eq!(cfg.anti_cheat.anomaly.rng_health_window_deals, 100);
    }

    #[test]
    fn env_overrides_take_precedence_over_toml() {
        let mut cfg = ServerConfig::from_toml_str(
            r#"
            [server]
            bind_addr = "127.0.0.1:8080"
            server_name = "TOML Server"
            is_official = false

            [tls]
            mode = "reverse_proxy"

            [database]
            url = "postgres://toml@localhost:5432/toml_db"

            [auth]
            inactive_account_ttl_days = 180

            [anti_cheat.collusion]
            min_shared_matches = 5
            weight_co_seating = 0.35

            [anti_cheat.anomaly]
            continuous_play_max_hours = 24
            shadow_queue_enter_trust = 0.40
            "#,
        )
        .expect("inline TOML should parse");

        let env_map: HashMap<&str, &str> = HashMap::from([
            ("LIBREOKEY_BIND_ADDR", "0.0.0.0:9443"),
            ("LIBREOKEY_SERVER_NAME", "LibreOkey Official EU-1"),
            ("LIBREOKEY_IS_OFFICIAL", "true"),
            ("LIBREOKEY_TLS_MODE", "rustls"),
            ("LIBREOKEY_TLS_CERT_PATH", "/certs/fullchain.pem"),
            ("LIBREOKEY_TLS_KEY_PATH", "/certs/privkey.pem"),
            ("DATABASE_URL", "postgres://fallback@db:5432/fallback"),
            ("LIBREOKEY_DATABASE_URL", "postgres://primary@db:5432/prod"),
            ("LIBREOKEY_AUTH_POW_DIFFICULTY", "20"),
            ("LIBREOKEY_AUTH_INACTIVE_ACCOUNT_TTL_DAYS", "90"),
            ("LIBREOKEY_SUPPORTED_VARIANTS", "classic,okey101"),
            ("LIBREOKEY_ANTI_CHEAT_COLLUSION_THRESHOLD", "0.9"),
            ("LIBREOKEY_ANTI_CHEAT_COLLUSION_ENABLED", "false"),
            (
                "LIBREOKEY_ANTI_CHEAT_COLLUSION_ANALYSIS_INTERVAL_SECS",
                "120",
            ),
            ("LIBREOKEY_ANTI_CHEAT_COLLUSION_LOOKBACK_DAYS", "14"),
            ("LIBREOKEY_ANTI_CHEAT_COLLUSION_MIN_SHARED_MATCHES", "8"),
            ("LIBREOKEY_ANTI_CHEAT_COLLUSION_MIN_FEEDING_DISCARDS", "15"),
            (
                "LIBREOKEY_ANTI_CHEAT_COLLUSION_CO_SEATING_RATE_THRESHOLD",
                "0.55",
            ),
            (
                "LIBREOKEY_ANTI_CHEAT_COLLUSION_ISLER_TAS_FEED_RATE_THRESHOLD",
                "0.30",
            ),
            (
                "LIBREOKEY_ANTI_CHEAT_COLLUSION_ONE_SIDED_LOSS_RATE_THRESHOLD",
                "0.85",
            ),
            ("LIBREOKEY_ANTI_CHEAT_COLLUSION_WEIGHT_CO_SEATING", "0.20"),
            (
                "LIBREOKEY_ANTI_CHEAT_COLLUSION_WEIGHT_ISLER_TAS_FEEDING",
                "0.50",
            ),
            (
                "LIBREOKEY_ANTI_CHEAT_COLLUSION_WEIGHT_ONE_SIDED_LOSS",
                "0.30",
            ),
            ("LIBREOKEY_ANTI_CHEAT_COLLUSION_RING_CLUSTER_BOOST", "0.15"),
            ("LIBREOKEY_ANTI_CHEAT_COLLUSION_SEPARATION_TTL_HOURS", "72"),
            ("LIBREOKEY_ANTI_CHEAT_ANOMALY_ENABLED", "false"),
            (
                "LIBREOKEY_ANTI_CHEAT_ANOMALY_CONTINUOUS_PLAY_MAX_HOURS",
                "18",
            ),
            (
                "LIBREOKEY_ANTI_CHEAT_ANOMALY_SHADOW_QUEUE_ENTER_TRUST",
                "0.35",
            ),
            (
                "LIBREOKEY_ANTI_CHEAT_ANOMALY_SHADOW_QUEUE_EXIT_TRUST",
                "0.80",
            ),
            (
                "LIBREOKEY_ANTI_CHEAT_ANOMALY_CLEAN_MATCH_TRUST_GAIN",
                "0.08",
            ),
        ]);

        cfg.apply_env_from(|k| env_map.get(k).map(|v| (*v).to_owned()))
            .expect("env overrides should apply");
        cfg.validate()
            .expect("overridden config should validate cleanly");

        assert_eq!(cfg.server.bind_addr, "0.0.0.0:9443");
        assert_eq!(cfg.server.server_name, "LibreOkey Official EU-1");
        assert!(cfg.server.is_official);
        assert_eq!(cfg.tls.mode, TlsMode::Rustls);
        assert_eq!(
            cfg.tls.cert_path.as_deref(),
            Some(Path::new("/certs/fullchain.pem"))
        );
        assert_eq!(
            cfg.tls.key_path.as_deref(),
            Some(Path::new("/certs/privkey.pem"))
        );
        assert_eq!(cfg.database.url, "postgres://primary@db:5432/prod");
        assert_eq!(cfg.auth.pow_difficulty, 20);
        assert_eq!(cfg.auth.inactive_account_ttl_days, 90);
        assert_eq!(cfg.anti_cheat.collusion_threshold, 0.9);
        assert!(!cfg.anti_cheat.collusion.enabled);
        assert_eq!(cfg.anti_cheat.collusion.analysis_interval_secs, 120);
        assert_eq!(cfg.anti_cheat.collusion.lookback_days, 14);
        assert_eq!(cfg.anti_cheat.collusion.min_shared_matches, 8);
        assert_eq!(cfg.anti_cheat.collusion.min_feeding_discards, 15);
        assert_eq!(cfg.anti_cheat.collusion.co_seating_rate_threshold, 0.55);
        assert_eq!(cfg.anti_cheat.collusion.isler_tas_feed_rate_threshold, 0.30);
        assert_eq!(cfg.anti_cheat.collusion.one_sided_loss_rate_threshold, 0.85);
        assert_eq!(cfg.anti_cheat.collusion.weight_co_seating, 0.20);
        assert_eq!(cfg.anti_cheat.collusion.weight_isler_tas_feeding, 0.50);
        assert_eq!(cfg.anti_cheat.collusion.weight_one_sided_loss, 0.30);
        assert_eq!(cfg.anti_cheat.collusion.ring_cluster_boost, 0.15);
        assert_eq!(cfg.anti_cheat.collusion.separation_ttl_hours, 72);
        assert!(!cfg.anti_cheat.anomaly.enabled);
        assert_eq!(cfg.anti_cheat.anomaly.continuous_play_max_hours, 18);
        assert_eq!(cfg.anti_cheat.anomaly.shadow_queue_enter_trust, 0.35);
        assert_eq!(cfg.anti_cheat.anomaly.shadow_queue_exit_trust, 0.80);
        assert_eq!(cfg.anti_cheat.anomaly.clean_match_trust_gain, 0.08);
    }

    #[test]
    fn database_url_fallback_is_used_when_libreokey_database_url_is_unset() {
        let mut cfg = ServerConfig::default();
        let env_map = HashMap::from([("DATABASE_URL", "postgres://user:pass@pg:5432/okey")]);
        cfg.apply_env_from(|k| env_map.get(k).map(|v| (*v).to_owned()))
            .expect("DATABASE_URL fallback should apply");
        assert_eq!(cfg.database.url, "postgres://user:pass@pg:5432/okey");
    }

    #[test]
    fn rustls_mode_rejects_missing_cert_or_key() {
        let mut cfg = ServerConfig::default();
        cfg.tls.mode = TlsMode::Rustls;
        cfg.tls.cert_path = None;
        cfg.tls.key_path = None;

        let err = cfg
            .validate()
            .expect_err("rustls without cert/key must fail validation");
        assert!(err.to_string().contains("tls.cert_path"));

        cfg.tls.cert_path = Some(PathBuf::from("/etc/ssl/cert.pem"));
        let err = cfg
            .validate()
            .expect_err("rustls without key_path must fail validation");
        assert!(err.to_string().contains("tls.key_path"));
    }

    #[test]
    fn rejects_zero_inactive_account_ttl_days() {
        let mut cfg = ServerConfig::default();
        cfg.auth.inactive_account_ttl_days = 0;

        let err = cfg
            .validate()
            .expect_err("zero inactive_account_ttl_days must fail");
        assert!(err.to_string().contains("inactive_account_ttl_days"));
    }

    #[test]
    fn rejects_invalid_bind_addr() {
        let mut cfg = ServerConfig::default();
        cfg.server.bind_addr = "not-a-socket-addr".to_owned();

        let err = cfg
            .validate()
            .expect_err("invalid bind_addr must fail validation");
        assert!(err.to_string().contains("server.bind_addr"));
    }

    #[test]
    fn rejects_non_postgres_database_url_and_invalid_pool_bounds() {
        let mut cfg = ServerConfig::default();
        cfg.database.url = "sqlite://local.db".to_owned();
        assert!(cfg.validate().is_err());

        let mut cfg = ServerConfig::default();
        cfg.database.min_connections = 50;
        cfg.database.max_connections = 10;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_invalid_collusion_thresholds_and_weights() {
        let mut cfg = ServerConfig::default();
        cfg.anti_cheat.collusion.weight_co_seating = 0.0;
        cfg.anti_cheat.collusion.weight_isler_tas_feeding = 0.0;
        cfg.anti_cheat.collusion.weight_one_sided_loss = 0.0;
        let err = cfg
            .validate()
            .expect_err("all-zero collusion weights must fail validation");
        assert!(err.to_string().contains("weights"));

        let mut cfg = ServerConfig::default();
        cfg.anti_cheat.collusion.one_sided_loss_rate_threshold = 0.5;
        let err = cfg
            .validate()
            .expect_err("one_sided_loss_rate_threshold <= 0.5 must fail validation");
        assert!(err.to_string().contains("one_sided_loss_rate_threshold"));

        let mut cfg = ServerConfig::default();
        cfg.anti_cheat.collusion.min_shared_matches = 0;
        assert!(cfg.validate().is_err());

        let mut cfg = ServerConfig::default();
        cfg.anti_cheat.collusion.ring_cluster_boost = 1.5;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_invalid_anomaly_thresholds() {
        let mut cfg = ServerConfig::default();
        cfg.anti_cheat.anomaly.shadow_queue_exit_trust = 0.30;
        let err = cfg
            .validate()
            .expect_err("shadow_queue_exit_trust <= enter_trust must fail");
        assert!(err.to_string().contains("shadow_queue_exit_trust"));

        let mut cfg = ServerConfig::default();
        cfg.anti_cheat.anomaly.win_rate_anomaly_threshold = 0.50;
        assert!(cfg.validate().is_err());

        let mut cfg = ServerConfig::default();
        cfg.anti_cheat.anomaly.continuous_play_max_hours = 0;
        assert!(cfg.validate().is_err());
    }
}
