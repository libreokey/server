//! Sliding-window per-IP rate limiter for registration, login, and account recovery.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Default sliding-window duration for account registration rate limiting (1 hour).
pub const REGISTER_WINDOW: Duration = Duration::from_secs(3600);

/// Default sliding-window duration for login and recovery brute-force protection (15 minutes).
pub const BRUTE_FORCE_WINDOW: Duration = Duration::from_secs(900);

/// Default maximum login attempts permitted per IP inside [`BRUTE_FORCE_WINDOW`].
pub const DEFAULT_LOGIN_RATE_LIMIT: u32 = 30;

/// Default maximum account recovery attempts permitted per IP inside [`BRUTE_FORCE_WINDOW`].
pub const DEFAULT_RECOVER_RATE_LIMIT: u32 = 10;

const EVICTION_THRESHOLD_KEYS: usize = 4096;

/// Authentication endpoint bucket tracked independently per client IP address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RateLimitBucket {
    /// New account registration (`RegisterAccount`).
    Register,
    /// Password authentication (`LoginAccount`).
    Login,
    /// One-time recovery code redemption (`RecoverAccount`).
    Recover,
}

/// Rate limit window policy for a single [`RateLimitBucket`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BucketPolicy {
    /// Maximum requests permitted within [`Self::window`].
    pub max_requests: u32,
    /// Sliding window duration.
    pub window: Duration,
}

/// Rate limiting policy set across all authentication endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitConfig {
    /// Policy for account registration (derived from `config.auth.register_rate_limit_per_hour`).
    pub register: BucketPolicy,
    /// Policy for login brute-force throttling.
    pub login: BucketPolicy,
    /// Policy for recovery-code brute-force throttling.
    pub recover: BucketPolicy,
}

impl RateLimitConfig {
    /// Builds a [`RateLimitConfig`] from the configured hourly registration limit plus
    /// conservative brute-force defaults for login and recovery.
    pub const fn from_register_per_hour(register_rate_limit_per_hour: u32) -> Self {
        Self {
            register: BucketPolicy {
                max_requests: register_rate_limit_per_hour,
                window: REGISTER_WINDOW,
            },
            login: BucketPolicy {
                max_requests: DEFAULT_LOGIN_RATE_LIMIT,
                window: BRUTE_FORCE_WINDOW,
            },
            recover: BucketPolicy {
                max_requests: DEFAULT_RECOVER_RATE_LIMIT,
                window: BRUTE_FORCE_WINDOW,
            },
        }
    }

    const fn policy_for(self, bucket: RateLimitBucket) -> BucketPolicy {
        match bucket {
            RateLimitBucket::Register => self.register,
            RateLimitBucket::Login => self.login,
            RateLimitBucket::Recover => self.recover,
        }
    }
}

/// Error returned when a client IP exceeds its sliding-window request budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitExceeded {
    /// Milliseconds until the oldest recorded request expires from the sliding window.
    pub retry_after_ms: u64,
}

/// Thread-safe in-memory sliding-window per-IP rate limiter.
#[derive(Debug)]
pub struct IpRateLimiter {
    config: RateLimitConfig,
    entries: Mutex<HashMap<(IpAddr, RateLimitBucket), VecDeque<Instant>>>,
}

impl IpRateLimiter {
    /// Constructs a new [`IpRateLimiter`] with the given [`RateLimitConfig`].
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            config,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Constructs a new [`IpRateLimiter`] from `config.auth.register_rate_limit_per_hour`.
    pub fn from_register_per_hour(register_rate_limit_per_hour: u32) -> Self {
        Self::new(RateLimitConfig::from_register_per_hour(
            register_rate_limit_per_hour,
        ))
    }

    /// Checks and records an attempt for `(ip, bucket)` at the current monotonic clock instant.
    pub fn check_and_record(
        &self,
        ip: IpAddr,
        bucket: RateLimitBucket,
    ) -> Result<(), RateLimitExceeded> {
        self.check_and_record_at(ip, bucket, Instant::now())
    }

    /// Deterministic clock-injected variant of [`Self::check_and_record`] for unit testing.
    pub fn check_and_record_at(
        &self,
        ip: IpAddr,
        bucket: RateLimitBucket,
        now: Instant,
    ) -> Result<(), RateLimitExceeded> {
        let policy = self.config.policy_for(bucket);
        let limit = usize::try_from(policy.max_requests).unwrap_or(usize::MAX);

        let mut map = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if map.len() >= EVICTION_THRESHOLD_KEYS {
            evict_expired(&mut map, self.config, now);
        }

        let timestamps = map.entry((ip, bucket)).or_default();
        prune_deque(timestamps, policy.window, now);

        if timestamps.len() >= limit {
            let retry_after = timestamps
                .front()
                .map(|oldest| {
                    let elapsed = now.saturating_duration_since(*oldest);
                    policy.window.saturating_sub(elapsed)
                })
                .unwrap_or(policy.window);

            let retry_after_ms = u64::try_from(retry_after.as_millis())
                .unwrap_or(u64::MAX)
                .max(1);
            return Err(RateLimitExceeded { retry_after_ms });
        }

        timestamps.push_back(now);
        Ok(())
    }
}

fn prune_deque(timestamps: &mut VecDeque<Instant>, window: Duration, now: Instant) {
    while let Some(&oldest) = timestamps.front() {
        if now.saturating_duration_since(oldest) >= window {
            timestamps.pop_front();
        } else {
            break;
        }
    }
}

fn evict_expired(
    map: &mut HashMap<(IpAddr, RateLimitBucket), VecDeque<Instant>>,
    config: RateLimitConfig,
    now: Instant,
) {
    map.retain(|&(_, bucket), timestamps| {
        let policy = config.policy_for(bucket);
        prune_deque(timestamps, policy.window, now);
        !timestamps.is_empty()
    });
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    #[test]
    fn sliding_window_blocks_excess_and_recovers_after_window_expires() {
        let config = RateLimitConfig {
            register: BucketPolicy {
                max_requests: 2,
                window: Duration::from_secs(60),
            },
            login: BucketPolicy {
                max_requests: 3,
                window: Duration::from_secs(30),
            },
            recover: BucketPolicy {
                max_requests: 1,
                window: Duration::from_secs(30),
            },
        };
        let limiter = IpRateLimiter::new(config);
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
        let other_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));
        let t0 = Instant::now();

        assert!(
            limiter
                .check_and_record_at(ip, RateLimitBucket::Register, t0)
                .is_ok()
        );
        assert!(
            limiter
                .check_and_record_at(ip, RateLimitBucket::Register, t0 + Duration::from_secs(10))
                .is_ok()
        );

        let err = limiter
            .check_and_record_at(ip, RateLimitBucket::Register, t0 + Duration::from_secs(15))
            .expect_err("third request inside 60s window must be rate limited");
        assert_eq!(err.retry_after_ms, 45_000);

        // Other IP and other bucket on same IP remain unaffected.
        assert!(
            limiter
                .check_and_record_at(
                    other_ip,
                    RateLimitBucket::Register,
                    t0 + Duration::from_secs(15)
                )
                .is_ok()
        );
        assert!(
            limiter
                .check_and_record_at(ip, RateLimitBucket::Login, t0 + Duration::from_secs(15))
                .is_ok()
        );

        // Once the oldest entry (t0) falls outside the 60s window, one slot opens up.
        assert!(
            limiter
                .check_and_record_at(ip, RateLimitBucket::Register, t0 + Duration::from_secs(60))
                .is_ok()
        );
    }
}
