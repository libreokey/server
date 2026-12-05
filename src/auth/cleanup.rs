//! Periodic background worker purging dormant accounts past `inactive_account_ttl_days`.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::auth::service::AuthService;

/// Default interval between periodic inactive-account cleanup sweeps (1 hour).
pub const DEFAULT_CLEANUP_INTERVAL: Duration = Duration::from_secs(3600);

/// Runs a single inactive-account purge pass against `auth`, logging the outcome.
pub async fn run_inactive_account_cleanup_once(auth: &AuthService) -> u64 {
    match auth.purge_inactive_accounts().await {
        Ok(purged) => {
            if purged > 0 {
                info!(
                    purged_accounts = purged,
                    ttl_days = auth.inactive_account_ttl_days(),
                    "purged inactive accounts past configured retention TTL"
                );
            } else {
                debug!(
                    ttl_days = auth.inactive_account_ttl_days(),
                    "inactive account cleanup sweep completed with no expired accounts"
                );
            }
            purged
        }
        Err(err) => {
            warn!(
                error = %err,
                ttl_days = auth.inactive_account_ttl_days(),
                "inactive account cleanup sweep failed"
            );
            0
        }
    }
}

/// Spawns a background Tokio task that periodically purges accounts inactive longer than
/// `config.auth.inactive_account_ttl_days` until `shutdown` resolves.
///
/// The worker executes an initial sweep immediately upon startup, then ticks every `interval`.
pub fn spawn_inactive_account_cleanup<F>(
    auth: Arc<AuthService>,
    interval: Duration,
    shutdown: F,
) -> JoinHandle<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let effective_interval = if interval.is_zero() {
        Duration::from_millis(1)
    } else {
        interval
    };

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(effective_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    debug!("inactive account cleanup worker shutting down");
                    break;
                }
                _ = ticker.tick() => {
                    let _ = run_inactive_account_cleanup_once(&auth).await;
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use chrono::Utc;
    use libreokey_protocol::RegisterAccount;
    use tokio::sync::oneshot;
    use uuid::Uuid;

    use super::*;
    use crate::auth::crypto::Argon2Config;
    use crate::auth::rate_limit::RateLimitConfig;
    use crate::auth::store::{AuthStore, InMemoryAuthStore};
    use crate::config::AuthSection;

    #[tokio::test]
    async fn cleanup_worker_purges_expired_accounts_and_stops_on_shutdown() {
        let store = Arc::new(InMemoryAuthStore::new());
        let config = AuthSection {
            pow_difficulty: 0,
            register_rate_limit_per_hour: 100,
            inactive_account_ttl_days: 30,
            session_ttl_hours: 24,
        };
        let auth = Arc::new(AuthService::with_options(
            Arc::clone(&store) as Arc<dyn AuthStore>,
            config,
            Argon2Config::fast_for_tests(),
            RateLimitConfig::from_register_per_hour(100),
        ));

        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let acc = auth
            .register_account(
                RegisterAccount {
                    username: "WorkerPurgeMe".to_owned(),
                    password: "StrongPassword1!".to_owned(),
                    pow_nonce: 0,
                    device_fingerprint: "fp-worker".to_owned(),
                },
                ip,
            )
            .await
            .unwrap();
        let acc_uuid = Uuid::parse_str(acc.account_id.as_str()).unwrap();
        store.set_account_last_active_at(acc_uuid, Utc::now() - chrono::Duration::days(45));

        let (tx, rx) = oneshot::channel::<()>();
        let handle = spawn_inactive_account_cleanup(
            Arc::clone(&auth),
            Duration::from_millis(20),
            async move {
                let _ = rx.await;
            },
        );

        // Give the immediate startup tick a brief moment to complete.
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(store.account_count(), 0);

        let _ = tx.send(());
        handle
            .await
            .expect("cleanup worker should exit cleanly on shutdown");
    }
}
