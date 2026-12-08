//! Periodic background worker running PostgreSQL + `petgraph` collusion graph analysis and
//! refreshing [`CollusionSeparationGuard`].

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::collusion::graph::{CollusionAnalysisReport, analyze_collusion_graph};
use crate::collusion::guard::CollusionSeparationGuard;
use crate::collusion::store::{CollusionStore, CollusionStoreError};
use crate::config::AntiCheatSection;

/// Executes a single collusion graph analysis sweep at `now`:
/// 1. Loads `PairTelemetryEvent` records within `anti_cheat.collusion.lookback_days`.
/// 2. Runs [`analyze_collusion_graph`] using all configured thresholds and weights.
/// 3. Persists newly detected separations and purges expired entries via [`CollusionStore::sync_separated_pairs`].
/// 4. Refreshes [`CollusionSeparationGuard`] with all active separated pairs.
pub async fn run_collusion_analysis_once(
    store: &dyn CollusionStore,
    guard: &CollusionSeparationGuard,
    anti_cheat: &AntiCheatSection,
    now: DateTime<Utc>,
) -> Result<CollusionAnalysisReport, CollusionStoreError> {
    if !anti_cheat.collusion.enabled {
        guard.refresh_separations(Vec::new(), now);
        return Ok(CollusionAnalysisReport {
            accounts_analyzed: 0,
            pairs_evaluated: 0,
            directed_edges: 0,
            ring_clusters_detected: 0,
            flagged_pairs: Vec::new(),
        });
    }

    let since = now - ChronoDuration::days(i64::from(anti_cheat.collusion.lookback_days));
    let events = store.load_pair_events_since(since).await?;
    let report = analyze_collusion_graph(&events, anti_cheat, now);

    store
        .sync_separated_pairs(&report.flagged_pairs, now)
        .await?;
    let active = store.list_active_separations(now).await?;
    let active_count = active.len();
    guard.refresh_separations(active, now);

    if !report.flagged_pairs.is_empty() {
        info!(
            accounts_analyzed = report.accounts_analyzed,
            pairs_evaluated = report.pairs_evaluated,
            flagged_pairs = report.flagged_pairs.len(),
            ring_clusters_detected = report.ring_clusters_detected,
            active_separated_pairs = active_count,
            "collusion graph analysis updated separated matchmaking pairs"
        );
    } else {
        debug!(
            accounts_analyzed = report.accounts_analyzed,
            pairs_evaluated = report.pairs_evaluated,
            active_separated_pairs = active_count,
            "collusion graph analysis sweep completed"
        );
    }

    Ok(report)
}

/// Spawns a background Tokio task that periodically runs [`run_collusion_analysis_once`] on
/// `anti_cheat.collusion.analysis_interval_secs` until `shutdown` resolves.
///
/// Executes an initial pass immediately at startup so previously persisted separations are loaded
/// into [`CollusionSeparationGuard`] before matchmaking begins.
pub fn spawn_collusion_analysis_worker<F>(
    store: Arc<dyn CollusionStore>,
    guard: Arc<CollusionSeparationGuard>,
    anti_cheat: AntiCheatSection,
    shutdown: F,
) -> JoinHandle<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let interval = Duration::from_secs(anti_cheat.collusion.analysis_interval_secs.max(1));
    spawn_collusion_analysis_worker_with_interval(store, guard, anti_cheat, interval, shutdown)
}

/// Variant of [`spawn_collusion_analysis_worker`] accepting an explicit [`Duration`] interval
/// (useful for fast deterministic unit and integration tests).
pub fn spawn_collusion_analysis_worker_with_interval<F>(
    store: Arc<dyn CollusionStore>,
    guard: Arc<CollusionSeparationGuard>,
    anti_cheat: AntiCheatSection,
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
                    debug!("collusion graph analysis worker shutting down");
                    break;
                }
                _ = ticker.tick() => {
                    if let Err(err) = run_collusion_analysis_once(
                        store.as_ref(),
                        guard.as_ref(),
                        &anti_cheat,
                        Utc::now(),
                    ).await {
                        warn!(error = %err, "collusion graph analysis sweep failed");
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use tokio::sync::oneshot;
    use uuid::Uuid;

    use super::*;
    use crate::collusion::{InMemoryCollusionStore, PairTelemetryEvent};

    #[tokio::test]
    async fn worker_detects_colluding_pair_and_stops_cleanly_on_shutdown() {
        let store = Arc::new(InMemoryCollusionStore::new());
        let guard = Arc::new(CollusionSeparationGuard::new());
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let now = Utc::now();

        let mut events = Vec::new();
        for _ in 0..6 {
            let match_id = Uuid::new_v4();
            events.push(PairTelemetryEvent {
                id: Uuid::new_v4(),
                match_id,
                table_kind: "ranked".to_owned(),
                played_at: now,
                source_account_id: a,
                target_account_id: b,
                discards_to_target: 6,
                isler_tas_fed_to_target: 2,
                discard_pickups_by_target: 2,
                source_lost_to_target: true,
                decisive_opposing_match: true,
            });
            events.push(PairTelemetryEvent {
                id: Uuid::new_v4(),
                match_id,
                table_kind: "ranked".to_owned(),
                played_at: now,
                source_account_id: b,
                target_account_id: a,
                discards_to_target: 0,
                isler_tas_fed_to_target: 0,
                discard_pickups_by_target: 0,
                source_lost_to_target: false,
                decisive_opposing_match: true,
            });
        }
        store.record_pair_events(&events).await.unwrap();

        let (tx, rx) = oneshot::channel::<()>();
        let handle = spawn_collusion_analysis_worker_with_interval(
            Arc::clone(&store) as Arc<dyn CollusionStore>,
            Arc::clone(&guard),
            AntiCheatSection::default(),
            Duration::from_millis(20),
            async move {
                let _ = rx.await;
            },
        );

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(guard.is_separated_at(a, b, Utc::now()));
        assert_eq!(guard.active_pair_count(Utc::now()), 1);

        let _ = tx.send(());
        handle
            .await
            .expect("collusion worker should stop cleanly on shutdown");
    }
}
